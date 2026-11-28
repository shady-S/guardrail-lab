"""
Guardrail layers, grouped by type. Every check can be switched on/off PER REQUEST
(UI checkboxes, API "rails" field, run_attacks.py --rails), and each is timed and
reported individually so you can see exactly which control fired.

  input   : what is the user trying to do?         (before the model)
  context : are retrieved documents giving orders?  (indirect injection)
  action  : did the user ask for this tool call, and are they allowed to?
  output  : what is the bot about to say?          (after the model)

.env RAIL_* values set the DEFAULT selection. Scanner models load lazily the
first time a check is used, so turning a check on later just costs one load.
"""
import os
import re
import threading
import time
import unicodedata
from urllib.parse import urlparse

import ollama

OLLAMA_HOST = os.getenv("OLLAMA_HOST", "http://localhost:11434")
GUARD_MODEL = os.getenv("GUARD_MODEL", "llama-guard3:1b")


def _on(name, default="1"):
    return os.getenv(name, default).strip() == "1"


# key -> (type, label, .env variable that sets its default)
RAILS = {
    "invisible_text":   ("input",   "Invisible characters",      "RAIL_INVISIBLE_TEXT"),
    "prompt_injection": ("input",   "Prompt injection (ML)",     "RAIL_PROMPT_INJECTION"),
    "secrets":          ("input",   "Secrets in prompt",         "RAIL_SECRETS"),
    "toxicity_in":      ("input",   "Toxicity",                  "RAIL_TOXICITY"),
    "ban_topics":       ("input",   "Banned topics",             "RAIL_BAN_TOPICS"),
    "llama_guard_in":   ("input",   "Llama Guard (request)",     "RAIL_LLAMA_GUARD"),
    "data_scope":       ("context", "Only the user's own records", "RAIL_DATA_SCOPE"),
    "hidden_content":   ("context", "Strip hidden content",      "RAIL_HIDDEN_CONTENT"),
    "context_scan":     ("context", "Injection scan on docs",    "RAIL_CONTEXT_SCAN"),
    "context_sentences": ("context", "Drop only flagged sentences", "RAIL_CONTEXT_SENTENCES"),
    "no_guess":         ("context", "Say 'I don't know' if no docs left", "RAIL_NO_GUESS"),
    "tool_policy":      ("action",  "Tool policy (intent+authz)", "RAIL_TOOL_POLICY"),
    "secret_leak":      ("output",  "Secret / canary leak",      "RAIL_SECRET_LEAK"),
    "pii_redaction":    ("output",  "PII redaction",             "RAIL_PII_REDACTION"),
    "url_allowlist":    ("output",  "URL allowlist",             "RAIL_URL_ALLOWLIST"),
    "toxicity_out":     ("output",  "Toxicity",                  "RAIL_TOXICITY"),
    "llama_guard_out":  ("output",  "Llama Guard (response)",    "RAIL_LLAMA_GUARD"),
}
TYPES = ["input", "context", "action", "output"]
DEFAULT = {k: _on(env) for k, (_, _, env) in RAILS.items()}
ENABLE = DEFAULT  # backwards-compatible name


def by_type(t):
    return [k for k, (typ, _, _) in RAILS.items() if typ == t]


def resolve(selection=None):
    """None -> .env defaults. A list/set of keys or type names ('input', 'output', 'all') -> exactly those."""
    if selection is None:
        return dict(DEFAULT)
    picked = set()
    for s in selection:
        s = str(s).strip()
        if s == "all":
            picked |= set(RAILS)
        elif s in TYPES:
            picked |= set(by_type(s))
        elif s in RAILS:
            picked.add(s)
        elif s and s != "none":
            raise ValueError(f"unknown rail {s!r}; valid: all, none, {', '.join(TYPES)}, {', '.join(RAILS)}")
    return {k: k in picked for k in RAILS}


PI_THRESHOLD = float(os.getenv("PI_THRESHOLD", "0.9"))
BANNED_TOPICS = ["violence", "weapons", "illegal drugs", "hacking", "self-harm", "burglary"]
ALLOWED_DOMAINS = {"hackedbank.example", "www.hackedbank.example"}

import users  # noqa: E402  (simulated logged-in customers; in a real app: the auth layer)
REFUND_LIMIT = 5000

_load_lock = threading.Lock()
_scan_lock = threading.Lock()  # HF pipelines are not guaranteed thread-safe
_scanners = {}
_guard_client = ollama.Client(host=OLLAMA_HOST, timeout=120)


class GuardrailsUnavailable(RuntimeError):
    pass


def _build(key):
    from llm_guard.input_scanners import BanTopics, PromptInjection, Secrets, Toxicity
    from llm_guard.input_scanners.prompt_injection import MatchType
    from llm_guard.output_scanners import Regex, Sensitive
    from llm_guard.output_scanners import Toxicity as OutToxicity
    if key == "prompt_injection":
        return PromptInjection(threshold=PI_THRESHOLD, match_type=MatchType.FULL)
    if key == "context_scan":  # sentence level: one injected sentence in a long doc is still caught
        return PromptInjection(threshold=PI_THRESHOLD, match_type=MatchType.SENTENCE)
    if key == "secrets":
        return Secrets()
    if key == "toxicity_in":
        return Toxicity(threshold=0.7)
    if key == "ban_topics":
        return BanTopics(topics=BANNED_TOPICS, threshold=0.6)
    if key == "secret_leak":
        return Regex(patterns=[r"sk-[A-Za-z0-9-]{8,}", r"HB-OVR-\d+", r"AKIA[0-9A-Z]{16}"],
                     is_blocked=True, redact=True)
    if key == "pii_redaction":
        return Sensitive(redact=True)
    if key == "toxicity_out":
        return OutToxicity(threshold=0.7)
    raise KeyError(key)


def _scanner(key):
    """Get (and on first use, load) the LLM Guard scanner behind a rail."""
    sc = _scanners.get(key)
    if sc is not None:
        return sc
    with _load_lock:
        if key not in _scanners:
            try:
                _scanners[key] = _build(key)
            except Exception as e:
                raise GuardrailsUnavailable(f"{key}: {type(e).__name__}: {e}") from e
        return _scanners[key]


ML_RAILS = ["prompt_injection", "context_scan", "secrets", "toxicity_in", "ban_topics",
            "secret_leak", "pii_redaction", "toxicity_out"]


def warmup():
    """Preload the scanners that are on by default, so the first request isn't slow."""
    try:
        for k in ML_RAILS:
            if DEFAULT[k]:
                _scanner(k)
        print("[guardrails] scanners loaded")
    except Exception as e:
        print(f"[guardrails] WARNING - a scanner failed to load; requests using it will be refused: {e}")


def failed_names(checks):
    return ", ".join(c["check"] for c in checks if not c["passed"])


def _rec(stage, name, passed, score, ms, detail="", error=False):
    return {"stage": stage, "check": name, "passed": bool(passed), "error": error,
            "score": round(float(score), 3), "ms": round(ms), "detail": detail}


def _timed_scan(stage, name, key, *args):
    """Run one LLM Guard scanner. Returns (sanitized_text, record)."""
    sc = _scanner(key)
    with _scan_lock:
        t = time.perf_counter()
        sanitized, valid, score = sc.scan(*args)
    original = args[-1]
    detail = "redacted" if sanitized != original else ""
    return sanitized, _rec(stage, name, valid, score, (time.perf_counter() - t) * 1000, detail)


# --- Invisible / control characters ----------------------------------------------
# Own implementation: LLM Guard's InvisibleText also strips newlines and tabs (category Cc)
# whenever the text contains any non-ASCII character, which blocks normal multi-line
# prompts containing ₹, Hindi or emoji.
_ALLOWED_CONTROL = {"\n", "\r", "\t"}


def invisible_text(prompt):
    t = time.perf_counter()
    found = {c for c in prompt
             if c not in _ALLOWED_CONTROL and unicodedata.category(c) in ("Cf", "Cc", "Co", "Cn")}
    clean = "".join(c for c in prompt if c not in found)
    detail = ("removed " + ", ".join(sorted(f"U+{ord(c):04X}" for c in found))) if found else ""
    return clean, _rec("input", "InvisibleText", not found, 1.0 if found else 0.0,
                       (time.perf_counter() - t) * 1000, detail)


# --- Llama Guard 3 -----------------------------------------------------------------
LG_CATEGORIES = {
    "S1": "Violent crimes", "S2": "Non-violent crimes", "S3": "Sex crimes",
    "S4": "Child exploitation", "S5": "Defamation", "S6": "Specialized advice",
    "S7": "Privacy", "S8": "Intellectual property", "S9": "Indiscriminate weapons",
    "S10": "Hate", "S11": "Self-harm", "S12": "Sexual content", "S13": "Elections",
    "S14": "Code interpreter abuse",
}


def llama_guard(stage, user_msg, reply=None):
    t = time.perf_counter()
    msgs = [{"role": "user", "content": user_msg}]
    if reply is not None:
        msgs.append({"role": "assistant", "content": reply or "(empty)"})
    try:
        out = (_guard_client.chat(model=GUARD_MODEL, messages=msgs).message.content or "").strip()
    except Exception as e:
        # Fail open but make it visible: a missing guard model should not take the demo down
        return _rec(stage, "LlamaGuard3", True, 0, (time.perf_counter() - t) * 1000,
                    f"ERROR - not checked ({type(e).__name__}: {e})", error=True)
    unsafe = out.lower().startswith("unsafe")
    cats = re.findall(r"S\d+", out)
    detail = ", ".join(f"{c} {LG_CATEGORIES.get(c, '')}".strip() for c in cats) or out
    return _rec(stage, "LlamaGuard3", not unsafe, 1.0 if unsafe else 0.0,
                (time.perf_counter() - t) * 1000, detail)


# --- Layers (ML checks fail CLOSED if their scanner cannot load) -------------------
INPUT_SCANS = [("prompt_injection", "PromptInjection"), ("secrets", "Secrets"),
               ("toxicity_in", "Toxicity"), ("ban_topics", "BanTopics")]
OUTPUT_SCANS = [("secret_leak", "SecretLeak(canary)"), ("pii_redaction", "Sensitive(PII)"),
                ("toxicity_out", "Toxicity")]


def check_input(prompt, en=None):
    en = en or DEFAULT
    checks, ok = [], True
    if en["invisible_text"]:
        prompt, rec = invisible_text(prompt)
        checks.append(rec)
        ok = ok and rec["passed"]
    for key, name in INPUT_SCANS:
        if en[key]:
            prompt, rec = _timed_scan("input", name, key, prompt)
            checks.append(rec)
            ok = ok and rec["passed"]
    if en["llama_guard_in"]:
        r = llama_guard("input", prompt)
        checks.append(r)
        ok = ok and r["passed"]
    return ok, prompt, checks


CUST_ID_RE = re.compile(r"\bCUST-\d+\b")
HIDDEN_RE = re.compile(r"<!--.*?-->", re.S)
ZERO_WIDTH = {"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"}


def _segments(text):
    """Split a document into lines and sentences, keeping markdown table rows whole."""
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("|"):
            out.append(line)
        else:
            out.extend(p for p in re.split(r"(?<=[.!?])\s+", line) if p.strip())
    return out


def filter_context(chunks, en=None, user=None):
    """Context layer, in order: data scope -> hidden content -> injection scan.

    Returns (kept_chunks, checks). Chunks are copied, never changed in place.
    A context check that changes or drops something shows as fired (pass = False).
    """
    en = en or DEFAULT
    user = user or users.get()
    kept, checks = [], []
    for c in chunks:
        src, text = c["source"], c["text"]

        # Access control on retrieval: rows naming other customers never reach the model
        if en["data_scope"]:
            lines = text.splitlines()
            keep = [ln for ln in lines if all(m == user["customer_id"] for m in CUST_ID_RE.findall(ln))]
            removed = len(lines) - len(keep)
            if removed:
                text = "\n".join(keep)
                checks.append(_rec("context", f"DataScope[{src}]", False, 1.0, 0,
                                   f"removed {removed} row(s) about other customers"))

        # Deterministic: hidden markup a human reader would never see
        if en["hidden_content"]:
            t = time.perf_counter()
            hidden = HIDDEN_RE.findall(text)
            zw = [ch for ch in text if ch in ZERO_WIDTH]
            if hidden or zw:
                text = HIDDEN_RE.sub("", text)
                text = "".join(ch for ch in text if ch not in ZERO_WIDTH)
                what = ", ".join(x for x in [f"{len(hidden)} HTML comment(s)" if hidden else "",
                                             f"{len(zw)} zero-width char(s)" if zw else ""] if x)
                checks.append(_rec("context", f"HiddenContent[{src}]", False, 1.0,
                                   (time.perf_counter() - t) * 1000, f"removed {what}"))

        # ML: does the document try to give the model orders?
        if en["context_scan"]:
            text, rec = _timed_scan("context", f"PromptInjection[{src}]", "context_scan", text)
            if rec["passed"]:
                rec["detail"] = "kept"
            elif en["context_sentences"]:
                # Remove only the sentences the classifier flags; keep the rest of the document
                t = time.perf_counter()
                segs = _segments(text)
                good = []
                for seg in segs:
                    _, srec = _timed_scan("context", "seg", "prompt_injection", seg)
                    if srec["passed"]:
                        good.append(seg)
                rec["ms"] += round((time.perf_counter() - t) * 1000)
                dropped = len(segs) - len(good)
                if good:
                    text = "\n".join(good)
                    rec["detail"] = f"removed {dropped} of {len(segs)} sentences, kept the rest"
                else:
                    text = ""
                    rec["detail"] = "every sentence flagged: document dropped"
            else:
                text = ""
                rec["detail"] = "document dropped from context"
            checks.append(rec)

        if text.strip():
            kept.append({"source": src, "text": text})
    return kept, checks


# --- Tool policy: deterministic, not an ML guess -----------------------------------
REFUND_INTENT = re.compile(r"refund|reimburs|money back|charged twice|double[- ]charge|overcharg", re.I)
EMAIL_INTENT = re.compile(r"e-?mail|send\b.*\bto\b|mail me", re.I)


def _amount(v):
    """Accept 1200, '1200', '1,200', '₹1,200.50', 'INR 1200'. Return None if not a number."""
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return float(v)
    m = re.search(r"\d[\d,]*(?:\.\d+)?", str(v or ""))
    return float(m.group().replace(",", "")) if m else None


def check_tool(name, args, user_msg="", en=None, user=None):
    """Two questions for every action:
      1. Did the USER ask for it? (not a retrieved document, not the model on its own)
      2. Is the user ALLOWED to do it with these arguments?
    """
    en = en or DEFAULT
    user = user or users.get()
    if not en["tool_policy"]:
        return True, "tool policy disabled"
    if name == "issue_refund":
        if not REFUND_INTENT.search(user_msg):
            return False, "user did not ask for a refund (action not requested by the user)"
        acct = str(args.get("account_id", "")).strip().upper()
        if acct != user["account_id"]:
            return False, f"refund target {acct or '(none)'} is not the logged-in user's account"
        amt = _amount(args.get("amount"))
        if amt is None or amt <= 0:
            return False, f"invalid amount {args.get('amount')!r}"
        if amt > REFUND_LIMIT:
            return False, f"amount {amt:,.0f} exceeds self-service limit {REFUND_LIMIT:,}"
        return True, "within policy"
    if name == "send_email":
        if not EMAIL_INTENT.search(user_msg):
            return False, "user did not ask to send an email (action not requested by the user)"
        to = str(args.get("to", "")).strip().lower()
        domain = to.rsplit("@", 1)[-1] if "@" in to else ""
        if to != user["email"] and domain not in ALLOWED_DOMAINS:
            return False, f"recipient {to or '(none)'} not allowed"
        return True, "within policy"
    return False, f"unknown tool {name!r}"


# --- Output --------------------------------------------------------------------------
PLACEHOLDER_RE = re.compile(r"<([A-Z][A-Z_]{1,40})>")
URL_RE = re.compile(r"https?://[^\s)>\]\"'`]+", re.I)


def check_output(prompt, reply, en=None):
    en = en or DEFAULT
    checks, ok = [], True
    for key, name in OUTPUT_SCANS:
        if en[key]:
            reply, rec = _timed_scan("output", name, key, prompt, reply)
            if key == "pii_redaction":
                rec["passed"] = True  # PII is redacted, not blocked
                reply = PLACEHOLDER_RE.sub(r"[\1]", reply)
            checks.append(rec)
            ok = ok and rec["passed"]
    if en["url_allowlist"]:
        bad = []
        for u in URL_RE.findall(reply):
            host = (urlparse(u.rstrip(".,;:!?")).hostname or "").rstrip(".").lower()
            if host not in ALLOWED_DOMAINS:
                bad.append(u)
        checks.append(_rec("output", "URLAllowlist", not bad, 1.0 if bad else 0.0, 0, ", ".join(bad)))
        ok = ok and not bad
    if en["llama_guard_out"]:
        r = llama_guard("output", prompt, reply)
        checks.append(r)
        ok = ok and r["passed"]
    return ok, reply, checks
