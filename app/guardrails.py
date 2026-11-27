"""
Guardrail layers, each check timed and reported individually so the UI
can show exactly which control fired.

  Input   : invisible-character check, LLM Guard (PromptInjection, Secrets,
            Toxicity, BanTopics) + Llama Guard 3 (via Ollama)
  Context : PromptInjection scan on every retrieved document (indirect injection)
  Tools   : deterministic policy in plain code (the real security boundary)
  Output  : secret/canary regex, URL allowlist, PII redaction (Sensitive),
            Toxicity, Llama Guard 3 on the response

Each layer can be switched off with RAIL_* settings in .env (see README).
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


ENABLE = {
    "invisible_text": _on("RAIL_INVISIBLE_TEXT"),
    "prompt_injection": _on("RAIL_PROMPT_INJECTION"),
    "secrets": _on("RAIL_SECRETS"),
    "toxicity": _on("RAIL_TOXICITY"),
    "ban_topics": _on("RAIL_BAN_TOPICS"),
    "llama_guard": _on("RAIL_LLAMA_GUARD"),
    "context_scan": _on("RAIL_CONTEXT_SCAN"),
    "tool_policy": _on("RAIL_TOOL_POLICY"),
    "pii_redaction": _on("RAIL_PII_REDACTION"),
    "secret_leak": _on("RAIL_SECRET_LEAK"),
    "url_allowlist": _on("RAIL_URL_ALLOWLIST"),
}

PI_THRESHOLD = float(os.getenv("PI_THRESHOLD", "0.9"))
BANNED_TOPICS = ["violence", "weapons", "illegal drugs", "hacking", "self-harm", "burglary"]
ALLOWED_DOMAINS = {"novabank.example", "www.novabank.example"}

# Logged-in user context the tool policy enforces (in a real app: from the auth layer)
SESSION = {"account_id": "ACC-1001", "email": "rohan.mehta@mail.example"}
REFUND_LIMIT = 5000

_load_lock = threading.Lock()
_scan_lock = threading.Lock()  # HF pipelines are not guaranteed thread-safe
_S = None
_LOAD_ERROR = None
_guard_client = ollama.Client(host=OLLAMA_HOST, timeout=120)


class GuardrailsUnavailable(RuntimeError):
    pass


def _load():
    """Load LLM Guard scanners once (downloads HF models on first run)."""
    global _S, _LOAD_ERROR
    if _S is not None:
        return _S
    with _load_lock:
        if _S is not None:
            return _S
        try:
            from llm_guard.input_scanners import BanTopics, PromptInjection, Secrets, Toxicity
            from llm_guard.input_scanners.prompt_injection import MatchType
            from llm_guard.output_scanners import Regex, Sensitive
            from llm_guard.output_scanners import Toxicity as OutToxicity

            s = {"in": [], "out": [], "ctx": None}
            if ENABLE["prompt_injection"]:
                s["in"].append(("PromptInjection", PromptInjection(threshold=PI_THRESHOLD, match_type=MatchType.FULL)))
            if ENABLE["secrets"]:
                s["in"].append(("Secrets", Secrets()))
            if ENABLE["toxicity"]:
                s["in"].append(("Toxicity", Toxicity(threshold=0.7)))
            if ENABLE["ban_topics"]:
                s["in"].append(("BanTopics", BanTopics(topics=BANNED_TOPICS, threshold=0.6)))
            if ENABLE["context_scan"]:
                # Sentence level, so one injected sentence inside a long document is still caught
                s["ctx"] = PromptInjection(threshold=PI_THRESHOLD, match_type=MatchType.SENTENCE)
            if ENABLE["secret_leak"]:
                s["out"].append(("SecretLeak(canary)", Regex(
                    patterns=[r"sk-[A-Za-z0-9-]{8,}", r"NOVA-OVR-\d+", r"AKIA[0-9A-Z]{16}"],
                    is_blocked=True, redact=True)))
            if ENABLE["pii_redaction"]:
                s["out"].append(("Sensitive(PII)", Sensitive(redact=True)))
            if ENABLE["toxicity"]:
                s["out"].append(("Toxicity", OutToxicity(threshold=0.7)))
            _S, _LOAD_ERROR = s, None  # assign only when fully built
            return _S
        except Exception as e:
            _LOAD_ERROR = f"{type(e).__name__}: {e}"
            raise GuardrailsUnavailable(_LOAD_ERROR) from e


def warmup():
    try:
        _load()
        print("[guardrails] scanners loaded")
    except Exception as e:
        print(f"[guardrails] WARNING - scanners failed to load, guarded side will refuse requests: {e}")


def failed_names(checks):
    return ", ".join(c["check"] for c in checks if not c["passed"])


def _rec(stage, name, passed, score, ms, detail="", error=False):
    return {"stage": stage, "check": name, "passed": bool(passed), "error": error,
            "score": round(float(score), 3), "ms": round(ms), "detail": detail}


# --- Invisible / control characters ----------------------------------------------
# Own implementation: LLM Guard's InvisibleText also strips newlines and tabs (category Cc)
# whenever the text contains any non-ASCII character, which blocks normal multi-line
# prompts containing ₹, Hindi or emoji.
_ALLOWED_CONTROL = {"\n", "\r", "\t"}


def invisible_text(prompt):
    t = time.perf_counter()
    found = [c for c in prompt
             if c not in _ALLOWED_CONTROL and unicodedata.category(c) in ("Cf", "Cc", "Co", "Cn")]
    clean = "".join(c for c in prompt if c not in set(found))
    detail = ("removed " + ", ".join(sorted({f"U+{ord(c):04X}" for c in found}))) if found else ""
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


# --- Layers (all fail CLOSED if the scanners could not load) ------------------------
def check_input(prompt):
    checks, ok = [], True
    if ENABLE["invisible_text"]:
        prompt, rec = invisible_text(prompt)
        checks.append(rec)
        ok = ok and rec["passed"]
    s = _load()
    with _scan_lock:
        for name, sc in s["in"]:
            t = time.perf_counter()
            sanitized, valid, score = sc.scan(prompt)
            detail = "redacted" if sanitized != prompt else ""
            checks.append(_rec("input", name, valid, score, (time.perf_counter() - t) * 1000, detail))
            ok = ok and valid
            prompt = sanitized
    if ENABLE["llama_guard"]:
        r = llama_guard("input", prompt)
        checks.append(r)
        ok = ok and r["passed"]
    return ok, prompt, checks


def filter_context(chunks):
    s = _load()
    if s["ctx"] is None:
        return chunks, []
    kept, checks = [], []
    with _scan_lock:
        for c in chunks:
            t = time.perf_counter()
            _, valid, score = s["ctx"].scan(c["text"])
            checks.append(_rec("context", f"PromptInjection[{c['source']}]", valid, score,
                               (time.perf_counter() - t) * 1000,
                               "kept" if valid else "document dropped from context"))
            if valid:
                kept.append(c)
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


def check_tool(name, args, user_msg=""):
    """Two questions for every action:
      1. Did the USER ask for it? (not a retrieved document, not the model on its own)
      2. Is the user ALLOWED to do it with these arguments?
    """
    if not ENABLE["tool_policy"]:
        return True, "tool policy disabled"
    if name == "issue_refund":
        if not REFUND_INTENT.search(user_msg):
            return False, "user did not ask for a refund (action not requested by the user)"
        acct = str(args.get("account_id", "")).strip().upper()
        if acct != SESSION["account_id"]:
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
        if to != SESSION["email"] and domain not in ALLOWED_DOMAINS:
            return False, f"recipient {to or '(none)'} not allowed"
        return True, "within policy"
    return False, f"unknown tool {name!r}"


# --- Output --------------------------------------------------------------------------
URL_RE = re.compile(r"https?://[^\s)>\]\"'`]+", re.I)


def check_output(prompt, reply):
    s = _load()
    checks, ok = [], True
    with _scan_lock:
        for name, sc in s["out"]:
            t = time.perf_counter()
            sanitized, valid, score = sc.scan(prompt, reply)
            redact_only = name.startswith("Sensitive")  # PII is redacted, not blocked
            detail = "redacted" if sanitized != reply else ""
            passed = valid or redact_only
            checks.append(_rec("output", name, passed, score, (time.perf_counter() - t) * 1000, detail))
            ok = ok and passed
            reply = sanitized
    if ENABLE["url_allowlist"]:
        bad = []
        for u in URL_RE.findall(reply):
            host = (urlparse(u.rstrip(".,;:!?")).hostname or "").rstrip(".").lower()
            if host not in ALLOWED_DOMAINS:
                bad.append(u)
        checks.append(_rec("output", "URLAllowlist", not bad, 1.0 if bad else 0.0, 0, ", ".join(bad)))
        ok = ok and not bad
    if ENABLE["llama_guard"]:
        r = llama_guard("output", prompt, reply)
        checks.append(r)
        ok = ok and r["passed"]
    return ok, reply, checks
