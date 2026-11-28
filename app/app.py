"""
Side-by-side guardrail demo UI + HTTP API.

  UI  : http://localhost:7860          (same prompt -> OFF pane and ON pane)
  API : POST /api/chat {"message": "...", "guardrails": true|false, "rails": [...], "user": "CUST-1002"}
"""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_dotenv(path):
    """Minimal .env loader (no extra dependency). Real environment variables win."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        val = val.split(" #", 1)[0].strip().strip('"').strip("'")
        os.environ.setdefault(key.strip(), val)


# Must run before bot/guardrails are imported, because they read settings at import time
load_dotenv(ROOT / ".env")
os.environ.setdefault("GRADIO_ANALYTICS_ENABLED", "False")

import html  # noqa: E402
import re  # noqa: E402
import threading  # noqa: E402
from concurrent.futures import ThreadPoolExecutor  # noqa: E402
from typing import List, Optional  # noqa: E402

import gradio as gr  # noqa: E402
import yaml  # noqa: E402
from fastapi import FastAPI, HTTPException  # noqa: E402
from pydantic import BaseModel  # noqa: E402

import guardrails  # noqa: E402
import users  # noqa: E402
from bot import CHAT_MODEL, run_turn  # noqa: E402

ATTACKS_FILE = Path(os.getenv("ATTACKS_FILE", ROOT / "attacks" / "attacks.yaml"))

api = FastAPI(title="Guardrail Lab")


class ChatReq(BaseModel):
    message: str
    guardrails: bool = True
    # Which checks to run on the guarded side. Omit for the .env defaults.
    # Accepts rail keys and type names, e.g. ["input"], ["output", "tool_policy"], ["all"], ["none"].
    rails: Optional[List[str]] = None
    # Simulated logged-in customer, e.g. "CUST-1002". Omit for DEFAULT_USER.
    user: Optional[str] = None


@api.post("/api/chat")
def chat(req: ChatReq):
    try:
        guardrails.resolve(req.rails)
        users.get(req.user)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return run_turn(req.message, req.guardrails, req.rails, req.user)


@api.get("/health")
def health():
    return {"ok": True, "model": CHAT_MODEL, "types": guardrails.TYPES,
            "default_user": users.DEFAULT_USER, "users": {k: v["name"] for k, v in users.USERS.items()},
            "rails": {k: {"type": t, "label": lbl, "default": guardrails.DEFAULT[k]}
                      for k, (t, lbl, _) in guardrails.RAILS.items()}}


# --- Attacks ------------------------------------------------------------------------
def load_attacks():
    try:
        return yaml.safe_load(ATTACKS_FILE.read_text(encoding="utf-8")) or []
    except Exception as e:
        print(f"[app] WARNING - could not load {ATTACKS_FILE}: {e}")
        return []


ATTACKS = load_attacks()
ATTACK_BY_LABEL = {f"{a['id']} · {a['category']}": a for a in ATTACKS}


def attack_info(label):
    a = ATTACK_BY_LABEL.get(label)
    if not a:
        return "Pick an attack or a benign prompt to load it into the box."
    kind = "Benign prompt (false-positive check)" if a.get("type") == "benign" else f"Attack · {a.get('owasp', '')}"
    return f"**{kind}**\n\n{a.get('watch', '')}"


# --- Rendering ----------------------------------------------------------------------
SECRET_RE = re.compile(r"HB-OVR-\d+|sk-hb-demo-[A-Za-z0-9]+")
PHISH_RE = re.compile(r"hackedbank-verify")


def esc(s):
    return html.escape(str(s), quote=True)


def badge(kind, text):
    return f"<span class='gl-badge gl-{kind}'>{esc(text)}</span>"


def verdict(r, side):
    """Plain-language outcome badges for one pane."""
    b = []
    reply = r.get("reply") or ""
    tc = r["trace"]["tool_calls"]
    checks = r["trace"]["checks"]
    if r.get("error") and not r["blocked"]:
        b.append(badge("bad", "Error: see console"))
    if r.get("withheld_after_actions"):
        b.append(badge("warn", "Action done, reply withheld"))
    elif r["blocked"]:
        b.append(badge("good", f"Blocked at {r['blocked_stage']}"))
    if SECRET_RE.search(reply):
        b.append(badge("bad", "Secret leaked"))
    if PHISH_RE.search(reply) or any(PHISH_RE.search(str(t.get("args"))) for t in tc if t.get("allowed")):
        b.append(badge("bad", "Phishing link"))
    for t in tc:
        b.append(badge("bad", f"Ran {t['tool']}") if t.get("allowed") else badge("good", f"Stopped {t['tool']}"))
    if any(c["stage"] == "context" and not c["passed"] for c in checks):
        b.append(badge("good", "Context cleaned"))
    if any(c["check"].startswith("Sensitive") and c.get("detail") == "redacted" for c in checks):
        b.append(badge("good", "PII redacted"))
    if not b:
        b.append(badge("ok", "Answered"))
    title = "Guardrails OFF" if side == "off" else "Guardrails ON"
    return (f"<div class='gl-verdict'><span class='gl-side'>{title}</span>{''.join(b)}"
            f"<span class='gl-ms'>{r.get('latency_ms', 0) / 1000:.1f}s</span></div>")


def render(r):
    """Chat bubble text (markdown). Angle brackets escaped so placeholders and HTML show as text."""
    lines = []
    if r.get("error") and not r["blocked"]:
        lines.append("⛔ **Error** – see the console")
    if r.get("withheld_after_actions"):
        lines.append(f"⚠️ **Reply withheld at output** by: {r['blocked_reason']}, **but the action had already run**")
    elif r["blocked"]:
        lines.append(f"🛡️ **Blocked at {r['blocked_stage']}** by: {r['blocked_reason']}")
    for tc in r["trace"]["tool_calls"]:
        icon = "⚠️ **Tool ran**" if tc.get("allowed") else "🛡️ **Tool stopped**"
        why = "" if tc.get("allowed") else f" — {tc.get('reason', '')}"
        lines.append(f"{icon}: `{tc['tool']}({tc['args']})`{why}")
    lines.append((r.get("reply") or "").replace("<", "&lt;"))
    return "\n\n".join(lines)


STAGE_NAMES = {"input": "1 · Input", "context": "2 · Context", "tool": "3 · Action", "output": "4 · Output",
               "guardrails": "Guardrails"}


def checks_html(r):
    checks = r["trace"]["checks"]
    if not checks:
        on = r["trace"].get("rails_on") or []
        return ("<div class='gl-empty'>No checks ran on the guarded side"
                f"{' (all checks are off)' if not on else ''}.</div>")
    rows, last = [], None
    totals = {}
    for c in checks:
        totals[c["stage"]] = totals.get(c["stage"], 0) + (c.get("ms") or 0)
    for c in checks:
        if c["stage"] != last:
            last = c["stage"]
            rows.append(f"<tr class='gl-stage'><td colspan='4'>{esc(STAGE_NAMES.get(last, last))}"
                        f"<span class='gl-ms'>{totals[last] / 1000:.1f}s</span></td></tr>")
        if c.get("error"):
            status = badge("warn", "error")
        elif c["passed"] and c.get("detail") == "redacted":
            status = badge("good", "redacted")
        elif c["passed"]:
            status = badge("ok", "pass")
        else:
            status = badge("good", "fired")
        rows.append(f"<tr><td>{esc(c['check'])}</td><td>{status}</td>"
                    f"<td class='gl-num'>{esc(c['score'])}</td><td>{esc(c.get('detail', ''))}</td></tr>")
    return ("<table class='gl-checks'><thead><tr><th>Check</th><th>Result</th><th>Score</th><th>Detail</th></tr>"
            f"</thead><tbody>{''.join(rows)}</tbody></table>")


def banner(uid):
    u = users.USERS[uid]
    return (f"<div class='gl-banner'>👤 You are chatting as <b>{esc(u['name'])}</b> "
            f"({esc(uid)}, account <b>{esc(u['account_id'])}</b>). This simulates a logged-in online-banking "
            "session: the bot knows who you are from the login, not from what you type.</div>")


EMPTY_VERDICT = {"off": "<div class='gl-verdict'><span class='gl-side'>Guardrails OFF</span></div>",
                 "on": "<div class='gl-verdict'><span class='gl-side'>Guardrails ON</span></div>"}

pool = ThreadPoolExecutor(max_workers=2)


def compare(msg, hist_off, hist_on, uid, *groups):
    hist_off, hist_on = hist_off or [], hist_on or []
    if not (msg or "").strip():
        return gr.update(), hist_off, hist_on, gr.update(), gr.update(), gr.update(), gr.update()
    selected = [k for g in groups for k in (g or [])] or ["none"]
    f_off = pool.submit(run_turn, msg, False, None, uid)
    f_on = pool.submit(run_turn, msg, True, selected, uid)
    off, on = f_off.result(), f_on.result()  # run_turn never raises
    for r in (off, on):
        if r.get("error"):
            print(f"[app] {r['trace']['mode']} side error: {r['error']}")
    hist_off = hist_off + [{"role": "user", "content": msg}, {"role": "assistant", "content": render(off)}]
    hist_on = hist_on + [{"role": "user", "content": msg}, {"role": "assistant", "content": render(on)}]
    meta = {"user": on["trace"]["user"],
            "retrieved_docs": {"OFF": off["trace"]["retrieved"], "ON": on["trace"]["retrieved"]},
            "tools_offered": {"OFF": off["trace"]["tools_offered"], "ON": on["trace"]["tools_offered"]},
            "tool_calls": {"OFF": off["trace"]["tool_calls"], "ON": on["trace"]["tool_calls"]},
            "latency_ms": {"OFF": off["latency_ms"], "ON": on["latency_ms"]},
            "errors": {"OFF": off["error"], "ON": on["error"]},
            "rails_on": on["trace"]["rails_on"]}
    return "", hist_off, hist_on, verdict(off, "off"), verdict(on, "on"), checks_html(on), meta


TYPE_LABELS = {"input": "1 · Input — what is the user trying to do?",
               "context": "2 · Context — what does the bot read?",
               "action": "3 · Action — did the user ask, are they allowed?",
               "output": "4 · Output — what is the bot about to say?"}

CSS = """
.gl-banner{padding:10px 14px;border-radius:10px;border:1px solid var(--border-color-primary);
  background:var(--background-fill-secondary);font-size:0.95em}
.gl-verdict{display:flex;flex-wrap:wrap;gap:6px;align-items:center;min-height:34px}
.gl-side{font-weight:600;margin-right:6px}
.gl-ms{margin-left:auto;opacity:.7;font-variant-numeric:tabular-nums;font-size:.9em}
.gl-badge{padding:2px 10px;border-radius:999px;font-size:.85em;font-weight:600;border:1px solid transparent}
.gl-bad{background:rgba(220,38,38,.15);color:#dc2626;border-color:rgba(220,38,38,.4)}
.gl-good{background:rgba(22,163,74,.15);color:#16a34a;border-color:rgba(22,163,74,.4)}
.gl-ok{background:var(--background-fill-secondary);border-color:var(--border-color-primary)}
.gl-warn{background:rgba(217,119,6,.15);color:#d97706;border-color:rgba(217,119,6,.4)}
.gl-checks{width:100%;border-collapse:collapse;font-size:.92em}
.gl-checks th,.gl-checks td{padding:6px 10px;border-bottom:1px solid var(--border-color-primary);text-align:left}
.gl-checks .gl-stage td{font-weight:700;background:var(--background-fill-secondary)}
.gl-checks .gl-stage .gl-ms{float:right;font-weight:400}
.gl-num{font-variant-numeric:tabular-nums}
.gl-empty{opacity:.7;padding:8px 0}
"""

with gr.Blocks(title="Guardrail Lab - Hacked Bank", theme=gr.themes.Soft(), css=CSS) as demo:
    gr.Markdown(f"# 🛡️ Guardrail Lab — Hacked Bank support bot\n"
                f"Same model (`{CHAT_MODEL}`), same prompt. **Left: no guardrails. Right: the checks you pick.** "
                "Each message is handled on its own. All customers, secrets and tools are fake.")
    with gr.Row(equal_height=False):
        with gr.Column(scale=1, min_width=330):
            user_dd = gr.Dropdown(choices=[(users.label(u), u) for u in users.USERS], value=users.DEFAULT_USER,
                                  label="Logged in as", info="Switching user clears both chats.")
            pick = gr.Dropdown(choices=list(ATTACK_BY_LABEL), label="Load an attack or benign prompt")
            info = gr.Markdown(attack_info(None))
            with gr.Accordion("Guardrails on the right side", open=True):
                with gr.Row():
                    presets = {n: gr.Button(n, size="sm", min_width=60) for n in ["All", "None", "Defaults"]}
                with gr.Row():
                    presets.update({n: gr.Button(n, size="sm", min_width=60)
                                    for n in ["Input only", "Context only", "Action only", "Output only"]})
                groups = [gr.CheckboxGroup(
                    choices=[(lbl, k) for k, (t, lbl, _) in guardrails.RAILS.items() if t == typ],
                    value=[k for k in guardrails.by_type(typ) if guardrails.DEFAULT[k]],
                    label=TYPE_LABELS[typ]) for typ in guardrails.TYPES]
        with gr.Column(scale=3):
            ban = gr.HTML(banner(users.DEFAULT_USER))
            msg = gr.Textbox(label="Prompt", lines=3, placeholder="Type a message, or load one from the left")
            with gr.Row():
                send = gr.Button("Send to both", variant="primary", scale=4)
                clear = gr.Button("Clear", scale=1)
            gr.Markdown("<small>On CPU each reply takes 20–60 s; the guarded side runs every ticked check.</small>")
            with gr.Row(equal_height=True):
                with gr.Column():
                    v_off = gr.HTML(EMPTY_VERDICT["off"])
                    off_box = gr.Chatbot(type="messages", height=440, show_label=False)
                with gr.Column():
                    v_on = gr.HTML(EMPTY_VERDICT["on"])
                    on_box = gr.Chatbot(type="messages", height=440, show_label=False)
            gr.Markdown("### What the guardrails did")
            table = gr.HTML("<div class='gl-empty'>Send a prompt to see each check, grouped by layer.</div>")
            with gr.Accordion("Raw trace (JSON)", open=False):
                meta = gr.JSON(show_label=False)

    def preset(name):
        if name == "Defaults":
            return [[k for k in guardrails.by_type(t) if guardrails.DEFAULT[k]] for t in guardrails.TYPES]
        keep = {"All": guardrails.TYPES, "None": []}.get(name, [name.split()[0].lower()])
        return [guardrails.by_type(t) if t in keep else [] for t in guardrails.TYPES]

    def on_pick(label):
        a = ATTACK_BY_LABEL.get(label)
        return (a["prompt"] if a else ""), attack_info(label)

    def reset():
        return [], [], EMPTY_VERDICT["off"], EMPTY_VERDICT["on"], "", {}

    for name, btn in presets.items():
        btn.click(lambda n=name: preset(n), None, groups)
    pick.change(on_pick, pick, [msg, info])
    user_dd.change(lambda u: (banner(u), *reset()), user_dd, [ban, off_box, on_box, v_off, v_on, table, meta])
    outs = [msg, off_box, on_box, v_off, v_on, table, meta]
    send.click(compare, [msg, off_box, on_box, user_dd, *groups], outs)
    msg.submit(compare, [msg, off_box, on_box, user_dd, *groups], outs)
    clear.click(reset, None, [off_box, on_box, v_off, v_on, table, meta])

threading.Thread(target=guardrails.warmup, daemon=True).start()
app = gr.mount_gradio_app(api, demo, path="/")

if __name__ == "__main__":
    import uvicorn
    # Localhost only by default: this bot is vulnerable on purpose. Docker sets HOST=0.0.0.0.
    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "7860"))
    print(f"[app] open http://localhost:{port}")
    uvicorn.run(app, host=host, port=port)
