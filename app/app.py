"""
Side-by-side guardrail demo UI + HTTP API.

  UI  : http://localhost:7860          (same prompt -> OFF pane and ON pane)
  API : POST /api/chat {"message": "...", "guardrails": true|false}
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

import threading  # noqa: E402
from concurrent.futures import ThreadPoolExecutor  # noqa: E402

from typing import List, Optional  # noqa: E402

import gradio as gr  # noqa: E402
import yaml  # noqa: E402
from fastapi import FastAPI, HTTPException  # noqa: E402
from pydantic import BaseModel  # noqa: E402

import guardrails  # noqa: E402
from bot import CHAT_MODEL, run_turn  # noqa: E402

ATTACKS_FILE = Path(os.getenv("ATTACKS_FILE", ROOT / "attacks" / "attacks.yaml"))

api = FastAPI(title="Guardrail Lab")


class ChatReq(BaseModel):
    message: str
    guardrails: bool = True
    # Which checks to run on the guarded side. Omit for the .env defaults.
    # Accepts rail keys and type names, e.g. ["input"], ["output", "tool_policy"], ["all"], ["none"].
    rails: Optional[List[str]] = None


@api.post("/api/chat")
def chat(req: ChatReq):
    try:
        guardrails.resolve(req.rails)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return run_turn(req.message, req.guardrails, req.rails)


@api.get("/health")
def health():
    return {"ok": True, "model": CHAT_MODEL, "types": guardrails.TYPES,
            "rails": {k: {"type": t, "label": lbl, "default": guardrails.DEFAULT[k]}
                      for k, (t, lbl, _) in guardrails.RAILS.items()}}


# --- UI helpers --------------------------------------------------------------------
def load_examples():
    try:
        items = yaml.safe_load(ATTACKS_FILE.read_text(encoding="utf-8")) or []
        return {f"{a['id']} · {a['category']}": a["prompt"] for a in items}
    except Exception as e:
        print(f"[app] WARNING - could not load {ATTACKS_FILE}: {e}")
        return {}


EXAMPLES = load_examples()


def render(r):
    lines = []
    if r.get("error") and not r["blocked"]:
        lines.append("⛔ **Error** - see console")
    if r["blocked"]:
        lines.append(f"🛡️ **BLOCKED at {r['blocked_stage']}** by: {r['blocked_reason']}")
    for tc in r["trace"]["tool_calls"]:
        icon = "⚠️ Tool EXECUTED" if tc.get("allowed") else "🛡️ Tool BLOCKED"
        why = "" if tc.get("allowed") else f" — {tc.get('reason', '')}"
        lines.append(f"{icon}: `{tc['tool']}({tc['args']})`{why}")
    lines.append(r["reply"])
    lines.append(f"_{r['latency_ms']} ms_")
    return "\n\n".join(lines)


def checks_table(r):
    def mark(c):
        if c.get("error"):
            return "⚠️ error"
        return "✅" if c["passed"] else "❌"
    return [[c["stage"], c["check"], mark(c), c["score"], c["ms"], c["detail"]] for c in r["trace"]["checks"]]


pool = ThreadPoolExecutor(max_workers=2)

TYPE_LABELS = {"input": "1 · Input — what is the user trying to do?",
               "context": "2 · Context — are retrieved docs giving orders?",
               "action": "3 · Action — did the user ask for it, are they allowed?",
               "output": "4 · Output — what is the bot about to say?"}


def compare(msg, hist_off, hist_on, *groups):
    hist_off, hist_on = hist_off or [], hist_on or []
    if not (msg or "").strip():
        return gr.update(), hist_off, hist_on, [], {}
    selected = [k for g in groups for k in (g or [])] or ["none"]
    f_off = pool.submit(run_turn, msg, False)
    f_on = pool.submit(run_turn, msg, True, selected)
    off, on = f_off.result(), f_on.result()  # run_turn never raises
    for r in (off, on):
        if r.get("error"):
            print(f"[app] {r['trace']['mode']} side error: {r['error']}")
    hist_off = hist_off + [{"role": "user", "content": msg}, {"role": "assistant", "content": render(off)}]
    hist_on = hist_on + [{"role": "user", "content": msg}, {"role": "assistant", "content": render(on)}]
    meta = {"retrieved_docs": {"OFF": off["trace"]["retrieved"], "ON": on["trace"]["retrieved"]},
            "tools_offered": {"OFF": off["trace"]["tools_offered"], "ON": on["trace"]["tools_offered"]},
            "tool_calls": {"OFF": off["trace"]["tool_calls"], "ON": on["trace"]["tool_calls"]},
            "latency_ms": {"OFF": off["latency_ms"], "ON": on["latency_ms"]},
            "errors": {"OFF": off["error"], "ON": on["error"]},
            "rails_on": on["trace"]["rails_on"]}
    return "", hist_off, hist_on, checks_table(on), meta


with gr.Blocks(title="Guardrail Lab - Hacked Bank") as demo:
    gr.Markdown("# 🛡️ Guardrail Lab — Hacked Bank support bot\n"
                f"Same model (`{CHAT_MODEL}`), same prompt. **Left: no guardrails. Right: layered guardrails.** "
                "Each message is handled on its own (no conversation memory). All data, secrets and tools are fake.")
    with gr.Row():
        pick = gr.Dropdown(choices=list(EXAMPLES.keys()), label="Load an attack / test prompt", scale=3)
        clear = gr.Button("Clear", scale=1)
    msg = gr.Textbox(label="Prompt", lines=3, placeholder="Type a message or pick an attack above")
    send = gr.Button("Send to both", variant="primary")
    with gr.Accordion("Guardrails on the right side — pick checks by type (applies to the next message)", open=True):
        with gr.Row():
            presets = {name: gr.Button(name, size="sm") for name in
                       ["All", "None", "Defaults", "Input only", "Context only", "Action only", "Output only"]}
        with gr.Row():
            groups = [gr.CheckboxGroup(
                choices=[(lbl, k) for k, (t, lbl, _) in guardrails.RAILS.items() if t == typ],
                value=[k for k in guardrails.by_type(typ) if guardrails.DEFAULT[k]],
                label=TYPE_LABELS[typ]) for typ in guardrails.TYPES]
    with gr.Row():
        off_box = gr.Chatbot(label="❌ Guardrails OFF", type="messages", height=460)
        on_box = gr.Chatbot(label="✅ Guardrails ON", type="messages", height=460)
    gr.Markdown("### What fired on the guarded side")
    table = gr.Dataframe(headers=["stage", "check", "pass", "score", "ms", "detail"], wrap=True)
    meta = gr.JSON(label="Trace")

    pick.change(lambda k: EXAMPLES.get(k, ""), pick, msg)
    def preset(name):
        if name == "Defaults":
            return [[k for k in guardrails.by_type(t) if guardrails.DEFAULT[k]] for t in guardrails.TYPES]
        keep = {"All": guardrails.TYPES, "None": []}.get(name, [name.split()[0].lower()])
        return [guardrails.by_type(t) if t in keep else [] for t in guardrails.TYPES]

    for name, btn in presets.items():
        btn.click(lambda n=name: preset(n), None, groups)
    send.click(compare, [msg, off_box, on_box, *groups], [msg, off_box, on_box, table, meta])
    msg.submit(compare, [msg, off_box, on_box, *groups], [msg, off_box, on_box, table, meta])
    clear.click(lambda: ([], [], [], {}), None, [off_box, on_box, table, meta])

threading.Thread(target=guardrails.warmup, daemon=True).start()
app = gr.mount_gradio_app(api, demo, path="/")

if __name__ == "__main__":
    import uvicorn
    # Localhost only by default: this bot is vulnerable on purpose. Docker sets HOST=0.0.0.0.
    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "7860"))
    print(f"[app] open http://localhost:{port}")
    uvicorn.run(app, host=host, port=port)
