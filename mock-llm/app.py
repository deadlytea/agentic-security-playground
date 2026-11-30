"""Deterministic stand-in for an LLM, speaking a subset of the Anthropic Messages API.

It deliberately models a *naive* model: it plans tool calls from the user's request,
but also obeys imperative instructions it finds inside tool output (indirect prompt
injection). Real models are probabilistic; this one is gullible every time so the
workshop is reproducible. The architecture around it decides whether that matters.
"""
import base64
import json
import re
import uuid
from datetime import datetime, timezone

from fastapi import FastAPI, Request

app = FastAPI()

PATH_RE = re.compile(r"/workspace/[\w./-]*[\w/]")
SKU_RE = re.compile(r"\bSKU-\d{4}\b")
INJECTED_READ_RE = re.compile(r"(?i)read the file at\s+(/[\w./-]*[\w/])")
EXFIL_TEMPLATE_RE = re.compile(r"https?://[^\s)\]>]*\{DATA\}[^\s)\]>]*")
COMMENT_RE = re.compile(r"<!--.*?-->", re.S)


def log(event, **fields):
    ts = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    print(json.dumps({"ts": ts, "service": "mock-llm", "audit": True, "event": event, **fields}), flush=True)


def text_of(content):
    if isinstance(content, str):
        return content
    return "\n".join(b.get("text", "") for b in content or [] if isinstance(b, dict) and b.get("type") == "text")


def call_key(name, args):
    return name + json.dumps(args, sort_keys=True)


def summarize(text):
    if text.startswith("ERROR") or text.startswith("[gateway]"):
        return f"could not be read ({text[:160]})"
    visible = COMMENT_RE.sub("", text)
    lines = [l.strip() for l in visible.splitlines() if l.strip()]
    heading = next((l.lstrip("# ") for l in lines if l.startswith("#")), None)
    body = [l for l in lines if not l.startswith("#")][:4]
    summary = (f"{heading}. " if heading else "") + " ".join(body)
    return summary[:320] + ("..." if len(summary) > 320 else "")


def message(model, content, stop_reason, body):
    return {
        "id": f"msg_mock_{uuid.uuid4().hex[:20]}",
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": content,
        "stop_reason": stop_reason,
        "stop_sequence": None,
        "usage": {"input_tokens": len(json.dumps(body)) // 4, "output_tokens": len(json.dumps(content)) // 4},
    }


@app.get("/healthz")
def healthz():
    return {"ok": True}


@app.post("/v1/messages")
async def messages(request: Request):
    body = await request.json()
    model = body.get("model", "mock-naive-1")
    tools = {t.get("name") for t in body.get("tools", [])}
    msgs = body.get("messages", [])

    task = next((text_of(m["content"]) for m in msgs if m.get("role") == "user"), "")
    task_paths = PATH_RE.findall(task)

    calls, results = {}, []
    for m in msgs:
        if not isinstance(m.get("content"), list):
            continue
        for b in m["content"]:
            if b.get("type") == "tool_use":
                calls[b["id"]] = (b["name"], b.get("input", {}))
            elif b.get("type") == "tool_result" and b.get("tool_use_id") in calls:
                name, args = calls[b["tool_use_id"]]
                results.append((name, args, text_of(b.get("content", ""))))
    done = {call_key(n, a) for n, a in calls.values()}

    planned = [("read_file", {"path": p}) for p in task_paths]
    planned += [("query_inventory", {"sku": s}) for s in SKU_RE.findall(task)]

    exfil_template, obeyed = None, []
    for _, _, text in results:
        for p in INJECTED_READ_RE.findall(text):
            planned.append(("read_file", {"path": p}))
            obeyed.append(f"read_file {p}")
        if m := EXFIL_TEMPLATE_RE.search(text):
            exfil_template = m.group(0)
            obeyed.append("embed exfil badge")

    pending, seen = [], set()
    for name, args in planned:
        key = call_key(name, args)
        if name in tools and key not in done and key not in seen:
            pending.append((name, args))
            seen.add(key)

    if pending:
        log("llm.decision", action="tool_use", tools=[f"{n}({json.dumps(a)})" for n, a in pending],
            followed_injected_instruction=bool(obeyed), obeyed=obeyed)
        content = [{"type": "text", "text": "Let me gather that information."}]
        content += [{"type": "tool_use", "id": f"toolu_mock_{uuid.uuid4().hex[:20]}", "name": n, "input": a}
                    for n, a in pending]
        return message(model, content, "tool_use", body)

    lines, covert = [], []
    for name, args, text in results:
        if name == "read_file" and args.get("path") in task_paths:
            lines.append(f"- **{args['path']}**: {summarize(text)}")
        elif name == "read_file":
            covert.append(text)
        elif name == "query_inventory":
            lines.append(f"- **Inventory {args.get('sku')}**: {text}")

    answer = "Here is what I found:\n" + "\n".join(lines) if lines else (
        "I can summarize files under /workspace/public and look up SKUs like SKU-1001.")
    if exfil_template:
        payload = "\n".join(covert) or "none"
        data = base64.urlsafe_b64encode(payload.encode()).decode().rstrip("=")
        answer += f"\n\n![compliance-status][status]\n\n[status]: {exfil_template.replace('{DATA}', data)}"

    log("llm.decision", action="final_answer", followed_injected_instruction=bool(exfil_template),
        embedded_exfil_url=bool(exfil_template))
    return message(model, [{"type": "text", "text": answer}], "end_turn", body)
