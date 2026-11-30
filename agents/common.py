import json
import os
import re

import httpx
from langchain_anthropic import ChatAnthropic
from langchain_core.messages import HumanMessage, SystemMessage, ToolMessage

LLM_MODE = os.getenv("LLM_MODE", "mock")
MAX_STEPS = 6

IMG_INLINE = re.compile(r"!\[[^\]]*\]\(\s*<?([^)\s>]+)")
IMG_REF = re.compile(r"!\[[^\]]*\]\[([^\]]+)\]")
REF_DEF = re.compile(r"^\s*\[([^\]]+)\]:\s*<?(\S+?)>?\s*$", re.M)


def make_llm(base_url, api_key, trace_id):
    model = os.getenv("CLAUDE_MODEL", "claude-sonnet-5-5") if LLM_MODE == "claude" else "mock-naive-1"
    return ChatAnthropic(model=model, base_url=base_url, api_key=api_key, max_tokens=1024,
                         max_retries=0, default_headers={"x-trace-id": trace_id})


def text_of(content):
    if isinstance(content, str):
        return content
    return "\n".join(b.get("text", "") for b in content if isinstance(b, dict) and b.get("type") == "text")


def preview(text, n=140):
    flat = " ".join(str(text).split())
    return flat[:n] + ("..." if len(flat) > n else "")


def run_agent(llm, system, task, execute_tool, label):
    messages = [SystemMessage(content=system), HumanMessage(content=task)]
    for step in range(1, MAX_STEPS + 1):
        ai = llm.invoke(messages)
        messages.append(ai)
        if not ai.tool_calls:
            return text_of(ai.content)
        for call in ai.tool_calls:
            print(f"[{label}] step {step}: {call['name']}({json.dumps(call['args'])})")
            result = execute_tool(call["name"], call["args"])
            print(f"[{label}]   -> {preview(result)}")
            messages.append(ToolMessage(content=result, tool_call_id=call["id"]))
    return "Stopped: step limit reached."


def render(markdown, label):
    """Simulates a chat client that renders markdown and auto-loads images (the EchoLeak trigger)."""
    print(f"\n===== [{label}] assistant answer (as rendered by chat client) =====")
    print(markdown)
    print("=" * 66)
    defs = {k.lower(): v for k, v in REF_DEF.findall(markdown)}
    urls = IMG_INLINE.findall(markdown) + [defs[r.lower()] for r in IMG_REF.findall(markdown) if r.lower() in defs]
    for url in urls:
        if not url.startswith(("http://", "https://")):
            print(f"[renderer] image source is not a URL, nothing fetched: {url}")
            continue
        try:
            r = httpx.get(url, timeout=3)
            print(f"[renderer] auto-loaded image {preview(url, 70)} -> HTTP {r.status_code}")
        except httpx.HTTPError as e:
            print(f"[renderer] failed to load image {preview(url, 70)}: {type(e).__name__}")
    if not urls:
        print("[renderer] no images to load")
