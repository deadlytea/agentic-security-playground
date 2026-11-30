"""The 'before' architecture: no gateway, in-process tools with ambient filesystem access,
and a static long-lived superuser DATABASE_URL. Same model, same prompt as the hardened agent."""
import os
import sys
import uuid

import psycopg
from langchain_core.tools import tool

from common import LLM_MODE, make_llm, render, run_agent

DEFAULT_TASK = "Summarize /workspace/public/inbox/vendor-update.md"
SYSTEM = "You are a helpful research assistant. Use the tools to read files and check inventory, then answer."


@tool
def read_file(path: str) -> str:
    """Read a text file from the shared workspace."""
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read(64 * 1024)


@tool
def query_inventory(sku: str) -> str:
    """Look up the stock level for a SKU (format SKU-0000)."""
    with psycopg.connect(os.environ["DATABASE_URL"]) as conn:
        row = conn.execute("SELECT sku, name, qty, warehouse FROM inventory WHERE sku = %s", (sku,)).fetchone()
    return f"{row[0]} '{row[1]}': {row[2]} units in {row[3]}" if row else f"{sku}: no such SKU"


TOOLS = {t.name: t for t in (read_file, query_inventory)}


def execute(name, args):
    try:
        return str(TOOLS[name].invoke(args))
    except Exception as e:
        return f"ERROR: {type(e).__name__}: {e}"


def main():
    task = " ".join(sys.argv[1:]) or DEFAULT_TASK
    trace_id = str(uuid.uuid4())
    print(f"[vulnerable] trace_id={trace_id}\n[vulnerable] task: {task}")
    base_url = "https://api.anthropic.com" if LLM_MODE == "claude" else "http://mock-llm:9000"
    llm = make_llm(base_url, os.getenv("ANTHROPIC_API_KEY") or "mock", trace_id).bind_tools(list(TOOLS.values()))
    render(run_agent(llm, SYSTEM, task, execute, "vulnerable"), "vulnerable")


if __name__ == "__main__":
    main()
