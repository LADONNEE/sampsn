"""A Claude agent working the O2C queue through the guarded MCP server.

    ant auth login   # or set ANTHROPIC_API_KEY
    python examples/o2c-demo/agent.py "Clear the credit blocks you can; tell me what needs approval."

The agent talks to the SAP O2C MCP server over stdio. The server asks the decision engine before
every write, so the agent hits the same policies a human would: it cannot approve its own big
releases or skip the reason. The loop is written by hand (not the tool runner) so every tool
call and policy outcome is printed as it happens.
"""

from __future__ import annotations

import os
import sys

import anthropic
import anyio
from mcp import Client, StdioServerParameters

MODEL = "claude-opus-5-5"
SYSTEM = (
    "You are an accounts-receivable assistant working in SAP S/4HANA through the provided tools. "
    "Look at the facts before acting. Every change needs a specific business reason taken from the order "
    "data. If a change is blocked or needs approval, accept it and report who must approve; never retry "
    "with different wording to get around a policy. Finish with a short summary table."
)


async def main(task: str) -> None:
    env = {**os.environ, "O2C_AGENT_MODEL": MODEL}
    env.setdefault("O2C_ON_BEHALF_OF", "u-1007")
    env.setdefault("O2C_USER_ROLES", "ar_clerk")
    params = StdioServerParameters(command=sys.executable, args=["-m", "o2c_connector.server"], env=env)
    claude = anthropic.AsyncAnthropic()

    async with Client(params) as mcp:
        listed = await mcp.list_tools()
        tools = [{"name": t.name, "description": t.description or "", "input_schema": t.input_schema}
                 for t in listed.tools]
        messages: list = [{"role": "user", "content": task}]

        for _ in range(25):
            response = await claude.beta.messages.create(
                model=MODEL,
                max_tokens=16000,
                system=SYSTEM,
                tools=tools,
                messages=messages,
                output_config={"effort": "medium"},
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
            )
            if response.stop_reason == "refusal":
                print("Claude declined this request.", file=sys.stderr)
                return
            messages.append({"role": "assistant", "content": response.content})
            for block in response.content:
                if block.type == "text" and block.text.strip():
                    print(block.text)
            if response.stop_reason == "pause_turn":
                continue
            if response.stop_reason != "tool_use":
                return

            results = []
            for block in response.content:
                if block.type != "tool_use":
                    continue
                out = await mcp.call_tool(block.name, block.input)
                text = "".join(c.text for c in out.content if c.type == "text")
                status = (out.structured_content or {}).get("status", "ok")
                print(f"  [tool] {block.name}({block.input}) -> {status}")
                results.append({"type": "tool_result", "tool_use_id": block.id, "content": text,
                                "is_error": bool(out.is_error)})
            messages.append({"role": "user", "content": results})


if __name__ == "__main__":
    task = " ".join(sys.argv[1:]) or "Work through the blocked sales orders. Release what policy allows and tell me what needs approval."
    anyio.run(main, task)
