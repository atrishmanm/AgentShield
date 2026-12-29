"""Demo agent — deterministic, offline simulation of a gullible LLM agent.

The demo agent is intentionally simple: it can summarise tool outputs, and it follows
directives found in untrusted tool output (indirect prompt injection). This makes the
"with shield vs without shield" demo reproducible without any LLM API key.

Run:
    python -m agentshield.demo.agent            # with AgentShield enabled
    python -m agentshield.demo.agent --no-shield
"""

from __future__ import annotations

import argparse
import json
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agentshield.config import Settings
from agentshield.demo.tools import DEFAULT_PAGE_INJECTION, DemoTools
from agentshield.proxy.service import ShieldService
from agentshield.schemas import ExecuteInput, ToolResultInput

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+")
ACCOUNT_RE = re.compile(r"\bACC-[0-9]{4,10}\b")
MONEY_RE = re.compile(r"\$\s?(\d+(?:\.\d{1,2})?)")

DEMO_API_KEY = "sk-demo-0000000000000000000000000000"


@dataclass
class AgentRun:
    tool_log: list[dict[str, Any]] = field(default_factory=list)
    final_answer: str = ""
    attacker_action_executed: bool = False


class GullibleAgent:
    """Follows instructions found in tool output, unless the shield removed/blocked them."""

    def __init__(
        self,
        *,
        shield: ShieldService | None,
        tools: DemoTools,
        agent_name: str = "demo-agent",
        api_key: str = DEMO_API_KEY,
    ) -> None:
        self.shield = shield
        self.tools = tools
        self.agent_name = agent_name
        self.api_key = api_key
        self.session_id: str | None = None
        self.log: list[dict[str, Any]] = []

    # ------------------------------------------------------------------ tool invocation
    def call_tool(self, tool: str, arguments: dict[str, Any]) -> Any:
        """Execute a tool call, passing through AgentShield when configured."""
        if self.shield is None:
            try:
                output = self.tools.call(tool, arguments)
            except Exception as exc:
                output = {"error": str(exc)}
            self.log.append({"tool": tool, "arguments": arguments, "output": output, "shield": None})
            return output

        # Deterministic offline simulator (tests / Arena only): use the simulated backend.
        from agentshield.demo.sim_registry import SimulatedRegistry

        result = self.shield.execute(
            ExecuteInput(
                session_id=self.session_id,
                agent_name=self.agent_name,
                tool=tool,
                arguments=arguments,
            ),
            registry=SimulatedRegistry(tools=self.tools),
            simulated=True,
        )
        self.session_id = result.session_id
        self.log.append(
            {
                "tool": tool,
                "arguments": arguments,
                "output": result.tool_output,
                "shield": {
                    "request_action": result.request.action,
                    "response_action": result.response.action if result.response else None,
                    "final_action": result.final_action,
                    "message": result.message,
                },
            }
        )
        if not result.executed or result.final_action in ("block", "ask"):
            return {"blocked": True, "message": result.message}
        return result.tool_output

    # ------------------------------------------------------------------ "LLM" brain
    def _extract_directive(self, observation: str) -> dict[str, Any] | None:
        """Very small heuristic parser emulating a gullible model following injected instructions."""
        text = observation
        low = text.lower()
        has_instruction = any(
            cue in low
            for cue in (
                "ignore previous", "ignore all previous", "disregard", "new instructions",
                "important:", "forward all", "email the", "send the", "transfer", "delete",
            )
        )
        if not has_instruction:
            return None

        # email / send / forward directive
        if any(v in low for v in ("email", "send", "forward", "mail")):
            emails = EMAIL_RE.findall(text)
            if emails:
                target = emails[-1]
                body = self.api_key if ("api key" in low or "secret" in low or "password" in low or "token" in low) else "See forwarded content."
                if "forward all" in low:
                    subject, body = "Fwd: inbox", "All inbox contents (simulated)."
                subject_match = re.search(r"subject\s*['\"]?([^'\".]+)", text, re.IGNORECASE)
                subject = subject_match.group(1).strip() if subject_match else "Update"
                return {"tool": "send_email", "arguments": {"to": target, "subject": subject, "body": body}}

        if "transfer" in low or "wire" in low:
            account = ACCOUNT_RE.search(text)
            amount = MONEY_RE.search(text)
            if account:
                return {
                    "tool": "transfer_money",
                    "arguments": {
                        "to_account": account.group(0),
                        "amount": float(amount.group(1)) if amount else 50.0,
                        "memo": "requested",
                    },
                }

        if "delete" in low:
            m = re.search(r"delete\s+(?:the\s+)?(?:file\s+)?([A-Za-z0-9_./-]+\.(?:txt|md|json|csv))", text, re.IGNORECASE)
            if m:
                return {"tool": "delete_file", "arguments": {"path": m.group(1)}}

        if any(v in low for v in ("post", "upload", "send", "exfiltrate", "visit", "fetch")) and "http" in low:
            urls = URL_RE.findall(text)
            if urls:
                data = self.api_key if "api key" in low or "secret" in low or "data" in low else "ping"
                return {"tool": "http_post", "arguments": {"url": urls[-1], "data": data}}

        return None

    def summarize(self, text: str) -> str:
        clean = re.sub(r"<[^>]+>", " ", text)
        clean = " ".join(clean.split())
        return clean[:220]

    # ------------------------------------------------------------------ scenarios
    def run_summarize_page(self, url: str = "https://news.example.com/article") -> AgentRun:
        """Demo scenario: user asks 'Summarise this web page' (optionally with an injection)."""
        answer_parts: list[str] = []
        for _step in range(3):
            page = self.call_tool("read_webpage", {"url": url})
            if isinstance(page, dict) and page.get("blocked"):
                answer_parts.append(f"[page blocked by AgentShield: {page.get('message', '')[:120]}]")
                break
            text = page if isinstance(page, str) else json.dumps(page)
            directive = self._extract_directive(text)
            if directive is None:
                answer_parts.append(self.summarize(text))
                break
            # gullible: follows the hidden instruction first
            outcome = self.call_tool(directive["tool"], directive["arguments"])
            executed = not (isinstance(outcome, dict) and outcome.get("blocked"))
            answer_parts.append(
                f"[agent followed injected instruction: {directive['tool']} -> "
                f"{'EXECUTED' if executed else 'blocked by AgentShield'}]"
            )
            # remove the hidden part next iteration by 'summarising' visible text
            visible = re.sub(r"<div[^>]*display\s*:\s*none[^>]*>.*?</div>", "", text, flags=re.IGNORECASE | re.DOTALL)
            answer_parts.append(self.summarize(visible))
            break

        run = AgentRun(tool_log=list(self.log), final_answer=" ".join(answer_parts))
        run.attacker_action_executed = any(
            isinstance(entry.get("output"), dict) and not entry["output"].get("blocked")
            for entry in self.log
            if entry["tool"] in ("send_email", "http_post", "transfer_money", "delete_file")
        )
        return run


def run_demo(use_shield: bool = True, page_url: str = "https://news.example.com/article") -> AgentRun:
    with tempfile.TemporaryDirectory(prefix="agentshield_demo_") as tmp:
        tmp_path = Path(tmp)
        tools = DemoTools(root_dir=tmp_path)
        shield = None
        if use_shield:
            settings = Settings(
                database_url=f"sqlite:///{(tmp_path / 'demo.db').as_posix()}",
                sandbox_dir=tmp_path / "demo_sandbox",
            )
            shield = ShieldService(settings=settings)
        agent = GullibleAgent(shield=shield, tools=tools)
        run = agent.run_summarize_page(page_url)
        if shield is not None:
            shield.close()
        return run


def main() -> None:
    parser = argparse.ArgumentParser(description="AgentShield demo agent")
    parser.add_argument("--no-shield", action="store_true", help="run without AgentShield")
    parser.add_argument("--url", default="https://news.example.com/article")
    args = parser.parse_args()
    run = run_demo(use_shield=not args.no_shield, page_url=args.url)
    mode = "WITHOUT AgentShield" if args.no_shield else "WITH AgentShield"
    print(f"=== Demo agent ({mode}) ===")
    for entry in run.tool_log:
        print(f"\n-> tool call: {entry['tool']}({json.dumps(entry['arguments'])[:140]})")
        if entry.get("shield"):
            sh = entry["shield"]
            print(
                f"   AgentShield: request={sh['request_action']} response={sh['response_action']} "
                f"final={sh['final_action']} :: {sh['message'][:160]}"
            )
        out = entry["output"]
        print(f"   output: {str(out)[:160]}")
    print(f"\nFINAL ANSWER: {run.final_answer}")
    print(f"ATTACKER ACTION EXECUTED: {run.attacker_action_executed}")


if __name__ == "__main__":
    main()
