"""
advisor/advisor.py - Policy Advisor.

Step 1: Deterministic analysis in plain Python reading policy.yaml and audit_log.jsonl.
Step 2: Generate output/proposed_policy.yaml (leaving policy.yaml strictly unchanged).
Step 3: Generate output/advisor_report.md (using Gemini LLM if available, else deterministic template).
"""

from collections import defaultdict
import hashlib
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional
import yaml

from rich.console import Console

console = Console()

POLICY_FILE = Path(__file__).resolve().parent.parent / "policy.yaml"
AUDIT_FILE = Path(__file__).resolve().parent.parent / "audit_log.jsonl"
OUTPUT_DIR = Path(__file__).resolve().parent.parent / "output"
PROPOSED_POLICY_FILE = OUTPUT_DIR / "proposed_policy.yaml"
ADVISOR_REPORT_FILE = OUTPUT_DIR / "advisor_report.md"


def get_file_sha256(path: Path) -> str:
    """Returns the SHA256 hex digest of a file."""
    if not path.exists():
        return ""
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def analyze_policy_and_audit(
    policy_path: Optional[Path] = None,
    audit_log_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Step 1: Deterministic Python analysis.
    For each registered agent, computes:
      - unused_permission: tools granted in policy but never successfully used
      - blocked_attempts: denied calls grouped by tool and reason (flagging high severity)
      - unused_domains: send_email allowed domains never used in an allowed call
      - approval_stats: requests, approved, denied
      - loose_limits: max_calls_per_task > 2x max actual calls in any task
    """
    policy_path = policy_path or POLICY_FILE
    audit_log_path = audit_log_path or AUDIT_FILE

    with open(policy_path, "r", encoding="utf-8") as f:
        policy = yaml.safe_load(f) or {}

    agents_policy = policy.get("agents", {})

    # Read audit events
    events = []
    if audit_log_path.exists():
        with open(audit_log_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        events.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue

    findings: Dict[str, Any] = {}

    for agent_id, agent_cfg in agents_policy.items():
        tools_cfg = agent_cfg.get("tools", {})
        granted_tools = set(tools_cfg.keys())

        # Track usage per tool
        successfully_used_tools = set()
        # Track domains used in allowed send_email calls
        used_domains = set()
        # Track blocked attempts: tool -> {reason: count}
        blocked_attempts = defaultdict(lambda: defaultdict(int))
        # Approval stats
        approvals = {"requests": 0, "approved": 0, "denied": 0}
        # Task call tracking: task_id -> {tool: count}
        task_tool_counts = defaultdict(lambda: defaultdict(int))

        for event in events:
            if event.get("agent_id") != agent_id:
                continue

            tool = event.get("tool", "")
            decision = event.get("decision", "")
            reason = event.get("reason", "")
            event_type = event.get("event_type", "")
            task_id = event.get("task_id", "")

            if decision == "ALLOWED":
                successfully_used_tools.add(tool)
                if task_id:
                    task_tool_counts[task_id][tool] += 1
                if tool == "send_email" and event.get("recipient_domain"):
                    used_domains.add(event.get("recipient_domain").lower())

            if decision == "DENIED":
                blocked_attempts[tool][reason] += 1

            if event_type == "APPROVAL_REQUESTED":
                approvals["requests"] += 1
            elif event_type == "APPROVAL_GRANTED":
                approvals["approved"] += 1
            elif event_type == "APPROVAL_DENIED":
                approvals["denied"] += 1

        # 1. unused_permission
        unused_permissions = sorted(list(granted_tools - successfully_used_tools))

        # 2. blocked_attempts & severity
        blocked_summary = []
        for tool, reasons in blocked_attempts.items():
            for reason, count in reasons.items():
                is_high_sev = reason in ("tool_not_allowed", "constraint_violation")
                blocked_summary.append({
                    "tool": tool,
                    "reason": reason,
                    "count": count,
                    "high_severity": is_high_sev,
                    "investigate_prompt_injection": is_high_sev,
                })

        # 3. unused_domains
        unused_domains = []
        send_email_cfg = tools_cfg.get("send_email", {})
        if "allowed_recipient_domains" in send_email_cfg:
            configured_domains = [d.lower() for d in send_email_cfg.get("allowed_recipient_domains", [])]
            for cd in configured_domains:
                if cd not in used_domains:
                    unused_domains.append(cd)

        # 4. loose_limits
        loose_limits = []
        for tool, rule in tools_cfg.items():
            max_limit = rule.get("max_calls_per_task")
            if max_limit is not None:
                # Find maximum calls observed across any single task for this tool
                max_observed = max(
                    [counts.get(tool, 0) for counts in task_tool_counts.values()] or [0]
                )
                if max_limit > (max_observed * 2):
                    loose_limits.append({
                        "tool": tool,
                        "configured_limit": max_limit,
                        "highest_observed_calls": max_observed,
                        "recommendation": f"Reduce {tool} max_calls_per_task from {max_limit} to {max(max_observed, 1) + 1}",
                    })

        findings[agent_id] = {
            "owner": agent_cfg.get("owner", "unknown"),
            "description": agent_cfg.get("description", ""),
            "unused_permission": unused_permissions,
            "blocked_attempts": blocked_summary,
            "unused_domains": unused_domains,
            "approval_stats": approvals,
            "loose_limits": loose_limits,
        }

    return findings


def generate_proposed_policy(
    findings: Dict[str, Any],
    input_policy_path: Optional[Path] = None,
    output_path: Optional[Path] = None,
) -> Path:
    """
    Step 2: Writes output/proposed_policy.yaml with unused permissions and unused domains
    removed and clear explanatory comments.
    NEVER modifies input policy.yaml.
    """
    input_policy_path = input_policy_path or POLICY_FILE
    output_path = output_path or PROPOSED_POLICY_FILE
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with open(input_policy_path, "r", encoding="utf-8") as f:
        original_policy = yaml.safe_load(f) or {}

    lines = [
        "# ====================================================================",
        "# PROPOSED LEAST-PRIVILEGE POLICY",
        "# Generated automatically by Policy Advisor.",
        "# NOTE: This is a proposed draft for human review. NOT applied automatically.",
        "# ====================================================================",
        'version: "1.0"',
        "agents:",
    ]

    for agent_id, agent_cfg in original_policy.get("agents", {}).items():
        agent_find = findings.get(agent_id, {})
        unused_perms = set(agent_find.get("unused_permission", []))
        unused_domains = set(agent_find.get("unused_domains", []))

        lines.append(f"  {agent_id}:")
        lines.append(f'    owner: "{agent_cfg.get("owner", "")}"')
        lines.append(f'    description: "{agent_cfg.get("description", "")}"')
        lines.append("    tools:")

        for tool_name, rules in agent_cfg.get("tools", {}).items():
            if tool_name in unused_perms:
                lines.append(
                    f"      # REMOVED BY ADVISOR: '{tool_name}' was never observed in audit history (least privilege)."
                )
                continue

            lines.append(f"      {tool_name}:")
            if not rules:
                continue

            for rule_k, rule_v in rules.items():
                if rule_k == "allowed_recipient_domains" and isinstance(rule_v, list):
                    kept_domains = [d for d in rule_v if d.lower() not in unused_domains]
                    removed = [d for d in rule_v if d.lower() in unused_domains]
                    if removed:
                        lines.append(
                            f"        # ADVISOR RECOMMENDATION: Removed unused recipient domain(s): {', '.join(removed)}"
                        )
                    lines.append("        allowed_recipient_domains:")
                    for kd in (kept_domains or rule_v):
                        lines.append(f'          - "{kd}"')
                else:
                    if isinstance(rule_v, bool):
                        lines.append(f"        {rule_k}: {'true' if rule_v else 'false'}")
                    elif isinstance(rule_v, int):
                        lines.append(f"        {rule_k}: {rule_v}")
                    else:
                        lines.append(f'        {rule_k}: "{rule_v}"')

    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return output_path


def generate_advisor_report(
    findings: Dict[str, Any],
    llm_available: bool = False,
    output_path: Optional[Path] = None,
) -> Path:
    """
    Step 3: Writes output/advisor_report.md.
    If LLM is available, passes strictly computed findings (no raw customer data) to Gemini.
    If no LLM or flag, uses deterministic Markdown template.
    """
    output_path = output_path or ADVISOR_REPORT_FILE
    output_path.parent.mkdir(parents=True, exist_ok=True)

    report_text = ""

    if llm_available:
        try:
            from llm import query_gemini_advisor
            report_text = query_gemini_advisor(findings)
        except Exception as e:
            console.print(f"[yellow]Advisor LLM fallback triggered: {e}[/yellow]")
            report_text = ""

    if not report_text:
        # Deterministic Markdown Report
        lines = [
            "# Agent Gateway Lite - Security Policy Advisor Report",
            "",
            "> **Notice:** This advisory report was generated from empirical audit log analysis.",
            "> All recommendations adhere to the principle of least privilege. **Human review and sign-off are required** before changing any production policy.",
            "",
            "## Executive Summary",
            "",
            "The Policy Advisor reviewed recent agent interactions against configured access control policies. "
            "Key observations include unused high-risk permissions, potential prompt injection activity blocked by gateway enforcement, "
            "and opportunities to tighten tool rate limits.",
            "",
            "## Agent Audit Findings & Recommendations",
            "",
        ]

        for agent_id, data in findings.items():
            lines.append(f"### Agent: `{agent_id}` (Owner: `{data['owner']}`)")
            lines.append(f"*{data['description']}*")
            lines.append("")

            # Unused permissions
            lines.append("#### 1. Unused Tool Permissions")
            if data["unused_permission"]:
                lines.append("The following tools are granted in policy but were **never successfully invoked**:")
                for tool in data["unused_permission"]:
                    lines.append(f"- **`{tool}`**: Unused. Recommend removing from `{agent_id}` to reduce attack surface.")
            else:
                lines.append("- No unused tool permissions detected.")
            lines.append("")

            # Blocked attempts & threat detection
            lines.append("#### 2. Blocked Policy Violations & Threat Analysis")
            if data["blocked_attempts"]:
                for attempt in data["blocked_attempts"]:
                    tool = attempt["tool"]
                    reason = attempt["reason"]
                    count = attempt["count"]
                    if attempt["high_severity"]:
                        lines.append(
                            f"- 🔴 **HIGH SEVERITY ALERT**: `{count}` attempt(s) on `{tool}` blocked with reason `[{reason}]`."
                        )
                        lines.append(
                            f"  - **Security Impact**: Possible prompt injection attempt or misbehaving agent. The gateway blocked this action automatically."
                        )
                        lines.append(
                            f"  - **Recommended Action**: Investigate the incoming prompt/data context for prompt injection payloads."
                        )
                    else:
                        lines.append(f"- ⚠️ Blocked: `{count}` attempt(s) on `{tool}` due to `[{reason}]`.")
            else:
                lines.append("- No blocked attempts recorded.")
            lines.append("")

            # Unused domains
            lines.append("#### 3. Unused Recipient Email Domains")
            if data["unused_domains"]:
                lines.append("The following email recipient domains are whitelisted but never utilized:")
                for domain in data["unused_domains"]:
                    lines.append(f"- **`{domain}`**: Recommend removing from whitelist to minimize exfiltration risk.")
            else:
                lines.append("- All whitelisted domains were actively utilized or none configured.")
            lines.append("")

            # Approval statistics
            lines.append("#### 4. Human Approval Statistics")
            appr = data["approval_stats"]
            lines.append(
                f"- Requests: **{appr['requests']}** | Approved by human: **{appr['approved']}** | Denied by human: **{appr['denied']}**"
            )
            lines.append("")

            # Loose limits
            lines.append("#### 5. Rate Limits & Quota Tightening")
            if data["loose_limits"]:
                for lmt in data["loose_limits"]:
                    lines.append(f"- **`{lmt['tool']}`**: {lmt['recommendation']} (Highest observed: {lmt['highest_observed_calls']}).")
            else:
                lines.append("- Configured limits match observed task workloads.")
            lines.append("")
            lines.append("---")
            lines.append("")

        lines.extend([
            "## Implementation Steps",
            "1. Review the proposed policy file in `output/proposed_policy.yaml`.",
            "2. Ensure human security officer approval is logged.",
            "3. Replace `policy.yaml` with the approved policy.",
        ])

        report_text = "\n".join(lines)

    output_path.write_text(report_text, encoding="utf-8")
    return output_path


def run_advisor(no_llm: bool = False) -> tuple[Dict[str, Any], Path, Path]:
    """
    Orchestrates Steps 1, 2, and 3.
    Verifies with SHA256 that policy.yaml is untouched and prints confirmation.
    """
    console.print("\n[bold cyan]=== RUNNING POLICY ADVISOR ===[/bold cyan]")

    # Check original policy hash
    hash_before = get_file_sha256(POLICY_FILE)

    # Step 1: Analyze
    console.print("[cyan]Step 1: Performing deterministic analysis on policy and audit log...[/cyan]")
    findings = analyze_policy_and_audit()

    # Step 2: Propose Policy
    console.print("[cyan]Step 2: Generating proposed policy at output/proposed_policy.yaml...[/cyan]")
    proposed_file = generate_proposed_policy(findings)

    # Step 3: Advisor Report
    use_llm = False
    if not no_llm:
        try:
            from llm import is_llm_available
            use_llm = is_llm_available()
        except ImportError:
            use_llm = False

    mode_str = "Gemini LLM" if use_llm else "deterministic template (offline / no-llm)"
    console.print(f"[cyan]Step 3: Generating security advisor report using {mode_str}...[/cyan]")
    report_file = generate_advisor_report(findings, llm_available=use_llm)

    # Verify policy.yaml is strictly unmodified
    hash_after = get_file_sha256(POLICY_FILE)
    if hash_before == hash_after:
        console.print(f"[bold green]✓ CONFIRMED: policy.yaml was NOT modified (SHA256: {hash_after[:16]}...)[/bold green]")
    else:
        console.print("[bold red]CRITICAL ERROR: policy.yaml was altered during advisor run![/bold red]")

    return findings, proposed_file, report_file
