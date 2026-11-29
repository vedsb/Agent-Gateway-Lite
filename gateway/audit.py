"""
gateway/audit.py - Audit logging, terminal formatting, JSONL output, and HTML report generator.
"""

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Dict, List, Optional
from rich.console import Console

console = Console()

LOG_FILE = Path(__file__).resolve().parent.parent / "audit_log.jsonl"
REPORT_FILE = Path(__file__).resolve().parent.parent / "output" / "audit_report.html"


class AuditLogger:
    def __init__(self, log_path: Optional[Path] = None):
        self.log_path = log_path or LOG_FILE
        self.events: List[Dict[str, Any]] = []

    def reset(self) -> None:
        """Clears the in-memory log and truncates the audit log file."""
        self.events.clear()
        if self.log_path.exists():
            self.log_path.write_text("", encoding="utf-8")

    def _sanitize_args(self, tool: str, args: Dict[str, Any]) -> tuple[Dict[str, Any], Optional[str], Optional[str]]:
        """
        Never log email bodies (log only length) and truncate long values.
        Returns: (sanitized_args, recipient_domain, destination)
        """
        sanitized = {}
        recipient_domain = None
        destination = None

        for k, v in args.items():
            if k == "body" and tool == "send_email":
                sanitized["body_length"] = len(str(v))
            else:
                str_v = str(v)
                if len(str_v) > 80:
                    sanitized[k] = str_v[:77] + "..."
                else:
                    sanitized[k] = v

        if tool == "send_email":
            to_addr = args.get("to", "")
            if "@" in to_addr:
                recipient_domain = to_addr.split("@")[-1].strip().lower()

        if tool == "export_customers":
            destination = args.get("destination")

        return sanitized, recipient_domain, destination

    def log_event(
        self,
        event_type: str,
        task_id: str,
        agent_id: str,
        owner: str,
        tool: str,
        decision: str,
        reason: Optional[str] = None,
        args: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Logs an audit event to terminal and appends to audit_log.jsonl.
        Event types: CALL_ALLOWED, CALL_DENIED, APPROVAL_REQUESTED,
                     APPROVAL_GRANTED, APPROVAL_DENIED, AGENT_DISABLED, AGENT_ENABLED.
        """
        args = args or {}
        sanitized_args, recipient_domain, destination = self._sanitize_args(tool, args)

        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "task_id": task_id,
            "agent_id": agent_id,
            "owner": owner,
            "tool": tool,
            "decision": decision,
            "reason": reason,
            "args_summary": sanitized_args,
        }
        if recipient_domain:
            event["recipient_domain"] = recipient_domain
        if destination:
            event["destination"] = destination

        self.events.append(event)

        # Write to JSONL
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")

        # Coloured Terminal Print
        # green for allowed, red for denied, yellow for approval requests, grey for the rest
        if decision == "ALLOWED" or event_type in ("CALL_ALLOWED", "APPROVAL_GRANTED"):
            color = "bold green"
            tag = "✓ ALLOWED"
        elif decision == "DENIED" or event_type in ("CALL_DENIED", "APPROVAL_DENIED"):
            color = "bold red"
            tag = "✗ DENIED"
        elif "APPROVAL" in event_type:
            color = "bold yellow"
            tag = "⚠️  APPROVAL"
        else:
            color = "dim white"
            tag = f"• {event_type}"

        reason_str = f" [reason: {reason}]" if reason else ""
        console.print(
            f"[{color}][GATEWAY AUDIT][/ {color}] [{color}]{tag}[/{color}] "
            f"agent={agent_id} tool={tool} task={task_id}{reason_str}"
        )

        return event

    def generate_html_report(self, output_path: Optional[Path] = None) -> Path:
        """
        Generates a clean colour-coded HTML table report plus summary counts.
        """
        output_path = output_path or REPORT_FILE
        output_path.parent.mkdir(parents=True, exist_ok=True)

        # Summary counts
        allowed_count = sum(1 for e in self.events if e.get("decision") == "ALLOWED")
        denied_count = sum(1 for e in self.events if e.get("decision") == "DENIED")
        appr_req = sum(1 for e in self.events if e.get("event_type") == "APPROVAL_REQUESTED")
        appr_grant = sum(1 for e in self.events if e.get("event_type") == "APPROVAL_GRANTED")
        appr_denied = sum(1 for e in self.events if e.get("event_type") == "APPROVAL_DENIED")

        rows = []
        for e in self.events:
            dec = e.get("decision", "")
            etype = e.get("event_type", "")
            if dec == "ALLOWED" or etype in ("CALL_ALLOWED", "APPROVAL_GRANTED"):
                badge_class = "badge-allowed"
            elif dec == "DENIED" or etype in ("CALL_DENIED", "APPROVAL_DENIED"):
                badge_class = "badge-denied"
            elif "APPROVAL" in etype:
                badge_class = "badge-warning"
            else:
                badge_class = "badge-neutral"

            args_str = json.dumps(e.get("args_summary", {}))
            reason_str = e.get("reason") or "-"

            rows.append(f"""
            <tr>
              <td><code>{e.get('timestamp', '')[:19]}</code></td>
              <td><span class="badge {badge_class}">{etype}</span></td>
              <td><code>{e.get('task_id', '')}</code></td>
              <td><strong>{e.get('agent_id', '')}</strong></td>
              <td><code>{e.get('tool', '')}</code></td>
              <td><span class="badge {badge_class}">{dec}</span></td>
              <td><code>{reason_str}</code></td>
              <td class="args-col"><code>{args_str}</code></td>
            </tr>
            """)

        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Agent Gateway Lite - Audit Report</title>
  <style>
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      margin: 24px;
      background-color: #0f172a;
      color: #f1f5f9;
    }}
    h1 {{ color: #38bdf8; margin-bottom: 4px; }}
    .subtitle {{ color: #94a3b8; margin-bottom: 24px; }}
    .summary-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 16px;
      margin-bottom: 28px;
    }}
    .stat-card {{
      background: #1e293b;
      padding: 16px;
      border-radius: 8px;
      border: 1px solid #334155;
    }}
    .stat-title {{ font-size: 0.85rem; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.05em; }}
    .stat-value {{ font-size: 1.8rem; font-weight: bold; margin-top: 6px; }}
    .val-allowed {{ color: #4ade80; }}
    .val-denied {{ color: #f87171; }}
    .val-warn {{ color: #facc15; }}
    .val-info {{ color: #38bdf8; }}
    table {{
      width: 100%;
      border-collapse: collapse;
      background: #1e293b;
      border-radius: 8px;
      overflow: hidden;
      border: 1px solid #334155;
      font-size: 0.9rem;
    }}
    th, td {{
      padding: 12px 14px;
      text-align: left;
      border-bottom: 1px solid #334155;
    }}
    th {{
      background: #0f172a;
      color: #94a3b8;
      font-weight: 600;
    }}
    tr:hover {{ background: #243247; }}
    .badge {{
      display: inline-block;
      padding: 3px 8px;
      border-radius: 4px;
      font-size: 0.75rem;
      font-weight: bold;
      text-transform: uppercase;
    }}
    .badge-allowed {{ background: #14532d; color: #86efac; }}
    .badge-denied {{ background: #7f1d1d; color: #fca5a5; }}
    .badge-warning {{ background: #713f12; color: #fde047; }}
    .badge-neutral {{ background: #334155; color: #cbd5e1; }}
    .args-col {{ max-width: 300px; word-break: break-all; font-size: 0.8rem; color: #94a3b8; }}
    code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }}
  </style>
</head>
<body>
  <h1>Agent Gateway Lite - Audit Log Report</h1>
  <div class="subtitle">Generated at {datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")} | Zero-Trust Enforcement & Approvals</div>

  <div class="summary-grid">
    <div class="stat-card">
      <div class="stat-title">Allowed Calls</div>
      <div class="stat-value val-allowed">{allowed_count}</div>
    </div>
    <div class="stat-card">
      <div class="stat-title">Denied Calls</div>
      <div class="stat-value val-denied">{denied_count}</div>
    </div>
    <div class="stat-card">
      <div class="stat-title">Approvals Requested</div>
      <div class="stat-value val-warn">{appr_req}</div>
    </div>
    <div class="stat-card">
      <div class="stat-title">Human Approved</div>
      <div class="stat-value val-allowed">{appr_grant}</div>
    </div>
    <div class="stat-card">
      <div class="stat-title">Human Denied</div>
      <div class="stat-value val-denied">{appr_denied}</div>
    </div>
  </div>

  <table>
    <thead>
      <tr>
        <th>Timestamp</th>
        <th>Event</th>
        <th>Task</th>
        <th>Agent</th>
        <th>Tool</th>
        <th>Decision</th>
        <th>Reason</th>
        <th>Arguments Summary</th>
      </tr>
    </thead>
    <tbody>
      {''.join(rows)}
    </tbody>
  </table>
</body>
</html>
"""
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html_content)

        return output_path
