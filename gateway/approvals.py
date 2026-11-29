"""
gateway/approvals.py - Human approval step.
"""

from typing import Any, Dict
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

console = Console()


class Approver:
    """
    Handles human approvals for sensitive tool invocations.
    Modes:
      - 'ask': Interactive prompt (y/n) in the terminal.
      - 'yes': Automatic approval (for automated test/demo runs).
      - 'no': Automatic denial (for automated test/demo runs).
    """

    def __init__(self, mode: str = "ask"):
        if mode not in ("ask", "yes", "no"):
            raise ValueError(f"Invalid approver mode: {mode}. Must be 'ask', 'yes', or 'no'.")
        self.mode = mode

    def request_approval(
        self,
        agent_id: str,
        owner: str,
        tool_name: str,
        args: Dict[str, Any],
        reason: str = "Policy requires human authorization for sensitive action",
    ) -> bool:
        # Format shortened args
        short_args = {}
        for k, v in args.items():
            str_v = str(v)
            if len(str_v) > 60:
                short_args[k] = str_v[:57] + "..."
            else:
                short_args[k] = str_v

        # Render approval screen
        table = Table(show_header=False, box=None)
        table.add_column("Field", style="bold cyan")
        table.add_column("Value")
        table.add_row("Agent ID", agent_id)
        table.add_row("Owner", owner)
        table.add_row("Tool Requested", f"[bold yellow]{tool_name}[/bold yellow]")
        table.add_row("Arguments", str(short_args))
        table.add_row("Trigger Reason", f"[bold red]{reason}[/bold red]")

        panel = Panel(
            table,
            title="[bold yellow]⚠️  HUMAN APPROVAL REQUIRED[/bold yellow]",
            border_style="yellow",
            expand=False,
        )
        console.print(panel)

        if self.mode == "yes":
            console.print("[dim cyan][APPROVER MODE: YES] Automatically approved by simulator.[/dim cyan]")
            return True
        elif self.mode == "no":
            console.print("[dim red][APPROVER MODE: NO] Automatically denied by simulator.[/dim red]")
            return False

        # Interactive 'ask' mode
        try:
            prompt = console.input("[bold white]Approve this action? (y/N): [/bold white]").strip().lower()
            if prompt in ("y", "yes"):
                console.print("[bold green]✓ Action approved by human.[/bold green]")
                return True
            else:
                console.print("[bold red]✗ Action denied by human.[/bold red]")
                return False
        except (KeyboardInterrupt, EOFError):
            console.print("\n[bold red]Approval aborted. Denied by default.[/bold red]")
            return False
