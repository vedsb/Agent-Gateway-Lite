"""
gateway/policy.py - Loads and queries policy.yaml.
"""

from pathlib import Path
from typing import Any, Dict, List, Optional
import yaml

DEFAULT_POLICY_PATH = Path(__file__).resolve().parent.parent / "policy.yaml"


class PolicyEngine:
    def __init__(self, policy_path: Optional[Path] = None):
        self.policy_path = policy_path or DEFAULT_POLICY_PATH
        self.policy_data: Dict[str, Any] = {}
        self.load()

    def load(self) -> None:
        if not self.policy_path.exists():
            self.policy_data = {"agents": {}}
            return
        with open(self.policy_path, "r", encoding="utf-8") as f:
            self.policy_data = yaml.safe_load(f) or {"agents": {}}

    def is_agent_registered(self, agent_id: str) -> bool:
        return agent_id in self.policy_data.get("agents", {})

    def get_agent_owner(self, agent_id: str) -> str:
        agent_cfg = self.policy_data.get("agents", {}).get(agent_id, {})
        return agent_cfg.get("owner", "unknown")

    def get_agent_description(self, agent_id: str) -> str:
        agent_cfg = self.policy_data.get("agents", {}).get(agent_id, {})
        return agent_cfg.get("description", "")

    def get_allowed_tools(self, agent_id: str) -> List[str]:
        agent_cfg = self.policy_data.get("agents", {}).get(agent_id, {})
        tools = agent_cfg.get("tools", {})
        if isinstance(tools, dict):
            return list(tools.keys())
        return []

    def is_tool_allowed(self, agent_id: str, tool_name: str) -> bool:
        return tool_name in self.get_allowed_tools(agent_id)

    def get_tool_rules(self, agent_id: str, tool_name: str) -> Dict[str, Any]:
        agent_cfg = self.policy_data.get("agents", {}).get(agent_id, {})
        tools = agent_cfg.get("tools", {})
        return tools.get(tool_name, {}) or {}

    def requires_approval(self, agent_id: str, tool_name: str) -> bool:
        rules = self.get_tool_rules(agent_id, tool_name)
        return bool(rules.get("require_approval", False))

    def get_max_calls_per_task(self, agent_id: str, tool_name: str) -> Optional[int]:
        rules = self.get_tool_rules(agent_id, tool_name)
        return rules.get("max_calls_per_task")

    def validate_constraints(self, agent_id: str, tool_name: str, args: Dict[str, Any]) -> tuple[bool, Optional[str]]:
        """
        Validates tool-specific constraints defined in policy.yaml.
        Returns (True, None) if constraints pass, or (False, reason) if violated.
        """
        rules = self.get_tool_rules(agent_id, tool_name)

        # 1. send_email: allowed_recipient_domains
        if tool_name == "send_email":
            allowed_domains = rules.get("allowed_recipient_domains")
            if allowed_domains:
                recipient = args.get("to", "")
                if "@" not in recipient:
                    return False, f"Invalid recipient email format: '{recipient}'"
                domain = recipient.split("@")[-1].strip().lower()
                allowed_domains_lower = [d.lower() for d in allowed_domains]
                if domain not in allowed_domains_lower:
                    return False, f"Recipient domain '{domain}' is not allowed for {agent_id}"

        # 2. export_customers: allowed_destination_prefix
        if tool_name == "export_customers":
            prefix = rules.get("allowed_destination_prefix")
            if prefix:
                destination = args.get("destination", "")
                # Normalize slashes
                normalized_dest = destination.replace("\\", "/")
                normalized_prefix = prefix.replace("\\", "/")
                if not normalized_dest.startswith(normalized_prefix):
                    return False, f"Export destination '{destination}' does not match allowed prefix '{prefix}'"

        return True, None
