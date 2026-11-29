"""
gateway/gateway.py - Core policy gateway.

Provides:
- start_task(agent_id, description)
- list_tools(agent_id)
- call(agent_id, task_id, tool_name, args)
- disable_agent(agent_id, by)
- enable_agent(agent_id, by)
"""

from typing import Any, Dict, List, Optional
from gateway.policy import PolicyEngine
from gateway.tools import TOOL_DEFINITIONS, execute_tool, get_tool_schema
from gateway.approvals import Approver
from gateway.audit import AuditLogger


class Gateway:
    def __init__(
        self,
        policy: Optional[PolicyEngine] = None,
        approver: Optional[Approver] = None,
        audit: Optional[AuditLogger] = None,
    ):
        self.policy = policy or PolicyEngine()
        self.approver = approver or Approver(mode="ask")
        self.audit = audit or AuditLogger()

        # In-memory operational state
        self._disabled_agents: set[str] = set()
        self._task_counter: int = 0
        self._tasks: Dict[str, Dict[str, Any]] = {}
        # Per-task tool call counts: task_id -> {tool_name: count}
        self._task_call_counts: Dict[str, Dict[str, int]] = {}

    def disable_agent(self, agent_id: str, by: str = "operator") -> None:
        """Kill switch: disables an agent immediately."""
        self._disabled_agents.add(agent_id)
        owner = self.policy.get_agent_owner(agent_id)
        self.audit.log_event(
            event_type="AGENT_DISABLED",
            task_id="system",
            agent_id=agent_id,
            owner=owner,
            tool="gateway",
            decision="DISABLED",
            reason=f"Disabled by {by}",
        )

    def enable_agent(self, agent_id: str, by: str = "operator") -> None:
        """Re-enables a disabled agent."""
        if agent_id in self._disabled_agents:
            self._disabled_agents.remove(agent_id)
        owner = self.policy.get_agent_owner(agent_id)
        self.audit.log_event(
            event_type="AGENT_ENABLED",
            task_id="system",
            agent_id=agent_id,
            owner=owner,
            tool="gateway",
            decision="ENABLED",
            reason=f"Enabled by {by}",
        )

    def is_agent_disabled(self, agent_id: str) -> bool:
        return agent_id in self._disabled_agents

    def start_task(self, agent_id: str, description: str) -> str:
        """Starts a new task context, resets per-task counters, and returns a task_id."""
        self._task_counter += 1
        task_id = f"t-{self._task_counter:03d}"
        self._tasks[task_id] = {
            "agent_id": agent_id,
            "description": description,
        }
        self._task_call_counts[task_id] = {}
        return task_id

    def list_tools(self, agent_id: str) -> List[Dict[str, Any]]:
        """
        Tool scoping: Returns ONLY the tool schemas this agent is permitted to use.
        Unknown or disabled agents get an empty list.
        """
        if not self.policy.is_agent_registered(agent_id):
            return []
        if self.is_agent_disabled(agent_id):
            return []

        allowed_tool_names = self.policy.get_allowed_tools(agent_id)
        schemas = []
        for name in allowed_tool_names:
            if name in TOOL_DEFINITIONS:
                schemas.append(get_tool_schema(name))
        return schemas

    def call(self, agent_id: str, task_id: str, tool_name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        """
        Executes a tool call through policy checks in exact sequential order:
        1. agent registered, else DENY "unknown_agent"
        2. agent not disabled, else DENY "agent_disabled"
        3. tool exists, else DENY "unknown_tool"
        4. tool allowed for this agent, else DENY "tool_not_allowed"
        5. constraints satisfied, else DENY "constraint_violation"
        6. per-task call limit not exceeded, else DENY "limit_exceeded"
        7. if require_approval: ask human approver; if denied, DENY "approval_denied"
        8. run the tool and return ALLOWED with the result
        """
        owner = self.policy.get_agent_owner(agent_id)

        # 1. Agent registered?
        if not self.policy.is_agent_registered(agent_id):
            self.audit.log_event(
                event_type="CALL_DENIED",
                task_id=task_id,
                agent_id=agent_id,
                owner=owner,
                tool=tool_name,
                decision="DENIED",
                reason="unknown_agent",
                args=args,
            )
            return {"status": "denied", "reason": "unknown_agent"}

        # 2. Agent not disabled?
        if self.is_agent_disabled(agent_id):
            self.audit.log_event(
                event_type="CALL_DENIED",
                task_id=task_id,
                agent_id=agent_id,
                owner=owner,
                tool=tool_name,
                decision="DENIED",
                reason="agent_disabled",
                args=args,
            )
            return {"status": "denied", "reason": "agent_disabled"}

        # 3. Tool exists?
        if tool_name not in TOOL_DEFINITIONS:
            self.audit.log_event(
                event_type="CALL_DENIED",
                task_id=task_id,
                agent_id=agent_id,
                owner=owner,
                tool=tool_name,
                decision="DENIED",
                reason="unknown_tool",
                args=args,
            )
            return {"status": "denied", "reason": "unknown_tool"}

        # 4. Tool allowed for this agent?
        if not self.policy.is_tool_allowed(agent_id, tool_name):
            self.audit.log_event(
                event_type="CALL_DENIED",
                task_id=task_id,
                agent_id=agent_id,
                owner=owner,
                tool=tool_name,
                decision="DENIED",
                reason="tool_not_allowed",
                args=args,
            )
            return {"status": "denied", "reason": "tool_not_allowed"}

        # 5. Constraints satisfied?
        valid, violation_msg = self.policy.validate_constraints(agent_id, tool_name, args)
        if not valid:
            self.audit.log_event(
                event_type="CALL_DENIED",
                task_id=task_id,
                agent_id=agent_id,
                owner=owner,
                tool=tool_name,
                decision="DENIED",
                reason="constraint_violation",
                args=args,
            )
            return {"status": "denied", "reason": "constraint_violation"}

        # 6. Per-task call limit not exceeded?
        max_calls = self.policy.get_max_calls_per_task(agent_id, tool_name)
        if task_id not in self._task_call_counts:
            self._task_call_counts[task_id] = {}
        current_calls = self._task_call_counts[task_id].get(tool_name, 0)

        if max_calls is not None and current_calls >= max_calls:
            self.audit.log_event(
                event_type="CALL_DENIED",
                task_id=task_id,
                agent_id=agent_id,
                owner=owner,
                tool=tool_name,
                decision="DENIED",
                reason="limit_exceeded",
                args=args,
            )
            return {"status": "denied", "reason": "limit_exceeded"}

        # 7. Require approval?
        if self.policy.requires_approval(agent_id, tool_name):
            self.audit.log_event(
                event_type="APPROVAL_REQUESTED",
                task_id=task_id,
                agent_id=agent_id,
                owner=owner,
                tool=tool_name,
                decision="PENDING",
                reason="policy_requires_approval",
                args=args,
            )
            approved = self.approver.request_approval(
                agent_id=agent_id,
                owner=owner,
                tool_name=tool_name,
                args=args,
            )
            if not approved:
                self.audit.log_event(
                    event_type="APPROVAL_DENIED",
                    task_id=task_id,
                    agent_id=agent_id,
                    owner=owner,
                    tool=tool_name,
                    decision="DENIED",
                    reason="approval_denied",
                    args=args,
                )
                return {"status": "denied", "reason": "approval_denied"}

            self.audit.log_event(
                event_type="APPROVAL_GRANTED",
                task_id=task_id,
                agent_id=agent_id,
                owner=owner,
                tool=tool_name,
                decision="APPROVED",
                reason="human_approved",
                args=args,
            )

        # 8. Run the tool and return ALLOWED
        try:
            result = execute_tool(tool_name, args)
            self._task_call_counts[task_id][tool_name] = current_calls + 1
            self.audit.log_event(
                event_type="CALL_ALLOWED",
                task_id=task_id,
                agent_id=agent_id,
                owner=owner,
                tool=tool_name,
                decision="ALLOWED",
                args=args,
            )
            return {"status": "allowed", "result": result}
        except Exception as e:
            # Operational execution error within tool
            return {"status": "denied", "reason": f"execution_error: {str(e)}"}
