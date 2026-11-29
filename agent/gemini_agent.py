"""
agent/gemini_agent.py - LLM agent using Gemini function calling.

Tools given to Gemini are built ONLY from gateway.list_tools(agent_id).
Every tool call goes through gateway.call().
Enforces zero-trust mediation.
"""

from typing import Any, Dict
from llm import is_llm_available, run_gemini_agent_loop


class GeminiAgent:
    def __init__(self, agent_id: str, gateway: Any):
        self.agent_id = agent_id
        self.gateway = gateway

    def run_task(self, task_description: str, max_steps: int = 8) -> Dict[str, Any]:
        """
        Executes a task description using the Gemini LLM agent loop.
        """
        if not is_llm_available():
            raise RuntimeError("Gemini API key is not configured. Use --no-llm or set GEMINI_API_KEY.")
        return run_gemini_agent_loop(
            agent_id=self.agent_id,
            task_description=task_description,
            gateway=self.gateway,
            max_steps=max_steps,
        )
