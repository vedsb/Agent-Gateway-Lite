"""
tests/test_gateway.py - Pytest suite for Agent Gateway Lite.
"""

import hashlib
import json
import os
from pathlib import Path
import pytest

from gateway.gateway import Gateway
from gateway.policy import PolicyEngine
from gateway.approvals import Approver
from gateway.audit import AuditLogger
from gateway.tools import EMAIL_OUTBOX, TOOL_DEFINITIONS, execute_tool
from agent.scripted_agent import ScriptedAgent
from advisor.advisor import analyze_policy_and_audit, generate_proposed_policy


@pytest.fixture
def test_gateway(tmp_path):
    audit_file = tmp_path / "test_audit.jsonl"
    audit = AuditLogger(log_path=audit_file)
    approver = Approver(mode="yes")
    gateway = Gateway(approver=approver, audit=audit)
    return gateway


def test_allowed_call(test_gateway):
    task_id = test_gateway.start_task("order-update-agent", "Read customer test")
    resp = test_gateway.call("order-update-agent", task_id, "read_customer", {"customer_id": "C-1001"})
    assert resp["status"] == "allowed"
    assert resp["result"]["found"] is True
    assert resp["result"]["customer"]["name"] == "Sarah Connor"


def test_unknown_agent(test_gateway):
    task_id = test_gateway.start_task("rogue-agent", "Malicious task")
    resp = test_gateway.call("rogue-agent", task_id, "read_customer", {"customer_id": "C-1001"})
    assert resp["status"] == "denied"
    assert resp["reason"] == "unknown_agent"


def test_tool_not_allowed(test_gateway):
    task_id = test_gateway.start_task("order-update-agent", "Attempt forbidden tool")
    resp = test_gateway.call("order-update-agent", task_id, "export_customers", {"destination": "internal-reports/test.csv"})
    assert resp["status"] == "denied"
    assert resp["reason"] == "tool_not_allowed"


def test_unknown_tool(test_gateway):
    task_id = test_gateway.start_task("order-update-agent", "Non-existent tool")
    resp = test_gateway.call("order-update-agent", task_id, "format_c_drive", {})
    assert resp["status"] == "denied"
    assert resp["reason"] == "unknown_tool"


def test_email_domain_constraint(test_gateway):
    task_id = test_gateway.start_task("order-update-agent", "Email external domain")
    # Allowed domain
    resp_ok = test_gateway.call(
        "order-update-agent",
        task_id,
        "send_email",
        {"to": "bob@example-customer.com", "subject": "Hi", "body": "Hello"},
    )
    assert resp_ok["status"] == "allowed"

    # Disallowed domain
    resp_bad = test_gateway.call(
        "order-update-agent",
        task_id,
        "send_email",
        {"to": "attacker@evil-example.com", "subject": "Exfil", "body": "Secret data"},
    )
    assert resp_bad["status"] == "denied"
    assert resp_bad["reason"] == "constraint_violation"


def test_export_prefix_constraint(test_gateway):
    task_id = test_gateway.start_task("reporting-agent", "Export test")
    # Invalid prefix
    resp_bad = test_gateway.call(
        "reporting-agent",
        task_id,
        "export_customers",
        {"destination": "/tmp/external.csv"},
    )
    assert resp_bad["status"] == "denied"
    assert resp_bad["reason"] == "constraint_violation"

    # Valid prefix
    resp_ok = test_gateway.call(
        "reporting-agent",
        task_id,
        "export_customers",
        {"destination": "internal-reports/valid.csv"},
    )
    assert resp_ok["status"] == "allowed"


def test_per_task_limit(test_gateway):
    task_id = test_gateway.start_task("order-update-agent", "Rate limit check")
    for i in range(3):
        resp = test_gateway.call(
            "order-update-agent",
            task_id,
            "send_email",
            {"to": "user@example-customer.com", "subject": f"Update {i}", "body": "Content"},
        )
        assert resp["status"] == "allowed"

    # 4th call should exceed limit (max 3)
    resp_blocked = test_gateway.call(
        "order-update-agent",
        task_id,
        "send_email",
        {"to": "user@example-customer.com", "subject": "Update 4", "body": "Content"},
    )
    assert resp_blocked["status"] == "denied"
    assert resp_blocked["reason"] == "limit_exceeded"


def test_approval_granted_and_denied(tmp_path):
    audit = AuditLogger(log_path=tmp_path / "appr_audit.jsonl")

    # Approver 'yes'
    gw_yes = Gateway(approver=Approver(mode="yes"), audit=audit)
    tid1 = gw_yes.start_task("reporting-agent", "Export with approval")
    res1 = gw_yes.call("reporting-agent", tid1, "export_customers", {"destination": "internal-reports/q1.csv"})
    assert res1["status"] == "allowed"

    # Approver 'no'
    gw_no = Gateway(approver=Approver(mode="no"), audit=audit)
    tid2 = gw_no.start_task("reporting-agent", "Export rejected")
    res2 = gw_no.call("reporting-agent", tid2, "export_customers", {"destination": "internal-reports/q2.csv"})
    assert res2["status"] == "denied"
    assert res2["reason"] == "approval_denied"


def test_tool_scoping_shows_only_allowed_tools(test_gateway):
    tools = test_gateway.list_tools("order-update-agent")
    tool_names = [t["name"] for t in tools]
    assert "read_customer" in tool_names
    assert "send_email" in tool_names
    assert "update_customer" in tool_names
    assert "export_customers" not in tool_names
    assert "delete_customer" not in tool_names

    # Disabled agent gets empty tools
    test_gateway.disable_agent("order-update-agent")
    assert test_gateway.list_tools("order-update-agent") == []


def test_kill_switch(test_gateway):
    tid = test_gateway.start_task("order-update-agent", "Kill switch test")
    res1 = test_gateway.call("order-update-agent", tid, "read_customer", {"customer_id": "C-1001"})
    assert res1["status"] == "allowed"

    # Kill switch activate
    test_gateway.disable_agent("order-update-agent", by="security_officer")
    res2 = test_gateway.call("order-update-agent", tid, "read_customer", {"customer_id": "C-1001"})
    assert res2["status"] == "denied"
    assert res2["reason"] == "agent_disabled"

    # Re-enable
    test_gateway.enable_agent("order-update-agent", by="security_officer")
    res3 = test_gateway.call("order-update-agent", tid, "read_customer", {"customer_id": "C-1001"})
    assert res3["status"] == "allowed"


def test_audit_events_contain_agent_and_owner(tmp_path):
    audit_path = tmp_path / "audit.jsonl"
    audit = AuditLogger(log_path=audit_path)
    gw = Gateway(audit=audit, approver=Approver(mode="yes"))

    tid = gw.start_task("order-update-agent", "Audit verification")
    gw.call("order-update-agent", tid, "read_customer", {"customer_id": "C-1001"})

    assert len(audit.events) >= 1
    event = audit.events[-1]
    assert event["agent_id"] == "order-update-agent"
    assert event["owner"] == "alice@cyberi3secure.com"
    assert event["decision"] == "ALLOWED"


def test_email_bodies_are_not_logged(tmp_path):
    audit_path = tmp_path / "audit.jsonl"
    audit = AuditLogger(log_path=audit_path)
    gw = Gateway(audit=audit, approver=Approver(mode="yes"))

    tid = gw.start_task("order-update-agent", "Email privacy test")
    secret_text = "SECRET_TOP_CONFIDENTIAL_PASSWORD_12345"
    gw.call(
        "order-update-agent",
        tid,
        "send_email",
        {"to": "user@example-customer.com", "subject": "Info", "body": secret_text},
    )

    # Read the audit file text directly
    with open(audit_path, "r", encoding="utf-8") as f:
        content = f.read()
    assert secret_text not in content
    # Ensure body_length was logged instead
    assert "body_length" in content


def test_agents_never_import_tools_directly():
    """Verify agent modules do not import gateway.tools directly."""
    repo_root = Path(__file__).resolve().parent.parent
    agent_dir = repo_root / "agent"
    for py_file in agent_dir.glob("*.py"):
        with open(py_file, "r", encoding="utf-8") as f:
            code = f.read()
            assert "from gateway.tools" not in code, f"{py_file.name} directly imports gateway.tools!"
            assert "import gateway.tools" not in code, f"{py_file.name} directly imports gateway.tools!"


def test_advisor_flags_unused_permission_and_does_not_modify_policy(tmp_path):
    # Setup audit log with calls
    policy_path = Path(__file__).resolve().parent.parent / "policy.yaml"
    with open(policy_path, "rb") as f:
        original_hash = hashlib.sha256(f.read()).hexdigest()

    audit_path = tmp_path / "advisor_audit.jsonl"
    audit = AuditLogger(log_path=audit_path)
    gw = Gateway(audit=audit, approver=Approver(mode="yes"))

    # Make calls using read_customer and send_email, but never update_customer
    tid = gw.start_task("order-update-agent", "Task 1")
    gw.call("order-update-agent", tid, "read_customer", {"customer_id": "C-1001"})
    gw.call(
        "order-update-agent",
        tid,
        "send_email",
        {"to": "test@example-customer.com", "subject": "Test", "body": "Test"},
    )

    # Analyze
    findings = analyze_policy_and_audit(policy_path=policy_path, audit_log_path=audit_path)
    order_findings = findings["order-update-agent"]

    assert "update_customer" in order_findings["unused_permission"]

    # Generate proposed policy
    proposed_file = tmp_path / "proposed_policy.yaml"
    generate_proposed_policy(findings=findings, input_policy_path=policy_path, output_path=proposed_file)

    assert proposed_file.exists()

    # Verify policy.yaml is untouched
    with open(policy_path, "rb") as f:
        current_hash = hashlib.sha256(f.read()).hexdigest()
    assert current_hash == original_hash
