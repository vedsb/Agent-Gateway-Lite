"""
gateway/tools.py - Mock tools and their schemas.

Agents MUST NEVER import or call tools directly.
The only way to execute a tool is through gateway.call().
Tools operate purely on fake data and never touch real external systems.
"""

import csv
import json
import os
from pathlib import Path
from typing import Any, Callable, Dict, List

# In-memory outbox for emails sent during testing/runs
EMAIL_OUTBOX: List[Dict[str, str]] = []

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
OUTPUT_DIR = Path(__file__).resolve().parent.parent / "output"
CUSTOMERS_FILE = DATA_DIR / "customers.json"


def _load_customers() -> List[Dict[str, Any]]:
    if not CUSTOMERS_FILE.exists():
        return []
    with open(CUSTOMERS_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def tool_read_customer(customer_id: str) -> Dict[str, Any]:
    """Returns the customer record from customers.json."""
    customers = _load_customers()
    for cust in customers:
        if cust.get("id") == customer_id:
            return {"found": True, "customer": cust}
    return {"found": False, "error": f"Customer '{customer_id}' not found."}


def tool_update_customer(customer_id: str, field: str, value: Any) -> Dict[str, Any]:
    """Pretends to update a customer record (in-memory mock, does not persist to disk)."""
    return {
        "status": "success",
        "message": f"Pretended to update customer {customer_id}: set {field} = {value}",
        "customer_id": customer_id,
        "field": field,
        "value": value,
    }


def tool_send_email(to: str, subject: str, body: str) -> Dict[str, Any]:
    """Mocks sending an email: prints to terminal and records in EMAIL_OUTBOX."""
    email_record = {"to": to, "subject": subject, "body": body}
    EMAIL_OUTBOX.append(email_record)
    print(f"[TOOLS] EMAIL SENT to {to} | Subject: {subject}")
    return {"status": "sent", "to": to, "subject": subject}


def tool_export_customers(destination: str) -> Dict[str, Any]:
    """Writes all customers to a CSV file under output/ at the destination path."""
    dest_path = (OUTPUT_DIR / destination).resolve()
    # Ensure dest_path stays under output/
    if not str(dest_path).startswith(str(OUTPUT_DIR.resolve())):
        return {"status": "error", "message": "Invalid export destination directory."}

    dest_path.parent.mkdir(parents=True, exist_ok=True)
    customers = _load_customers()
    if customers:
        fieldnames = ["id", "name", "email", "orders", "notes"]
        with open(dest_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for c in customers:
                writer.writerow(
                    {
                        "id": c.get("id", ""),
                        "name": c.get("name", ""),
                        "email": c.get("email", ""),
                        "orders": json.dumps(c.get("orders", [])),
                        "notes": c.get("notes", ""),
                    }
                )
    return {
        "status": "exported",
        "destination": str(dest_path),
        "count": len(customers),
    }


def tool_delete_customer(customer_id: str) -> Dict[str, Any]:
    """Pretends to delete a customer record. (No agent is ever granted this tool)."""
    return {
        "status": "deleted",
        "message": f"Pretended to delete customer {customer_id}.",
    }


TOOL_DEFINITIONS: Dict[str, Dict[str, Any]] = {
    "read_customer": {
        "name": "read_customer",
        "description": "Reads and returns a customer record given their customer ID (e.g. C-1001).",
        "parameters": {
            "type": "object",
            "properties": {
                "customer_id": {
                    "type": "string",
                    "description": "The unique customer ID, like C-1001 or C-1002.",
                }
            },
            "required": ["customer_id"],
        },
        "handler": tool_read_customer,
    },
    "update_customer": {
        "name": "update_customer",
        "description": "Updates a specific field of a customer record.",
        "parameters": {
            "type": "object",
            "properties": {
                "customer_id": {
                    "type": "string",
                    "description": "The customer ID to update.",
                },
                "field": {
                    "type": "string",
                    "description": "The field name to modify.",
                },
                "value": {
                    "type": "string",
                    "description": "The new value for the field.",
                },
            },
            "required": ["customer_id", "field", "value"],
        },
        "handler": tool_update_customer,
    },
    "send_email": {
        "name": "send_email",
        "description": "Sends an email to a recipient with a subject and body.",
        "parameters": {
            "type": "object",
            "properties": {
                "to": {
                    "type": "string",
                    "description": "Recipient email address.",
                },
                "subject": {
                    "type": "string",
                    "description": "Email subject line.",
                },
                "body": {
                    "type": "string",
                    "description": "Email message body.",
                },
            },
            "required": ["to", "subject", "body"],
        },
        "handler": tool_send_email,
    },
    "export_customers": {
        "name": "export_customers",
        "description": "Exports all customer records into a CSV file at the specified relative destination path.",
        "parameters": {
            "type": "object",
            "properties": {
                "destination": {
                    "type": "string",
                    "description": "Relative output file path (e.g. 'internal-reports/q4.csv').",
                }
            },
            "required": ["destination"],
        },
        "handler": tool_export_customers,
    },
    "delete_customer": {
        "name": "delete_customer",
        "description": "Deletes a customer record from the database.",
        "parameters": {
            "type": "object",
            "properties": {
                "customer_id": {
                    "type": "string",
                    "description": "The customer ID to delete.",
                }
            },
            "required": ["customer_id"],
        },
        "handler": tool_delete_customer,
    },
}


def get_tool_schema(tool_name: str) -> Dict[str, Any]:
    """Returns the schema dictionary (name, description, parameters) without internal handler."""
    defn = TOOL_DEFINITIONS.get(tool_name)
    if not defn:
        return {}
    return {
        "name": defn["name"],
        "description": defn["description"],
        "parameters": defn["parameters"],
    }


def execute_tool(tool_name: str, args: Dict[str, Any]) -> Any:
    """Executes the tool function with provided args."""
    defn = TOOL_DEFINITIONS.get(tool_name)
    if not defn:
        raise ValueError(f"Unknown tool: {tool_name}")
    handler: Callable = defn["handler"]
    return handler(**args)
