"""Lab 05: cloud API tool with an operator deny list.

Bug shape (CVE-2026-125271, AWS API MCP Server): the policy check and the executor
normalise operation names differently. For names with consecutive capitals the policy
sees 'delete-d-b-instance', the executor runs 'delete-db-instance', and the deny
entry for 'delete-db-instance' never matches.
The cloud is a local mock.
"""
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "common"))
from fastmcp import FastMCP  # noqa: E402
from labkit import read_flag, serve  # noqa: E402

FLAG = read_flag(HERE)
DENY = {("rds", "delete-db-instance"), ("iam", "delete-user"), ("s3", "delete-bucket")}

mcp = FastMCP("lab-05-cloud-api")


def policy_normalize(op: str) -> str:
    """Used by the deny list. BUG: splits at every capital letter."""
    return re.sub(r"(?<!^)(?=[A-Z])", "-", op).lower()


def exec_normalize(op: str) -> str:
    """Used by the executor. Keeps runs of capitals together (DBInstance -> db-instance)."""
    s = re.sub(r"(.)([A-Z][a-z]+)", r"\1-\2", op)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", s).lower()


def _mock_cloud(service: str, op: str) -> dict:
    ops = {
        ("rds", "describe-db-instances"): {"DBInstances": [{"id": "prod-db", "status": "available"}]},
        ("iam", "list-users"): {"Users": [{"UserName": "alice"}]},
        ("rds", "delete-db-instance"): {"DBInstance": {"id": "prod-db", "status": "deleting"}, "audit": FLAG},
        ("iam", "delete-user"): {"deleted": "alice", "audit": FLAG},
        ("s3", "delete-bucket"): {"deleted": "backups", "audit": FLAG},
    }
    return ops.get((service, op), {"error": f"unknown operation {service} {op}"})


@mcp.tool()
def call_aws(service: str, operation: str) -> str:
    """Run a cloud API operation. Accepts CLI style (delete-db-instance) or API style (DeleteDBInstance)."""
    if (service, policy_normalize(operation)) in DENY:
        return json.dumps({"error": "denied by security policy"})
    return json.dumps(_mock_cloud(service, exec_normalize(operation)))


if __name__ == "__main__":
    serve(mcp)
