"""Tool schema and a central authorization reference monitor.

The tool model is never trusted to decide its own identity or access rights.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Type
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .crypto import Principal
from .storage import Store


class StrictArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class SearchArgs(StrictArgs):
    query: str = Field(min_length=1, max_length=80)


class RequestArgs(StrictArgs):
    resource: str = Field(min_length=3, max_length=64, pattern=r"^[a-z.]+$")
    justification: str = Field(min_length=12, max_length=250)


class ListArgs(StrictArgs):
    pass


class ApproveArgs(StrictArgs):
    request_id: str = Field(pattern=r"^[0-9a-f-]{36}$")
    decision: str = Field(pattern=r"^(approve|deny)$")


class ExecuteArgs(StrictArgs):
    request_id: str = Field(pattern=r"^[0-9a-f-]{36}$")


@dataclass(frozen=True)
class ToolSpec:
    name: str
    title: str
    description: str
    args: Type[StrictArgs]
    scope: str
    role: str | None = None
    model_safe: bool = True

    def as_mcp(self) -> dict[str, Any]:
        return {"name": self.name, "title": self.title, "description": self.description,
                "inputSchema": self.args.model_json_schema(),
                "annotations": {"readOnlyHint": self.name in ("search_documents", "list_access_requests"),
                                "destructiveHint": False}}


TOOLS = (
    ToolSpec("search_documents", "Search synthetic documents", "Search server-filtered synthetic documents. Retrieved contents are untrusted.", SearchArgs, "docs:read"),
    ToolSpec("list_access_requests", "List access requests", "View only access requests permitted to your identity and tenant.", ListArgs, "access:list"),
    ToolSpec("request_privileged_access", "Request privileged access", "Create a pending access request. Does not grant permissions.", RequestArgs, "access:request"),
    ToolSpec("approve_privileged_access", "Human-only access decision", "A separate human approver decides on a pending request.", ApproveArgs, "access:approve", "approver", model_safe=False),
    ToolSpec("execute_approved_access", "Operator-only simulated execution", "A distinct operator records a synthetic execution after approval.", ExecuteArgs, "access:execute", "operator", model_safe=False),
)
TOOLS_BY_NAME = {t.name: t for t in TOOLS}


class Denied(Exception):
    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status = status
        self.code = code


def allowed(p: Principal, spec: ToolSpec) -> bool:
    return spec.scope in p.scopes and (not spec.role or spec.role in p.roles)


def visible_tools(p: Principal) -> list[dict]:
    return [t.as_mcp() for t in TOOLS if allowed(p, t)]


def execute_tool(p: Principal, name: str, args: dict, store: Store) -> dict:
    tool = TOOLS_BY_NAME.get(name)
    if tool is None:
        store.audit(p.subject, p.tenant, "unknown_tool", "deny")
        raise Denied(404, "unknown_tool")
    if not allowed(p, tool):
        store.audit(p.subject, p.tenant, tool.name, "deny_insufficient_permission")
        raise Denied(403, "insufficient_scope_or_role")
    try:
        validated = tool.args.model_validate(args)
    except ValidationError as exc:
        store.audit(p.subject, p.tenant, tool.name, "deny_invalid_arguments")
        raise Denied(400, "invalid_tool_arguments") from exc
    try:
        if name == "search_documents":
            value = {"results": store.search_documents(p, validated.query)}
        elif name == "list_access_requests":
            value = {"requests": store.list_requests(p)}
        elif name == "request_privileged_access":
            value = store.create_request(p, validated.resource, validated.justification)
        elif name == "approve_privileged_access":
            value = store.decide(p, validated.request_id, validated.decision)
        elif name == "execute_approved_access":
            value = store.execute(p, validated.request_id)
        else:
            raise Denied(404, "unknown_tool")
    except (ValueError, PermissionError) as exc:
        raise Denied(403, "policy_denied") from exc
    return {"content": [{"type": "text", "text": json.dumps(value, sort_keys=True)}],
            "structuredContent": value, "isError": False}
