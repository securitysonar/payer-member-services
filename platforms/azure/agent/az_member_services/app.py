"""Neptune Healthcare member services Hosted Agent (Microsoft Foundry protocol 2.0.0).

Exposes a Foundry Hosted Agent HTTP server (``POST /responses``, ``GET /liveness``,
``GET /readiness``). On each request:
  1. Verifies the member's Entra JWT from ``x-client-member-token`` (fails closed).
  2. Exchanges the verified token via secretless OBO for ``api://az-payer-tools``.
  3. Connects to the APIM MCP server strictly as the member and runs a bounded
     model tool-calling loop with ``ToolGuard`` gating every tool invocation.
"""

from __future__ import annotations

import json
import logging
import uuid
from collections.abc import Callable, Mapping
from typing import Any

from azure.identity import DefaultAzureCredential, get_bearer_token_provider
from openai import AzureOpenAI
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from az_member_services import config
from az_member_services.gateway import MemberMcpClient, member_client
from az_member_services.identity import MemberIdentity, from_headers
from az_member_services.obo import OboExchangeError, exchange_for_tools_token
from az_member_services.tool_guard import TOOLS, base_name

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
logger = logging.getLogger("member_services")

MAX_PROMPT = 4000
MAX_TOOL_ROUNDS = 6
SIGN_IN = "Please sign in so I can look up your claims and benefits."

SYSTEM_PROMPT = (
    "You are the member services assistant for Neptune Healthcare, a health plan. "
    "You help the signed-in member with their own claims, plan benefits and appeals, "
    "using the tools provided.\n\n"
    "- The tools always act for the signed-in member. You cannot look up anyone else, "
    "and the member's ID is never a tool argument.\n"
    "- If a claim is reported as not found, say so plainly. Don't guess why.\n"
    "- Before submitting an appeal, confirm the claim and the member's reason with them.\n"
    "- Don't give medical or legal advice. For anything the tools don't cover, suggest "
    "the member contact the plan.\n"
    "- All data here is synthetic test data."
)


def _extract_prompt(payload: Mapping[str, Any] | None) -> str:
    """Accept both Responses API ``input`` and simple ``prompt`` payloads."""
    if not isinstance(payload, Mapping):
        return ""
    raw = payload.get("input") if "input" in payload else payload.get("prompt", "")
    if isinstance(raw, list):
        parts: list[str] = []
        for item in raw:
            if isinstance(item, Mapping) and item.get("role") == "user":
                content = item.get("content", "")
                if isinstance(content, str):
                    parts.append(content)
                elif isinstance(content, list):
                    parts.extend(
                        str(c.get("text", ""))
                        for c in content
                        if isinstance(c, Mapping) and c.get("text")
                    )
        raw = "\n".join(parts)
    return str(raw or "").strip()[:MAX_PROMPT]


def _mcp_tools_to_openai(mcp_tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Expose only allowlisted tools (defense-in-depth with ToolGuard)."""
    specs: list[dict[str, Any]] = []
    for tool in mcp_tools:
        name = str(tool.get("name", ""))
        if base_name(name) not in TOOLS:
            continue
        specs.append(
            {
                "type": "function",
                "function": {
                    "name": name,
                    "description": str(tool.get("description", "")),
                    "parameters": tool.get("inputSchema")
                    or {"type": "object", "properties": {}},
                },
            }
        )
    return specs


def _default_openai_client(cfg: config.Config) -> AzureOpenAI:
    token_provider = get_bearer_token_provider(
        DefaultAzureCredential(),
        "https://cognitiveservices.azure.com/.default",
    )
    return AzureOpenAI(
        azure_endpoint=cfg.foundry_endpoint,
        azure_ad_token_provider=token_provider,
        api_version=cfg.openai_api_version,
    )


def _run_model_loop(
    prompt: str,
    mcp: MemberMcpClient,
    cfg: config.Config,
    *,
    openai_factory: Callable[[config.Config], Any] = _default_openai_client,
) -> str:
    llm = openai_factory(cfg)
    tools = _mcp_tools_to_openai(mcp.list_tools())
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": prompt},
    ]

    for _ in range(MAX_TOOL_ROUNDS):
        kwargs: dict[str, Any] = {
            "model": cfg.model_deployment,
            "messages": messages,
        }
        if tools:
            kwargs["tools"] = tools
        completion = llm.chat.completions.create(**kwargs)
        msg = completion.choices[0].message
        tool_calls = getattr(msg, "tool_calls", None) or []
        if not tool_calls:
            return str(msg.content or "")

        messages.append(
            {
                "role": "assistant",
                "content": msg.content or "",
                "tool_calls": [
                    {
                        "id": tc.id,
                        "type": "function",
                        "function": {
                            "name": tc.function.name,
                            "arguments": tc.function.arguments,
                        },
                    }
                    for tc in tool_calls
                ],
            }
        )
        for tc in tool_calls:
            try:
                parsed_args = json.loads(tc.function.arguments or "{}")
            except json.JSONDecodeError:
                parsed_args = {}
            tool_out = mcp.call_tool(tc.function.name, parsed_args)
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": tc.id,
                    "content": tool_out,
                }
            )
    return "I could not finish looking that up within the tool limit. Please try again."


def invoke(
    payload: Mapping[str, Any] | None,
    headers: Mapping[str, str] | None,
    *,
    session_id: str | None = None,
    cfg: config.Config | None = None,
    obo_exchanger: Callable[[MemberIdentity, config.Config], str] = exchange_for_tools_token,
    mcp_factory: Callable[
        [MemberIdentity, str, str | None], MemberMcpClient | None
    ] = member_client,
    openai_factory: Callable[[config.Config], Any] = _default_openai_client,
) -> dict[str, Any]:
    """Deterministic Hosted Agent entrypoint used by both HTTP server and unit tests."""
    prompt = _extract_prompt(payload)
    if not prompt:
        return {"error": "prompt is required"}

    loaded = cfg or config.load()
    identity = from_headers(headers, loaded)
    logger.info(
        json.dumps(
            {
                "agent": "ssc-07",
                "session": session_id,
                "oid": identity.oid or None,
                "sub": identity.sub or None,
                "member": identity.member_id or None,
                "authenticated": identity.is_authenticated,
            }
        )
    )
    if not identity.is_authenticated:
        return {"result": SIGN_IN}

    try:
        obo_token = obo_exchanger(identity, loaded)
    except OboExchangeError as exc:
        logger.warning("OBO exchange failed for oid=%s: %s", identity.oid, exc)
        return {"result": SIGN_IN}

    client = mcp_factory(identity, loaded.gateway_url, obo_token)
    if client is None:
        return {"result": SIGN_IN}

    with client:
        text = _run_model_loop(prompt, client, loaded, openai_factory=openai_factory)
    return {"result": text}


def _responses_envelope(text: str, status: str = "completed") -> dict[str, Any]:
    resp_id = f"resp_{uuid.uuid4().hex}"
    return {
        "id": resp_id,
        "object": "response",
        "status": status,
        "output_text": text,
        "output": [
            {
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": text}],
            }
        ],
    }


async def _handle_responses(request: Request) -> JSONResponse:
    try:
        payload = await request.json()
    except ValueError:
        payload = {}
    out = invoke(
        payload,
        request.headers,
        session_id=request.headers.get("x-ms-session-id"),
    )
    if "error" in out:
        return JSONResponse(out, status_code=400)
    return JSONResponse(_responses_envelope(out["result"]))


async def _health(_: Request) -> JSONResponse:
    return JSONResponse({"status": "ok"})


def create_app() -> Starlette:
    return Starlette(
        routes=[
            Route("/responses", _handle_responses, methods=["POST"]),
            Route("/liveness", _health, methods=["GET"]),
            Route("/readiness", _health, methods=["GET"]),
        ]
    )


app = create_app()
