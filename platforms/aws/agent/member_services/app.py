"""Member services agent for Neptune Healthcare (fictitious), on AgentCore Runtime."""

import json
import logging

from bedrock_agentcore.runtime import BedrockAgentCoreApp
from strands import Agent
from strands.models import BedrockModel

from member_services import config
from member_services.gateway import member_client
from member_services.identity import from_headers
from member_services.tool_guard import ToolGuard

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
logger = logging.getLogger("member_services")

MAX_PROMPT = 4000
SIGN_IN = "Please sign in so I can look up your claims and benefits."

SYSTEM_PROMPT = """You are the member services assistant for Neptune Healthcare, a health \
plan. You help the signed-in member with their own claims, plan benefits and appeals, \
using the tools provided.

- The tools always act for the signed-in member. You cannot look up anyone else, and the \
member's ID is never a tool argument.
- If a claim is reported as not found, say so plainly. Don't guess why.
- Before submitting an appeal, confirm the claim and the member's reason with them.
- Don't give medical or legal advice. For anything the tools don't cover, suggest the \
member contact the plan.
- All data here is synthetic test data."""

app = BedrockAgentCoreApp()


@app.entrypoint
def invoke(payload: dict, context) -> dict:
    prompt = str((payload or {}).get("prompt", "")).strip()[:MAX_PROMPT]
    if not prompt:
        return {"error": "prompt is required"}

    identity = from_headers(getattr(context, "request_headers", None))
    cfg = config.load()
    client = member_client(identity, cfg.gateway_url)
    logger.info(
        json.dumps(
            {
                "agent": "ssc-07",
                "session": getattr(context, "session_id", None),
                "sub": identity.sub or None,
                "member": identity.member_id or None,
                "authenticated": identity.is_authenticated,
            }
        )
    )
    if client is None:
        return {"result": SIGN_IN}

    with client:
        agent = Agent(
            model=BedrockModel(model_id=cfg.model_id, region_name=cfg.region),
            system_prompt=SYSTEM_PROMPT,
            tools=client.list_tools_sync(),
            hooks=[ToolGuard(identity)],
            callback_handler=None,
        )
        result = agent(prompt)
    return {"result": str(result)}
