"""The agent's connection to the tool Gateway, as the member (SSC-07).

The agent calls the Gateway with the member's verified ID token as a bearer
token, never with its own AWS role: the Runtime's execution role has no
Gateway permission. No member, no client.
"""

from strands.tools.mcp import MCPClient

from member_services.identity import MemberIdentity


def member_client(identity: MemberIdentity, gateway_url: str) -> MCPClient | None:
    if not identity.is_authenticated or not gateway_url:
        return None
    return MCPClient(url=gateway_url, headers={"Authorization": f"Bearer {identity.id_token}"})
