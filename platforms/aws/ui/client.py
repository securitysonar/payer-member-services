"""What the UI needs from AWS, over plain HTTPS with no AWS credentials.

- Sign-in: Cognito ``InitiateAuth`` (USER_PASSWORD_AUTH) is a public API for an
  app client without a secret. It returns the member's access and ID tokens.
- Chat: the Runtime's ``/invocations`` endpoint, with the access token as the
  bearer token and the ID token in the custom header. This is the same call a
  production client would make; the UI holds no AWS keys.
"""

import base64
import json
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field
from pathlib import Path

ID_TOKEN_HEADER = "X-Amzn-Bedrock-AgentCore-Runtime-Custom-Id-Token"  # noqa: S105
OUTPUTS_FILE = Path(__file__).resolve().parents[1] / "cdk-outputs.json"
STACK = "PayerMemberServices"


class SignInError(Exception):
    pass


@dataclass(frozen=True)
class Deployment:
    region: str
    client_id: str
    runtime_arn: str

    @property
    def invoke_url(self) -> str:
        arn = urllib.parse.quote(self.runtime_arn, safe="")
        return (
            f"https://bedrock-agentcore.{self.region}.amazonaws.com/runtimes/{arn}"
            "/invocations?qualifier=DEFAULT"
        )


@dataclass(frozen=True)
class Session:
    username: str
    access_token: str = field(repr=False)
    id_token: str = field(repr=False)
    session_id: str = field(default_factory=lambda: f"ui-{uuid.uuid4()}")

    def claims(self) -> dict:
        """ID token claims for display only. The agent verifies the token itself."""
        try:
            payload = self.id_token.split(".")[1]
            return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        except (IndexError, ValueError):
            return {}


def load_deployment(path: Path = OUTPUTS_FILE) -> Deployment:
    outputs = json.loads(path.read_text())[STACK]
    arn = outputs["RuntimeArn"]
    return Deployment(region=arn.split(":")[3], client_id=outputs["AppClientId"], runtime_arn=arn)


def _post(url: str, body: dict, headers: dict, timeout: int) -> tuple[int, dict | str]:
    req = urllib.request.Request(  # noqa: S310 (fixed https AWS endpoints)
        url, data=json.dumps(body).encode(), headers=headers, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            raw, status = resp.read().decode(), resp.status
    except urllib.error.HTTPError as exc:
        raw, status = exc.read().decode(), exc.code
    try:
        return status, json.loads(raw)
    except json.JSONDecodeError:
        return status, raw


def sign_in(dep: Deployment, username: str, password: str) -> Session:
    status, body = _post(
        f"https://cognito-idp.{dep.region}.amazonaws.com/",
        {
            "AuthFlow": "USER_PASSWORD_AUTH",
            "ClientId": dep.client_id,
            "AuthParameters": {"USERNAME": username, "PASSWORD": password},
        },
        {
            "Content-Type": "application/x-amz-json-1.1",
            "X-Amz-Target": "AWSCognitoIdentityProviderService.InitiateAuth",
        },
        timeout=15,
    )
    result = body.get("AuthenticationResult") if isinstance(body, dict) else None
    if status != 200 or not result:
        message = body.get("message") if isinstance(body, dict) else None
        raise SignInError(message or f"Sign-in failed (HTTP {status})")
    return Session(username=username, access_token=result["AccessToken"],
                   id_token=result["IdToken"])


def ask(dep: Deployment, session: Session, prompt: str, id_token: str | None = None) -> str:
    """Send one prompt. ``id_token`` overrides the session's (to demonstrate a mismatch)."""
    status, body = _post(
        dep.invoke_url,
        {"prompt": prompt},
        {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {session.access_token}",
            ID_TOKEN_HEADER: id_token if id_token is not None else session.id_token,
            "X-Amzn-Bedrock-AgentCore-Runtime-Session-Id": session.session_id,
        },
        timeout=180,
    )
    if status != 200:
        detail = body.get("message") if isinstance(body, dict) else str(body)[:200]
        return f"Error from the agent (HTTP {status}): {detail}"
    if isinstance(body, dict):
        return str(body.get("result") or body.get("error") or body)
    return str(body)
