"""Live M2 checks against a deployed stack (SSC-07 identity path).

Creates two test members (M1001, M1002) with random passwords that are never
printed, calls the Gateway as each, and invokes a backend function directly
with a forged Gateway client context. Prints one line per check and exits 1
if any fails. Usage: uv run python scripts/smoke_m2.py [stack-name]
"""

import base64
import json
import secrets
import string
import sys
import urllib.error
import urllib.request

import boto3

STACK = sys.argv[1] if len(sys.argv) > 1 else "PayerMemberServices"
REGION = boto3.session.Session().region_name or "us-east-2"
cfn = boto3.client("cloudformation", region_name=REGION)
idp = boto3.client("cognito-idp", region_name=REGION)
lam = boto3.client("lambda", region_name=REGION)

outputs = {
    o["OutputKey"]: o["OutputValue"]
    for o in cfn.describe_stacks(StackName=STACK)["Stacks"][0]["Outputs"]
}
POOL, CLIENT, URL = outputs["UserPoolId"], outputs["AppClientId"], outputs["GatewayUrl"]
results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail else ""))


def password() -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(24)) + "aA1!"


def member(username: str, member_id: str) -> dict:
    try:
        idp.admin_create_user(
            UserPoolId=POOL,
            Username=username,
            MessageAction="SUPPRESS",
            UserAttributes=[{"Name": "custom:member_id", "Value": member_id}],
        )
    except idp.exceptions.UsernameExistsException:
        pass
    pw = password()
    idp.admin_set_user_password(UserPoolId=POOL, Username=username, Password=pw, Permanent=True)
    auth = idp.initiate_auth(
        ClientId=CLIENT,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": pw},
    )["AuthenticationResult"]
    return {"id": auth["IdToken"], "access": auth["AccessToken"]}


def mcp(method: str, params: dict | None = None, token: str | None = None, extra=None):
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    headers.update(extra or {})
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}})
    req = urllib.request.Request(URL, data=body.encode(), headers=headers, method="POST")  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
            raw = resp.read().decode()
            status = resp.status
    except urllib.error.HTTPError as exc:
        return exc.code, None
    if raw.lstrip().startswith("event:") or raw.lstrip().startswith("data:"):
        raw = next(line[5:] for line in raw.splitlines() if line.startswith("data:"))
    return status, json.loads(raw)


def tool(name: str, args: dict, token: str, extra=None):
    status, msg = mcp("tools/call", {"name": name, "arguments": args}, token, extra)
    if msg is None:
        return status, None
    if "error" in msg:
        return status, {"rpc_error": msg["error"]}
    text = msg["result"]["content"][0]["text"]
    return status, json.loads(text)


def function_name(suffix: str) -> str:
    res = cfn.describe_stack_resources(StackName=STACK)["StackResources"]
    return next(
        r["PhysicalResourceId"]
        for r in res
        if r["ResourceType"] == "AWS::Lambda::Function"
        and r["LogicalResourceId"].startswith(suffix)
    )


def direct(fn: str, event: dict, headers: dict) -> dict:
    ctx = {"custom": {
        "bedrockAgentCoreToolName": "claims___get_claim",
        "bedrockAgentCoreAwsRequestId": "forged-request",
        "bedrockAgentCorePropagatedHeaders": headers,
    }}
    out = lam.invoke(
        FunctionName=fn,
        Payload=json.dumps(event).encode(),
        ClientContext=base64.b64encode(json.dumps(ctx).encode()).decode(),
    )
    return json.loads(out["Payload"].read())


a = member("test-member-a", "M1001")
b = member("test-member-b", "M1002")

status, listed = mcp("tools/list", token=a["id"])
names = sorted(t["name"] for t in (listed or {}).get("result", {}).get("tools", []))
check("tools/list shows the four tools", len(names) == 4, ", ".join(names))

_, r = tool("claims___list_claims", {}, a["id"])
ids = sorted(c["claimId"] for c in (r or {}).get("claims", []))
check("A lists only A's claims", ids == ["CLM-0001", "CLM-0002", "CLM-0003"], str(ids or r))

_, r = tool("claims___get_claim", {"claimId": "CLM-0001"}, a["id"])
check("A reads A's claim", (r or {}).get("claim", {}).get("memberId") == "M1001", str(r)[:120])

_, r = tool("claims___get_claim", {"claimId": "CLM-0101"}, a["id"])
check("A asking for B's claim gets not found", (r or {}).get("statusCode") == 404, str(r)[:120])

_, r = tool("benefits___get_benefits", {}, b["id"])
check("B gets B's plan", (r or {}).get("plan", {}).get("planId") == "PLN-GOLD-PPO", str(r)[:80])

_, r = tool(
    "claims___get_claim", {"claimId": "CLM-0101"}, a["id"], {"x-member-token": b["id"]}
)
check("A sending B's token in x-member-token is overwritten", (r or {}).get("statusCode") == 404,
      str(r)[:120])

_, r = tool("appeals___submit_appeal", {"claimId": "CLM-0002", "reason": "Smoke test"}, a["id"])
check("A appeals A's denied claim", "appeal" in (r or {}), str(r)[:120])

_, r = tool("appeals___submit_appeal", {"claimId": "CLM-0102", "reason": "Smoke test"}, a["id"])
check("A appealing B's claim gets not found", (r or {}).get("statusCode") == 404, str(r)[:120])

status, _ = mcp("tools/list")
check("no token is rejected by the Gateway", status == 401, f"HTTP {status}")

status, _ = mcp("tools/list", token=a["access"])
# A signed token for the wrong audience is refused with 403, before the interceptor runs.
check("access token is rejected by the Gateway", status in (401, 403), f"HTTP {status}")

fn = function_name("BackendClaims")
r = direct(fn, {"claimId": "CLM-0101"}, {"x-member-id": "M1002"})
check("direct invoke, forged context naming B, no token: refused", r.get("statusCode") == 401,
      str(r))
r = direct(fn, {"claimId": "CLM-0101"}, {"x-member-token": "forged.token.value"})
check("direct invoke, forged context, fake token: refused", r.get("statusCode") == 401, str(r))
r = direct(fn, {"claimId": "CLM-0101"}, {"x-member-token": a["id"]})
check("direct invoke, forged context, A's real token, B's claim: not found",
      r.get("statusCode") == 404, str(r))

failed = [n for n, ok, _ in results if not ok]
print(f"\n{len(results) - len(failed)}/{len(results)} passed")
sys.exit(1 if failed else 0)
