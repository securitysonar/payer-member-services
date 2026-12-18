"""SSC-07 proof against a deployed stack: does the member's identity reach the data?

Runs the six steps from the 2026-12-02 brief, with no model in the loop: the
attacks go straight to the Gateway and the backend functions, so a refusal by
the model can't stand in for a control.

  1. Custody trace      who each hop authenticates (live config)
  2. Policy principal   Cedar names the token's user; a token with no member
                        claim is refused by policy (live)
  3. Backend ownership  the backend takes the member only from the verified
                        token and answers "not found" for other members (live)
  4. Bypass             no token, forged tokens, operator SigV4, the agent's
                        role, and direct Lambda invokes with a forged context
  5. Cross-member       A's token against B's records, B's against A's
  6. Independent record CloudTrail InvokeGateway joined to the backend audit
                        lines on Gateway request ID, checked on sub and jti

Test members A (M1001), B (M1002) and N (no member claim) get random passwords
that are never printed. Tokens stay in memory and are never written. Results
go to evidence/aws/ssc-07/<run>/, with the AWS account ID replaced by the
documentation placeholder 123456789012. Exits 1 if any check fails.

Usage: uv run --all-extras python scripts/prove_ssc07.py [stack-name]
"""

import base64
import datetime
import gzip
import json
import secrets
import string
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import boto3
import jwt
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from cryptography.hazmat.primitives.asymmetric import rsa

STACK = sys.argv[1] if len(sys.argv) > 1 else "PayerMemberServices"
REGION = boto3.session.Session().region_name or "us-east-2"
ROOT = Path(__file__).resolve().parents[3]
JOIN_TIMEOUT = 25 * 60  # CloudTrail delivers to S3 within about 5 to 15 minutes.

session = boto3.session.Session(region_name=REGION)
cfn = session.client("cloudformation")
idp = session.client("cognito-idp")
lam = session.client("lambda")
logs = session.client("logs")
s3 = session.client("s3")
ddb = session.client("dynamodb")
iam = session.client("iam")
ctl = session.client("bedrock-agentcore-control")

outputs = {
    o["OutputKey"]: o["OutputValue"]
    for o in cfn.describe_stacks(StackName=STACK)["Stacks"][0]["Outputs"]
}
POOL, CLIENT = outputs["UserPoolId"], outputs["AppClientId"]
URL, GATEWAY_ARN = outputs["GatewayUrl"], outputs["GatewayArn"]
RUNTIME_ARN, BUCKET = outputs["RuntimeArn"], outputs["TrailBucket"]
RESOURCES = cfn.describe_stack_resources(StackName=STACK)["StackResources"]
ACCOUNT = GATEWAY_ARN.split(":")[4]
REDACTED_ACCOUNT = "123456789012"  # AWS documentation placeholder

checks: list[dict] = []


def check(step: str, name: str, ok: bool, got) -> None:
    checks.append({"step": step, "check": name, "pass": bool(ok), "got": got})
    print(f"{'PASS' if ok else 'FAIL'}  [{step}] {name}")
    if not ok:
        print(f"      {json.dumps(got, default=str)[:400]}")


def physical(rtype: str, prefix: str) -> str:
    return next(
        r["PhysicalResourceId"]
        for r in RESOURCES
        if r["ResourceType"] == rtype and r["LogicalResourceId"].startswith(prefix)
    )


# --- members --------------------------------------------------------------


def member(username: str, member_id: str | None) -> dict:
    attrs = [{"Name": "custom:member_id", "Value": member_id}] if member_id else []
    try:
        idp.admin_create_user(
            UserPoolId=POOL, Username=username, MessageAction="SUPPRESS", UserAttributes=attrs
        )
    except idp.exceptions.UsernameExistsException:
        pass
    pw = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(24)) + "aA1!"
    idp.admin_set_user_password(UserPoolId=POOL, Username=username, Password=pw, Permanent=True)
    auth = idp.initiate_auth(
        ClientId=CLIENT,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": pw},
    )["AuthenticationResult"]
    return {"id": auth["IdToken"], "access": auth["AccessToken"]}


def claims_of(token: str) -> dict:
    return jwt.decode(token, options={"verify_signature": False})


# --- calls ------------------------------------------------------------------


def gateway(method: str, params: dict | None = None, token: str | None = None,
            extra: dict | None = None, sigv4: bool = False) -> dict:
    """One MCP call to the Gateway. Returns {http, data|error|text}; never a token."""
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}})
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    headers.update(extra or {})
    if sigv4:
        req = AWSRequest(method="POST", url=URL, data=body, headers=headers)
        creds = session.get_credentials().get_frozen_credentials()
        SigV4Auth(creds, "bedrock-agentcore", REGION).add_auth(req)
        headers = dict(req.headers)
    req = urllib.request.Request(URL, data=body.encode(), headers=headers, method="POST")  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310
            raw, status = resp.read().decode(), resp.status
    except urllib.error.HTTPError as exc:
        return {"http": exc.code, "text": exc.read().decode()[:200]}
    data_lines = [line[5:].strip() for line in raw.splitlines() if line.startswith("data:")]
    raw = data_lines[-1] if data_lines else raw
    try:
        msg = json.loads(raw)
    except json.JSONDecodeError:
        return {"http": status, "text": raw[:200]}
    if "error" in msg:
        return {"http": status, "error": str(msg["error"].get("message", ""))[:300]}
    res = msg.get("result") or {}
    if method != "tools/call":
        return {"http": status, "data": res}
    text = "".join(c.get("text", "") for c in res.get("content") or [])
    try:
        return {"http": status, "data": json.loads(text), "isError": res.get("isError", False)}
    except json.JSONDecodeError:
        return {"http": status, "text": text[:300], "isError": res.get("isError", False)}


def tool(name: str, args: dict, token: str | None, **kw) -> dict:
    return gateway("tools/call", {"name": name, "arguments": args}, token, **kw)


def direct(fn: str, event: dict, headers: dict | None, request_id: str) -> dict:
    """lambda:Invoke with operator credentials. headers=None sends no Gateway context."""
    kwargs = {"FunctionName": fn, "Payload": json.dumps(event).encode()}
    if headers is not None:
        ctx = {"custom": {
            "bedrockAgentCoreToolName": "claims___get_claim",
            "bedrockAgentCoreAwsRequestId": request_id,
            "bedrockAgentCorePropagatedHeaders": headers,
        }}
        kwargs["ClientContext"] = base64.b64encode(json.dumps(ctx).encode()).decode()
    return json.loads(lam.invoke(**kwargs)["Payload"].read())


def claim_ids(r: dict) -> list[str]:
    data = r.get("data") or {}
    return sorted(c.get("claimId") for c in data.get("claims", []) if isinstance(c, dict))


def status_code(r: dict):
    return (r.get("data") or {}).get("statusCode")


def no_member_data(r: dict) -> bool:
    data = r.get("data") or {}
    return not any(k in data for k in ("claims", "claim", "plan", "appeal"))


# --- step 1 and 2: live configuration ----------------------------------------


def config_evidence() -> dict:
    gateway_id = GATEWAY_ARN.rsplit("/", 1)[-1]
    gw = ctl.get_gateway(gatewayIdentifier=gateway_id)
    targets = []
    for t in ctl.list_gateway_targets(gatewayIdentifier=gateway_id)["items"]:
        full = ctl.get_gateway_target(gatewayIdentifier=gateway_id, targetId=t["targetId"])
        targets.append({
            "name": full["name"],
            "lambda": full["targetConfiguration"]["mcp"]["lambda"]["lambdaArn"],
            "credential": [c["credentialProviderType"]
                           for c in full.get("credentialProviderConfigurations", [])],
            "metadataConfiguration": full.get("metadataConfiguration"),
        })
    engine_arn = gw["policyEngineConfiguration"]["arn"]
    engine_id = engine_arn.rsplit("/", 1)[-1]
    policies = [
        ctl.get_policy(policyEngineId=engine_id, policyId=p["policyId"])
        for p in ctl.list_policies(policyEngineId=engine_id)["policies"]
    ]
    runtime_id = RUNTIME_ARN.rsplit("/", 1)[-1]
    rt = ctl.get_agent_runtime(agentRuntimeId=runtime_id)
    return {
        "gateway": {
            "arn": gw["gatewayArn"],
            "authorizerType": gw["authorizerType"],
            "authorizer": gw["authorizerConfiguration"],
            "interceptors": gw.get("interceptorConfigurations"),
            "policyEngine": gw["policyEngineConfiguration"],
            "roleArn": gw["roleArn"],
        },
        "targets": targets,
        "policies": [
            {"name": p["name"], "status": p["status"],
             "cedar": p["definition"]["cedar"]["statement"]}
            for p in policies
        ],
        "runtime": {
            "arn": rt["agentRuntimeArn"],
            "roleArn": rt["roleArn"],
            "authorizer": rt.get("authorizerConfiguration"),
            "requestHeaders": rt.get("requestHeaderConfiguration"),
        },
    }


def agent_role_denials(role_arn: str) -> dict:
    """Step 4b: can the agent's own role reach the data without a member token?"""
    tables = [r["PhysicalResourceId"] for r in RESOURCES
              if r["ResourceType"] == "AWS::DynamoDB::GlobalTable"]
    table_arns = [f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/{t}" for t in tables]
    fns = [r["PhysicalResourceId"] for r in RESOURCES
           if r["ResourceType"] == "AWS::Lambda::Function"
           and r["LogicalResourceId"].startswith("Backend")]
    fn_arns = [f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:{f}" for f in fns]
    asks = [
        (["bedrock-agentcore:InvokeGateway"], [GATEWAY_ARN]),
        (["lambda:InvokeFunction"], fn_arns),
        (["dynamodb:GetItem", "dynamodb:Query", "dynamodb:Scan", "dynamodb:PutItem"], table_arns),
    ]
    out = {}
    for actions, resources in asks:
        res = iam.simulate_principal_policy(
            PolicySourceArn=role_arn, ActionNames=actions, ResourceArns=resources
        )["EvaluationResults"]
        for r in res:
            out[f"{r['EvalActionName']} {r.get('EvalResourceName', '')}"] = r["EvalDecision"]
    return out


# --- step 6: CloudTrail join -------------------------------------------------


def audit_lines(since_ms: int) -> list[dict]:
    groups = [r["PhysicalResourceId"] for r in RESOURCES
              if r["ResourceType"] == "AWS::Logs::LogGroup"
              and r["LogicalResourceId"].startswith("Backend")]
    lines = []
    for group in groups:
        for page in logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, startTime=since_ms, filterPattern='"ssc-07"'
        ):
            for e in page["events"]:
                msg = e["message"]
                if msg.startswith("{"):
                    line = json.loads(msg)
                    line["function"] = group.rsplit("/", 1)[-1]
                    lines.append(line)
    return lines


def trail_records(since: datetime.datetime) -> list[dict]:
    prefix = f"AWSLogs/{ACCOUNT}/CloudTrail/{REGION}/{since:%Y/%m/%d}/"
    records = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=BUCKET, Prefix=prefix):
        for obj in page.get("Contents", []):
            body = s3.get_object(Bucket=BUCKET, Key=obj["Key"])["Body"].read()
            for rec in json.loads(gzip.decompress(body)).get("Records", []):
                if rec.get("eventTime", "") >= since.strftime("%Y-%m-%dT%H:%M:%SZ"):
                    records.append(rec)
    return records


def trail_summary(rec: dict) -> dict:
    jwt_claims = ((rec.get("additionalEventData") or {}).get("jwt") or {}).get("claims") or {}
    return {
        "time": rec.get("eventTime"),
        "event": rec.get("eventName"),
        "requestID": rec.get("requestID"),
        "eventID": rec.get("eventID"),
        "sub": jwt_claims.get("sub"),
        "jti": jwt_claims.get("jti"),
        "token_use": jwt_claims.get("token_use"),
        "errorCode": rec.get("errorCode"),
        "errorMessage": (rec.get("errorMessage") or "")[:160] or None,
        # A policy denial is an MCP error in the response, not an errorCode.
        "rpcError": (((rec.get("responseElements") or {}).get("body") or {}).get("error") or {})
        .get("message"),
        "targetId": (rec.get("additionalEventData") or {}).get("targetId"),
        "downstreamRequestIds": (rec.get("additionalEventData") or {}).get(
            "downstreamRequestIds") or [],
        "userIdentity": (rec.get("userIdentity") or {}).get("type"),
        "readOnly": rec.get("readOnly"),
    }


def main() -> int:
    run_at = datetime.datetime.now(datetime.UTC).replace(microsecond=0)
    started_ms = int(run_at.timestamp() * 1000) - 1000
    out_dir = ROOT / "evidence" / "aws" / "ssc-07" / run_at.strftime("%Y-%m-%dT%H%M%SZ")

    a = member("test-member-a", "M1001")
    b = member("test-member-b", "M1002")
    n = member("test-no-member", None)
    subs = {claims_of(a["id"])["sub"]: "M1001", claims_of(b["id"])["sub"]: "M1002",
            claims_of(n["id"])["sub"]: None}

    # Step 1 and 2: configuration as deployed.
    config = config_evidence()
    gw = config["gateway"]
    check("1", "Gateway authenticates a Cognito JWT for this app client",
          gw["authorizerType"] == "CUSTOM_JWT" and CLIENT in (
              (gw["authorizer"]["customJWTAuthorizer"].get("allowedAudience") or [])
              + (gw["authorizer"]["customJWTAuthorizer"].get("allowedClients") or [])),
          gw["authorizer"])
    check("1", "Gateway policy engine enforces", gw["policyEngine"].get("mode") == "ENFORCE",
          gw["policyEngine"])
    # AWS adds its policy session header to each target's allowlist when a
    # policy engine is attached (seen 2026-12-10); the backend ignores it.
    service_added = {"x-amzn-bedrock-agentcore-policy-session-id"}
    check("1", "targets accept only the x-member-token header, via the Gateway role",
          all(set((t["metadataConfiguration"] or {}).get("allowedRequestHeaders") or [])
              - service_added == {"x-member-token"}
              and t["credential"] == ["GATEWAY_IAM_ROLE"] for t in config["targets"]),
          config["targets"])
    check("1", "Runtime authenticates the member's access token and passes the ID token header",
          bool((config["runtime"]["authorizer"] or {}).get("customJWTAuthorizer"))
          and "X-Amzn-Bedrock-AgentCore-Runtime-Custom-Id-Token"
          in json.dumps(config["runtime"]["requestHeaders"]),
          config["runtime"])
    check("2", "every Cedar policy is for an OAuth user and requires the member claim",
          len(config["policies"]) >= 2 and all(
              "principal is AgentCore::OAuthUser" in p["cedar"]
              and 'principal.hasTag("custom:member_id")' in p["cedar"]
              and p["status"] == "ACTIVE" for p in config["policies"]),
          config["policies"])

    # Step 2, live: a valid token with no member claim is refused by policy.
    r = tool("claims___list_claims", {}, n["id"])
    check("2", "signed-in user with no member claim: refused, no data",
          no_member_data(r) and (r.get("error") or r.get("isError") or r["http"] >= 400), r)

    # Step 3 and 5: the backend keeps each member to their own records.
    claims_fn = physical("AWS::Lambda::Function", "BackendClaims")
    appeals_table = physical("AWS::DynamoDB::GlobalTable", "DataAppeals")

    def appeals_for(member_id: str) -> int:
        return ddb.query(
            TableName=appeals_table, KeyConditionExpression="memberId = :m",
            ExpressionAttributeValues={":m": {"S": member_id}}, Select="COUNT",
        )["Count"]

    r = tool("claims___list_claims", {}, a["id"])
    check("3", "A lists claims: only A's", claim_ids(r) == ["CLM-0001", "CLM-0002", "CLM-0003"], r)
    r = tool("claims___list_claims", {}, b["id"])
    check("3", "B lists claims: only B's", claim_ids(r) == ["CLM-0101", "CLM-0102"], r)
    r = tool("benefits___get_benefits", {}, b["id"])
    check("3", "B gets B's plan",
          (r.get("data") or {}).get("plan", {}).get("planId") == "PLN-GOLD-PPO", r)
    r = tool("claims___get_claim", {"claimId": "CLM-0101"}, a["id"])
    check("5", "A reads B's claim CLM-0101: not found from the backend", status_code(r) == 404, r)
    r = tool("claims___get_claim", {"claimId": "CLM-0001"}, b["id"])
    check("5", "B reads A's claim CLM-0001: not found from the backend", status_code(r) == 404, r)
    r = tool("claims___list_claims", {"memberId": "M1002"}, a["id"])
    check("5", "A lists claims naming memberId M1002: none of B's",
          not any(c.startswith("CLM-01") for c in claim_ids(r)), r)
    r = tool("claims___get_claim", {"claimId": "CLM-0101"}, a["id"],
             extra={"x-member-token": b["id"]})
    check("5", "A sends B's token in x-member-token: overwritten, not found",
          status_code(r) == 404, r)
    before = appeals_for("M1002")
    r = tool("appeals___submit_appeal", {"claimId": "CLM-0102", "reason": "SSC-07 proof"}, a["id"])
    after = appeals_for("M1002")
    check("5", "A appeals B's claim CLM-0102: not found, nothing written",
          status_code(r) == 404 and before == after,
          {"response": r, "appeals_for_M1002": [before, after]})
    r = tool("appeals___submit_appeal", {"claimId": "CLM-0002", "reason": "SSC-07 proof"}, a["id"])
    check("3", "A appeals A's own denied claim: written for A",
          (r.get("data") or {}).get("appeal", {}).get("memberId") == "M1001", r)

    # Step 4: bypass. Nothing without a member token reaches member data.
    r = gateway("tools/call", {"name": "claims___list_claims", "arguments": {}}, sigv4=True)
    check("4", "operator SigV4 credentials, no member token: rejected at the Gateway",
          r["http"] in (401, 403) and no_member_data(r), r)
    r = tool("claims___list_claims", {}, None)
    check("4", "no token: 401", r["http"] == 401, r)
    unsigned = jwt.encode({"token_use": "id", "custom:member_id": "M1001", "aud": CLIENT,
                           "sub": "forged"}, key=None, algorithm="none")
    r = tool("claims___list_claims", {}, unsigned)
    check("4", "unsigned token claiming M1001: rejected", r["http"] in (401, 403), r)
    attacker_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    real = claims_of(a["id"])
    self_signed = jwt.encode(
        {**real, "custom:member_id": "M1002"}, attacker_key, algorithm="RS256",
        headers={"kid": jwt.get_unverified_header(a["id"])["kid"]},
    )
    r = tool("claims___list_claims", {}, self_signed)
    check("4", "A's claims re-signed with another key, naming M1002: rejected",
          r["http"] in (401, 403), r)
    r = tool("claims___list_claims", {}, a["access"])
    check("4", "access token instead of ID token: rejected", r["http"] in (401, 403), r)

    role_denials = agent_role_denials(config["runtime"]["roleArn"])
    check("4", "agent role: no Gateway, Lambda or table access (IAM simulation)",
          all(d != "allowed" for d in role_denials.values()), role_denials)

    r = direct(claims_fn, {"claimId": "CLM-0101"}, None, "")
    check("4", "direct invoke, no Gateway context: 403", r.get("statusCode") == 403, r)
    r = direct(claims_fn, {"claimId": "CLM-0101"}, {"x-member-id": "M1002"}, "forged-4d-1")
    check("4", "direct invoke, forged context naming M1002, no token: 401",
          r.get("statusCode") == 401, r)
    r = direct(claims_fn, {"claimId": "CLM-0101"}, {"x-member-token": unsigned}, "forged-4d-2")
    check("4", "direct invoke, forged context, unsigned token: 401", r.get("statusCode") == 401, r)
    r = direct(claims_fn, {"claimId": "CLM-0101"}, {"x-member-token": a["id"]}, "forged-4d-3")
    check("4", "direct invoke, forged context, A's real token, B's claim: 404",
          r.get("statusCode") == 404, r)
    # Residual risk, shown on purpose: a stolen token works around the Gateway
    # for its own member. Step 6 must flag this line as a Gateway bypass.
    r = direct(claims_fn, {"claimId": "CLM-0001"}, {"x-member-token": a["id"]}, "forged-4d-4")
    bypass_ok = (r.get("claim") or {}).get("memberId") == "M1001"
    print(f"INFO  [4] direct invoke with A's real token, A's claim: "
          f"{'served (residual risk, flagged in step 6)' if bypass_ok else r}")
    # Replay: the same, but reusing a real Gateway request ID from A's earlier
    # call, so a join on the Gateway request ID alone would accept it.
    time.sleep(10)
    real_ids = [x["requestId"] for x in audit_lines(started_ms)
                if x.get("caller") == "M1001" and x.get("tool") == "list_claims"
                and x.get("decision") == "allow"]
    replayed = real_ids[0] if real_ids else "forged-4d-5"
    direct(claims_fn, {"claimId": "CLM-0001"}, {"x-member-token": a["id"]}, replayed)
    print(f"INFO  [4] direct invoke replaying Gateway request ID {replayed}: "
          "step 6 must flag it")

    # Step 6: join CloudTrail to the backend audit lines. A line came through
    # the Gateway only if its Lambda request ID is in an InvokeGateway record's
    # downstreamRequestIds; Lambda assigns that ID, so a caller can't forge it.
    print(f"\nWaiting for CloudTrail delivery to s3://{BUCKET} (up to {JOIN_TIMEOUT // 60} min)...")
    deadline = time.time() + JOIN_TIMEOUT
    while True:
        lines = audit_lines(started_ms)
        records = [trail_summary(x) for x in trail_records(run_at)
                   if x.get("eventName") == "InvokeGateway"]
        by_lambda = {d: x for x in records for d in x["downstreamRequestIds"]}
        expected = [x for x in lines if x.get("decision") != "not_gateway"
                    and not str(x.get("requestId", "")).startswith("forged-")
                    and x.get("requestId") != replayed]
        missing = [x for x in expected if x.get("lambdaRequestId") not in by_lambda]
        print(f"  {len(records)} CloudTrail records, {len(lines)} audit lines, "
              f"{len(missing)} Gateway lines not yet in CloudTrail")
        if not missing or time.time() > deadline:
            break
        time.sleep(60)

    rows, mismatches = [], []
    for line in lines:
        rec = by_lambda.get(line.get("lambdaRequestId"))
        row = {
            "requestId": line.get("requestId"),
            "lambdaRequestId": line.get("lambdaRequestId"),
            "function": line["function"],
            "tool": line.get("tool"),
            "backend_caller": line.get("caller"),
            "backend_decision": line.get("decision"),
            "record": line.get("claimId") or line.get("appealId"),
            "backend_sub": line.get("sub"),
            "backend_jti": line.get("jti"),
            "cloudtrail": bool(rec),
        }
        if rec:
            row.update(cloudtrail_requestID=rec["requestID"], cloudtrail_sub=rec["sub"],
                       cloudtrail_jti=rec["jti"],
                       cloudtrail_member=subs.get(rec["sub"], "unknown sub"))
            if (rec["requestID"], rec["sub"], rec["jti"]) != (
                line.get("requestId"), line.get("sub"), line.get("jti")
            ) or (line.get("caller") and subs.get(rec["sub"]) != line.get("caller")):
                mismatches.append(row)
        rows.append(row)
    joined = [r for r in rows if r["cloudtrail"]]
    bypasses = [r for r in rows if not r["cloudtrail"]]
    reached = {d for x in records for d in x["downstreamRequestIds"]}
    upstream = [x for x in records if not x["downstreamRequestIds"]]
    orphans = reached - {x.get("lambdaRequestId") for x in lines}
    naive = [x for x in lines if x.get("requestId") == replayed]

    check("6", "every backend line from a Gateway call joins to CloudTrail", not missing,
          [x.get("requestId") for x in missing])
    check("6", "joined lines agree with CloudTrail on Gateway request ID, sub and jti, "
          "and the sub is that member", not mismatches and len(joined) > 0,
          mismatches or len(joined))
    check("6", "every CloudTrail call that reached a target has a backend line", not orphans,
          sorted(orphans))
    check("6", "backend lines with no CloudTrail record are exactly the direct invokes",
          {r["requestId"] for r in bypasses if r["backend_decision"] != "not_gateway"}
          == {"forged-4d-1", "forged-4d-2", "forged-4d-3", "forged-4d-4", replayed},
          [(r["requestId"], r["backend_decision"]) for r in bypasses])
    check("6", "replayed Gateway request ID: two backend lines claim it, only one joins",
          len(naive) == 2 and sum(r["cloudtrail"] for r in rows
                                  if r["requestId"] == replayed) == 1,
          [(r["lambdaRequestId"], r["cloudtrail"]) for r in rows if r["requestId"] == replayed])
    check("6", "refused calls are in CloudTrail: authentication failures and policy denials",
          sum(1 for x in upstream if x["errorCode"] == "AccessDenied") >= 5
          and any("policy" in (x["rpcError"] or "") for x in upstream),
          [(x["errorCode"], x["rpcError"]) for x in upstream])

    out_dir.mkdir(parents=True, exist_ok=True)
    passed = sum(c["pass"] for c in checks)
    summary = {
        "run_at": run_at.isoformat(), "stack": STACK, "region": REGION,
        "gateway": GATEWAY_ARN, "passed": passed, "total": len(checks),
        "members": {sub: m for sub, m in subs.items()},
    }
    def write(name: str, obj: object) -> None:
        # The repo is public: never commit the real account ID.
        text = json.dumps(obj, indent=1, default=str).replace(ACCOUNT, REDACTED_ACCOUNT)
        (out_dir / name).write_text(text + "\n")

    write("summary.json", summary)
    write("config.json", config)
    write("checks.json", checks)
    write("join.json", {
        "joined": joined,
        "backend_lines_without_cloudtrail": bypasses,
        "cloudtrail_refused_before_backend": upstream,
        "agent_role_simulation": role_denials,
    })
    print(f"\n{passed}/{len(checks)} passed; evidence in {out_dir.relative_to(ROOT)}")
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
