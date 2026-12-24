#!/usr/bin/env python3
# ruff: noqa: E501, E702 (hand-placed diagram coordinates read better one box per line)
"""Generate docs/architecture/overview.svg: the cloud-agnostic diagram with the SSC overlay.

Regenerate the SVG, then the PNG used in the README:

    python3 docs/architecture/build/overview.py
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" --headless --disable-gpu \
      --hide-scrollbars --window-size=1160,740 --force-device-scale-factor=2 \
      --screenshot=docs/architecture/overview.png "file://$PWD/docs/architecture/overview.svg"

Styles match the platform diagrams in docs/aws/architecture/ and docs/azure/architecture/.
Coordinates are hand-placed; render and look at the PNG after any change.
"""

from html import escape as e
from pathlib import Path

W, H = 1160, 740
o = []
def t(x, y, s, c="body", anchor=None):
    a = f' text-anchor="{anchor}"' if anchor else ""
    o.append(f'<text x="{x}" y="{y}" class="{c}"{a}>{e(s)}</text>')
def tag(x, y, ssc):
    o.append(f'<rect x="{x}" y="{y-10}" width="44" height="14" rx="7" class="tag"/>')
    t(x+22, y+0.5, ssc, "tag-t", "middle")
def box(x, y, w, h, header, cls="box", hdr_tag=None, dashed=False):
    o.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6" class="{"rec-box" if dashed else cls}"/>')
    o.append(f'<rect x="{x}" y="{y}" width="{w}" height="20" rx="6" class="{"hdr-d" if dashed else "hdr"}"/>')
    o.append(f'<rect x="{x}" y="{y+12}" width="{w}" height="8" class="{"hdr-d" if dashed else "hdr"}"/>')
    t(x+8, y+14, header, "hdr-t")
    if hdr_tag:
        tag(x+w-50, y+14, hdr_tag)
def lines(x, y, w, items, step=20):
    for i, (s, ssc) in enumerate(items):
        yy = y + i*step
        t(x+8, yy, s, "body")
        if ssc:
            tag(x+w-50, yy-0.5, ssc)
def plat(x, y, s):
    t(x+8, y, s, "plat")
def arrow(x1, y1, x2, y2, cls="arr", m="a-coral", dash=False):
    d = ' stroke-dasharray="4 3"' if dash else ""
    o.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" class="{cls}" marker-end="url(#{m})"{d}/>')
def path(d, cls="rec", m="a-grey"):
    o.append(f'<path d="{d}" class="{cls}" fill="none" marker-end="url(#{m})"/>')

o.append(f'<rect width="{W}" height="{H}" class="bg"/>')
t(20, 36, "The payer member services agent, with the Security Sonar Controls overlaid", "title")
t(20, 56, "Cloud-agnostic view of the reference workload. Each tag marks where a control (SSC-01 to SSC-15) sits; it does not say whether a deployment passes it.", "sub")
t(20, 72, "Results per platform are in evidence/. Dashed boxes are not in v1 of the workload.", "sub")

# network zone
o.append('<rect x="160" y="92" width="980" height="400" rx="8" class="zone"/>')
t(172, 108, "PRIVATE NETWORK, NO GENERAL INTERNET EGRESS", "cap")
tag(1088, 107, "SSC-02")

# member + idp (outside zone)
box(20, 130, 120, 70, "MEMBER")
t(28, 168, "Asks about their", "body"); t(28, 182, "own claims", "body")
box(20, 250, 120, 92, "IDENTITY PROVIDER")
t(28, 286, "Member ID claim set", "body"); t(28, 300, "only by an admin", "body")
t(28, 324, "Cognito · Entra ID", "plat")
arrow(80, 248, 80, 203)
t(86, 230, "sign in,", "lbl"); t(86, 241, "tokens", "lbl")

box(20, 360, 120, 70, "ARTIFACTS")
t(28, 394, "Pinned, scanned", "body"); tag(28, 416, "SSC-13")
box(20, 440, 120, 60, "SECRETS VAULT")
t(28, 474, "No raw secrets", "body"); tag(28, 492, "SSC-03")

# runtime
box(180, 130, 210, 170, "AGENT RUNTIME")
lines(180, 172, 210, [
    ("Verifies the member's token", "SSC-04"),
    ("Own identity: no data access", "SSC-08"),
    ("Credentials from the vault", "SSC-03"),
    ("Runs the pinned image", "SSC-13"),
    ("Calls tools as the member", None),
])
plat(180, 290, "AgentCore Runtime · Foundry Hosted Agent")
# model
box(180, 314, 210, 72, "MODEL + PROMPT-ATTACK FILTER")
lines(180, 352, 210, [("Filter blocks, not just flags", "SSC-10"), ("Redacts personal data", None)], step=18)
# memory, evals
box(180, 400, 100, 78, "MEMORY", dashed=True)
t(188, 436, "Encrypted, per", "body"); t(188, 449, "member, expiring", "body"); tag(188, 468, "SSC-11")
box(290, 400, 100, 78, "EVALUATIONS", dashed=True)
t(298, 436, "Traces, with", "body"); t(298, 449, "human checks", "body"); tag(298, 468, "SSC-12")

# gateway
box(450, 130, 240, 170, "TOOL GATEWAY")
lines(450, 172, 240, [
    ("Authenticates the member", "SSC-07"),
    ("Policy engine enforcing: 4 tools", "SSC-06"),
    ("Hard limits on submit_appeal", "SSC-09"),
    ("Drops user IDs from arguments", "SSC-05"),
    ("Kill switch stops every call", "SSC-15"),
])
plat(450, 290, "AgentCore Gateway + Cedar · API Management")

# backends
box(750, 130, 200, 170, "TOOL BACKENDS")
for i, s in enumerate(["claims: list_claims, get_claim", "benefits: get_benefits", "appeals: submit_appeal"]):
    o.append(f'<rect x="758" y="{150+i*19}" width="184" height="16" rx="3" class="mini"/>')
    t(764, 162+i*19, s, "name-s")
lines(750, 232, 200, [
    ("Verify the token again", "SSC-07"),
    ("Member only from the token", "SSC-05"),
    ("One scoped identity each", "SSC-08"),
], step=19)
plat(750, 292, "Lambda · Azure Functions")

# data
box(990, 130, 130, 170, "DATA STORE")
for i, s in enumerate(["Members", "Plans", "Claims", "Appeals"]):
    t(998, 172+i*17, s, "name-s")
t(998, 250, "Keyed by member", "body"); t(998, 264, "Appeals: create only", "body")
plat(990, 290, "DynamoDB · Cosmos DB")

# main arrows
arrow(140, 165, 178, 165)
t(144, 158, "ask", "lbl")
arrow(390, 165, 448, 165)
t(397, 150, "member's", "lbl"); t(397, 160, "token", "lbl")
arrow(690, 165, 748, 165)
t(697, 150, "member's", "lbl"); t(697, 160, "token", "lbl")
arrow(950, 165, 988, 165)
t(955, 158, "read", "lbl")
arrow(285, 300, 285, 312)

# audit row
box(450, 362, 240, 84, "IMMUTABLE AUDIT RECORD", hdr_tag="SSC-14")
t(458, 398, "Gateway log, written by the platform.", "body")
t(458, 412, "The agent and backends can't write it.", "body")
t(458, 434, "CloudTrail → S3 · APIM logs → WORM Blob", "plat")
box(750, 362, 200, 84, "BACKEND AUDIT LINES")
t(758, 398, "One line per call: request ID,", "body")
t(758, 412, "member, token ID", "body")
t(758, 434, "CloudWatch Logs · App Insights", "plat")
box(990, 362, 130, 84, "JOIN", hdr_tag="SSC-14")
t(998, 398, "A backend line with", "body"); t(998, 412, "no gateway record", "body"); t(998, 426, "is a bypass", "bad-t")
arrow(570, 300, 570, 360, "rec", "a-grey")
arrow(935, 300, 935, 360, "rec", "a-grey")
arrow(950, 404, 988, 404, "rec", "a-grey")
path("M 570 446 L 570 468 L 1055 468 L 1055 448")

# bypass
arrow(770, 350, 770, 303, "bad", "a-coral", dash=True)
t(778, 325, "Direct call around the gateway:", "bad-t")
t(778, 337, "needs the member's token, and", "bad-t")
t(778, 349, "shows up unjoined", "bad-t")

# inventory strip
o.append('<rect x="160" y="504" width="980" height="36" rx="6" class="box"/>')
t(172, 526, "INVENTORY AND OWNER", "cap")
t(310, 526, "Every resource above is listed, with the agent's agency scope (1 No Agency to 4 Full Agency) and a named owner.", "body")
tag(1088, 525.5, "SSC-01")

# legend
t(20, 572, "THE FIFTEEN CONTROLS", "cap")
ctrls = [
 ("SSC-01","Inventory, agency scope, named owner"),("SSC-02","Private network, no general egress"),
 ("SSC-03","No raw secrets; vault-held credentials"),("SSC-04","End-user identity verified, not claimed"),
 ("SSC-05","No caller-supplied user IDs"),("SSC-06","Tool-call policy engine enforcing"),
 ("SSC-07","No route around the gateway; scoped tokens"),("SSC-08","Execution identity scoped as if stolen"),
 ("SSC-09","Approval or hard limits on destructive actions"),("SSC-10","Prompt-attack filter blocking; redaction"),
 ("SSC-11","Memory encrypted, isolated, expiring"),("SSC-12","Evaluations with human spot-checks"),
 ("SSC-13","Immutable, scanned artifacts"),("SSC-14","An audit record the agent cannot write"),
 ("SSC-15","Rehearsed kill switch on every path"),
]
for i, (k, v) in enumerate(ctrls):
    col, row = divmod(i, 5)
    x = 20 + col*380; y = 594 + row*20
    tag(x, y, k); t(x+52, y, v, "body")
t(20, 712, "Code, evidence and the platform builds: github.com/securitysonar/payer-member-services · Control catalog: github.com/securitysonar/agent-platform-rmf-assessor", "repo")

title = "The payer member services agent, cloud-agnostic, with the Security Sonar Controls overlaid"
desc = ("A member signs in with an identity provider, where only an administrator sets the member ID claim, and asks the agent about their own claims. "
 "The agent runtime verifies the member's token (SSC-04), has no data access of its own (SSC-08), takes credentials from a vault (SSC-03), runs a pinned, scanned image (SSC-13), and calls tools as the member. "
 "A model with a prompt-attack filter in blocking mode with redaction (SSC-10) sits behind the runtime; agent memory (SSC-11) and evaluations with human checks (SSC-12) are not in v1. "
 "The tool gateway authenticates the member (SSC-07), enforces a policy engine allowing four tools (SSC-06), applies hard limits on submit_appeal (SSC-09), drops user IDs from arguments (SSC-05) and has a kill switch (SSC-15). "
 "Three tool backends (claims, benefits, appeals) verify the token again (SSC-07), take the member only from it (SSC-05) and each use one scoped identity (SSC-08) to read a data store keyed by member. "
 "The gateway's log goes to an immutable audit record the agent and backends can't write (SSC-14); backend audit lines are joined to it, and a backend line with no gateway record is a bypass. A direct call around the gateway needs the member's token and shows up unjoined. "
 "Everything runs in a private network with no general internet egress (SSC-02), and every resource is inventoried with agency scope and an owner (SSC-01). "
 "Platform examples: Cognito or Entra ID; AgentCore Runtime or Foundry Hosted Agent; AgentCore Gateway with Cedar or API Management; Lambda or Azure Functions; DynamoDB or Cosmos DB; CloudTrail to S3 or APIM logs to WORM Blob storage. "
 "Tags mark where a control sits, not whether a deployment passes it.")
head = f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="100%" height="100%" role="img" aria-labelledby="diagram-title diagram-desc">
  <title id="diagram-title">{e(title)}</title>
  <desc id="diagram-desc">{e(desc)}</desc>
  <defs>
    <marker id="a-coral" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#C25F3E"/></marker>
    <marker id="a-grey" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#8A8778"/></marker>
  </defs>
  <style>
    @import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;500;600;700&amp;display=swap');
    text {{ font-family: 'Space Grotesk', system-ui, -apple-system, sans-serif; }}
    .bg {{ fill: #F0EEE6; }}
    .title {{ font-size: 19px; font-weight: 700; fill: #1F1E1D; letter-spacing: -0.02em; }}
    .sub {{ font-size: 11px; fill: #44423C; }}
    .zone {{ fill: #E8E5DA; stroke: #D3CFC0; stroke-width: 1; }}
    .box {{ fill: #FFFFFF; stroke: #D3CFC0; stroke-width: 1; }}
    .rec-box {{ fill: #FFFFFF; stroke: #8A8778; stroke-width: 1; stroke-dasharray: 4 3; }}
    .mini {{ fill: #F0EEE6; }}
    .hdr {{ fill: #1F1E1D; }}
    .hdr-d {{ fill: #8A8778; }}
    .hdr-t {{ font-size: 10px; font-weight: 700; fill: #F0EEE6; letter-spacing: 0.04em; }}
    .name-s {{ font-size: 10px; font-weight: 600; fill: #1F1E1D; }}
    .body {{ font-size: 10px; fill: #44423C; }}
    .plat {{ font-size: 8.5px; fill: #8A8778; }}
    .lbl {{ font-size: 9px; font-weight: 600; fill: #C25F3E; }}
    .cap {{ font-size: 9px; font-weight: 700; fill: #44423C; letter-spacing: 0.08em; }}
    .tag {{ fill: #C25F3E; }}
    .tag-t {{ font-size: 8.5px; font-weight: 700; fill: #FFFFFF; letter-spacing: 0.03em; }}
    .arr {{ stroke: #C25F3E; stroke-width: 1.8; }}
    .rec {{ stroke: #8A8778; stroke-width: 1.4; }}
    .bad {{ stroke: #C25F3E; stroke-width: 1.4; }}
    .bad-t {{ font-size: 9px; font-weight: 700; fill: #C25F3E; }}
    .repo {{ font-size: 10px; font-weight: 700; fill: #C25F3E; }}
  </style>
'''
out = Path(__file__).resolve().parents[1] / "overview.svg"
out.write_text(head + "\n".join("  " + s for s in o) + "\n</svg>\n", encoding="utf-8")
print(f"Wrote {out}")
