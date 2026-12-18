"""Create the synthetic test members in a deployed stack, for the UI.

test-member-a (M1001), test-member-b (M1002), test-member-c (M1003), all with
one password: DEMO_PASSWORD if set, otherwise a generated one printed once.
Re-running resets the password. Usage: uv run python scripts/create_test_members.py
"""

import os
import secrets
import string
import sys

import boto3

STACK = sys.argv[1] if len(sys.argv) > 1 else "PayerMemberServices"
MEMBERS = {"test-member-a": "M1001", "test-member-b": "M1002", "test-member-c": "M1003"}

region = boto3.session.Session().region_name or "us-east-2"
cfn = boto3.client("cloudformation", region_name=region)
idp = boto3.client("cognito-idp", region_name=region)
outputs = {o["OutputKey"]: o["OutputValue"]
           for o in cfn.describe_stacks(StackName=STACK)["Stacks"][0]["Outputs"]}
pool = outputs["UserPoolId"]

password = os.environ.get("DEMO_PASSWORD") or (
    "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(16)) + "aA1!"
)
for username, member_id in MEMBERS.items():
    try:
        idp.admin_create_user(
            UserPoolId=pool, Username=username, MessageAction="SUPPRESS",
            UserAttributes=[{"Name": "custom:member_id", "Value": member_id}],
        )
    except idp.exceptions.UsernameExistsException:
        pass
    idp.admin_set_user_password(UserPoolId=pool, Username=username, Password=password,
                                Permanent=True)
    print(f"{username}  ({member_id})")
if not os.environ.get("DEMO_PASSWORD"):
    print(f"\nPassword for all three (shown once): {password}")
