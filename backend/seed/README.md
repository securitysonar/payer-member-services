# Synthetic seed data

Hand-written, fictional data. No real people, providers or claims. Loaded into
DynamoDB by the CDK stack on deploy.

- `M1001` and `M1002` are the cross-member test pair: each must never see the
  other's claims, benefits or appeals.
- `M1003` is on a second plan, to check benefits come from the member's own plan.
