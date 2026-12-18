# Azure RMF assessment evidence

Produced by [`platforms/azure/scripts/assess_rmf.py`](../../../platforms/azure/scripts/assess_rmf.py)
against a live deployment of `platforms/azure/` in `eastus2`, run under the
deploying user's credentials. The script only reads; the least-privilege role
it is written for is in [`platforms/azure/iam/`](../../../platforms/azure/iam/).
Subscription and tenant IDs are replaced with placeholders before the file is
written.

Every finding is computed from state read in the run. A call that fails is
listed under `collection_errors` and its findings are `not_assessed`.

## az-payer-member-services-rmf-2026-12-18.json

No collection errors. Controls: 8 pass, 2 fail, 2 warn, 1 needs code review,
2 not assessed (SSC-09 and SSC-12, which configuration can't show).

- SSC-02 fail: Foundry, APIM, Cosmos DB and the Function Apps all have public
  network access enabled, and the Foundry account has no network injection, so
  the hosted agent's egress can't be restricted.
- SSC-10 fail: the model deployment uses the built-in `Microsoft.DefaultV2`
  content filter. Jailbreak detection blocks; there is no indirect-attack
  (cross-prompt injection) filter and no personal-data filter.
- SSC-07 warn: the hosted agent's Foundry endpoint is reachable from the
  public internet (Entra authentication still applies).
- SSC-14 warn: the WORM policy on the gateway log container is unlocked with
  one-day retention, as configured for a teardown-friendly lab.

## Platform finding during the deploy (2026-12-18)

The lab's resource group from 2026-12-17 had been deleted. Recreating the
Foundry account under the same name brought back the previous hosted agent:
all five versions from 2026-12-17, status `active`, with their old identities
and with open sessions that blocked deletion. Registering a new version failed
("project workspace identity changed") until the old agent was deleted with
`force=true`, which also removes its sessions. Deleting the resource group did
not remove the agent.
