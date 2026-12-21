# TreeTop Authorization

MREG can evaluate authorization with the TreeTop Cedar policy engine. The
integration is request-scoped, synchronous, bundle-based, and has three modes:

| Mode | TreeTop call | Returned decision |
| --- | --- | --- |
| `off` | none | legacy MREG permission |
| `shadow` | one batch per evaluated endpoint | legacy MREG permission |
| `enforce` | one batch per evaluated endpoint | TreeTop composite; errors deny |

An empty `MREG_POLICY_BASE_URL` makes the default `shadow` mode behave like
`off`. Enforcement requires a URL and an approved policy and label revision.
It skips legacy permission queries and denies requests on integration failure.
MREG authenticates requests locally. Token acquisition and revocation, health
checks, metrics, schema, and admin pages are exempt from TreeTop evaluation.
Health checks still require authentication. Users can revoke a local token
even during a policy service outage.

MREG uses the synchronous Python SDK `treetop-client` 0.2.0. A worker reuses
one client across requests. Shadow mode preserves early legacy rejection
before validation and counts skipped decisions separately.

## One endpoint stack and one HTTP call

An endpoint builds a tree of `PolicyLeaf`, `PolicyAll`, and `PolicyAny` nodes.
Every leaf is included in one batched `authorize` request. MREG then composes the
ordered results locally using the tree's AND/OR structure. Examples include:

- all old and new targets required for a hostname rename;
- any IP attached to a host matching a NetGroup rule;
- the exact host-policy role together with the candidate hostname and IP;
- DNS-name, reserved-address, ownership, and target checks in the same endpoint
  decision.

State attached to the underlying Django request caches an identical repeated
stack. A second different stack is rejected and increments
`mreg_policy_stack_conflicts_total`: shadow mode returns the legacy result and
enforce mode fails closed. This makes the one-stack invariant independent of
middleware and explicit at the authorization boundary.

## Principal, action, resource, and facts

Each leaf sends:

- a qualified principal such as `MREG::User::"alice"`, with current group
  memberships;
- one explicit action such as `MREG::Action::"host_update"`;
- a typed resource such as `MREG::Host::"host.example.org"`;
- contract-typed attributes needed by Cedar. NetGroup and DNS-name checks send
  the raw `hostname` and, when available, `ip`; TreeTop derives `nameLabels`
  from the bundle. Other endpoints can send business relationship attributes
  such as `selfAccess` or `requesterIsOwner`.

MREG does not send a precomputed `allow` fact. Relationship booleans such as
`selfAccess` and `requesterIsOwner` describe request state; Cedar decides what
those facts mean.

`mreg/policy/contracts.py` is the dependency-free source of truth for resource
kinds, optional attributes, operations, and actions. `mreg/policy/resources.py`
resolves model/view data to stable IDs and normalized attributes. Unknown kinds
must be registered explicitly; view class names are not an authority fallback.
The generated schema is checked in CI.

## Grant ownership

MREG sends current directory memberships as `group/<name>`. A match against
one of the site administrator settings adds a separate trusted role such as
`role/superuser` or `role/network_admin`. Settings accept one name or a list.
An absent binding grants no role. A raw group called `role/superuser` becomes
`group/role/superuser` and carries no special authority.

The bundle owns grants in enforcement mode. Network permissions belong to
CIDRs and survive deletion or recreation of inventory rows. Remove grants in
the reviewed bundle before reusing a range for a different purpose. The
NetGroup API exposes the export source and returns 409 on writes. User info
returns `permission_source=treetop` and an empty database permission list.
In off and shadow modes the source is `database` and legacy CRUD still applies.

The generator joins grants and roles through shared label names. Each generated
role rule checks the exact name and a fingerprint of the role ID and sorted
labels. Changing the label set or recreating a role invalidates the old grant.
Rebuild the bundle to approve a changed binding. Membership changes in directory
groups take effect through the principal on each request.

A proposed address adds a mandatory `ip_assignment` check with live
`reserved` and `lastAddress` facts. Existing IPs can prove host control without
triggering assignment restrictions. A CNAME rename requires control of the
attached host and name grants for both old and new aliases. Inline contact
changes use the dedicated contact actions for additions and removals.

## Local responsibilities and Cedar responsibilities

MREG still owns authentication, serializer validation, object lookup, database
transactions, conflicts, and business invariants. Cedar owns authorization for
protected endpoints in `enforce`, including:

- authenticated reads and explicit introspection actions;
- super/admin/network/group/host-policy roles;
- host, record, BACnet, network, community, zone, label, and host-policy CRUD;
- NetGroup hostname/range rules through derived labels;
- DNS wildcard/underscore restrictions;
- restricted IP assignment;
- host-group ownership and membership changes;
- host-policy role-to-host mapping generated from the legacy permission export.

## Failure behavior

The timeout defaults to five seconds. Each application process owns a reusable
client and a thread-safe closed/open/half-open circuit breaker. After the
configured consecutive failures, the circuit rejects calls until its cooldown;
one request then probes the service.

- `shadow`: log/metric the error and return the legacy result.
- `enforce`: log at critical severity, increment `error_deny`, and deny.

The SDK validates counts, indices, submitted IDs and consistency of the batch
version. Any failed item invalidates the endpoint decision, even inside an OR.
A rejected item or HTTP 400, 413 or 422 releases a half-open probe without
opening the shared circuit. A stack above `MREG_POLICY_MAX_BATCH_SIZE` fails
locally and increments `mreg_policy_oversize_total`. MREG never splits a
decision across revisions. `disable_policy_parity()` affects only shadow calls.

## Bundle source and build

| Artifact | Path |
| --- | --- |
| Organization manifest | `treetop/data/treetop-bundle.toml` |
| MREG module manifest | `treetop/data/treetop-mreg-module.toml` |
| Global module manifest | `treetop/data/treetop-global-module.toml` |
| Global super policy | `treetop/data/global.cedar` |
| Hand-written endpoint policy | `treetop/data/mreg.cedar` |
| Generated NetGroup/role policy | `treetop/data/netgroup.cedar` |
| Generated TreeTop labels | `treetop/data/labels.json` |
| Conversion report | `treetop/data/netgroup-conversion-report.json` |
| Normalized API snapshot | `treetop/fixtures/policy-source.json` |
| Generated schema | `treetop/data/mreg.cedarschema` |
| Generated archive | `treetop/data/mreg-bundle.tar.gz` |

Refresh the conversion input directly from the MREG instance whose policy is
being migrated:

```bash
export MREG_API_BASE_URL=https://mreg.example
export MREG_API_TOKEN='replace-with-an-MREG-API-token'
python scripts/generate-treetop-policy.py
unset MREG_API_TOKEN
```

The generator paginates the existing `/api/v1/labels/`,
`/api/v1/permissions/netgroupregex/`, and `/api/v1/hostpolicy/roles/`
endpoints. It authenticates with `Authorization: Token`, resolves label IDs to
names, and writes a deterministic snapshot containing only the fields needed by
the conversion. No `mreg-cli` installation or new export endpoint is required.
Use HTTPS outside a trusted local environment, and use a token with authenticated
read access to all three endpoints. The token is read only from the environment
and is never written to the snapshot.

Snapshot format 2 requires a positive integer ID for every role. Empty grant
and role arrays are valid. A missing or truncated page stops conversion.
Use ASCII DNS patterns with literal characters, escaped dots, anchors, simple
character classes such as `[0-9]`, groups, alternatives and repetition.
Dialect-specific escapes such as `\b`, `\d`, lookarounds, backreferences and
nested sets fail conversion with the source row. Test representative names
against both PostgreSQL and TreeTop. The converter collapses redundant IP
ranges into one rule per normalized CIDR and preserves exact network matches.
Review the snapshot, generated Cedar, and `netgroup-conversion-report.json`,
especially unmatched or unused legacy labels. The checked-in snapshot is a
sanitized development example. `MREG_API_TIMEOUT` optionally changes
the per-page timeout from 20 seconds.

Without `MREG_API_BASE_URL`, the generator uses the checked-in snapshot. CI uses
that offline path:

```bash
python scripts/generate-treetop-policy.py --check
```

The restricted-address examples in `mreg.cedar` are also based on the sample
networks. Replace and review them for the deployment before enabling `enforce`.

Use `treetop-bundle` 0.6.0 to build the format-2 archive.

```bash
python scripts/generate-treetop-schema.py --check
python scripts/generate-treetop-policy.py --check
TREETOP_BUNDLE_BIN=treetop-bundle scripts/build-treetop-bundle.sh
TREETOP_BUNDLE_BIN=treetop-bundle scripts/check-treetop-bundle.sh
```

Bundle output is deterministic and CI compares it byte-for-byte. Bundles are
currently unsigned; the development server explicitly uses
`TREETOP_BUNDLE_SIGNATURE_POLICY=allow-unsigned`.

## Local setup and rollout

The development Compose file uses strict REST 0.5.0, Core 0.5.0 and Cedar
4.15.0. The published REST image requires AMD64 or emulation. Only REST is
published to loopback. The unsigned fixture and permissive client allowlist
are for isolated development. Restrict client access and verify signed bundles
in deployment. If a proxy requires a bearer token, arrange credential injection
at a trusted proxy boundary. The SDK upload token applies only to uploads.

```bash
docker compose -f treetop/docker-compose.yml up -d
export MREG_POLICY_MODE=shadow
export MREG_POLICY_BASE_URL=http://127.0.0.1:9999
uv run manage.py check_policy_server --archive treetop/data/mreg-bundle.tar.gz
MREG_TEST_TREETOP_URL="$MREG_POLICY_BASE_URL" uv run manage.py test mreg.api.v1.tests.test_treetop_live
```

Run the preflight against a trusted deployment of the reviewed bundle. It
checks readiness, strict schema validation and batch capacity. It prints the
server and schema versions and a `MREG_POLICY_REVISION` assignment containing
the bundle ID, policy hash and label-set hash. The optional `--archive` check
compares the local archive digest with the server. SDK 0.2.0 omits bundle
metadata from its status model, so the command reads that field from the raw
status response and passes the payload to the SDK for validation. Authorization
responses identify the policy and label versions. MREG checks both and records
their hashes, generation and load time with comparison diagnostics.

Set the approved revision in shadow mode and restart the
workers before collecting evidence. An unpinned shadow run cannot qualify.
A changed revision requires a new observation window.

```bash
uv run manage.py check_policy_rollout --job mreg-staging --prometheus-url https://prometheus.example.org --window 24h
```

Use a distinct Prometheus job per deployment. Review skipped decisions and
exercise early denials separately. The gate requires write comparisons and
rejects any new write allow. The entrypoint runs one Gunicorn
worker with three threads per scrape target. Add targets for more capacity.

After approval set `MREG_POLICY_MODE=enforce`, retain the pin, and restart
workers. The container entrypoint verifies the server before starting Gunicorn.
For other process managers run `manage.py check_policy_server` before startup.
Use a coordinated server and MREG switchover for a new revision. A revision
mismatch causes an enforcement denial. To roll back, confirm that database
grants are current before restoring `shadow` or `off` and restarting.

## Adding a protected endpoint

1. Register its typed resource contract and any custom action.
2. Choose the final semantic authorization point. Use the early DRF permission
   hook only when all facts are available there; otherwise authorize after
   serializer/object resolution.
3. Build the complete AND/OR stack and call `authorize_policy_stack()` once.
4. Add Cedar permits/forbids and derived label rules together.
5. Regenerate the schema and archive.
6. Test legacy behavior, shadow comparison, enforce allow/deny/error behavior,
   and the one-stack invariant.
