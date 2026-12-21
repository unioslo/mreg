# Environment Variables

## Keycloak authentication

See [Authentication](authentication.md) for the token contract, LDAP prerequisites,
and rollout instructions. The feature is disabled by default.

| Variable | Default | Purpose |
| --- | --- | --- |
| `MREG_OIDC_ENABLED` | `False` | Enable Keycloak bearer authentication alongside local tokens. |
| `MREG_OIDC_ISSUER` | Empty | Exact trusted HTTPS realm issuer. Required when enabled. |
| `MREG_OIDC_AUDIENCE` | Empty | Required access-token audience identifying mreg. |
| `MREG_OIDC_JWKS_URL` | Empty | Trusted HTTPS JWKS endpoint. Required when enabled. |
| `MREG_OIDC_USERNAME_CLAIM` | Empty | One authoritative LDAP username claim. Required when enabled. |
| `MREG_OIDC_ALLOWED_CLIENT_IDS` | Empty | Comma-separated permitted `azp` client IDs. Required when enabled. |
| `MREG_OIDC_ALGORITHMS` | `RS256` | Comma-separated asymmetric JWT signing algorithms. |
| `MREG_OIDC_JWKS_TIMEOUT` | `5` | Positive HTTPS fetch timeout, in seconds. |
| `MREG_OIDC_JWKS_CACHE_SECONDS` | `300` | Positive lifetime of each worker's JWKS cache. |
| `MREG_OIDC_JWKS_COOLDOWN_SECONDS` | `30` | Positive minimum interval between successful fetches and unknown-key refreshes. |
| `MREG_OIDC_LEEWAY_SECONDS` | `0` | Nonnegative clock tolerance for token time checks. |

Comma-separated values must not contain surrounding whitespace. In
`local_settings.py`, supply lists or tuples for client IDs and algorithms.
Issuer and JWKS URLs must not contain credentials, query strings, or fragments.

## Directory refresh

These settings apply to OIDC requests and, when explicitly enabled, to local
tokens owned by LDAP-managed users. They can also be set in `local_settings.py`.
Intervals and timeouts are in seconds.

| Variable | Default | Purpose |
| --- | --- | --- |
| `MREG_LDAP_REFRESH_LOCAL_TOKENS` | `False` | Opt into shared LDAP refresh/grace for directory-managed local-token users. |
| `MREG_LDAP_REFRESH_SECONDS` | `300` | Freshness interval for stored user attributes, groups, and eligibility. Zero refreshes on every request. |
| `MREG_LDAP_GRACE_SECONDS` | `3600` | Additional time after freshness expires during which temporary LDAP failures allow retained permissions. Zero disables grace. |
| `MREG_LDAP_RETRY_SECONDS` | `30` | Per-user delay between failed refresh attempts, shared across workers. Zero disables backoff. |
| `MREG_LDAP_TIMEOUT_SECONDS` | `5` | Positive timeout for LDAP connection and individual synchronous operations; not an overall request deadline. |

**Permission changes can take up to the refresh interval to propagate once visible
in LDAP. During unavailability, old permissions can remain usable for refresh plus
grace seconds after the last successful refresh, including write/admin access.**
Failed attempts and new JWTs never reset this clock. A known denial or local
account disabling cannot use grace. Unknown users require a successful LDAP
lookup. See [Authentication](authentication.md#ldap-eligibility-and-permissions)
for error classification, retries, and transaction requirements. See
[local-token rollout](authentication.md#optional-directory-refresh-for-local-tokens)
for account enrollment and the changed outage behavior.

## `MREG_LOG_LEVEL`

Log level of the application. Default: `CRITICAL`

Must be one of the following:

- `DEBUG`
- `INFO`
- `WARNING`
- `ERROR`
- `CRITICAL`

## `MREG_POLICY_PARITY_LOG_LEVEL`

Log level for the dedicated `mreg.policy.parity` logger. Default: `WARNING`

This controls parity discrepancy logs independently from `MREG_LOG_LEVEL`, so
legacy-vs-policy mismatches can be surfaced even when the general app logger is
more restrictive.

Must be one of the following:

- `DEBUG`
- `INFO`
- `WARNING`
- `ERROR`
- `CRITICAL`

## `MREG_POLICY_MODE`

Controls how MREG uses TreeTop. Default: `shadow`

- `off`: use legacy permissions and make no TreeTop calls.
- `shadow`: call TreeTop synchronously once per protected request, compare the
  complete endpoint decision, and return the legacy decision.
- `enforce`: make that same synchronous endpoint decision authoritative.

Enforcement requires both a server URL and an approved revision. MREG uses
the fixed `MREG` Cedar namespace. Set the mode explicitly to disable shadow checks.

## `MREG_POLICY_BASE_URL`

Base URL for the TreeTop policy engine REST service. Default: empty (disabled)

If unset or empty, no policy requests are made in `off`/`shadow` operation. It
is a configuration error in `enforce` mode.

Example: `http://localhost:9999`

## `MREG_POLICY_REVISION`

The approved bundle ID, policy hash and label-set hash joined with dots. Obtain the pin
from `manage.py check_policy_server` on a trusted server with the reviewed bundle.
The preflight checks all three values. Every authorization response must match the policy and label hashes. Shadow calls
without a pin appear under `unverified` and cannot satisfy the rollout gate.

## `MREG_POLICY_MAX_BATCH_SIZE`

The maximum number of checks in a single endpoint decision defaults to 1024.
Use a lower positive limit when the server advertises a smaller batch size.
The server preflight checks the configured limit against `/api/v1/status`.

## `MREG_POLICY_PARITY_LOG_DETAILS`

Boolean flag controlling whether parity logs include principal names, groups,
resource IDs, and resource attributes. Default: `False`

Keep this disabled unless detailed parity investigation is necessary. These
fields may contain operationally sensitive data. Parity events use the normal
console and rotating `MREG_LOG_FILE_NAME` handlers.

## `MREG_POLICY_TIMEOUT_SECONDS`

Timeout in seconds for calls to TreeTop. Default: `5.0`

Both active modes wait for the result because authorization must finish before
request processing continues. `shadow` differs only in which decision is
returned. `enforce` always fails closed on timeout, invalid response, circuit
rejection, or other TreeTop failure; there is no legacy fallback.

## Synchronous circuit breaker

- `MREG_POLICY_CIRCUIT_FAILURES` (`5`): consecutive failures before the
  process-local worker circuit opens.
- `MREG_POLICY_CIRCUIT_RESET_SECONDS` (`30.0`): cooldown before one half-open
  probe is allowed.

The client timeout remains `MREG_POLICY_TIMEOUT_SECONDS` (`5.0`). Each
application process owns its client and thread-safe circuit state. An open
circuit returns the legacy decision in `shadow` and denies in `enforce`.

## TreeTop enforcement rollout gates

`manage.py check_policy_rollout` evaluates Prometheus telemetry before an
operator enables policy enforcement. Pass `--job` with a deployment-specific
Prometheus job name and set the approved revision. The gate requires write
observations and fails on any new write allow. Skipped comparisons are reported
separately. The aggregate thresholds are configurable.

- `MREG_POLICY_ROLLOUT_MIN_COMPARISONS` (`10000`)
- `MREG_POLICY_ROLLOUT_MAX_MISMATCH_RATE` (`0.001`)
- `MREG_POLICY_ROLLOUT_MAX_ERROR_RATE` (`0.001`)

## TreeTop bundle generation

These variables are used only by `scripts/generate-treetop-policy.py`; they are
not Django runtime settings:

- `MREG_API_BASE_URL`: MREG base URL to read policy source data from. When
  omitted, the generator uses `treetop/fixtures/policy-source.json`.
- `MREG_API_TOKEN`: API token sent to the three existing MREG endpoints. It is
  required when `MREG_API_BASE_URL` is set and is never persisted.
- `MREG_API_TIMEOUT`: per-page API timeout in seconds. Default: `20`.

Use HTTPS for a remote MREG instance. The token needs authenticated read access
to labels, NetGroup regex permissions, and host-policy roles.

## `MREG_LOG_FILE_SIZE`

Maximum file size of the log file in bytes. Default: `52428800` (50MB).

> [!IMPORTANT]  
> The actual disk space required is `MREG_LOG_FILE_SIZE` multiplied by `MREG_LOG_FILE_COUNT`.

## `MREG_LOG_FILE_COUNT`

Maximum number of log files to keep when rotating files as they reach their maximum size. Default: `10`

## `MREG_LOG_FILE_NAME`

Path to the log file. Default: `logs/app.log` (relative to the project's `BASE_DIR`).

## `MREG_MAP_GLOBAL_COMMUNITY_NAMES`

Boolean flag controlling whether global community names are mapped. Default: `False`.

If defined and not empty, this feature is enabled.

## `MREG_DB_NAME`

Name of the PostgreSQL database to connect to. Default: `mreg`.

## `MREG_DB_USER`

PostgreSQL username for database connection. Default: `mreg`.

## `MREG_DB_PASSWORD`

PostgreSQL password for database connection. Default: empty string (`""`).

## `MREG_DB_HOST`

Host address of the PostgreSQL server. Default: `localhost`.

## `MREG_DB_PORT`

Port number for the PostgreSQL server connection. Default: `5432`.
