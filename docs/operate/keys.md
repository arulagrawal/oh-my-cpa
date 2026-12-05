# Keys

Two secrets hold a deployment together. Keep both out of chat logs, screenshots and
shell history.

## The master key

`OMCPA_MASTER_KEY` encrypts credentials, captured payloads and backups inside OMC's
database. Generate it once (`openssl rand -hex 32`), back it up with `.env`, and never
change it once data exists: without it the stored data is unreadable. The
[backup runbook](../ops/sqlite-operations.md#4-omcpa_master_key-governance--disaster-prevention)
covers what a backup needs to stay restorable.

## Rotating the CPA management key

The CPA management key is deployment-owned: it authenticates OMC's management
clients and usage collector, signs console sessions, and authorizes remote MCP
calls. The visual configuration editor shows it read-only; OMC refuses ordinary
configuration writes or backup restores that would change it. A CPA-only write
would leave the running clients and login verifier on the old value, and an
unchanged `OMCPA_CPA_MANAGEMENT_KEY` would restore that value on the next start.

Trusted plugin pages are the native-response exception. A Plugin Host request can
reach CPA's native configuration tree, including `/v8/management/config.yaml`, so
it can change the management key without this check. Do not rotate the management
key through a plugin.

Rotate both processes from one deployment change:

1. Back up the environment file and OMC's data directory.
2. Set CPA's management key and OMC's `OMCPA_CPA_MANAGEMENT_KEY` to the same new
   value. In the full-stack Compose file, set `CPA_MANAGEMENT_KEY` once: it supplies
   both CPA's `MANAGEMENT_PASSWORD` and OMC.
3. Recreate both Compose containers so they load the updated environment:
   `docker compose up -d --force-recreate cpa oh-my-cpa`. `docker compose restart`
   keeps the old container environment and is not sufficient.
4. Sign in with the new key. Sessions signed with the old key are invalid.

For an existing CPA on separate hosts, update its `management.secret-key` (or
`MANAGEMENT_PASSWORD`) and OMC's environment in the same maintenance window, then
stop and start both processes so they load the new values.

## Routing client API keys

Open **API Keys**, then **Connection routing** on the key's row. Choose **Selected
connections** and assign its primary OAuth or API connections. CPA tries those
connections in selection order. A scoped key can only use the connections assigned
to it.

To borrow a Claude OAuth connection, add it under **Shared Claude connections**. A key
that has the connection as a primary is its owner, and every other key is an other.

Set how much of the connection the others may use in total on the connection itself:
open the credential under **OAuth** and move **Others, 5-hour window** and **Others,
weekly window**. A connection with no stored limit allows others 50% of the 5-hour
window and 25% of the week, which leaves the rest for its owner. CPA checks both windows
before routing a borrowing key to the connection and stops once either limit is reached,
for every borrower at once. OMC attributes the connection's used percentage to the
owners and the others by their share of the window's request cost, so the figure is
accurate when the connection is used through the gateway.

For two people who each own a Claude connection, give each key its own connection as
primary and the other's as shared. Each key then uses its own connection first and
borrows from the other's up to that connection's limits for others.

Requests already in flight can use quota before the next
observation arrives. OMC refreshes shared connections on a five-minute schedule,
and CPA skips borrowing when a reading is missing, older than 15 minutes, or from
a window that has reset.

This feature requires the CPA fork with client-key routing support. Scoped keys
support HTTP Chat Completions, Completions, Responses and Messages, including
streaming, plus Responses WebSocket, `GET /v1/models` and Messages token counts.
Keep the fork installed while scoped keys are active. To rotate a scoped key,
create and scope the replacement before giving it to clients, then revoke the old key.
