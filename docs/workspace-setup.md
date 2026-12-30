# Employee workspace setup (Ubuntu, Docker Compose)

This runbook adds the opt-in `/workspace` surface to an existing Nasi Lemak
deployment. It is one organisation with username/password accounts and
departments. It does not add SSO, multi-customer tenancy, RAG, retention
automation or production claims. The legacy installer, default console and
audit/database volume remain as they are; do not rerun the installer to update.

The workspace stores originals encrypted until the owner manually deletes a
conversation. Administrators do **not** receive an implicit review grant:
review access must be granted explicitly. Existing audit metadata cannot
reconstruct prompts or answers that were never saved by this workspace; only
conversations created after activation are available in `/workspace`.

A new install can do all of this with `install.sh --workspace`; see
[install-ubuntu.md](install-ubuntu.md). The steps below are for an existing
deployment.

## Workspace URLs and navigation

The workspace shell is served at `/workspace` (and `/workspace/`) as the chat
entry, and at the explicit views `/workspace/chat`, `/workspace/review` and
`/workspace/admin` (trailing slashes are accepted). The browser uses the
History API: tab and in-product navigation update the path with `pushState`,
and Back/Forward re-select the view without adding history entries. A bookmark
or refresh is applied only after `/me` confirms the account; a view the profile
does not permit falls back to chat and canonicalises the URL to
`/workspace/chat` without issuing that view's protected reads. The URL never
contains conversation ids, prompts or account data, and the server-side API
remains the authority for every protected read and write.

Administrator policy profiles and in-app block alerts are described in
[docs/admin-policies.md](admin-policies.md). That document also contains the
mandatory **schema-2 to schema-3** upgrade procedure for an existing workspace
database; the short procedure below is for a new workspace installation.

Chat context and reply bounds are shared with the gateway and documented in
[docs/chat-limits.md](chat-limits.md). Full history remains saved, but only a
recent complete-pair window is sent to the model, so omitted older details may
not be remembered.

## 0. Prerequisites

- Existing checkout and Ubuntu Docker Compose v2 deployment.
- The already-configured mode env files and secret files are in place, for
  example `.secrets/compose.env`, `.secrets/compose.test.env` (or
  `compose.pilot.env`) and, for the trusted-LAN demo, `.secrets/compose.demo.env`.
- Optional non-secret chat limits in `.secrets/compose.chat-limits.env`, added
  after the existing env files. See [docs/chat-limits.md](chat-limits.md).

The commands below use the test-mode example. An existing pilot deployment
  must keep its own env files and overlays exactly as they are; do not replace
  them with the test-mode files or switch the deployment to test mode.
- A PostgreSQL administrator credential for the one-off migration step.
- No production traffic. The model guards remain inactive in the current demo;
  do not describe this as guarded-mode or production efficacy evidence.

Run the commands from the existing checkout, for example `cd ~/ai-guardrails`.
They repeat every `--env-file` and `-f` argument, so they remain valid in a fresh
shell, tmux pane or login. Do not replace them with a shell array: an array does
not survive a new shell, and an unset or empty expansion silently changes the
command. Replace `compose.test.yaml` with `compose.pilot.yaml` only if that mode
is already configured, and add the demo env/overlay only when that ingress is
part of the deployment.

## 1. Rebuild the existing gateway image first

Use the existing base and mode configuration; do not change targets or add ML
dependencies. Add `--env-file .secrets/compose.demo.env` and
`-f compose.demo.yaml` when the demo ingress is deployed.

```bash
sudo docker compose \
  --env-file .secrets/compose.env \
  --env-file .secrets/compose.test.env \
  -f compose.yaml -f compose.test.yaml \
  build gateway
```

## 2. Generate the stable encryption key

Create the directory as the current operator user, then run the CLI in a
one-off container under the host's current UID/GID with a directory bind. The
key file is created exclusively with mode `0600`; the command never overwrites
an existing key and never prints it.

```bash
mkdir -p -m 0700 .secrets/workspace

sudo docker compose \
  --env-file .secrets/compose.env \
  --env-file .secrets/compose.test.env \
  -f compose.yaml -f compose.test.yaml \
  run --rm --no-deps \
  --user "$(id -u):$(id -g)" \
  -v "$PWD/.secrets/workspace:/secrets" \
  --entrypoint python gateway \
  -m nasi_lemak.workspace_cli generate-key \
  --key-file /secrets/workspace_key

sudo chown 10001:10001 .secrets/workspace/workspace_key
sudo chmod 0400 .secrets/workspace/workspace_key
```

Back this key up separately from the database. Never regenerate it on update.
Losing the key makes existing conversation content unreadable; there is no
automatic recovery.

The migration DSN file holds an operator-privileged PostgreSQL credential. It
is used only by the one-off `init` below. Create it with mode `0600` through an
editor, for example:

```bash
install -o 10001 -g 10001 -m 0600 /dev/null .secrets/workspace/migration_dsn
nano .secrets/workspace/migration_dsn
```

It must contain one absolute DSN such as:

```text
postgresql://nasi_lemak_admin:<administrator-password>@db:5432/nasi_lemak
```

Do not put this DSN in shell history, chat or the repository.

## 3. Initialise the schema with the migration credential

This is the only command that opens the database with `migrate=True`. The
privileged DSN is mounted only into this one-off container.

```bash
sudo docker compose \
  --env-file .secrets/compose.env \
  --env-file .secrets/compose.test.env \
  -f compose.yaml -f compose.test.yaml \
  run --rm --no-deps \
  -v "$PWD/.secrets/workspace:/secrets:ro" \
  --entrypoint python gateway \
  -m nasi_lemak.workspace_cli init \
  --dsn-file /secrets/migration_dsn \
  --key-file /secrets/workspace_key
```

The one-off container runs as the gateway's UID `10001`, not root: the service
drops every capability, so container root cannot enter the `0700` secrets
directory. `migration_dsn` must therefore be owned by `10001:10001`.

Re-running `init` with the same key and schema is safe. A different key fails
before committing changes. Keep the privileged DSN until the one-time
`bootstrap-admin` step in section 7; it is needed because bootstrap writes a
`ws_meta` marker that the restricted runtime role cannot modify. Remove it
immediately after bootstrap (section 7).

## 4. Apply the fixed SQL privileges

Run the packaged role script as the PostgreSQL operator. It creates the fixed
`nasi_lemak_workspace` NOLOGIN group, checks that an existing group has no
elevated attributes or foreign membership, and grants only explicit privileges
on the fixed `ws_*` tables. It creates no LOGIN account and contains no password.

**For an existing schema-2 deployment, do not use the `db exec "$POSTGRES_DB"`
form below unless the operator has confirmed that this is the actual workspace
database.** If the workspace uses a separate database, apply the grants there
with its own migration DSN. The upgrade also requires the explicit schema-3
migration first, then a grant reapplication; follow
[docs/admin-policies.md](admin-policies.md#upgrading-an-existing-schema-2-deployment)
instead of this fresh-install section. Applying grants to the audit database is
not a valid workaround.

```bash
sudo docker compose \
  --env-file .secrets/compose.env \
  --env-file .secrets/compose.test.env \
  -f compose.yaml -f compose.test.yaml \
  exec -T db \
  sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1' \
  < nasi_lemak/workspace_roles.sql
```

The packaged script is re-runnable because each fixed table is reset to exactly
the listed privileges. The upgrade path uses a one-off gateway Python process
reading the migration DSN inside the container, so a DSN is never passed in
argv or an environment variable; that path wraps the script in one transaction.

## 5. Create the dedicated runtime LOGIN

Create a fresh unprivileged LOGIN and grant only workspace-group membership. Set
its password interactively with `\password`, which does not enter shell history.
Never pass the password as a command argument.

```bash
sudo docker compose \
  --env-file .secrets/compose.env \
  --env-file .secrets/compose.test.env \
  -f compose.yaml -f compose.test.yaml \
  exec db \
  sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
```

At the `psql` prompt:

```sql
CREATE ROLE nasi_workspace_app LOGIN
  NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT nasi_lemak_workspace TO nasi_workspace_app;
\password nasi_workspace_app
\q
```

This credential is separate from the migration credential and from the legacy
audit writer/reader roles. Write its DSN to the dedicated runtime DSN file using
an editor; do not echo it:

```bash
install -m 0600 /dev/null .secrets/workspace/workspace_dsn
nano .secrets/workspace/workspace_dsn
```

The file contains one DSN (percent-encode special password characters):

```text
postgresql://nasi_workspace_app:<interactive-password>@db:5432/nasi_lemak
```

Then make it readable by the gateway UID:

```bash
sudo chown 10001:10001 .secrets/workspace/workspace_dsn
sudo chmod 0400 .secrets/workspace/workspace_dsn
```

## 6. Enable the overlay and recreate only the gateway

Copy the non-secret example, replace every absolute path, and keep the explicit
HTTP decision honest:

```bash
cp docs/compose.workspace.env.example .secrets/compose.workspace.env
nano .secrets/compose.workspace.env
```

The example sets `NASI_LEMAK_WORKSPACE_ALLOW_HTTP=true` for the current
trusted-LAN demo. The overlay defaults this to `false`; production or remote use
requires reviewed HTTPS ingress. Then recreate the gateway, preserving
`.secrets/`, the named PostgreSQL volume and the operator policy:

```bash
sudo docker compose \
  --env-file .secrets/compose.env \
  --env-file .secrets/compose.test.env \
  --env-file .secrets/compose.workspace.env \
  -f compose.yaml -f compose.test.yaml -f compose.workspace.yaml \
  up -d --no-deps --force-recreate gateway
```

For the existing demo ingress, include `.secrets/compose.demo.env` and
`-f compose.demo.yaml` in the same command. Do not use `docker compose down -v`;
it would remove the database volume and the saved workspace content. The
existing nginx proxy already forwards `/workspace`; no nginx change is needed.

## 7. Create the first administrator interactively

Use the operator-privileged migration DSN for this one-time bootstrap, in a
one-off container. The restricted runtime role has `SELECT`-only access to
`ws_meta`, so it cannot write the `bootstrap_admin` marker and must not be used
for this command. The password is prompted twice and is never accepted from
argv, an environment variable or a default. There is no default account.
Re-running this command after an administrator exists refuses instead of
resetting it.

```bash
sudo docker compose \
  --env-file .secrets/compose.env \
  --env-file .secrets/compose.test.env \
  -f compose.yaml -f compose.test.yaml \
  run --rm --no-deps \
  -v "$PWD/.secrets/workspace:/secrets:ro" \
  --entrypoint python gateway \
  -m nasi_lemak.workspace_cli bootstrap-admin \
  --dsn-file /secrets/migration_dsn \
  --key-file /secrets/workspace_key \
  --username admin.name \
  --full-name "Workspace Administrator" \
  --department "IT"
```

Two safe failure modes matter here:

- **Passwords do not match:** the command exits before creating or resetting
  anything. Retry with the same DSN; do not shred it first.
- **An administrator already exists:** the command reports that and does not
  reset, delete or replace that account. Sign in with the existing administrator;
  the refusal itself is not a reason to delete data or recreate the DSN.

Do **not** remove the privileged DSN yet. Keep it until the verification below
confirms the schema and an administrator login. Cleanup is a separate,
after-success action.

`bootstrap-admin` does not grant review access. Grant reviewer scope explicitly
from the admin panel only when approved; admins have no implicit content access.

## 8. Verify

- Loopback: `http://127.0.0.1:8000/workspace`
- Existing demo ingress: `http://<DEMO_BIND_IP>:<DEMO_PORT>/workspace`

Check `/health/ready` and the page through the same URL. A `503` means the
workspace configuration, schema, key or runtime credential is unavailable; the
error is deliberately generic and does not print the DSN or key. If this happens at
startup, the gateway refuses `/v1` and `/chat` too, because it cannot tell whether
saved settings pause chat or turn off the shared key. Fix the cause, then restart the
gateway.

Then verify the workspace objects and an administrator login before removing the
migration DSN:

```bash
sudo docker compose \
  --env-file .secrets/compose.env \
  --env-file .secrets/compose.test.env \
  -f compose.yaml -f compose.test.yaml \
  exec -T db \
  sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "\dt ws_*"'
```

This lists `ws_*` tables through the actual connection/search path instead of
assuming a hardcoded schema name. Open `/workspace` and sign in as the
administrator created above, or as the pre-existing administrator if bootstrap
reported one already exists. Confirm the expected account and role are shown.

Only after all of the following are true, remove the privileged migration DSN:

1. bootstrap reported success, or bootstrap reported an existing administrator
   and that account signs in;
2. the `ws_*` objects are visible;
3. the workspace page loads and the administrator login is confirmed.

```bash
shred -u .secrets/workspace/migration_dsn
```

If any check fails, keep the DSN for a safe retry. A password mismatch or an
existing-administrator refusal changes no account, and shredding is never part
of a bootstrap attempt. If you already shredded the DSN before verification and
need to retry, recreate it with the migration credential as in section 2.

Browser sessions use a host-only `HttpOnly`, `SameSite=Strict`,
`Path=/workspace` cookie issued only by a page login. It expires with the same
fixed eight-hour server session record and is `Secure` on HTTPS. The explicit
`NASI_LEMAK_WORKSPACE_ALLOW_HTTP=true` LAN acknowledgement also allows the
cookie over plain HTTP; that mode exposes the session to anyone who can observe
the LAN traffic and is only for local demonstration. Bearer API clients keep
their existing token behaviour. Sign-out revokes the server session and clears
the cookie; expired, disabled or password-reset sessions stop working
immediately. To use multiple accounts at once, use separate browser profiles or
browsers; tabs in one profile intentionally share the server cookie identity.

For a local disposable PostgreSQL verification run, set
`TEST_WORKSPACE_DISPOSABLE=1` as well as `TEST_AUDIT_DISPOSABLE=1`. The
workspace PostgreSQL privilege tests truncate every workspace row; never set the
flag for a shared database, and note that `TEST_WORKSPACE_DSN` alone never
authorises destructive setup.

## Monitor and Integrate

Administrators open on **Monitor**: readiness, allowed, blocked and failed
requests, reply times, why requests stopped and the latest workspace blocks. Its
traffic comes from the audit log, so it covers the API as well as the workspace,
and it needs the operator audit reader to be configured. Without one, the screen
says traffic is unavailable and still shows readiness and blocks.

The **Live** panel refreshes every 5 seconds: tokens per second for the model
and the guard, requests running now, requests and reply tokens in the last minute,
how long each stage takes and the latest requests. Model tokens per second is the
reply's token count divided by the model's time for that reply, so it updates when
a reply finishes, and it needs the model endpoint to report `usage`. Guard tokens
per second is the tokens the guard read divided by its model time; a tokenizer
pass is not included. The two are different work and do not compare directly: the
model writes tokens, while the guard reads tokens and writes a short verdict.
Live figures are held in memory, cover both
the workspace and the API, hold no prompt or reply text, and restart empty.

**Traffic by IP** counts each address's requests over the last hour: chats,
refused (4xx) and failed (5xx). **Latest HTTP requests** lists the last 20 with
their path and status. They cover every route, including wrong-key attempts that
never reach the audit log, but leave out health checks and Monitor's own
refreshes. The path is the route's template, and anything unknown shows as
`unmatched`. Behind nginx the address is the one nginx connected from, so users
behind one VPN or NAT address appear as a single row. For the raw record, including
unmatched paths and bytes sent, use `nl-compose logs nginx`; see
[docs/demo-access.md](demo-access.md).

**API keys** generates a key for one person or tool. Every key belongs to a user
account, which is its owner. The key is shown once and only its SHA-256 digest is
stored, so a lost key is revoked and replaced. Names stay reserved after a key is
revoked, so a name always means one key, and keys are never deleted.

A key behaves like its owner:

- It follows the owner's policy from **Policies**, including their limits.
- Disabling the owner stops the key, and re-enabling them restores it. Deleting the
  owner revokes it, and its history stays.
- A blocked request raises a normal alert that names the key and owner.

Each key can also have an expiry date, a list of allowed IP addresses or ranges, a
requests-per-minute limit, and **Keep prompts and replies**. That last option is off
by default. When it is on, the masked prompt and released reply are stored encrypted,
every read is recorded in **Access history**, and a reply that cannot be stored is
withheld. The retention period removes stored text too.

Open **Details** on a key to change these, see each request with its IP address and
result, or export them as CSV. Generating, changing, revoking and reading a key's
text are all recorded in **Access history**.

Each guarded request with a key adds a row to `ws_api_key_uses` before the model is
called. If that write fails, the request gets a 503 and never reaches the model.
Named keys need the workspace database, so if it goes down while the gateway is running
they get a 503 while the shared chat key keeps working. The usage row's `request_id` matches
`events.request_id` in the audit log, and both tables are in the same database:

```sql
SELECT to_timestamp(e."timestamp") AS at, k.name, e.request_id, e.event_type,
       e.decision, e.error_code
FROM ws_api_key_uses AS u
JOIN ws_api_keys AS k ON k.id = u.key_id
JOIN events AS e ON e.request_id = u.request_id
ORDER BY e.seq DESC LIMIT 50;
```

A key shows which credential was used, not who was typing, so give one key to one
person or tool.

**Integrate** gives connection examples for curl, Python, JavaScript, test
harnesses, `nasi-chat` and the smoke test, using this deployment's address and
model. It never shows a real key.

## Editable settings

**Settings** saves administrator changes as an append-only history. Each save needs
a reason, records who made it, and can be rolled back, which saves the older values
as a new revision. Audit rows name the revision they ran under, as
`<policy version>+settings.<revision>`.

The startup policy file and environment stay the upper limit. Settings can tighten
them but never loosen past them: a chat limit can only go down, and a guard category
can only be allowed if the policy file already allows it. Deny phrases added here
apply on top of the file's list. Concurrency and the chat timeout apply at the next
gateway restart; everything else applies at once.

Guard mode, whether guards are active, the guard framing version and the model are
not settings, so an administrator login cannot switch protection off.

**Pause all chat** returns 503 on the API and workspace chat without reaching the
model, while Monitor and Administration keep working. **Shared chat key** can be
turned off once everyone has a named key. Retention is off until a period is set,
then conversations and stored key text past it are purged hourly.

## Auditors and the audit export

An **Auditor** can open every Administration page but cannot change anything, and
cannot read stored API key text. Choose the role when creating a user, or use **Make
auditor** on the Users tab. Like anyone else, they can read a conversation only with
a review grant from an administrator. The server enforces this on every request;
hiding the buttons is only a convenience.

**Export audit CSV** on Access history is available to administrators and auditors.
It joins access history, policy changes, settings changes, API key requests and block
alerts for the chosen range, oldest first. It holds no message text, and each export
is recorded in Access history. A range with more than 100,000 records is refused
rather than cut short, so choose a shorter one. The gateway's own request audit is a
separate table with its own export.

## Upgrading the schema

Each schema change makes the new gateway refuse an older database. Stop the gateway,
take a backup, run `workspace_cli init` with the migration DSN as the default UID
10001, reapply `workspace_roles.sql`, then start the gateway. Schema 6 added key owners
and saved settings, and each existing key's owner became whoever generated it. Schema
7 adds the auditor role, and no existing account becomes an auditor. Schema 8 keeps,
for each API key request, the figures Monitor shows (reply tokens, tokens per second,
total time and what stopped it), so the key's history matches Monitor and survives a
restart; requests from before the upgrade show "–" in those columns. Schema 9 keeps
the guard category names behind each block alert, so the Alerts tab says why a prompt
was blocked; older alerts have none.
`scripts/rehearse_schema_v9.sh` runs all of this on a throwaway copy of the live
database first. To go back, restore the pre-migration backup.

## Transcript retention

Nothing expires by default. To delete conversations nobody has touched for a
set number of days, schedule this on the host, and pick the period with your
data-protection owner first. Run through `nl-compose` or your full Compose
chain, for example from root's crontab, once a day:

```bash
nl-compose exec -T gateway python -m nasi_lemak.workspace_cli purge-expired \
  --dsn-file /run/secrets/workspace_dsn \
  --key-file /run/secrets/workspace_key \
  --older-than-days 90
```

It prints only a count. A conversation with a turn in progress is kept. Deleted
transcripts cannot be recovered. Audit rows, the access log and alert metadata
hold no transcript text and are not touched.

## Updating and operating

Update the code with `git pull --ff-only`, then rebuild with the matching base
and mode configuration and recreate the gateway as in section 6. Do not rerun
the installer as an update and do not regenerate the key. The key, `.secrets/`
files, named database volume and policy are preserved.

**Existing schema-2 deployments cannot use only the rebuild/recreate update.**
The new gateway requires workspace schema version 3. Before recreating it, stop
only the gateway, back up the workspace database and key to private paths,
preserve any VM-only patches before pulling, run the packaged `workspace_cli
init` with the operator migration DSN and the **same** key, and reapply the
packaged grants to the actual workspace database. Then recreate only the
gateway and verify readiness, an existing login, an old conversation and the
admin policy/alert panels. The full commands, including a one-off Python grant
step that reads the DSN inside the container, are in
[docs/admin-policies.md](admin-policies.md#upgrading-an-existing-schema-2-deployment).
Do not use `docker compose down -v`, do not rerun `bootstrap-admin` and do not
point the runtime at the migration DSN. Remove the temporary migration DSN only
after verification, and keep the database/key backups private and outside Git.
An older image does not accept schema 3, so a code rollback needs the
pre-migration database backup.

Manual deletion by an owner removes that conversation from the workspace; it
does not remove PostgreSQL backups or any external backup copies. Alert
metadata is independent of the encrypted chat content and can remain after a
chat is deleted. Backup retention and verified key escrow are operator
responsibilities. Production HTTPS, multi-customer separation, SSO and advanced
department policy remain deferred. Model guard acceptance is still pending;
this runbook does not claim guard efficacy or production readiness.
