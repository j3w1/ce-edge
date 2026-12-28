# ce-edge

ce-edge lets a caller publish an expiring preview, manage a public site or connect a private hostname to a service. Each caller uses a restricted SSH key. The gateway checks permissions and tests public changes on its own HTTPS listener. If a change fails, the gateway restores the old files. After a successful set, the client opens the real address and can request an undo.

The gateway runs on Linux with Python 3.11 or later and uses only the Python standard library. Public routes use nginx. A separate private listener accepts Tailscale TCP forwarding on the service host. The client and gateway need their own configuration before the first route change. See [Authority](#authority) for setup and the [caller contract](CONTRACT.md) for JSON requests and responses.

The [MIT-licensed source](LICENSE) includes no enrolled callers, site data or credentials. The [hosted workflow](.github/workflows/checks.yml) runs the unit tests, exercises nginx, OpenSSL and sshd, checks the firewall rules in a separate network namespace and tries a package in Docker. The container runs real nginx and TLS with simulated systemd timer controls. **Run the hosted scripts only on a disposable machine.** They create an account, install files and add a sudo rule on the runner.

## Numbered releases

Run **Cut release** on `main` in GitHub Actions. It selects the newest commit on the first-parent history with a successful push check, starting at `v0.1.0`. It tests a fresh install, an unnumbered upgrade, an update from the preceding release and recovery after interruptions. Until a release exists, it builds a synthetic older package. The workflow attests one archive and publishes a pre-release under a new tag. Run **Ship** on `main` with that tag to verify the asset and promote it to Latest.

If publication stops after creating a draft with a run marker, use **Re-run failed jobs** on that **Cut release** run. The publish job checks the tag, the run marker and the archive digest before completing the pre-release. This recovery starts once the draft exists. If the job stopped with only a reserved tag, the publish step reports the reservation failure.

Verify the downloaded archive before extracting it. Compare its SHA-256 with the release notes. For example, for the first version run

```sh
sha256sum ce-edge-0.1.0.tar.gz
gh attestation verify ce-edge-0.1.0.tar.gz --repo j3w1/ce-edge --source-ref refs/heads/main \
  --signer-workflow j3w1/ce-edge/.github/workflows/cut-release.yml --deny-self-hosted-runners
```

Extract the verified archive in a new root-controlled directory. In its top-level package directory, run `sha256sum --check --strict SHA256SUMS` and compare `VERSION` and `COMMIT` with the tag and its full commit ID. Keep this directory available for recovery.

### Install or update the gateway

Prepare the [grants](#authority), [path settings](#path-settings), certificates and [nginx listener](#changes-and-recovery) first. Use a running nginx with the connection map and default rejection already configured. Reserve an unused preview name and a reachable HTTP target granted to it. The listener must reject that name with an unknown-name TLS alert before the test. Check that no wildcard site answers for it. The test briefly exposes that target through the public listener. Set `NAME` and `TARGET` to those values. Run these commands as root from the verified package, stopping on any error.

```sh
scripts/install.py
scripts/check.py
scripts/switch-on.py "$NAME" "$TARGET"
```

Install stages the gateway files without changing the active program. Check verifies checksums, Python syntax, `/etc/ce-edge/paths.json` and nginx configuration, refusing before activation if `tls_lock` is missing or invalid and noting when optional wildcard or renewal settings are unset. Switch-on holds the route lock from backup through the final check. It updates the gateway program and expiry timer and runs `try.py` to open, test and remove the preview. The test reserves its name only in a copy of the registry, so it works even when all 256 live slots are taken. It leaves route history, deadlines, caller keys, SSH, the firewall, other sites, the client and the private listener alone.

To repeat the live test, run `scripts/try.py "$NAME" "$TARGET"`. A failed activation or live test triggers undo.

### Undo an installation

After an interruption, even after reboot, run `scripts/undo.py` as root from the same verified package before retrying. It restores the previous installation, including file groups and permissions, and reports the resulting version. Repeating undo is safe. The previous installation remains available until the next successful update.

- If a normal route change was interrupted, undo names the affected route and lists current routes. Run `python3 -I expire.py` as root from the verified package to recover the write and sweep expired previews, even if the timer is stopped (during a lock-name migration it locks both the package lock and the installed gateway's lock, skipping safely if either is busy). Then retry `scripts/undo.py`. Undo handles the installer's own interrupted test directly.
- If removing the last gateway would leave live routes unmanaged, undo lists their names and keeps the gateway, timer and recovery records. This also applies after a failed repeat test. Run `ce-edge list --json` on the client. Have each owner review and remove their routes with `ce-edge remove NAME`, following the site approval procedure where required. Then retry `scripts/undo.py`.

A route request still reading input when the gateway program is replaced or removed cannot write through the old program. If it reports `interrupted`, check the route list on the current installation before retrying.

During an update the pending record keeps the previous receipt until the new one is durable. If the trial is interrupted, undo checks that the HTTPS listener rejects the test name before clearing that record. If the listener still answers, correct the reload problem and run undo again. Leave the recovery files in place. Undo preserves unrelated sites added or edited since installation.

## Caller contract

Run `ce-edge list --json` first. Each entry gives the owner, target, visibility, health path, expiry in Unix seconds, certificate reference and DNS mode. `last_verified` gives the Unix time of the last change-time verification, or null when unknown. Private routes can retain a historical timestamp after an upgrade. New private changes leave it null. Use `ce-edge health` for the [gateway summary](CONTRACT.md#edgehealth) and `ce-edge health NAME` for a fresh gateway check of your own public route. Every command accepts `--check` and `--json`. Output is always JSON. A check validates and describes the request without writing route state, contacting upstreams or ordering certificates. Route checks take the same nonblocking exclusive lock as writers and may create its empty runtime file.

| Client | Wire operation | Extra parameters |
| --- | --- | --- |
| `ce-edge list` | `route.list` | No parameters |
| `ce-edge preview open web.example.com --to 20000 --hours 24` | `route.preview.set` | `target` string, `ttl_hours` integer from 1 to 168, optional `health_path` via `--health-path` |
| `ce-edge preview close web.example.com` | `route.preview.close` | |
| `ce-edge name add chat.example.com --to /run/chat/web.sock` | `route.private.set` | `target` socket |
| `ce-edge site add site.example.com --to 192.0.2.2:8080` | `route.site.set` | `target` IPv4 and port |
| `ce-edge certificate chat.example.com` | `cert.sign` | `csr` PEM from stdin |
| `ce-edge health` | `edge.health` | Empty parameters for gateway status |
| `ce-edge health web.example.com` | `edge.health` | |
| `ce-edge remove web.example.com` | `route.remove` | |
| `ce-edge undo web.example.com` | `route.undo` | |

The client uses the pinned SSH alias `gateway` in `/etc/ce-edge/client.conf`. Set explicit HostName, User, IdentityFile and UserKnownHostsFile with the verified host key. The client supplies no remote command. Send one UTF-8 JSON object of at most 32 KiB and close stdin. Every operation except list and the gateway summary takes a lowercase `hostname` in `params`. Example request and response for an empty gateway

```json
{"api_version":"ce-edge/v1","op":"route.list","params":{},"check":true}
```

```json
{"api_version":"ce-edge/v1","ok":true,"result":{"routes":[],"last_verified":{}}}
```

Refusals carry `ok: false` and a fixed `error` string. Treat SSH failure, missing replies or malformed replies as unknown outcomes. Read back before retrying. The version describes the wire contract independently of any machine release. DNS stays external. No DNS record writer is exposed.

## Authority

The administrator assigns each SSH identity its own unprivileged account with a root-controlled home, startup files, authorized keys and shell environment. Disable password authentication, user environment overrides, tunnels and all forwarding. Use only the restricted key on that account. The key line begins with

```text
restrict,command="/usr/local/lib/ce-edge/forced team"
```

Append the caller's public key. Give that account only the matching literal sudoers command, with no other sudo groups or wildcard arguments. For example

```text
gateway-team ALL=(root) NOPASSWD: /usr/local/bin/ce-edge-rpc --caller team
```

Keep the executable `forced` and Python modules under `/usr/local/lib/ce-edge`, and `ce-edge-rpc` in `/usr/local/bin`. Switch-on requests mode 0755 for a new program directory even under umask 077. Inherited access control lists can restrict access. Updates preserve existing directory permissions. On both fresh installs and updates, verify that the caller can traverse the directory to run `forced`. All program, configuration and state paths including parent directories must be root-controlled and unwritable by callers. Keep `/var/lib/ce-edge` mode 0700. Use root-owned regular files. Do not reuse a general administration key.

The complete name allocation in `/etc/ce-edge/grants.json` is checked before first use, replacement, signing, removal and undo. Give each destination to its intended caller only. Reserve names managed elsewhere with an ownerless exact entry. Each preview port must resolve uniquely in the grant. For example

```json
{
  "held.example.com": {"kind":"reserved","owner":null},
  "*.preview.example.com": {"owner":"team","kind":"preview","host":"192.0.2.1","ports":[20001,20999],"reserved":["account","admin"],"certificate":"wildcard.example.com"},
  "web.example.com": {"owner":"team","kind":"preview","targets":["192.0.2.1:20000"],"health_path":"/ready"},
  "site.example.com": {"owner":"team","kind":"site","targets":["192.0.2.2:8080"],"health_path":"/"},
  "chat.example.com": {"owner":"tools","kind":"private","targets":["/run/chat/web.sock"],"health_path":"/ready"}
}
```

A preview zone covers one free label below its suffix. Set up wildcard DNS and one wildcard certificate covering the zone, here in `/etc/ce-edge/certs/wildcard.example.com/`. Use a DNS name as the certificate folder identifier. The following example then needs no individual grant or certificate.

```sh
ce-edge preview open demo.preview.example.com --to 20001 --hours 2 --health-path /ready
```

A zone authorizes only expiring public previews. Nested zones must share the same owner. The zone fixes the owner and upstream IPv4 address. Its two inclusive port bounds must lie within 20000–20999. An exact entry always takes precedence. Omitting an exact entry under a zone lets the zone owner use that label unless it appears in the zone’s `reserved` list.

Use `{"kind":"reserved","owner":null}` on an exact hostname to block every caller inside or outside a zone. It takes no targets or other fields. There is no `disabled` flag. Remove any active gateway route before reserving its name. The gateway checks drift and replaces or removes only its own nginx file, `70-gateway.conf`. Other site files remain under their existing management.

For a permanent site, review the full `--check` plan. Only after the gateway owner approves that exact plan may the trusted local operator write the decoded `result.approval` string, including its final newline, to `/var/lib/ce-edge/approved.json` with mode 0600. The gateway compares the operation and exact before and after entries, then consumes the file once after preflight succeeds and before saving the rollback snapshot. A later failure still spends that approval. Removal and undo of sites require their own approvals. There is no remote approval operation.

## Reading gateway status

The summary reads the installed numeric version from `/usr/local/lib/ce-edge/VERSION`, nginx state and configuration, local certificate end dates, the loaded gateway firewall table and the running kernel's modules. Optional wildcard certificate and renewal checks read `wildcard_certificate` and `renewal_timer` (checking that `.timer` unit and its matching `.service` unit) from `/etc/ce-edge/paths.json`; when either key is unset, or when `/etc/ce-edge/paths.json` is missing or invalid, the summary reports null without probing it. While a preview zone is switched to [wildcard certificate renewal](#wildcard-certificate-renewal), the summary automatically reports the live certificate in use and `gateway-wildcard.timer` instead. The expiry check covers only previews managed by `gateway-expire.timer`. The most recent successful service completion comes from a fixed service-manager journal query. Missing evidence stays null. No diagnostic text, peer addresses or certificate contents are returned.

## Changes and recovery

A fresh installation creates `/var/lib/ce-edge/routes.json` once with `{"schema":"ce-edge-routes/v1","routes":{},"previous":{}}` and never overwrites an existing list.

`/var/lib/ce-edge/routes.json` holds the current routes and one previous entry per name. The hostname is also its stable ID. Under `/run/ce-edge.lock`, the gateway checks policy and managed files. For public routes it checks any new upstream and confirms the current binding or absence on local nginx. It saves the old bytes in `rollback.json`, replaces the registry and generated files, runs `nginx -t`, reloads and checks nginx, then tests the public change. Public changes report `"tested": ["nginx", "gateway"]`. Private changes report `"tested": ["nginx"]` because the private listener runs on the service host.

The gateway connects directly to `127.0.0.1:443` with the real hostname for SNI, certificate verification and HTTP Host. A new route must return a 2xx response at the health path and the exact route digest. A removal must produce a TLS unknown-name alert. A timeout or certificate error fails the check.

On failure the gateway restores the files and reloads the old configuration. Before clearing the snapshot it confirms the restored public digest at `/.well-known/gateway-configuration` or the unknown-name alert for absence. Recovery needs neither application health nor public DNS. Failed recovery leaves the snapshot in place and blocks route work. The local `gateway-expire.timer` retries interrupted recovery before sweeping deadlines. The HTTPS listener refuses expired previews even if the sweep fails. Undo preserves original deadlines. The registry allows 256 names including removed routes that can still be restored. A new name can reuse a removed preview’s slot after its deadline.

Use `gateway-map.conf` in nginx's HTTP context and `default.conf` only on a fresh listener without an existing default deny rule. The generated file is `/etc/nginx/conf.d/70-gateway.conf`. Reserve these names exclusively for this gateway. Public upstreams use HTTP at the exact granted address. Provision public certificates separately under `/etc/ce-edge/certs/NAME/{fullchain.pem,privkey.pem}`. Rollback restores routing files only. Keep the previous certificate and key valid at their configured paths throughout a change. Route changes perform no migration of existing vhosts or automatic live traffic switch.

**Serialize writes to each name through verification and any undo.** The list read and undo are separate requests. After adding or replacing a preview, site or private route, the client checks the real HTTPS address at the saved health path. Run it from a machine that can reach that address, including the tailnet for private names. For private routes the client checks the connected address against the Tailscale ranges before sending the health request. If verification fails, the client reads the list and requests one undo only if the entry still matches the set result. It exits with an error and reports the [undo outcome](CONTRACT.md#route-changes). Site undo still requires a separate approval.

## Private door and certificates

On the service host, `gateway-door.socket` accepts only loopback TCP 443. Use a single Tailscale TCP forward with PROXY v2. The listener verifies the connecting socket's root UID via Linux socket diagnostics before reading it, validates the original Tailscale source and selects a certificate and Unix socket by exact SNI. The backend receives the original addresses and the validated authority in a fresh PROXY v2 header. It must enforce that authority against HTTP Host and trust only the protected socket.

Each `/etc/ce-edge/door.d/*.json` describes a single host, for example

```json
{"name":"chat.example.com","certificate":"chat.example.com","socket":"/run/chat/web.sock"}
```

The gateway refuses a private addition or restoration if another drop-in already names that host. If interrupted recovery reports `door drift`, compare the drop-ins for the name in `rollback.json`, resolve the duplicate and retry recovery. The gateway leaves the snapshot and conflicting drop-in in place. The route writer needs an atomic, root-controlled view of this same drop-in directory on the service host. A separate host needs that integration before activating private routes. Mount or transfer of private configuration is outside this build. Keep the TLS keys on the service host and separate the private listener from the public nginx bind.

The grant's private names form the signing allowlist. Generate the key at the caller and send a signed P-256 CSR with an empty subject or the matching CN and only one DNS SAN. The signer uses lego 5 under the required `tls_lock` path from `/etc/ce-edge/paths.json`, checks the configured resolvers with dig and verifies the resulting public key, exact name, trust and remaining validity with OpenSSL. Each name has its own order store and phase marker under `/var/lib/ce-edge/signer`. The requester receives the chain and handles renewal and installation of the matching pair. A check does no ordering.

Use `/etc/ce-edge/tls.json` with only `email` and one to three `resolvers` such as `["192.0.2.53:53"]` so undoing an update to an earlier release keeps signing working. Supply only `NAMECHEAP_API_USER` and `NAMECHEAP_API_KEY` in a root-owned mode 0600 `/etc/ce-edge/credentials.json` outside the source tree. DNS credentials stay on the signer.

### Path settings

Configure `/etc/ce-edge/paths.json` as a root-owned regular file unwritable by callers. Unknown keys are rejected.

```json
{
  "tls_lock": "/run/example-tls.lock",
  "wildcard_certificate": "/etc/ce-edge/certs/wildcard.example.com/fullchain.pem",
  "renewal_timer": "example-tls.timer"
}
```

- `tls_lock` (required, no default): absolute path under `/run/` ending in `.lock` used by `cert.sign` and `ce-edge-wildcard` so TLS writers share one lock on the host. It must not use `/run/ce-edge.lock` or the retired route lock name. Both refuse when this file or key is missing or malformed, and `scripts/check.py` and `scripts/switch-on.py` refuse before activating an update.
- `wildcard_certificate` (optional, default null): absolute `.pem` or `.crt` path probed for `wildcard_expires_at` in `edge.health`. Leave unset or null to skip wildcard probing.
- `renewal_timer` (optional, default null): systemd `.timer` unit name probed for `renewal` in `edge.health` (its matching `.service` unit is queried for `last_success`). Leave unset or null to skip renewal probing.

### Wildcard certificate renewal

`ce-edge-wildcard` is a root-only local command for renewing one granted preview zone's wildcard certificate (`*.zone` and `zone`) with a fresh EC P-256 key kept on the gateway under `/var/lib/ce-edge/wildcard/<zone>/`. It uses the existing `/etc/ce-edge/grants.json`, `/etc/ce-edge/tls.json`, `/etc/ce-edge/credentials.json` and the `tls_lock` setting in `/etc/ce-edge/paths.json` (the same shared TLS lock used by `cert.sign`), with no new caller operation and no new credential.

1. **Staging order:** `ce-edge-wildcard stage preview.example.com` orders a staging certificate into `/var/lib/ce-edge/wildcard/preview.example.com/staging/` only. It changes no existing key, live link, certificate directory, site file, timer or nginx process.
2. **Live switch:** `ce-edge-wildcard switch preview.example.com` is a separate local step. It requires `/etc/ce-edge/certs/<certificate>` to be a symlink (or absent) and refuses directories or regular files, records the prior symlink target, orders a live certificate into `/var/lib/ce-edge/wildcard/preview.example.com/live/generations/<id>/`, atomically points `live/current` and `/etc/ce-edge/certs/<certificate>` to it under the route lock, runs `nginx -t` before reloading nginx and verifying the served certificate, enables and starts `gateway-wildcard.timer`, and restores the prior link on any failure.
3. **Revert:** `ce-edge-wildcard revert preview.example.com` restores the recorded prior `/etc/ce-edge/certs/<certificate>` target without writing into another store, runs `nginx -t` and reloads nginx with the same fallback on failure, and disables `gateway-wildcard.timer` when no other switched zone remains. If no previous target was recorded or the recorded target (or its certificate pair) is missing or depends on the link being replaced, revert refuses without changing the certificate link, nginx or the renewal timer. If a public route uses the zone and the prior certificate has expired or become untrusted, revert fails and keeps the valid certificate serving. After an interrupted switch or `rollback incomplete`, the switch record is kept on disk so running `switch` again completes recovery, or `revert` when a valid previous target was recorded.
4. **Daily renewal and status:** Installing a release places `gateway-wildcard.service` and `gateway-wildcard.timer` without enabling or starting the timer; `switch` enables it and `revert` disables it once the last switched zone is reverted. The timer runs `wildcard.py renew` daily, skips zones not linked to `live/current`, and renews active zones within 30 days of expiry. `edge.health` automatically reports the file nginx really uses and the active renewal timer after `switch` and after `revert` without manual edits. `scripts/undo.py` refuses to undo to a release without wildcard renewal while a zone is switched until `ce-edge-wildcard revert` is run.
5. **DNS record list check:** Before every `ce-edge-wildcard` order (`stage`, `switch`, `renew`), the gateway reads the domain's DNS record list and mail setting (`EmailType`) through the same Namecheap provider interface and `/etc/ce-edge/credentials.json`, saves them without credentials or keys under `/var/lib/ce-edge/wildcard/<zone>/<staging|live>/dns/`, and re-reads them just before ordering (refusing without placing an order if anything changed). After the order, it compares the list and mail setting against the saved copy, ignoring only this order's newly added `_acme-challenge` TXT records, and fails on any loss or change while naming the saved file and never rewriting DNS automatically. To repair a reported change manually, open the saved JSON file as root, set the domain's mail setting (`email_type`) back on the DNS provider's page if it changed, and restore the listed host records from the saved file before retrying.
