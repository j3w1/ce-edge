# ce-edge

ce-edge lets a caller publish an expiring preview, manage a public site or connect a private hostname to a service. Each caller uses a restricted SSH key. The gateway checks the caller’s permissions, updates the route and asks a separate machine to verify the result. A failed check after a change triggers rollback.

The gateway runs on Linux with Python 3.11 or later and uses only the Python standard library. Public routes use nginx. A separate private listener accepts Tailscale TCP forwarding on the service host. The client, gateway and independent observer need their own configuration before the first route change. See [Authority](#authority) for setup and the [caller contract](CONTRACT.md) for JSON requests and responses.

The [MIT-licensed source](LICENSE) includes no installer, enrolled callers, site data or credentials. To run the unit tests from the repository root, use `python3 -m unittest discover -s tests`. The [hosted workflow](.github/workflows/checks.yml) also exercises nginx, OpenSSL and sshd and checks the firewall rules in a separate network namespace. **Run the hosted scripts only on a disposable machine.** They create an account, install files and add a sudo rule on the runner.

## Caller contract

Run `ce-edge list --json` first. Each entry gives the owner, target, visibility, health path, expiry in Unix seconds, certificate reference and DNS mode. `last_verified` gives the Unix time of the successful outside test at the last change, or null if unknown. Use `ce-edge health` for the [gateway summary](CONTRACT.md#edgehealth) and `ce-edge health NAME` for a fresh outside check of your own route. Every command accepts `--check` and `--json`. Output is always JSON. A check validates and describes the request without writing route state, contacting upstreams or ordering certificates. Route checks take the same nonblocking exclusive lock as writers and may create its empty runtime file.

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

The client uses the pinned SSH alias `gateway` in `/etc/ce-edge/client.conf`. It supplies no remote command. Send one UTF-8 JSON object of at most 32 KiB and close stdin. Every operation except list and the gateway summary takes a lowercase `hostname` in `params`. Example request and response for an empty gateway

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

Keep the executable `forced` and Python modules under `/usr/local/lib/ce-edge`, and `ce-edge-rpc` in `/usr/local/bin`. All program, configuration and state paths including parent directories must be root-controlled and unwritable by callers. Keep `/var/lib/ce-edge` mode 0700. Use root-owned regular files. Do not reuse a general administration key.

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

A preview zone covers one free label below its suffix. Set up wildcard DNS and one wildcard certificate covering the zone, here in `/etc/ce-edge/certs/wildcard.example.com/`. Use a DNS name as the certificate folder identifier. Configure the observer once as shown below. The following example then needs no individual grant, certificate or observer entry.

```sh
ce-edge preview open demo.preview.example.com --to 20001 --hours 2 --health-path /ready
```

A zone authorizes only expiring public previews. Nested zones must share the same owner. The zone fixes the owner and upstream IPv4 address. Its two inclusive port bounds must lie within 20000–20999. An exact entry always takes precedence. Omitting an exact entry under a zone lets the zone owner use that label unless it appears in the zone’s `reserved` list.

Use `{"kind":"reserved","owner":null}` on an exact hostname to block every caller inside or outside a zone. It takes no targets or other fields. There is no `disabled` flag. Remove any active gateway route before reserving its name. The gateway checks drift and replaces or removes only its own nginx file, `70-gateway.conf`. Other site files remain under their existing management.

For a permanent site, review the full `--check` plan. Only after the gateway owner approves that exact plan may the trusted local operator write the decoded `result.approval` string, including its final newline, to `/var/lib/ce-edge/approved.json` with mode 0600. The gateway compares the operation and exact before and after entries, then consumes the file once after preflight succeeds and before saving the rollback snapshot. A later failure still spends that approval. Removal and undo of sites require their own approvals. There is no remote approval operation.

## Reading gateway status

The summary reads the installed numeric version from `/usr/local/lib/ce-edge/VERSION`, nginx state and configuration, local certificate end dates, the loaded gateway firewall table and the running kernel's modules. The optional legacy wildcard checks read `/var/lib/ce-dev-tls/live/current/fullchain.pem` and `ce-dev-tls.timer`. The expiry check covers only previews managed by `gateway-expire.timer`. The most recent successful service completion comes from a fixed service-manager journal query. Missing evidence stays null. No diagnostic text, peer addresses or certificate contents are returned.

## Changes and recovery

A fresh installation creates `/var/lib/ce-edge/routes.json` once with `{"schema":"ce-edge-routes/v1","routes":{},"previous":{}}` and never overwrites an existing list.

`/var/lib/ce-edge/routes.json` holds the current routes and one previous entry per name. The hostname is also its stable ID. Under `/run/ce-preview-edge.lock`, the gateway checks the policy and managed files, tests a public upstream, asks the pinned observer to confirm the current binding or absence, saves the old bytes in `rollback.json`, replaces the registry and generated files, runs `nginx -t`, reloads and checks nginx, then tests from outside. Failure restores the files and reloads the old configuration. Before clearing the snapshot the observer verifies the restored public digest at the reserved `/.well-known/gateway-configuration` path, the fixed private TLS binding, or an explicit unknown-name alert for absence. This check is independent of application health. A failed restoration leaves the snapshot in place and blocks route work. The local `gateway-expire.timer` retries interrupted recovery before sweeping deadlines. If DNS cannot resolve an expired name, the sweep reports failure and continues with later entries. The HTTPS listener refuses expired previews even if the sweep fails. Undo preserves original deadlines. The registry allows 256 names including removed routes that can still be restored. A new name can reuse a removed preview’s slot after its deadline.

Use `gateway-map.conf` in nginx's HTTP context and `default.conf` only on a fresh listener without an existing default deny rule. The generated file is `/etc/nginx/conf.d/70-gateway.conf`. Reserve these names exclusively for this gateway. Public upstreams use HTTP at the exact granted address. Provision public certificates separately under `/etc/ce-edge/certs/NAME/{fullchain.pem,privkey.pem}`. No wildcard renewal, migration of existing vhosts or live traffic switch is performed by this tree.

For the independent probe, pin SSH alias `observer` in `/etc/ce-edge/observer.conf`. On both SSH aliases set explicit HostName, User, IdentityFile and UserKnownHostsFile with the verified host key. Use a restricted observer key forced to `/usr/bin/python3 -I /usr/local/lib/ce-edge/observer.py` on a separate host with public and tailnet reachability. Give that account its own protected `/etc/ce-edge/observer.json` (root-owned and readable by the observer) mapping each name to its approved health path, visibility and pinned listener addresses. For example

```json
{
  "web.example.com":{"health_path":"/ready","private":false,"addresses":["192.0.2.3"]},
  "*.preview.example.com":{"private":false,"addresses":["192.0.2.3"]}
}
```

An observer zone accepts exactly one label and a validated health path from the gateway. Exact entries override it and require their own fixed path. Observer zones confer no route ownership. Use the same fields for a private entry or zone, with `private` true and the actual Tailscale listener addresses in canonical form. Every connection must reach one of the pinned addresses, including removal checks. The probe requires trusted HTTPS and a successful response. Public routes must also return the new route digest. Private names must resolve to a Tailscale peer. Removal requires an explicit TLS unknown-name alert. Timeouts and certificate errors fail the change. A DNS change or cached response is insufficient evidence.

## Private door and certificates

On the service host, `gateway-door.socket` accepts only loopback TCP 443. Use a single Tailscale TCP forward with PROXY v2. The listener verifies the connecting socket's root UID via Linux socket diagnostics before reading it, validates the original Tailscale source and selects a certificate and Unix socket by exact SNI. The backend receives the original addresses and the validated authority in a fresh PROXY v2 header. It must enforce that authority against HTTP Host and trust only the protected socket.

Each `/etc/ce-edge/door.d/*.json` describes a single host, for example

```json
{"name":"chat.example.com","certificate":"chat.example.com","socket":"/run/chat/web.sock"}
```

The route writer needs an atomic, root-controlled view of this same drop-in directory on the service host. A separate host needs that integration before activating private routes. The observer must reach the changed listener during the transaction. Mount or transfer of private configuration is outside this build. Keep the TLS keys on the service host and separate the private listener from the public nginx bind.

The grant's private names form the signing allowlist. Generate the key at the caller and send a signed P-256 CSR with an empty subject or the matching CN and only one DNS SAN. The signer uses lego 5 under `/run/ce-dev-tls.lock`, checks the configured resolvers with dig and verifies the resulting public key, exact name, trust and remaining validity with OpenSSL. Each name has its own order store and phase marker under `/var/lib/ce-edge/signer`. The requester receives the chain and handles renewal and installation of the matching pair. A check does no ordering.

Use `/etc/ce-edge/tls.json` with an `email` and one to three `resolvers` such as `["192.0.2.53:53"]`. Supply only `NAMECHEAP_API_USER` and `NAMECHEAP_API_KEY` in a root-owned mode 0600 `/etc/ce-edge/credentials.json` outside the source tree. DNS credentials stay on the signer.
