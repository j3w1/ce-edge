# ce-edge/v1 caller contract

One SSH session carries one JSON request and one JSON answer. The wire version is independent of the installed software version. The nine operations below are the entire interface.

## Connection and authority

The reference client runs the following fixed command with the request on stdin. The final argument is the SSH destination. Send no remote words, shell script, subsystem or terminal request.

```sh
/usr/bin/ssh -F /etc/ce-edge/client.conf -T -oBatchMode=yes -oStrictHostKeyChecking=yes -oIdentitiesOnly=yes -oIdentityAgent=none -oForwardAgent=no -oForwardX11=no -oClearAllForwardings=yes -oControlPath=none gateway
```

Pin the destination, dedicated account, identity file and verified host key in the protected client configuration. A broker that already pins these values directly may keep its stronger isolation and SSH options. It must enable stdin for the JSON payload and omit the old remote command. Never fall back to a general-purpose key.

Each account has its own restricted key. For caller `team`, the administrator prefixes the public key with `restrict,command="/usr/local/lib/ce-edge/forced team"`. This wrapper refuses a supplied command and invokes only `/usr/bin/sudo -n -- /usr/local/bin/ce-edge-rpc --caller team`. Sudoers permits just that exact invocation for this account. See [Authority](README.md#authority) for account and file protections.

The forced argument supplies the owner. It is a lowercase DNS label. An enrolled caller may list all routes. The empty-parameter health summary is also readable by every enrolled caller. Every named operation checks the caller’s grant. Exact entries take precedence over [preview zones](README.md#authority). An exact reservation with `kind` set to `reserved` and `owner` set to null denies every named operation to every caller. An exact grant fixes kind, allowed targets and health path. A zone allows only expiring public previews one label below the suffix, excluding reserved labels. Private names, signing and permanent sites require exact grants. There is no ability to claim an unassigned name, change an owner, grant permissions, supply configuration text, change DNS records or run arbitrary commands.

## Envelope and types

Send a single UTF-8 JSON object of at most 32,768 bytes, then close stdin within 10 seconds. Duplicate keys, nonfinite numbers, extra fields and extra objects are refused. Property order is immaterial.

| Request field | Type and meaning |
| --- | --- |
| `api_version` | Required string `ce-edge/v1` |
| `op` | Required operation string from the sections below |
| `params` | Required object containing exactly the fields shown for the operation |
| `check` | Optional JSON boolean, default `false`. True validates and plans without changing gateway state, reloading, probing or placing an order. Taking the shared lock can create the empty runtime lock file `/run/ce-preview-edge.lock` |

A successful reply has `api_version`, `ok: true` and a `result` object. A refusal has `api_version`, `ok: false` and an `error` string. Check the envelope and the operation's result even on SSH exit zero. A caller should bound stdout, reject malformed or mismatched replies and ignore any future extra response fields. A transport failure, timeout, missing reply or unreadable answer leaves the outcome unknown. Reconcile against the list and a live probe before retrying a write. Repeating a preview can extend it, repeating undo can reverse it, and repeating a signing request can place another order.

### Route fields

| Field | Values |
| --- | --- |
| `hostname`, `id` | Same lowercase fully qualified ASCII DNS name, 2 or more labels, total length at most 253, no wildcard or trailing dot. Labels are 1–63 letters, digits or internal hyphens. The final label starts with a letter. Only `hostname` is sent in requests |
| `owner` | Caller label from the grant |
| `kind`, `visibility` | `preview` or `site` with `public`, or `private` with `tailscale` |
| `target` | Granted IPv4 address and decimal port for HTTP, or a fixed private Unix socket as specified below |
| `health_path` | Health path starting with `/`, at most 256 characters, letters, digits, slash, dot, underscore and hyphen only, no `..`. The normalized path `/.well-known/gateway-configuration` is reserved |
| `expires_at` | Integer Unix seconds for previews, otherwise JSON null |
| `certificate` | Certificate folder identifier. Exact grants use the hostname and zone previews use the zone’s shared certificate identifier |
| `dns` | Object `{"mode":"external"}`. No DNS write is implied |

### Route changes

All six route changes use the same result shapes. With `check:true` the result has `operation` (the requested op), `before` and `after` (route objects, null for absence), and `undo` (the string `route.undo`). A site plan also returns `approval`, an opaque JSON string including a final newline. Only a trusted local operator may store the decoded bytes in the one-use approval file after the owner's tap, as specified in [Authority](README.md#authority). This applies to adding, replacing, removing and undoing a site. A check never grants permission. Even a failed attempt may consume approval.

On apply, `changed` is the hostname, `after` is the exact saved entry or null for absence, and `undo` is `"route.undo"`. Public changes report `"tested": ["nginx", "gateway"]`. Private changes report `"tested": ["nginx"]` because their listener runs on the service host. The gateway refuses duplicate active targets and unchanged entries.

The gateway checks the current public binding or absence locally, saves the old registry and files, writes the projections, validates and reloads nginx and tests the public change on its own HTTPS listener. It verifies the certificate for the real name, the health response and the route digest. Removal requires an explicit TLS unknown-name alert. Failure triggers restoration and local confirmation of the old public binding or absence.

After a confirmed set, the reference client opens the real HTTPS hostname at `after.health_path`. For private routes it checks that the connected peer is in a Tailscale address range before sending HTTP. It requires a trusted certificate, a 2xx response and, for public routes, the matching `X-Gateway-Route` digest. The digest is lowercase SHA-256 hex of the route encoded as compact JSON with sorted keys and a final newline.

If that check fails, the client reads `route.list`. Only an exact match with `after`, including expiry, allows one `route.undo` attempt. Serialize writers for each name because the list and undo are separate requests. Site undo still needs its own approval. The client exits nonzero with `ok: false`, `error: "real address check failed"` and `undo` holding the undo reply or null if skipped. An unknown outcome requires reconciliation. No automatic undo follows a check, removal, undo, refusal or unclear set result.

## Operations

Each pair of lines below gives a request and its answer. The examples are independent. The signing example abbreviates PEM content.

### route.list

Send empty `params`. With either check value, `routes` is an unordered array of all active registry entries, including any expired preview awaiting cleanup. `last_verified` maps each hostname to Unix seconds at its last verified change or null when untested or unknown. New private changes leave it null. It does not track later health checks. An empty registry returns `{"routes":[],"last_verified":{}}`.

```jsonl
{"api_version":"ce-edge/v1","op":"route.list","params":{}}
{"api_version":"ce-edge/v1","ok":true,"result":{"routes":[{"id":"web.example.com","hostname":"web.example.com","owner":"team","kind":"preview","visibility":"public","target":"192.0.2.1:20000","health_path":"/ready","expires_at":1800007200,"certificate":"web.example.com","dns":{"mode":"external"}}],"last_verified":{"web.example.com":1800000000}}}
```

### route.preview.set

Send `hostname`, `target` as a granted IPv4:port string or a five-digit port string resolving to exactly one grant, and `ttl_hours` as an integer from 1 through 168. Preview ports are 20000–20999. A zone further restricts the port to its configured inclusive range and the address to its single host. Expiry is computed from gateway time at apply. This creates or replaces one preview.

On both check and apply, `health_path` is optional. Send the validated manifest path on both requests. A zone uses the supplied path or defaults to `/`. An exact grant uses its configured path and refuses a supplied path that differs. The plan returns the effective path in `after.health_path`.

```jsonl
{"api_version":"ce-edge/v1","op":"route.preview.set","params":{"hostname":"web.example.com","target":"192.0.2.1:20000","ttl_hours":2,"health_path":"/ready"}}
{"api_version":"ce-edge/v1","ok":true,"result":{"changed":"web.example.com","tested":["nginx","gateway"],"undo":"route.undo","after":{"id":"web.example.com","hostname":"web.example.com","owner":"team","kind":"preview","visibility":"public","target":"192.0.2.1:20000","health_path":"/ready","expires_at":1800007200,"certificate":"web.example.com","dns":{"mode":"external"}}}}
```

### route.preview.close

Send only `hostname`. Removes an existing preview. An absent entry is an error.

```jsonl
{"api_version":"ce-edge/v1","op":"route.preview.close","params":{"hostname":"web.example.com"}}
{"api_version":"ce-edge/v1","ok":true,"result":{"changed":"web.example.com","tested":["nginx","gateway"],"undo":"route.undo","after":null}}
```

### route.site.set

Send `hostname` and `target` as an exact granted IPv4:port string, port 1–65535 without leading zeros. This creates or replaces a permanent public HTTP upstream. The example assumes the matching approval was already deposited.

```jsonl
{"api_version":"ce-edge/v1","op":"route.site.set","params":{"hostname":"site.example.com","target":"192.0.2.2:8080"}}
{"api_version":"ce-edge/v1","ok":true,"result":{"changed":"site.example.com","tested":["nginx","gateway"],"undo":"route.undo","after":{"id":"site.example.com","hostname":"site.example.com","owner":"team","kind":"site","visibility":"public","target":"192.0.2.2:8080","health_path":"/","expires_at":null,"certificate":"site.example.com","dns":{"mode":"external"}}}}
```

### route.private.set

Send `hostname` and `target` as the single granted Unix socket path. It must match `/run/(?:[a-zA-Z0-9_-]+/)+[a-zA-Z0-9_-]+\.sock` in full and be shorter than 108 characters. The gateway writes a private listener entry only. A conflicting name in another listener file blocks both set and restoration with `door drift`. The example shows a check.

```jsonl
{"api_version":"ce-edge/v1","op":"route.private.set","check":true,"params":{"hostname":"chat.example.com","target":"/run/chat/web.sock"}}
{"api_version":"ce-edge/v1","ok":true,"result":{"operation":"route.private.set","before":null,"after":{"id":"chat.example.com","hostname":"chat.example.com","owner":"tools","kind":"private","visibility":"tailscale","target":"/run/chat/web.sock","health_path":"/ready","expires_at":null,"certificate":"chat.example.com","dns":{"mode":"external"}},"undo":"route.undo"}}
```

### route.remove

Send only `hostname`. Removes an existing route of any kind. Use the preview-specific close when the caller must never remove a different kind.

```jsonl
{"api_version":"ce-edge/v1","op":"route.remove","params":{"hostname":"chat.example.com"}}
{"api_version":"ce-edge/v1","ok":true,"result":{"changed":"chat.example.com","tested":["nginx"],"undo":"route.undo","after":null}}
```

### route.undo

Send only `hostname`. Restores the previous value or absence for that name, subject to current grants, approval and destination checks. Only one prior value is saved. The registry reserves capacity for up to 256 distinct active or undoable names. Only a new name can be refused for lack of space. A removed preview stops reserving space at its original deadline. The original deadline is preserved and an expired preview cannot be restored.

```jsonl
{"api_version":"ce-edge/v1","op":"route.undo","params":{"hostname":"web.example.com"}}
{"api_version":"ce-edge/v1","ok":true,"result":{"changed":"web.example.com","tested":["nginx","gateway"],"undo":"route.undo","after":null}}
```

### edge.health

Send empty `params` for a read-only gateway summary. This form is available to every enrolled caller. It returns the following fixed fields directly in `result`. Use JSON null for an unreadable observation, never infer success. With `check:true` live observations are null. Times are integer Unix seconds.

| Summary field | Type and meaning |
| --- | --- |
| `version` | Installed gateway software version string in numeric major.minor.patch form, or null. Use the envelope for API compatibility |
| `nginx_running`, `nginx_config_valid` | Independent booleans or null for the service and configuration test |
| `certificates` | Array of objects with `hostname` from the route list and `expires_at` from the matching local certificate, or null for that date if unavailable. The entire array is null if route inventory cannot be read. A remote private listener's installed pair cannot be inferred from an order |
| `wildcard_expires_at` | Wildcard certificate end time or null |
| `renewal`, `expiry` | Each has `active` (timer boolean or null) and `last_success` (time of last recorded successful service completion or null). A scheduled trigger alone is insufficient |
| `firewall_loaded` | Boolean or null for the gateway rules being loaded |
| `kernel_restart_pending` | Boolean or null. True means the installed modules no longer include the running kernel |

```jsonl
{"api_version":"ce-edge/v1","op":"edge.health","params":{}}
{"api_version":"ce-edge/v1","ok":true,"result":{"version":"1.2.3","nginx_running":true,"nginx_config_valid":true,"certificates":[{"hostname":"web.example.com","expires_at":1893456000}],"wildcard_expires_at":1893456000,"renewal":{"active":true,"last_success":1800000000},"expiry":{"active":false,"last_success":1800000000},"firewall_loaded":false,"kernel_restart_pending":true}}
```

For an existing owned route send only `hostname`. Returns `route` and a boolean `tested`. A successful live gateway probe gives true. Private routes and `check:true` return false. This is a per-name check.

```jsonl
{"api_version":"ce-edge/v1","op":"edge.health","params":{"hostname":"web.example.com"}}
{"api_version":"ce-edge/v1","ok":true,"result":{"route":{"id":"web.example.com","hostname":"web.example.com","owner":"team","kind":"preview","visibility":"public","target":"192.0.2.1:20000","health_path":"/ready","expires_at":1800007200,"certificate":"web.example.com","dns":{"mode":"external"}},"tested":true}}
```

### cert.sign

Send `hostname` and `csr`, one ASCII PEM certificate request of at most 8192 bytes. Use a self-signed EC P-256 request with an empty subject or matching CN, exactly one DNS SAN equal to the granted private name, and no other requested extensions. Keep the key on the caller. A grant suffices before the route exists. A check returns `{"checked":"chat.example.com","ordered":false}`. Apply returns `hostname` and a PEM `chain` string. The client must verify the chain, key and name before installing. Allow for a long DNS order. The reference client timeout is 7300 seconds. There is no staging option or public certificate operation.

```jsonl
{"api_version":"ce-edge/v1","op":"cert.sign","params":{"hostname":"chat.example.com","csr":"-----BEGIN CERTIFICATE REQUEST-----\n...\n-----END CERTIFICATE REQUEST-----\n"}}
{"api_version":"ce-edge/v1","ok":true,"result":{"hostname":"chat.example.com","chain":"-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n"}}
```

## Errors

```jsonl
{"api_version":"ce-edge/v1","ok":false,"error":"not granted"}
{"api_version":"ce-edge/v1","ok":false,"error":"approval required"}
{"api_version":"ce-edge/v1","ok":false,"error":"rollback pending"}
```

The error string is diagnostic text. There are no numeric status codes or retry promises. Fail closed on unfamiliar reasons.

| Examples of `error` | Caller action |
| --- | --- |
| `forced command only`, `invalid caller`, `unknown caller`, `not granted`, `destination not granted`, `no unique grant for port` | Check account, key, grant and destination. The wrapper may also exit nonzero |
| `invalid request`, `duplicate key`, `invalid name` | Check version, operation, exact fields and types. Unsupported operations are refused |
| `approval required` | Obtain a fresh site plan and follow the approval process |
| `route list full` | Existing changes, expiry and undo remain available. Retry a new name once a slot is free |
| `no route`, `no prior route`, `no change`, `expired`, `destination already in use` | Read back the list and reconcile the requested state |
| `busy`, `interrupted`, `operation failed` | Reconcile before retry. Invalid JSON, failed subprocesses and transport errors inside the gateway can produce the generic failure |
| `nginx drift`, `door drift`, `route outside policy`, `rollback pending` | Stop route changes and request operator inspection. Recovery belongs to the gateway |
| `upstream failed`, `gateway test failed` | Inspect the target and local HTTPS listener, then read back the previous state |
| `invalid CSR`, `one matching SAN required`, `P-256 required`, `order failed`, `certificate check failed`, `no fresh certificate` | Never install a partial reply. Diagnose the request or signing outcome before another order |
