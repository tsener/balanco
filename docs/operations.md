# Operations

## Configuration and sizing

Use `balanco --help` for Balance-style arguments, or `--config FILE` for JSON. Unknown JSON fields are rejected. `--check` validates configuration and loads TLS files without binding the workload listener; it does not verify peer reachability or acceptance of the certificate chain.

| Setting | Default | Purpose |
| --- | --- | --- |
| `workers` | 2 | Tokio worker threads; OS/cgroup controls impose a CPU budget |
| `max_connections` | 10000 | Accepted sessions, including setup |
| `max_handshakes` | 128 | Concurrent setup when either leg uses TLS |
| `buffer_bytes` | 4096 | Raw relay buffer per direction |
| `connect_timeout_ms` | 2000 | Each backend TCP/TLS attempt |
| `handshake_timeout_ms` | 5000 | Frontend TLS setup |
| `establishment_timeout_ms` | 10000 | Total backend setup budget |
| `failure_cooldown_ms` | 1000 | Passive establishment-failure cooldown; zero disables it |
| `drain_timeout_ms` | 30000 | Graceful shutdown deadline |
| `idle_timeout_ms` | absent | Optional application inactivity deadline |

Connections beyond `max_connections` are rejected. When TLS setup is saturated, accepted clients wait for a `max_handshakes` slot under that same connection cap. Queueing and frontend TLS share `handshake_timeout_ms`; upstream establishment keeps its own deadline. Waiting clients use sockets and connection tasks, but do not allocate frontend TLS state until admitted. Setup slots are released once the upstream is established, so established streams do not consume them. Ordinarily each session needs two sockets; size file descriptors, TLS state and kernel buffers as well as relay memory. Numeric validation ceilings are not capacity guarantees. JSON backend addresses are numeric; positional CLI names resolve at startup without periodic DNS refresh.

Each backend supports `address`, `weight` (default 1; zero disables assignments), `priority` (smaller values first), and `max_connections` (zero means no additional cap). Optional `region` and `capabilities` supply operator-defined placement metadata. Set `server_name` on every backend when upstream TLS is enabled. An established session stays with its backend for its lifetime. See the [routing API](routing-api.md) for GeoIP, HTTP/WebSocket selection and configuration-only placement constraints.

Balanco requests a 16,384-entry listener backlog, capped on Linux by `net.core.somaxconn`. Keep the setup limit small enough to leave CPU time for established streams; increasing it can worsen latency during reconnect storms. Monitor admission rejections, setup deadline failures, SYN cookies, listener drops, retransmissions and memory together. Devices should use reconnect backoff with jitter.

## TLS and certificates

See [two-leg mTLS](../examples/mtls.json). `tls.client_ca` makes device certificates mandatory. Without it, frontend TLS does not require client certificates. Device admission accepts valid chains to that CA; per-device authorization, revocation lists and certificate-subject routing are not implemented.

`upstream_tls.ca` supplies explicit backend trust. `cert` and `key` together authenticate Balanco to workloads. Backend `server_name` controls certificate verification and TLS SNI independently of HTTP Host rewriting. No insecure verification switch is provided.

TLS supports 1.2/1.3 through rustls/AWS-LC. Each TLS block accepts `key_exchange`: `classical`, `hybrid_preferred` (default), `hybrid_required`, or `post_quantum_required` (the last two are TLS 1.3 only). Hybrid uses X25519 + ML-KEM-768; `post_quantum_required` uses ML-KEM-768 alone and offers no classical key-exchange fallback. Pure ML-KEM TLS support is opt-in and has narrower peer compatibility, so enable it only when every client and server supports the MLKEM768 group.

Each TLS block can use a combined `policy`:

- `classical_only` permits only classical key exchange and certificate signatures.
- `post_quantum_preferred` offers hybrid X25519 + ML-KEM-768 first and advertises ML-DSA signatures first, with classical fallback when a peer or configured identity needs it.
- `post_quantum_required` requires ML-KEM-768 alone and ML-DSA-44/65/87 signatures, with no classical fallback.

The two post-quantum policies require TLS 1.3. Required mode needs ML-DSA certificates and keys, and peers must support compatible ML-DSA certificates and chains. Trust anchors still come from the configured CA store. Set `policy` on each TLS leg independently. For fine-grained control, omit `policy` and configure `key_exchange` and `signature_authentication` separately; the combined policy cannot be mixed with those fields. Resumption and 0-RTT are disabled.

Set a combined policy on each TLS leg independently. For example, to require post-quantum key exchange and ML-DSA signatures for both device-facing and backend-facing TLS in [mtls.json](../examples/mtls.json):

```json
{
  "tls": { "policy": "post_quantum_required" },
  "upstream_tls": { "policy": "post_quantum_required" }
}
```

Balanco terminates frontend TLS and creates a separate backend TLS connection. Configure each leg according to its peers; application data is decrypted inside Balanco between those connections, so this provides hop-by-hop TLS protection rather than end-to-end encryption.

Add `tls.sni_certificates` entries with `names`, `cert`, `key` for exact names or one-label wildcards such as `*.devices.example`. Top-level `cert`/`key` remain the no-SNI fallback. Unknown SNI also falls back unless `reject_unknown_sni` is true. TLS 1.0/1.1 and automatic OCSP stapling are unavailable.

Certificate paths are relative to the process working directory; prefer absolute paths. Use an external ACME issuer, cert-manager or DNS-01 automation (including Cloudflare tooling) to issue and renew certificates. See the [Certbot integration](acme.md) for DNS-01/HTTP-01 issuance, key permissions and a validated systemd deploy hook. Balanco has no embedded issuer or provider credentials. Publish a complete versioned bundle atomically, then send SIGHUP. Established sessions keep their previous trust decision.

## Reload and shutdown

```sh
kill -HUP PID   # Validate and publish updated file config and TLS material
kill -TERM PID  # Stop accepting and drain until drain_timeout_ms
```

With positional launch, SIGHUP reloads TLS files only. File reloads may replace data listen endpoints, backends, TLS identities and HTTP configuration. Worker count, admission limits, control socket and management listener settings require a restart; incompatible reloads are rejected. File reload replaces live API overrides. Failed preparation retains active configuration; no automatic file watcher is included.

## Local administration

Match the original listener address/port or use the same config file:

```sh
balanco -b 127.0.0.1 -i 8080
balanco --config examples/tcp.json -c 'show'
balanco --config examples/tcp.json -c 'group 0; disable 1; show'
```

`help` lists commands, including `show`, `group`, `enable`, `disable`, `create`, `maxc`, `weight`, `rr`, `hash`, `reset` and MRTG counters. Newly created channels start disabled. Commands use group-local channel indices. Changes are in memory; persist desired settings in JSON. The control socket and its parent are owner-only and peer credentials are checked. This replaces Balance's shared-memory control mechanism; daemonization is not implemented.

## mTLS management API

Linux instances may share a data IP/port with `reuse_port: true`, while each binds a different `management.listen` address/port and a unique `control_socket`. For example, all replicas can use data `0.0.0.0:8443`, APIs `127.0.0.1:9441`, `:9442`, `:9443`, and control sockets `/run/balanco/instance-1.sock`, etc. Each API has its own certificate allowlist and independent state. A port collision fails startup and leaves existing instances intact.

`SO_REUSEPORT` distributes TCP flows before TLS/SNI or HTTP is parsed. Shared-port replicas must accept the same workload/client population; this is not per-tenant dispatch. Keep their data-plane TLS and routing policies compatible. API changes affect only the addressed process; a controller must publish separately to each replica. Limits, cooldown, counters and round-robin state are per process, and no fleet-wide atomic update or shared connection cap is provided.

[management.json](../examples/management.json) declares a separate HTTPS listener, required client CA, and exact leaf-certificate allowlist with `admin` or `read_only` roles. Give each operator/automation its own identity. A CA-trusted but unlisted client is denied. This is certificate authentication, not MFA or Kerberos.

```sh
curl --cacert management-ca.pem --cert operator.pem --key operator.key \
  https://localhost:9443/v1/status
curl --cacert management-ca.pem --cert operator.pem --key operator.key \
  -H 'Content-Type: application/json' \
  --data '{"group":0,"command":"disable 1"}' \
  https://localhost:9443/v1/command
```

`GET /v1/status` reads backend state. `POST /v1/command` runs a command with role checks. [HTTP plugin management](http-plugins.md) adds `GET /v1/http` and admin-only `PUT /v1/http/rules` with `expected_generation`. Requests have bounded sizes/deadlines and are audited without logging rule values. Keep this listener on a restricted management network.

`GET /v1/tls/capabilities` reports the active TLS crypto backend's supported key-exchange groups, signature schemes, and cipher suites. The equivalent local control command is `tls-capabilities`. TLS policy setup fails if its required algorithms are not available in the configured backend. Application-level BLS/FROST/threshold ECDSA integrations use the separate [signing provider API](signing-providers.md); that API does not provide a built-in custody adapter.

The [external routing API](routing-api.md) adds versioned, expiring backend-weight profiles with IP/TLS/SNI matching, status, preview and admin-only replacement/clear operations.

## Client metadata and observability

`proxy_protocol_v2: true` sends original socket addresses before backend TLS or application bytes. The backend must explicitly support PROXY v2 before its own protocol handshake; an ordinary TCP/TLS listener will fail. Mixed address families are rejected.

Periodic stderr statistics report accepted/rejected/completed/failed sessions. Live administration also exposes per-channel counters. No Prometheus endpoint is included. Avoid `-p`/`packet_dump` in deployments: it prints plaintext application data. Debug logs and captures may contain sensitive metadata.
