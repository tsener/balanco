# Balanco

<p align="center">
  <img src="assets/balanco-logo.png" alt="BALANCO in Hoover Dam-inspired Art Deco lettering" width="720">
</p>

[![Build](https://github.com/tsener/balanco/actions/workflows/build.yml/badge.svg?branch=main)](https://github.com/tsener/balanco/actions/workflows/build.yml)
[![License: GPL v3](https://img.shields.io/badge/license-GPLv3-blue.svg)](LICENSE)

**A Rust TCP/mTLS load balancer for long-lived IoT connections and WebSockets.** Balance-style commands, bounded connection handling, and optional HTTP header policies in one executable.

## Where it fits

- **Device gateways:** terminate device mTLS, distribute persistent TCP sessions, and optionally authenticate to workloads with upstream mTLS.
- **WebSocket fleets:** retain established sessions while devices reconnect; transform headers during HTTP Upgrade, then tunnel bytes directly.
- **Small proxy deployments:** two runtime workers by default, explicit connection/setup limits, bounded relay buffers, and a raw TCP path that bypasses HTTP parsing.
- **Workload integration:** add trusted forwarding headers, rewrite Host, remove response fields, or compile custom Rust header hooks into the binary.
- **Kubernetes Ingress (main):** watch namespace-scoped Ingresses, Services, EndpointSlices and TLS Secrets; update host/path routes and SNI identities without restarting pods.

Smooth weighted round-robin, priority failover and client-IP hashing select backends. Local `-i`/`-c` administration and a separate mTLS management API expose live controls. SNI certificates, PROXY v2, validated SIGHUP reloads, and per-leg TLS policies for classical-only, post-quantum-preferred, or post-quantum-required communications are supported.

Optional local GeoIP and first-request HTTP/WebSocket metadata steer regional backend selection. A separate Rust controller translates typed Jev/Laya choices into approved weight policies; region/capability restrictions stay under operator control.

## Install and run

### Docker

The multi-architecture image supports Linux AMD64 and ARM64, including AWS Graviton. Docker selects the matching image automatically. Both variants contain statically linked executables and run as a non-root user:

```sh
docker pull ghcr.io/tsener/balanco:v0.1.7
docker run --rm ghcr.io/tsener/balanco:v0.1.7 --version
```

To serve traffic, mount your configuration and certificates, provide a writable runtime directory, and publish the configured listener port. See the [container and Kubernetes deployment guide](deploy/README.md), or use the [Ingress controller bundle](deploy/ingress.md) for resource reconciliation. Ingress support requires a build after v0.1.1.

### Linux binary

Download [v0.1.7](https://github.com/tsener/balanco/releases/tag/v0.1.7) for Linux AMD64 or ARM64. Each archive includes `balanco`, `balanco-controller` and the license; no Rust runtime or shared libraries are required. Download the corresponding source archive too, then verify the downloaded archives before extracting (the other architecture is skipped):

```sh
arch=amd64 # Use arm64 for Graviton or other ARM64 Linux hosts.
release_url=https://github.com/tsener/balanco/releases/download/v0.1.7
curl -fLO "$release_url/balanco-linux-$arch-musl.tar.gz"
curl -fLO "$release_url/balanco-source.tar.gz"
curl -fLO "$release_url/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS && \
  tar -xzf "balanco-linux-$arch-musl.tar.gz" && \
  ./balanco --version
```

Supply your configuration with `./balanco --config /absolute/path/balanco.json`. Native macOS binaries are not included. For EKS Graviton node groups, use the [ARM64 Kubernetes overlay](deploy/README.md#graviton-nodes).

### Build from source

Container builds, GHCR publishing and a Kubernetes gateway bundle are described in the [deployment guide](deploy/README.md). For a local cluster, use the [k3s walkthrough](deploy/k3s.md).

Linux or macOS; Rust 1.90+, a C compiler and CMake for AWS-LC. On Debian/Ubuntu, install `build-essential cmake` first.

Inline Rust tests additionally require the OpenSSL command-line tool to generate temporary test certificates; no credentials are bundled in the repository.

```sh
git clone https://github.com/tsener/balanco.git
cd balanco
cargo build --locked --release
./target/release/balanco --config examples/tcp.json --check
./target/release/balanco --config examples/tcp.json
```

The sample forwards port 8080 to your services on ports 9001/9002, with 9003 as fallback. Balance-style launch works too:

```sh
./target/release/balanco -f -b 127.0.0.1 8080 127.0.0.1:9001 127.0.0.1:9002
./target/release/balanco -b 127.0.0.1 -c 'show' 8080
```

Start with [TCP](examples/tcp.json), [two-leg mTLS](examples/mtls.json), [HTTP headers](examples/http1.json) or [management API](examples/management.json). TLS examples contain placeholder paths; supply your own certificates and keys.

## Documentation

- [Operations, TLS, reloads and live administration](docs/operations.md)
- [Application signing provider API](docs/signing-providers.md)
- [Let's Encrypt/Certbot renewal and systemd deployment](docs/acme.md)
- [HTTP header rules and compiled plugin API](docs/http-plugins.md)
- [Architecture and code call flow](docs/architecture.md)
- [Deployment and UML diagrams](docs/diagrams.md)
- [External weight decisions and routing API](docs/routing-api.md)
- [Jev/Laya routing controller](docs/routing-controller.md)
- [Shadow scaling pilot](examples/forecast-pilot/README.md)

**Status:** early software, not a production-capacity guarantee. TLS 1.2/1.3 only; no TLS 1.0/1.1, HTTP/2/3, OCSP stapling, embedded ACME client or dynamic plugin loader. HTTP hooks act on headers, not WebSocket payloads. CI builds and runs Linux AMD64/ARM64 binaries and containers on native runners. Ingress reconciliation is namespace-scoped; Gateway API and Ingress status publication are not implemented.

Licensed under [GPLv3](LICENSE). Inspired by Balance's CLI and routing model; the original C implementation is not included.
