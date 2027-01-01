# eidbridge

[![CI](https://github.com/tomkabel/eidbridge/actions/workflows/ci.yml/badge.svg)](https://github.com/tomkabel/eidbridge/actions/workflows/ci.yml)

Self-hosted Go bridge from the Smart-ID RP API v3 to OpenID Connect. Unofficial and operator-controlled. No telemetry and no persistent personal authentication state by default.

> **Unofficial, community-maintained software. Not affiliated with, endorsed by or certified by the operators of Smart-ID, Mobile-ID, the Estonian ID-card or any EUDI Wallet.** Scheme names describe compatibility only and imply no endorsement, certification, assurance level or qualified trust-service status. Production use needs your own relying-party agreement with the scheme operator. See [legal stance](docs/legal.md).

**Status: pre-release.** Code is on `main`; nothing is released or published yet (no tag, GitHub Release, container image or PyPI package). No external security review has been done. See the [project overview](docs/project-overview.md) and the [planning index](_bmad-output/planning-artifacts/README.md).

## Try the fixture demo

Install Git and Docker Engine with the Compose v2 plugin (or Docker Desktop),
start Docker, and leave local ports **8080** and **8081** free. The first build
needs internet access to fetch base images, Alpine packages and Go dependencies.
After building, this fixture demo needs no phone, Smart-ID account or external
runtime service.

```sh
git clone https://github.com/tomkabel/eidbridge.git
cd eidbridge
docker compose up
```

Open **[http://localhost:8081](http://localhost:8081)**, select **Log in with eID
(demo)**, then **Show a QR code to scan with Smart-ID**. The built-in fixture
automatically approves the request; the QR may appear only briefly or be skipped.
If **Login confirmed** appears, click **Return to the service** to see the verified
synthetic claims. There is nothing to scan. The bridge listens on
**http://localhost:8080**; its demo issuer is **http://localhost:8080/demo**. Both
published ports bind only to loopback.

![Fixture demo: the sample relying party showing verified synthetic claims after an automatically approved Smart-ID login, including acr=demo and eid_env=demo.](docs/images/demo-fixture-claims.png)

*Fixture screenshot from a completed local synthetic login. These are test
claims, not a physical Smart-ID demo-app scan or a real person's identity.*

Stop with Ctrl+C, then remove the demo containers and ephemeral keys:

```sh
docker compose down -v
```

For rebuilds after source changes, use `docker compose up --build`. No environment
file or extra CA is required. For a proxy CA override, troubleshooting and the
screenshot's provenance, see the [demo guide](docs/demo.md).

## Public Smart-ID demo and native builds

The public Smart-ID demo is a separate, opt-in path. It needs internet access on
the host and phone, the **Smart-ID demo app**, and a real account registered in
that demo app. Stop the fixture stack before switching:

```sh
docker compose down -v
EIDBRIDGE_SMARTID_ENV=demo docker compose up
```

Visit http://localhost:8081 again and scan the QR with the demo app. See the
[public demo instructions and acceptance gate](docs/demo.md#public-smart-id-demo-opt-in).
**Human acceptance is unverified:** a physical demo-app QR scan showing claims
within five minutes still needs a person and device. The synthetic screenshot
does not satisfy that gate; the issue-14 PR must remain a draft until it is met.

To run without Docker now, build the bridge and sample RP from this checkout
using Go; follow the [native source instructions](docs/demo.md#run-from-source-without-docker).
The bridge builds as a single executable, while the sample RP is a separate
program and live demo use also needs the repository's trust files. **No release
binary is available yet.** Download/install instructions depend on the first
owner-approved release (issue #1); see [future release use](docs/demo.md#future-release-binary).

## Documentation

- [Demo quick start, native commands and acceptance status](docs/demo.md)
- [Legal stance and clean-room rules](docs/legal.md) · [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)
- [Security design and logging](docs/security.md) · [Personal data flow (for DPIAs)](docs/data-flow.md)
- [Configuration reference](docs/configuration.md) · [Doctor command](docs/doctor.md) · [Offline mock RP API](docs/mock.md) · [Maintenance runbook](docs/api-tracking.md) · [Changelog](CHANGELOG.md)
- IdP guides: [Keycloak](docs/idp/keycloak.md) · [Keycloak SPI](docs/idp/keycloak-spi.md) · [WordPress](docs/idp/wordpress.md) · [authentik](docs/idp/authentik.md) · [Zitadel](docs/idp/zitadel.md) · [Ory](docs/idp/ory.md) · [OpenID conformance results](docs/conformance.md)
- Relying-party examples: [Django and FastAPI](examples/README.md) · [Go demo RP](examples/demo-rp/main.go)
- [Implementation architecture](docs/architecture.md) · [Decision records](docs/adr/)

Security issues: see [SECURITY.md](SECURITY.md).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. See [NOTICE](NOTICE).
