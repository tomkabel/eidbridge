# Run the demo

The default Compose stack is a local fixture: it generates synthetic Smart-ID
responses inside the bridge and approves them automatically. It needs no phone,
Smart-ID account or external runtime service. The public Smart-ID demo is a
separate opt-in mode described below.

## Default Compose quick start

Prerequisites: Git, Docker Engine with Compose v2 and BuildKit (or Docker
Desktop), a running Docker daemon, a browser, and free loopback ports 8080 and
8081. The initial build needs internet access for the pinned Go base image,
Alpine packages and Go modules. A completed fixture build runs locally without
contacting Smart-ID. Build time depends on the host and network; it is not a
promise of a five-minute first build.

From a clean checkout, with no environment file or variables required:

```sh
git clone https://github.com/tomkabel/eidbridge.git
cd eidbridge
docker compose up
```

Open **http://localhost:8081**, click **Log in with eID (demo)**, then **Show a QR
code to scan with Smart-ID**. The fixture approves automatically, so the QR page
may be brief or skipped. If **Login confirmed** appears, click **Return to the
service**. The sample relying party then shows **Verified claims** with
`acr: demo` and `eid_env: demo`. Do not scan this fixture QR
with a phone.

| Component | Local address |
| --- | --- |
| Sample relying party | `http://localhost:8081` |
| Bridge | `http://localhost:8080` |
| OIDC demo issuer | `http://localhost:8080/demo` |
| Discovery document | `http://localhost:8080/demo/.well-known/openid-configuration` |

Use `localhost` in the browser, including the port. The configured issuer and
callback use that hostname; substituting a LAN address or `127.0.0.1` in the
browser changes the origin. Compose publishes both ports only on `127.0.0.1`.
The images run as UID/GID 65532 with read-only root filesystems, and the bridge's
demo signing keys live on tmpfs. Keys and in-memory login state are temporary.

Stop with Ctrl+C, then clean up:

```sh
docker compose down -v
```

This removes the demo containers and networks; built images and build cache
remain. Use `docker compose up --build` after changing source. To reset a failed
login, return to http://localhost:8081 and start again. If startup fails, inspect
`docker compose logs eidbridge demo-rp` and check whether the ports are occupied.
If you previously opted into the public demo or set `PRODUCTION=1`, unset those
overrides before trying the default fixture.

### Builds behind a proxy

The optional build secret defaults to the committed, zero-byte regular file
[`docker/empty-ca.crt`](../docker/empty-ca.crt). It adds no CA and needs no extra
filesystem entitlement. Standard TLS certificate verification stays enabled.

If Go dependency downloads need a proxy's CA, supply a PEM CA bundle containing
the required trust roots through the existing override. Keep the file inside
the checkout for builders that restrict filesystem access to the build context;
`extra-ca.pem` is ignored by Git:

```sh
EXTRA_CA_FILE=./extra-ca.pem docker compose up --build
```

The Dockerfiles use this secret for `go mod download` only. The Docker daemon's
registry trust and the builder's Alpine package access must already work; this
variable does not configure them or change runtime trust. No CA file is needed
for the default build on a network with normal public TLS trust.

## Public Smart-ID demo (opt-in)

This path contacts `https://sid.demo.sk.ee/smart-id-rp`. It needs internet access
from the bridge and phone, the **Smart-ID demo app** (separate from the production
app), and a real account registered in that demo app. Complete the scheme
operator's current demo-app setup before starting; a fixture identity is not a
phone account. Do not use a production or personal account for this demo.

Stop the fixture stack and explicitly select the public demo:

```sh
docker compose down -v
EIDBRIDGE_SMARTID_ENV=demo docker compose up
```

1. Open http://localhost:8081 on the computer and start **Log in with eID (demo)**.
2. Select **Show a QR code to scan with Smart-ID**.
3. Scan the displayed QR with the demo app, check the requested action, and
   approve using that demo account.
4. Click **Return to the service** if shown. Confirm the computer shows
   **Verified claims**, with `acr: demo` and `eid_env: demo`.

The phone communicates with the public Smart-ID demo service; the local web
ports stay on loopback. This mode uses the public demo relying party and the
repository's demo trust material. It remains demo mode, including the existing
demo-only certificate-status setting; it is not a production deployment.

To return to the fixture, stop the public demo with Ctrl+C and run:

```sh
docker compose down -v
EIDBRIDGE_SMARTID_ENV=mock docker compose up
```

### Physical scan record

A person scanned the QR with the Smart-ID demo app and approved the login on
2027-01-02. The bridge verified the response, and the sample relying party's code
exchange succeeded 20.7 seconds after the login started, within the five-minute
limit.

| Detail | Value |
| --- | --- |
| Revision | `aac65a73be324b10f0913c4a436f0a74208eb74e` |
| Phone | OnePlus CPH2609, Android 16 |
| App | Smart-ID demo 34.5.915 |
| Login started to response verified | 20.0 seconds |
| Login started to code exchange | 20.7 seconds (not including build/startup) |
| Runtime | Both images built from a clean clone, started with `podman run` 6.2.1 on ports 18080 and 18081 |

The times come from the bridge log, which does not record the claims page itself.
This run did not use `docker compose up`. CI covers that command with the fixture
only. No account data was recorded.

## Run from source without Docker

Install the Go toolchain required by [`go.mod`](../go.mod) (currently
`go1.27.5`; `GOTOOLCHAIN=auto` can download it). Initial builds need network access
for the toolchain and modules unless they are cached. Run these commands from
the repository root so relative `trust/` paths resolve correctly:

```sh
go build -trimpath -o bin/eidbridge ./cmd/eidbridge
go build -trimpath -o bin/demo-rp ./examples/demo-rp
```

In terminal 1, start the bridge with a temporary key directory and an explicit
fixture upstream. `serve --demo` alone defaults to the public Smart-ID demo,
unlike Compose:

```sh
demo_keys="$(mktemp -d)"
EIDBRIDGE_LISTEN=127.0.0.1:8080 \
EIDBRIDGE_ISSUER=http://localhost:8080 \
EIDBRIDGE_SMARTID_ENV=mock \
EIDBRIDGE_SMARTID_CERT_STATUS=none \
EIDBRIDGE_KEY_DIR="$demo_keys" \
EIDBRIDGE_DEMO_REDIRECT_URIS=http://localhost:8081/callback \
./bin/eidbridge serve --demo
```

In terminal 2, from the same checkout:

```sh
ISSUER=http://localhost:8080/demo \
BACKCHANNEL_HOST=localhost:8080 \
PUBLIC_URL=http://localhost:8081 \
LISTEN=127.0.0.1:8081 \
PRODUCTION=0 \
./bin/demo-rp
```

Open http://localhost:8081 and follow the same fixture steps. Stop both processes
with Ctrl+C. In terminal 1, remove the temporary demo keys:

```sh
rm -rf "$demo_keys"
```

For a native public-demo run, use `EIDBRIDGE_SMARTID_ENV=demo` instead of `mock`
and meet the phone/account prerequisites above. Keep the repository's `trust/`
directory available. See the [configuration reference](configuration.md) for
operator settings beyond this demo.

## Future release binary

**There is no published release, download artifact, container image or version
to install yet.** The first publication is gated on the owner decision in issue
#1. Build from source using the commands above today; no release-download or
package-install command is available.

The bridge is one native executable, but the sample relying party is a second
program. A future release's single-binary instructions must identify the actual
published OS/architecture artifact and its verification instructions before
giving a download command. The executable does not embed the live demo trust
directory: retain the matching `trust/` files and run from their parent directory,
or pass `--root /path/to/eidbridge-files` to resolve them. Once an approved
release exists, its bridge executable can replace the source-built bridge in
the native commands above; the sample RP and trust files are still needed for
this walkthrough. This describes future use, not a claim that an artifact has
been published.

## Fixture screenshot and provenance

![Fixture demo: actual sample relying party showing verified synthetic Smart-ID claims with acr=demo and eid_env=demo after automatic approval.](images/demo-fixture-claims.png)

`images/demo-fixture-claims.png` is a browser capture of this application's
unmodified **Verified claims** page after a complete local fixture login. The
identity is the built-in synthetic test identity; the page contains decoded
claims, not a bearer token, signed ID token, client secret or real user's data.

| Capture detail | Value |
| --- | --- |
| Captured at | 2027-01-01 23:56:45 UTC |
| Browser | Chromium 159.0.8154.112, headless, fresh temporary profile |
| Driver | Puppeteer Core 25.8.0 |
| Viewport / PNG | 1120 × 1060 pixels, device scale factor 1 |
| Browser login duration | 1.41 seconds (not including build/startup) |
| Upstream | Built-in `mock` fixture; no phone or public demo service |

The capture uses the native bridge and RP commands above, built from the
issue-14 worktree based on `5bb069883275f11717e97307c7992b745ab6f289`, with no
application source changes. Temporary binaries and keys are outside the
checkout. Chromium opens the RP, clicks the login link and QR form, then waits
for approval, clicks **Return to the service** if shown, and waits for `#claims`
before taking a full-page PNG. No HTML replacement, image
generation or retouching is used. Capture details and local validation results
are recorded with the change handoff; this is evidence for the fixture flow
only, not for a physical scan or a container build.
