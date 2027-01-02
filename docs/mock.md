# Offline mock RP API (`eidbridge-mock`)

A Smart-ID RP API v3 stand-in for offline tests and demos. Runtime identity traffic stays on loopback; no live Smart-ID endpoint or credentials are needed. Building binaries and images may download tools, modules and base images before an offline run. Responses are signed by a test CA generated at each start. Identities are SK's published demo test codes (`PNOEE-40404040009-MOCK-Q` and friends): synthetic test data, never production identities or certificates.

## Standalone process

Create the output directory first, then start the mock in one terminal:

```sh
mkdir -p /tmp/mock-ca
go run ./cmd/eidbridge-mock --listen 127.0.0.1:8090 \
  --ca-out /tmp/mock-ca/ca.pem --auto PNOEE-40404040009-MOCK-Q
```

Then point the bridge at it (demo mode only):

```sh
EIDBRIDGE_SMARTID_ENV=mock \
EIDBRIDGE_SMARTID_BASE_URL=http://127.0.0.1:8090/smart-id-rp \
EIDBRIDGE_SMARTID_AUTH_CA_DIR=/tmp/mock-ca \
EIDBRIDGE_SMARTID_CERT_STATUS=none \
go run ./cmd/eidbridge serve --demo
```

The external mock integration currently recognizes `http://127.0.0.1:<port>` and `http://localhost:<port>` base URLs. Trust the new CA bundle after every mock restart. `--auto` approves QR/device-link sessions using the chosen synthetic identity; omit it to drive outcomes through the control API.

With `EIDBRIDGE_SMARTID_ENV=mock` and no matching external base URL, the bridge starts an in-process fixture with its own test PKI. The compose demo and most unit/integration tests use that fallback. The active IdP end-to-end tests instead use `startBridge` to build and launch both executables, configure the loopback RP URL and generated CA, and stop both children at test cleanup. Their provider selection, identity checks and demo rejection guards remain in the provider tests.

The Docker-free regression uses that same harness and browser driver:

```sh
go test -tags e2e -run '^TestStandaloneMock' -count=1 ./test/e2e
```

It verifies a signed OIDC login with synthetic identity and demo claims, fails a fresh login after stopping the mock, and checks cleanup across sequential starts. CI also runs it in the existing loopback-only network namespace via `scripts/egress-blocked.sh`, after warming the binaries and caches. The script retains the other offline login tests and checks that external connections fail.

## Local container

Build the local image from the repository root. The image defaults to UID/GID `65532:65532` and retains the mock's loopback-only default. The Linux example below runs as your current unprivileged UID/GID so both the container and host bridge can access a private `0700` bind directory. The root filesystem stays read-only; the generated CA is written to `/state`. Host networking lets the bridge reach the mock's loopback listener without changing the guard.

Run this from an unprivileged shell with Docker access, `curl` and Go installed. It starts the bridge in the foreground after checking readiness and the two generated PEM certificates. When the bridge exits or you press Ctrl-C, the subshell removes the container and its temporary CA directory:

```sh
(
  set -eu
  [ "$(id -u)" -ne 0 ] || { echo 'Run this example as an unprivileged user.' >&2; exit 1; }
  mock_ca="$(mktemp -d)"
  mock_name="eidbridge-mock-local-$$"
  trap 'docker rm -f "$mock_name" >/dev/null 2>&1 || true; rm -rf "$mock_ca"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  docker build -f Dockerfile.mock -t eidbridge-mock:local .
  docker run -d --name "$mock_name" --network host --read-only --cap-drop ALL \
    --user "$(id -u):$(id -g)" --mount "type=bind,src=$mock_ca,dst=/state" \
    eidbridge-mock:local --ca-out /state/ca.pem --auto PNOEE-40404040009-MOCK-Q
  ready=0
  for _attempt in $(seq 1 30); do
    if curl -fsS --connect-timeout 1 --max-time 2 http://127.0.0.1:8090/_mock/sessions >/dev/null; then
      ready=1
      break
    fi
    sleep 1
  done
  if [ "$ready" != 1 ]; then
    docker logs --tail 100 "$mock_name"
    exit 1
  fi
  [ -s "$mock_ca/ca.pem" ]
  [ "$(grep -c '^-----BEGIN CERTIFICATE-----$' "$mock_ca/ca.pem")" = 2 ]

  EIDBRIDGE_SMARTID_ENV=mock \
  EIDBRIDGE_SMARTID_BASE_URL=http://127.0.0.1:8090/smart-id-rp \
  EIDBRIDGE_SMARTID_AUTH_CA_DIR="$mock_ca" \
  EIDBRIDGE_SMARTID_CERT_STATUS=none \
  go run ./cmd/eidbridge serve --demo
)
```

The CA is read directly from the bind directory; no `docker cp` is needed. It is regenerated on each run. CI exercises the image's default `65532:65532` user with a separate private bind directory for each image, grants the runner group access for host verification and cleanup, and checks the host CA file directly.

Run the process example or the container example, not both on port 8090. With Docker port forwarding instead of host networking, explicitly pass `--listen 0.0.0.0:8090 --allow-remote` to the mock and publish only to host loopback (`-p 127.0.0.1:8090:8090`, without `--network host`). The flag allows remote access inside the container; it does not add authentication. The RP and control APIs share the listener and must stay on a trusted test network. Never expose this synthetic identity service to the internet. The bridge's standalone mock URL must still use the supported loopback HTTP form.

## Release artifacts

The release configuration includes `eidbridge-mock` alongside the existing bridge binary in the Linux/macOS amd64/arm64 archives. It also defines a separate `ghcr.io/tomkabel/eidbridge-mock:<version>` image for Linux amd64 and arm64 using `Dockerfile.mock.goreleaser`. That Dockerfile consumes GoReleaser's prebuilt binaries; `Dockerfile.mock` builds from source locally.

These are configured release outputs, not a claim that an image is already published. Publication happens only when the owner triggers the existing release workflow by pushing a `v*` tag. CI validates the release configuration and builds/smokes local image tags without publishing. No production identity support or Mobile-ID mock container is implied.

## Control API

| Request | Effect |
|---|---|
| `GET /_mock/sessions` | `{"pending": [ids]}` of sessions not yet resolved |
| `POST /_mock/sessions/{id}/complete[?document=…]` | approve (any scenario document whose result is `OK`) |
| `POST /_mock/sessions/{id}/refuse` | `USER_REFUSED` |
| `POST /_mock/sessions/{id}/timeout` | `TIMEOUT` |
| `POST /_mock/sessions/{id}/wrong-vc` | `WRONG_VC` |

SK's automated testing interface (`/smart-id-rp/v3/mock/device-link`) is also served, so scripts written for the public demo work.

## Options

| Flag | Meaning |
|---|---|
| `--listen` | Address; non-loopback addresses are refused unless `--allow-remote` |
| `--ca-out` | Write the test root and issuing CA (PEM) |
| `--scenario` | YAML map `document → endResult` added to the defaults |
| `--auto` | Resolve device-link sessions with this document on first poll |
