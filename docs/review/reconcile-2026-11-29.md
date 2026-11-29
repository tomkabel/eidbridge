# Reconcile of open PRs and unmerged branches, 2026-11-29

Goal: every open PR and every unmerged branch is either merged into main or
closed with a recorded verdict, and main is green and releasable.

All 15 open PRs were merged through one integration branch,
`reconcile/2026-11-29`. Each merge is a real merge commit (no squash, no
rebase), so every original commit, including the 16 evidence commits of #46,
is kept and GitHub marks each PR as merged. One branch, `wip/full-build-checkpoint-2026-11-21`,
is dropped; its work is already on main (see below).

Base: `origin/main` at `402b43b`. Every PR branch forked from `870a4c4`
(merge of #31) and is 1 commit behind main (`402b43b`, docs only, no
overlap), so no rebase was needed.

## Inventory and verdicts

Merge order is the dependency order: toolchain, Go modules, Actions, Docker,
examples, #46. CI is the state of the PR's own runs before reconcile.

| PR | Branch | Merge base | Unique commits (`git cherry -v main`) | Files | CI before | Overlap | Verdict |
|---|---|---|---|---|---|---|---|
| #33 | dependabot/docker/golang-1.27-alpine | 870a4c4 | `+ 58745d8` | Dockerfile | 1 fail: arch-trace (mermaid/puppeteer launch); the same SHA passed arch-trace in its other run, so a flake | Must land before the Go module PRs | merge (1st) |
| #39 | dependabot/go_modules/github.com/coreos/go-oidc/v3-3.21.0 | 870a4c4 | `+ ea618c0` | go.mod, go.sum | 2 fail: docker, "go.mod requires go >= 1.25.0 (running go 1.24.13; GOTOOLCHAIN=local)" | Also raises x/oauth2 to v0.36.0 and go-jose to v4.1.4; fixed by #33 | merge |
| #37 | dependabot/go_modules/golang.org/x/crypto-0.59.0 | 870a4c4 | `+ 682ec6f` | go.mod, go.sum | 2 fail: docker, same cause (go 1.26.0) | go.mod conflict with #39 | merge |
| #35 | dependabot/go_modules/golang.org/x/oauth2-0.38.0 | 870a4c4 | `+ d8f2ecf` | go.mod, go.sum | 2 fail: docker, same cause | Supersedes #39's x/oauth2 v0.36.0 | merge |
| #45 | dependabot/go_modules/go_modules-2678d54bc6 | 870a4c4 | `+ 79e913d` | go.mod, go.sum | 2 fail: docker, same cause | Not superseded. Its x/crypto v0.52.0 is below #37's v0.59.0 (kept v0.59.0), but its go-jose v4.1.6 is above #39's v4.1.4 and is the only fix for the go-jose vulnerability | merge |
| #41 | dependabot/github_actions/actions/checkout-7.0.1 | 870a4c4 | `+ fbfeac0` | ci.yml, dco.yml, live-demo.yml, release.yml | green | Adjacent-line conflict with #38 | merge |
| #34 | dependabot/github_actions/actions/setup-node-7.1.0 | 870a4c4 | `+ e6d2314` | ci.yml | green | none | merge |
| #38 | dependabot/github_actions/actions/setup-python-7.1.0 | 870a4c4 | `+ b04a40f` | ci.yml, release.yml | green | Conflict with #41, resolved per hunk (checkout v7.0.1 + setup-python v7.1.0) | merge |
| #40 | dependabot/github_actions/docker/setup-buildx-action-4.4.1 | 870a4c4 | `+ 13c0048` | release.yml | green | Adjacent-line conflict with #36 | merge |
| #36 | dependabot/github_actions/docker/login-action-4.8.0 | 870a4c4 | `+ c30116d` | release.yml | green | Conflict with #40, resolved (buildx v4.4.1 + login v4.8.0) | merge |
| #32 | dependabot/docker/alpine-3.24 | 870a4c4 | `+ d743883` | Dockerfile.goreleaser | green | none | merge |
| #42 | dependabot/pip/examples/django/pytest-9.2.0 | 870a4c4 | `+ 2d27d51` | examples/django/requirements.txt | green | none | merge |
| #43 | dependabot/pip/examples/fastapi/pytest-9.2.0 | 870a4c4 | `+ 7ea2284` | examples/fastapi/requirements.txt | green | none | merge |
| #44 | dependabot/pip/examples/fastapi/starlette-1.10.0 | 870a4c4 | `+ 7eee648` | examples/fastapi/requirements.txt | green | none (fastapi 0.165.0 allows starlette>=1.6.0) | merge |
| #46 | feat/final-pass | 870a4c4 | 16 (`+ 2d5ea37` … `+ a0dbf1c`) | 18 files: signapi sweep (F2), data-flow doc (F5), AC evidence tests, fuzz evidence, egress-blocked CI, sprint status | green (38/38) | Its F2 commit is the finished form of the wip branch | merge, no squash (commits carry review evidence) |
| none | wip/full-build-checkpoint-2026-11-21 | 7da88b3 (15 behind main) | `+ a9f4e2b` (patch differs, see below) | serve.go, signapi.go, signapi_test.go, store/codes.go, codes_test.go | no PR | F1 on main via #31 (`6ce26d4`), F2 in #46 (`2d5ea37`) | close-with-reason: drop, work already landed |

Conflicts were resolved by hand, never with `-X ours/theirs`. go.mod took the
higher version of each module; go.sum was regenerated with `go mod tidy`.
The merge commit messages record each resolution.

### The wip branch

`git cherry -v origin/main origin/wip/full-build-checkpoint-2026-11-21` shows
`+ a9f4e2b` because the patch is not byte-equal to anything on main. The
content is all accounted for:

- F1 (`internal/store/codes.go` sweeper, the `StartSweeper` call in
  `cmd/eidbridge/serve.go`): identical on main, landed by #31 as `6ce26d4`.
  `git diff wip origin/main -- internal/store/codes.go cmd/eidbridge/serve.go`
  is empty.
- F2 (`internal/signapi/signapi.go` background sweep and
  `TestExpiredJobsSweptInBackground`): identical in #46's `2d5ea37`.
  `git range-diff` shows only the commit message changed (the wip message
  says the test FAILS; `2d5ea37` records 5 green `-race` runs) plus the F1
  hunk, which was already on main.
- `git diff --stat wip reconcile/2026-11-29` over the five files leaves two
  differences, both newer on the reconcile side: `signapi_test.go`, where the
  wip version predates main's deflake of `TestPendingCertificateCannotSign`
  (`a3ae156`), and `codes_test.go`, where #46 adds 99 lines of tests.

Nothing on the branch is missing from main, and its one difference would
re-introduce a flaky test. Verdict: drop and delete.

## Breaking-change review

Upstream release notes were read for every major and for go-oidc/go-jose.
Only items that touch this repo are listed.

**Go toolchain (golang 1.24 to 1.27, go line 1.24 to 1.26.0).**
- x/crypto v0.59.0 and x/oauth2 v0.38.0 require `go 1.26.0`. This broke the
  `docker` job on every Go module PR, because the builder was golang:1.24 with
  `GOTOOLCHAIN=local`. Fixed by merging #33 first.
- `examples/demo-rp/Dockerfile` was still on golang:1.24-alpine (Dependabot
  did not watch that directory), so the demo compose build would fail. Fixed
  in `3106467`.
- actions/setup-go v5.6.0 reads only the `go` line of `go-version-file`
  (https://github.com/actions/setup-go/blob/v5.6.0/src/installer.ts). With
  `go 1.26.0`, CI and the goreleaser release would build with Go 1.26.0 exactly.
  govulncheck under go1.26.0 reports 36 reachable vulnerabilities. Fixed by
  adding `toolchain go1.27.4` (`abdda1c`); the new CI `vulncheck` job fails if
  the CI Go differs from that line.
- GODEBUG defaults that change with the higher go line: `urlstrictcolons=1`
  (`url.Parse` rejects `host:1:2`, stricter config parsing, acceptable),
  `cryptocustomrand=0` (we always pass `crypto/rand.Reader`), `tlssha1=0`
  (from 1.25: no SHA-1 signatures in TLS 1.2 handshakes; upstreams are
  believed to be unaffected, not verified against live endpoints). Go 1.25 x509
  parses certificates more strictly (negative pathLen, T61/BMPString); the
  full test suite passes under go1.27.4, but the production SK certificates
  were not re-parsed separately. Go 1.27
  removes `tls10server`, `tlsrsakex`, `tls3des`, `x509keypairleaf` and
  `asynctimerchan`; we set none of them. https://go.dev/doc/go1.25,
  https://go.dev/doc/go1.26, https://go.dev/doc/go1.27, https://go.dev/doc/godebug

**go-oidc v3.11.0 to v3.21.0, go-jose v4.0.5 to v4.1.6.** go-oidc is used
only in `examples/demo-rp/main.go` and `internal/oidc/flow_test.go` (the
relying-party side in our tests); the bridge's own token code is in-house.
- v3.15.0 checks the signature before any claim, so error order on bad tokens
  may differ; no test asserts a go-oidc error type.
- v3.19.0 to v3.21.0: `no-cache` on JWKS refresh; JWKs with unknown algorithms
  or key types are skipped instead of failing the whole set.
- Algorithm allowlist, issuer, audience, expiry and nonce checks are unchanged.
- go-jose v4.1.6 caps RSA moduli parsed from a JWK at 4096 bits. Our generated
  keys are 3072-bit (`internal/oidc/keys.go`), but a relying party on go-jose
  4.1.6 or later will reject our JWKS if an operator configures an RSA key
  above 4096 bits. Residual risk, see below.
  https://github.com/coreos/go-oidc/releases, https://github.com/go-jose/go-jose/releases/tag/v4.1.6

**Actions.** checkout v5/v6/v7, setup-node v5–v7, setup-python v6/v7,
setup-buildx v4 and login v4 move to Node 24 (runner >= v2.327.1; GitHub-hosted
`ubuntu-latest` qualifies). checkout v6 moves persisted credentials to
`$RUNNER_TEMP`; nothing here pushes from a job. checkout v7 refuses fork PR
checkout under `pull_request_target`/`workflow_run`; we use neither.
setup-python v7 drops `pip-install`, setup-buildx v4 drops `config`,
`config-inline` and `install`; we pass none of them. Every input we do pass
(`fetch-depth`, `node-version`, `python-version`, `registry`, `username`,
`password`) is unchanged.

**starlette 1.7.0 to 1.10.0, pytest 9.1.1 to 9.2.0.** starlette 1.8.0 needs
Python >= 3.11 (CI: 3.12). 1.9.0 streams `TestClient` bodies; our tests do not
stream. `SessionMiddleware` now adds `Vary: Cookie`, which is harmless. pytest 9.2.0's
only break is `-c` with a bad path; CI does not pass `-c`.

**alpine 3.20 to 3.24.** Only the CA-bundle stage of `Dockerfile.goreleaser`;
the final image is `scratch`.

## govulncheck

| Scan | Go | Reachable | Notes |
|---|---|---|---|
| main `402b43b` | go1.24.13 (go.mod `go 1.24`, Docker builder) | 34 | 33 stdlib (net/http, crypto/tls, crypto/x509, html/template, net/url, encoding/asn1, mime/multipart), 1 go-jose v4.0.5 |
| main `402b43b` | go1.27.4 (local) | 0 | stdlib fixed by the newer toolchain; go-jose v4.0.5 listed under "required modules, not called" in this scan |
| reconcile `go 1.26.0` without the toolchain line | go1.26.0 | 36 | what CI would have built with on setup-go v5.6.0 |
| reconcile HEAD | go1.27.4 | 0 | "No vulnerabilities found." (govulncheck v1.10.0) |

No new findings. The release image goes from 34 reachable vulnerabilities to
0.

## Fix-forward commits (DCO signed off)

- `3106467` fix(docker): build demo-rp with golang 1.27-alpine
- `abdda1c` build(go): pin toolchain go1.27.4 in go.mod
- `9344b1e` ci: run govulncheck and fail on toolchain drift (`make vulncheck`,
  CI job `vulncheck`)
- `6eccda3` ci(dependabot): group updates per ecosystem and auto-merge
  minor/patch

## Local verification on reconcile HEAD

- `make check` (fmt-check, vet, test -race, licenses, spec-pins, arch-trace):
  exit 0, 21 test packages ok, arch-trace `findings=82 rows=82 open=0
  errors=0`. On this workstation the system `/usr/bin/chromium` cannot start
  (missing `libsimdutf.so.36`) and `check-arch-trace` prefers it over
  puppeteer's bundled browser, so the run used a PATH shim pointing
  `chromium` at google-chrome-stable. This is a workstation problem, not a
  repo problem.
- `make build cross`: exit 0, 4 platforms.
- `make image`: exit 0, 11,677,980 bytes, user `65532:65532`.
  `examples/demo-rp` image builds.
- `make vulncheck`: No vulnerabilities found.
- Python examples and package: `pytest -q examples python`: 43 passed.
- `go run ./cmd/eidbridge config docs | diff docs/configuration.md -`: in
  sync. `scripts/check_mermaid.sh docs/data-flow.md`: 1 diagram rendered.

## Preventing a repeat

- `.github/dependabot.yml`: one group per ecosystem (gomod, github-actions,
  docker, pip per directory, maven) for minor and patch updates; majors come as
  single PRs. Newly watched: `examples/demo-rp` (docker), `examples/signing-asice`
  (maven).
- `.github/workflows/dependabot-automerge.yml`: auto-merge (merge commit) for
  Dependabot minor/patch PRs only.
- Repository: `allow_auto_merge` on, `delete_branch_on_merge` on, and a
  ruleset "main: required CI" that requires the ci.yml jobs and DCO to pass
  before a PR merges. Before this, main had no branch protection or ruleset at
  all, so auto-merge would have merged without waiting for CI. Repository
  admins can bypass the ruleset, so direct maintainer pushes still work.

## Residual risks and follow-ups

- The `arch-trace` mermaid gate ran `npx --yes @mermaid-js/mermaid-cli`
  without a version, which made it nondeterministic; it flaked on #33.
  Resolved afterwards: both mermaid gates pin mermaid-cli 12.2.0
  (`MERMAID_CLI_VERSION`) and render with an installed Chrome. Without that,
  even the pinned release pulled a newer puppeteer, which wanted
  chrome-headless-shell 157 and then 158 on the same day. Puppeteer itself
  still floats, because no lockfile pins it.
- Operator RSA keys above 4096 bits would be rejected by go-jose >= 4.1.6
  relying parties; `loadKeyFile` could refuse them at startup.
- The nightly "Live demo upstream check" workflow (not part of ci.yml) has
  failed since 2026-11-25. That is an upstream-availability check tracked in
  #47 and is unrelated to this reconcile.

## Landing

#48 (the integration branch) was merged into main as `c91cb0a` with a merge
commit after all its checks passed: CI on pull_request and push, DCO, and
`vulncheck`, which logged `go.mod toolchain=go1.27.4, go env
GOVERSION=go1.27.4` and "No vulnerabilities found". GitHub marked #32–#46
as merged, and each PR has a verdict comment linking this document.

### Incident: #49 merged before its checks finished

The repository settings and the ruleset were meant to come after #48. In the
meantime the new dependabot.yml opened #49 (maven group, examples/signing-asice) and the
new auto-merge workflow ran `gh pr merge --auto` on it. Main had no required
checks at that point, so gh merged it at once (`3bb1a05`, 15 checks still
pending). The ruleset "main: required CI" (id 28321802) was created
immediately afterwards and now blocks this. #50, which arrived at the same
time, shows `BLOCKED` until its checks pass. The #49 change (slf4j-nop
2.0.20, maven-jar-plugin 3.5.1, maven-dependency-plugin 3.11.0) was checked
afterwards: `mvn -q -B package` in examples/signing-asice exits 0, and CI on
main runs on it. Lesson: create required checks before the workflow that
enables auto-merge.

Ruleset "main: required CI": the default branch, no deletion, no force-push,
and 20 required checks (lint, test, vulncheck, build x4, licenses, gitleaks,
spec-pins, arch-trace, pii-logging-grep, python, docker, egress-blocked,
eudi-conformance, demo-e2e, docs, idp-e2e, dco), not strict. The repository
admin role can bypass it.

## Deletion log

`git cherry` was taken right before deletion. Every deleted branch is
either an ancestor of main (no output) or the wip branch, whose drop is
recorded above.

```
$ date -u; git rev-parse --short origin/main
2026-11-29T05:11:32Z
3bb1a05
$ git cherry -v origin/main origin/dependabot/github_actions/actions/setup-go-7.1.0   # tip be376fa, merged into main: no
+ be376fa6825f4d5ffdc4ca3203e92d4daf6147d5 build(deps): bump actions/setup-go from 5.6.0 to 7.1.0
$ git cherry -v origin/main origin/dependabot/github_actions/actions/upload-artifact-7.0.2   # tip 047fcce, merged into main: no
+ 047fccebec43ad6a55b8af5e77b4545211fb5a69 build(deps): bump actions/upload-artifact from 4.6.2 to 7.0.2
$ git cherry -v origin/main origin/dependabot/github_actions/docker/setup-qemu-action-4.4.0   # tip 3bb5194, merged into main: no
+ 3bb5194b71bf1bf3eaa906408a1edcd3043ded6e build(deps): bump docker/setup-qemu-action from 3.7.0 to 4.4.0
$ git cherry -v origin/main origin/dependabot/github_actions/github-actions-9b5c32f757   # tip fb70226, merged into main: no
+ fb70226155b249cf7b51c63ecbe29ac6270039d1 build(deps): bump pypa/gh-action-pypi-publish
$ git cherry -v origin/main origin/dependabot/github_actions/goreleaser/goreleaser-action-7.3.0   # tip bb1f4ac, merged into main: no
+ bb1f4ac79996fab32ddcf3b1894980223f7e96e1 build(deps): bump goreleaser/goreleaser-action from 6.4.0 to 7.3.0
$ git cherry -v origin/main origin/dependabot/pip/examples/django/pytest-9.2.0   # tip 2d27d51, merged into main: yes
$ git cherry -v origin/main origin/feat/final-pass   # tip a0dbf1c, merged into main: yes
$ git cherry -v origin/main origin/feat/full-build   # tip a3ae156, merged into main: yes
$ git cherry -v origin/main origin/reconcile/2026-11-29   # tip 1e9ab95, merged into main: yes
$ git cherry -v origin/main origin/wip/full-build-checkpoint-2026-11-21   # tip a9f4e2b, merged into main: no
+ a9f4e2b727e268936d43572fd355b271e5c8540e wip: checkpoint – periodic sweep of expired codes and signing jobs (privacy audit F1/F2)
```

Deleted: `feat/final-pass` (#46), `feat/full-build` (#31, merged
earlier), `reconcile/2026-11-29` (#48),
`dependabot/pip/examples/django/pytest-9.2.0` (#42, left by Dependabot),
`wip/full-build-checkpoint-2026-11-21` (dropped, see above). Dependabot
removed its other branches when the PRs merged.

### Kept

Kept: these branches and PRs were opened by the new dependabot.yml after
reconcile, and none of them is in the reconcile set.

| PR | Branch | Reason kept |
|---|---|---|
| #50 | dependabot/github_actions/github-actions-9b5c32f757 | Minor group (pypa/gh-action-pypi-publish 1.14.3); auto-merges once the required checks pass |
| #51 | dependabot/github_actions/goreleaser/goreleaser-action-7.3.0 | Major, needs a manual breaking-change review |
| #52 | dependabot/github_actions/actions/setup-go-7.1.0 | Major, needs a manual review. setup-go >= v6 reads the go.mod toolchain line directly; the vulncheck job's drift check covers it |
| #53 | dependabot/github_actions/docker/setup-qemu-action-4.4.0 | Major, needs a manual review |
| #54 | dependabot/github_actions/actions/upload-artifact-7.0.2 | Major, needs a manual review |

Follow-up, same day: #50 auto-merged after all 40 checks passed, which
confirms the auto-merge path works. #51–#54 were reviewed by hand. Every
change in them is Node 24/ESM, plus setup-go v6's own handling of the
toolchain line. The inputs we pass are unchanged. CI passed on each one, and
for the tag-only release actions (goreleaser-action v7, setup-qemu v4),
`goreleaser check` and `goreleaser release --snapshot --clean` (v2.14.0)
passed locally. All four are merged, with verdict comments.
