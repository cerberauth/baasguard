<div align="center">

<img src="https://www.cerberauth.com/logos/baasguard.png" height="150" alt="baasguard logo">

# BaaSGuard

**A black-box DAST scanner for Firebase backends.**

[![Join Discord](https://img.shields.io/discord/1242773130137833493?label=Discord&style=for-the-badge)](https://www.cerberauth.com/community)
[![Build](https://img.shields.io/github/actions/workflow/status/cerberauth/baasguard/ci.yml?branch=main&label=build&style=for-the-badge)](https://github.com/cerberauth/baasguard/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/cerberauth/baasguard?sort=semver&style=for-the-badge)](https://github.com/cerberauth/baasguard/releases)
[![GoDoc](https://img.shields.io/badge/godoc-reference-5272B4.svg?style=for-the-badge)](https://godoc.org/github.com/cerberauth/baasguard)
[![Stars](https://img.shields.io/github/stars/cerberauth/baasguard?style=for-the-badge)](https://github.com/cerberauth/baasguard)
[![License](https://img.shields.io/github/license/cerberauth/baasguard?style=for-the-badge)](https://github.com/cerberauth/baasguard/blob/main/LICENSE)

</div>

---

BaaSGuard probes a Firebase project's *live* services over HTTPS — Firestore, Realtime Database, Authentication, Cloud Storage, Cloud Functions, Remote Config, Hosting and App Check — to find security misconfigurations, the way an unauthenticated (or low-privilege) client on the internet would see them. Its checks are also a reusable Go [check pack](#embedding-the-checks) that other harnessx scanners can embed.

> **Disclaimer:** BaaSGuard is for authorised security testing, penetration testing, CTF competitions, and educational use only. Only scan Firebase projects you own or have explicit written permission to test. Several checks write canary data or create test accounts — see [Safety](#safety).

---

## Features

**74 checks across 9 services.** Full per-check reference: [BaaSGuard vulnerabilities](https://www.cerberauth.com/docs/baasguard/vulnerabilities/).

| Service | Checks | Highlights |
|---|---|---|
| Cloud Firestore | 12 | public read/write, cross-user overwrite, recursive-wildcard over-grant, field exposure |
| Realtime Database | 9 | root public read/write, cascade trap, `$uid` over-grant, shallow enumeration |
| Firebase Authentication | 15 | anonymous auth, weak passwords, account enumeration, session invalidation, over-privileged custom tokens |
| Cloud Storage | 10 | public read/write, missing ownership, file-type/size validation, CORS |
| Cloud Functions | 12 | HTTP/callable no-auth, enumeration (gen1 + gen2/Cloud Run), secrets in errors, CORS, SSRF |
| Remote Config | 4 | fetch without App Check, sensitive parameters, conditional-value leakage |
| API Keys & Config | 5 | unrestricted key, publicly-served service-account key |
| Firebase Hosting | 4 | missing security headers, `init.json`, auth-bypass rewrites |
| App Check | 3 | not-enforced rollup, partial-enforcement gap |

---

## Installation

**Using `go install`:**

```sh
go install github.com/cerberauth/baasguard@latest
```

**Using Homebrew:**

```sh
brew install cerberauth/tap/baasguard
```

**Using Docker:**

```sh
docker run --rm ghcr.io/cerberauth/baasguard scan --project-id my-app-1234 --api-key AIza...
```

**From source:**

```sh
git clone https://github.com/cerberauth/baasguard.git
cd baasguard
go build -o baasguard .
```

---

## Docker

Images are published on every release for `linux/amd64`, `linux/arm64` and `linux/arm/v7`, at `ghcr.io/cerberauth/baasguard` and `cerberauth/baasguard` on Docker Hub. The entrypoint is the `baasguard` binary, so any CLI command works after the image name. Mount a volume for `--wordlist` or `--output` files:

```sh
docker run --rm -v "$(pwd)":/data ghcr.io/cerberauth/baasguard \
  scan --project-id my-app-1234 --api-key AIza... --output /data/report.json
```

See the [Docker guide](https://www.cerberauth.com/docs/baasguard/docker/) for more.

---

## CLI Usage

```
baasguard [command] [flags]

Commands:
  scan      Scan a Firebase project for misconfigurations
  catalog   Browse the checks and findings offline
```

### scan

Point BaaSGuard at the public configuration a Firebase web/mobile app already ships (the `firebaseConfig` object):

```sh
baasguard scan \
  --project-id my-app-1234 \
  --api-key AIzaSyXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX \
  --database-url https://my-app-default-rtdb.firebaseio.com \
  --storage-bucket my-app-1234.appspot.com \
  --app-id 1:1234567890:web:abcdef \
  --messaging-sender-id 1234567890 \
  --hosting-url https://my-app-1234.web.app
```

You only need the identifiers for the services you want scanned — BaaSGuard skips any check whose backend is absent. At minimum, pass one of `--project-id`, `--database-url`, `--storage-bucket`, `--api-key` or `--hosting-url`.

#### Authenticated checks

Some checks need a signed-in identity. Cross-user and ownership checks need **two** identities, and need the uid to address a user's own space:

```sh
baasguard scan --project-id my-app-1234 --api-key AIza... \
  --id-token "uidA:eyJhbGciOi..." \
  --id-token "uidB:eyJhbGciOi..." \
  --anon
```

| Flag | Description |
|---|---|
| `--id-token` | A low-privilege Firebase ID token, as `token` or `uid:token` (repeatable) |
| `--account` | A controlled account as `email:password`, for the session-lifecycle checks (repeatable) |
| `--anon` | Mint an anonymous identity to probe with (requires `--api-key`) |

#### Options

| Flag | Description |
|---|---|
| `--aggressive` | Enable the aggressive checks (unusual structures, traversal/injection probes, larger uploads). All are hard-capped. |
| `--no-cleanup` | Keep the canary data BaaSGuard creates (default: delete it). |
| `--rate-limit` | Minimum delay between probe requests, e.g. `500ms`. |
| `--severity-threshold` | Exit with code `1` when a finding's CVSS score is at least this value (default `1`); use it to gate CI. A scan that could not reach any backend exits with code `2`. |
| `--min-confidence` | Least confidence of the findings shown in the terminal and failing the command: `tentative`, `firm` (default) or `confirmed`. |
| `--short-circuit` | Skip checks whose findings are already found: `off` (default), `shadow` (run every check and record which would have been skipped) or `on`. Write and aggressive checks are always skipped when a read-only check already found their findings. |
| `--budget` | Maximum number of requests the scan may send, checks finding the most per request first (`0`, the default, means no limit). |
| `--wordlist` | Extra collection / object / function names, one per line. |
| `--allow-account-creation` | Permit creating (and deleting) test accounts. |
| `--allow-sms` | Permit a single SMS verification code to an operator-owned number. |
| `--closed-signup` | Mark the target invite/admin-only, so open self-registration becomes a finding. |
| `--foreign-token` | An ID token from an unrelated project, for the cross-project token check. |
| `--expected-domain` | Expected Google Sign-In hosted domain. |
| `--custom-token` | A Firebase custom token to test for over-privileged claims. |
| `--collaborator-url` | Out-of-band collaborator URL for the SSRF check. |
| `--sqa-opt-out` | Opt out of anonymous usage statistics and crash reporting. |

A finding resting on a comparison has its decisive read sent a second time, so a transient response is not reported; when it cannot be repeated, it is at most `firm`. Writes are not repeated. Findings carry the request proving them, and the one it was compared to, as evidence. Credentials are masked and response bodies are withheld, as they hold the data or the secret the check is after.

#### Backend host overrides

`--firestore-host`, `--auth-host`, `--securetoken-host`, `--storage-host`, `--remoteconfig-host` and `--functions-host` point a backend at another host — the Firebase Local Emulator Suite, or the [Firebase challenges](https://github.com/cerberauth/api-vulns-challenges) BaaSGuard's own [scans](.github/workflows/scans.yml) run against:

```sh
baasguard scan --project-id demo-project --firestore-host http://localhost:8080
```

#### Output

BaaSGuard reports through [reportx](https://github.com/cerberauth/reportx). The terminal shows vulnerable findings; other sinks get the full report:

Each finding carries a `confidence`: `confirmed` (observed and verified, or a plain fact of the response), `firm` (strong signal, not verified) or `tentative` (heuristic, or a legitimate project could answer the same, to review by hand). `tentative` findings do not fail the command by default and are left out of the terminal view, which says how many.

```sh
baasguard scan --project-id my-app-1234 --format json
baasguard scan --project-id my-app-1234 --output report.sarif --output-format sarif
baasguard scan --project-id my-app-1234 --report-url https://example.com/ingest
```

Formats: `terminal` (default), `json`, `yaml`, `jsonl`, `sarif`, `markdown`, `html`, `junit`, `gitlab`.

### catalog

Browse the checks `scan` runs and the findings they report (severity, CVSS 4.0 vector, CWE, CAPEC, OWASP, implications, dependencies) without network access. On a terminal it opens an interactive browser (`tab` switches tabs, `/` filters, `1`-`9` follow links, `b` goes back).

```sh
baasguard catalog
baasguard catalog findings --severity critical
baasguard catalog checks --tag firestore --json
baasguard catalog show apikeys-service-account-key-exposed
```

---

## GitHub Actions

[`cerberauth/baasguard-action`](https://github.com/cerberauth/baasguard-action) installs and runs `baasguard` in a workflow, fails the step when a vulnerability reaches `severity-threshold` and comments the findings on pull requests:

```yaml
- uses: cerberauth/baasguard-action@v1
  with:
    command: scan
    severity-threshold: 7
    args: --project-id ${{ vars.FIREBASE_PROJECT_ID }} --api-key ${{ vars.FIREBASE_API_KEY }}
```

See the [GitHub Actions guide](https://www.cerberauth.com/docs/baasguard/github-actions/) for SARIF upload and emulator scans.

---

## Telemetry

The CLI collects anonymous usage data to help improve the tool: which command ran, the names (never the values) of the flags used and of those left at their default, how the command exited and how long it took, the kind of error it failed with, the CLI version, OS and architecture, and basic resource usage, how often a command was mistyped (never what you typed), whether it crashed (never the crash message), whether a scan was aggressive or used identities, plus the outcome of each check (passed, vulnerable, skipped or error, with the check's name and severity, how long it took, how many requests it sent, the kind of error when it is a timeout or a cancellation, and which findings it tested and found) and how many findings each scan reports by severity. Interactive runs also include a random install and session identifier, the shell and terminal emulator you run it in (from a fixed list) and whether its output is piped; runs in CI are fully anonymous. No targets, tokens, secrets or keys are collected. OpenTelemetry traces, metrics and crash reports of a run are sent too: they hold check and finding identifiers, statuses, counts, timings and the class of errors, never the target, keys, tokens or error messages.

You can opt out of telemetry by passing the `--sqa-opt-out` flag, or by setting `DO_NOT_TRACK=1` (or `ARGVIO_DISABLED=1`).

---

## Agent Skills

This repo ships three Agent Skills under [`skills/`](./skills) — portable `SKILL.md` packages that teach a coding agent (Claude Code, Cursor, OpenCode, Codex, …) how to drive `baasguard` from plain-language requests.

| Skill | Triggers on |
|---|---|
| [`baasguard`](./skills/baasguard) | General driver for the CLI — building the scan command, flags, reading the report |
| [`firebase-security-audit`](./skills/firebase-security-audit) | "Is our Firebase secure" — runs a scan, ranks findings, gives the fix for each |
| [`firebase-config-recon`](./skills/firebase-config-recon) | "What Firebase project does our app use" — recovers the public config, read-only |

```sh
npx skills add cerberauth/baasguard --skill baasguard
npx skills add cerberauth/baasguard --skill firebase-security-audit
npx skills add cerberauth/baasguard --skill firebase-config-recon
```

See [Agent Skills](https://www.cerberauth.com/docs/baasguard/agent-skills/) for manual installation.

---

## Safety

BaaSGuard is built to be safe to run against a real project:

- **Write-canaries clean up.** Every document / record / object / account BaaSGuard creates is written to an isolated `__baasguard_canary` path, recorded, and deleted (unless `--no-cleanup`). The Realtime Database canary never touches the root.
- **Reads don't harvest.** List probes fetch a single page of one item; object reads fetch metadata, not bytes; the RTDB dump risk is confirmed with a shallow key-only read, never a full-tree fetch.
- **Destructive and costly operations never fire.** TOCTOU races, SMS pumping, function cost-amplification / trigger-loops and CDN stress are reported as manual-review items — BaaSGuard never load-tests, never sends SMS without `--allow-sms`, never races.
- **Secrets are masked.** Credential-shaped values and service-account key bodies are redacted before they reach a report.
- **Aggressive checks are opt-in and capped**, behind `--aggressive`.

---

## Library Usage

Every check is published under this same module:

```sh
# The whole check pack
go get github.com/cerberauth/baasguard/scan

# The Firebase REST clients and pack context
go get github.com/cerberauth/baasguard/firebase
```

### Running the checks — `scan`

```go
import (
	"github.com/cerberauth/baasguard/firebase"
	"github.com/cerberauth/baasguard/scan"
	"github.com/cerberauth/harnessx"
)

sc := scan.NewScanContext(firebase.Target{ProjectID: "my-app-1234", APIKey: "AIza..."}, firebase.Options{})
engine := harnessx.New(harnessx.WithChecks(scan.Checks()...))
summary, err := engine.Run(ctx, harnessx.Target{Data: sc})
for _, o := range summary.Observations {
	fmt.Printf("[+] %s: %s\n", o.CheckID, o.Title)
}
```

Each service also exposes its own pack — `firestore.Checks()`, `rtdb.Checks()`, `auth.Checks()`, … — and each check package exports its `Def` and `Check`. `scan.ReportChecks()` returns the reportable checks with their findings (CVSS, CWE, OWASP, link), as reporters need them. The zero `firebase.Options` is the safe default: non-aggressive, canary cleanup on, no account creation.

#### Embedding the checks

`scan.Checks()` is BaaSGuard's [harnessx check pack](https://www.cerberauth.com/docs/harnessx/guides/check-packs/): `firebase.*` IDs, internal plumbing checks (`firebase.functions.discover`, `firebase.remoteconfig.fetch`, `firebase.appcheck.probe`) whose results are read through the `ResultStore`, findings reported as observations. Register it in another harnessx engine with `harnessx/embed`, building the pack context with `scan.NewScanContext` (pass your own `*probe.Probe` in `firebase.Options.Probe` to control transport, user agent and rate limit):

```go
pack, err := embed.Select(scan.Checks(), "firebase.firestore.global_public_read", "firebase.storage.public_read_write")
checks, err := embed.Checks(pack, embed.Options{
	Scope:     harnessx.ScopePerResource,
	DependsOn: []harnessx.CheckID{"api.discover"},
	Context: func(ctx context.Context, _ harnessx.Target, res *harnessx.Resource) (any, error) {
		return scan.NewScanContext(firebaseTargetFor(res), firebase.Options{Probe: p}), nil
	},
})
```

---

## Development

```sh
go build ./...
go test ./...
golangci-lint run
```

---

## License

MIT © [CerberAuth](https://www.cerberauth.com/) — see [LICENSE](https://github.com/cerberauth/baasguard/blob/main/LICENSE) for details.
