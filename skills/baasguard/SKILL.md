---
name: baasguard
description: Drive the `baasguard` CLI — the black-box DAST scanner for Firebase backends (Firestore, Realtime Database, Auth, Cloud Storage, Cloud Functions, Remote Config, Hosting, App Check). Use whenever someone wants to scan a Firebase project, build a `baasguard scan` command from a `firebaseConfig`, choose which flags enable the authenticated or aggressive checks, export a report (JSON, SARIF, Markdown, HTML, JUnit, GitLab), point the scan at the Firebase Emulator Suite, or embed the BaaSGuard check pack in Go. For an interpreted audit with verdicts and remediation, the `firebase-security-audit` skill builds on this one; for finding a project's config in the first place, use `firebase-config-recon`.
---

# baasguard

`baasguard scan` probes a Firebase project's live backends over HTTPS the
way a client holding its public web config would, and reports every
misconfiguration it can prove from outside. This skill covers the
mechanics: building the command, picking the flags, reading the output.

**Authorization gate.** Every `scan` sends live requests to the project,
and some checks write canary data or create test accounts. If the user's
message already establishes the project is theirs or in scope of an
engagement ("our Firebase app", "my staging project", "the pentest we
run"), go ahead. If the project could belong to someone else, ask before
scanning it. Never scan a project found by recon alone.

## Build the command

Map the app's `firebaseConfig` onto flags — pass only what exists, checks
for a missing backend are skipped:

| `firebaseConfig` key | Flag | Enables |
|---|---|---|
| `projectId` | `--project-id` | Firestore, Cloud Functions |
| `apiKey` | `--api-key` | Auth, API key, Remote Config |
| `databaseURL` | `--database-url` | Realtime Database |
| `storageBucket` | `--storage-bucket` | Cloud Storage |
| `appId` | `--app-id` | Remote Config, App Check |
| `messagingSenderId` | `--messaging-sender-id` | Functions gen2 discovery, Remote Config |
| `authDomain` | `--auth-domain` | Auth |
| (site origin) | `--hosting-url` (repeatable) | Hosting, leaked keys |

```sh
baasguard scan \
  --project-id my-app --api-key AIza... --app-id 1:123:web:abc \
  --messaging-sender-id 123 --database-url https://my-app-default-rtdb.firebaseio.com \
  --storage-bucket my-app.appspot.com --hosting-url https://my-app.web.app
```

At least one of `--project-id`, `--database-url`, `--storage-bucket`,
`--api-key` or `--hosting-url` is required. Cloud Functions are found by
name guessing across `--region` (default `us-central1`); add names with
`--wordlist file` (one per line, also used for collections and objects).

## Unlock more checks

The default scan only runs non-intrusive and canary-write probes. Opt in
deliberately, and say what each opt-in does when you suggest it:

- **Identities** — the authenticated and cross-user checks:
  - `--anon` mints an anonymous user (needs `--api-key`).
  - `--id-token token` or `--id-token uid:token` (repeatable) — two
    identities enable the cross-user overwrite / ownership checks.
  - `--account email:password` — a controlled account for the
    session-lifecycle checks (its password is changed, then restored).
- `--allow-account-creation` — sign-up probes (self-registration, weak
  password policy, unverified email); test accounts are deleted.
- `--aggressive` — capped injection, traversal, type-confusion, upload
  and brute-force probes.
- `--allow-sms` — one real SMS verification code to an operator-owned
  number. Never suggest it without the user owning the number.
- `--closed-signup` — the app is invite-only, so open sign-up becomes a
  finding. `--expected-domain`, `--custom-token`, `--foreign-token` and
  `--collaborator-url` feed single checks (see `references/flags.md`).
- `--no-cleanup` keeps canary data; only for debugging.
- `--rate-limit 500ms` slows probing down.

## Read the output

The terminal shows vulnerable findings only; add `--show-all-findings`
for everything. For anything you need to parse or quote, write JSON:

```sh
baasguard scan ... --output report.json --output-format json
jq -r '.findings[] | select(.status == "active") | "\(.severity)\t\(.extra.finding_id)\t\(.id)"' report.json
```

Each finding has `id` (the check name), `severity`, `status` (`active` =
vulnerable, `mitigated` = passed), `extra.finding_id` (such as
`firestore-global-public-read`), `evidence`, `extra.detail` (the explanation) and `references`
(the docs page). Secrets in evidence are masked by design.

Other formats: `--format json|yaml|markdown|html|sarif|junit|gitlab` for
the terminal, `--output-format` for `--output`, and `--report-url` to POST
the report. SARIF feeds `github/codeql-action/upload-sarif`.

## Emulators and test servers

`--firestore-host`, `--auth-host`, `--securetoken-host`, `--storage-host`,
`--remoteconfig-host` and `--functions-host` (`<base>/<name>`) point a
backend elsewhere; RTDB and Hosting already take `--database-url` /
`--hosting-url`. Point every override at the test server so nothing
reaches Google.

## Library use

`scan.Checks()` is a harnessx check pack (`firebase.*` IDs, findings as
Observations); `scan.NewScanContext(target, opts)` builds its context;
`scan.ReportChecks()` gives the metadata. Embed it with `harnessx/embed`.
See `references/flags.md` for every flag.
