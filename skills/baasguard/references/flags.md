# baasguard scan — flag reference

## Target

| Flag | Meaning |
|---|---|
| `--project-id` | Firebase/GCP project id |
| `--api-key` | Firebase Web API key (public) |
| `--app-id` | Firebase app id |
| `--auth-domain` | Firebase auth domain |
| `--messaging-sender-id` | Project number |
| `--database-url` | Realtime Database URL |
| `--storage-bucket` | Cloud Storage bucket |
| `--hosting-url` | Hosting origin (repeatable) |
| `--region` | Cloud Functions region (repeatable, default `us-central1`) |

## Scan behaviour

| Flag | Meaning | Checks it feeds |
|---|---|---|
| `--aggressive` | Capped intrusive probes | injection, traversal, type confusion, uploads, brute force, session lifecycle |
| `--no-cleanup` | Keep canary data | all write probes |
| `--rate-limit` | Minimum delay between requests | all |
| `--wordlist` | Extra collection/object/function names | Firestore, RTDB, Storage, Functions enumeration |
| `--allow-account-creation` | Create (and delete) test accounts | AUTH-002, AUTH-003, AUTH-004, FS-008 |
| `--allow-sms` | One real SMS to an operator-owned number | AUTH-009 |
| `--closed-signup` | Open sign-up is a finding | AUTH-003 |
| `--foreign-token` | ID token from an unrelated project | FS-009 |
| `--expected-domain` | Expected Google Sign-In hosted domain | AUTH-011 |
| `--custom-token` | A Firebase custom token | AUTH-007 |
| `--collaborator-url` | Out-of-band callback URL | FUNC-005 |

## Identities

| Flag | Meaning |
|---|---|
| `--anon` | Mint an anonymous identity (needs `--api-key`) |
| `--id-token` | `token` or `uid:token`, repeatable; two enable FS-004 / STOR-003 |
| `--account` | `email:password`, repeatable; AUTH-006, AUTH-012, AUTH-013 |

## Backend host overrides

`--firestore-host`, `--auth-host`, `--securetoken-host`, `--storage-host`,
`--remoteconfig-host`, `--functions-host`.

## Report

| Flag | Meaning |
|---|---|
| `--format` | Terminal format: `terminal` (default), `json`, `yaml`, `jsonl`, `markdown`, `html`, `sarif`, `junit`, `gitlab` |
| `--output` / `--output-format` | Also write the report to a file (default format `json`) |
| `--show-all-findings` | Show passed checks on the terminal too |
| `--quiet` / `--no-color` | Terminal output control |
| `--report-url` / `--report-header` / `--report-format` | POST the report |
| `--sqa-opt-out` | Disable anonymous usage statistics |
