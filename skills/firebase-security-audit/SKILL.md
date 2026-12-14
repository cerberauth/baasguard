---
name: firebase-security-audit
description: Run a Firebase security audit with the `baasguard scan` DAST scanner and turn its raw findings (finding IDs, CVSS, CWE, OWASP) into a ranked, plain-language verdict with concrete fixes — security rules, Auth settings, API key restrictions, App Check, function code. Use whenever someone asks "is our Firebase secure", "audit our Firestore/RTDB/Storage rules", "pentest our Firebase app", "are our security rules open", "check our Firebase project before launch", or hands over a firebaseConfig wanting a security verdict rather than just a scan. This is the judgment layer on top of the `baasguard` skill, which covers the CLI mechanics; for locating a project's config first, use `firebase-config-recon`.
---

# firebase-security-audit

Turn a Firebase project into an audit: run `baasguard scan`, read what it
actually proved, and hand back a verdict per finding with the change that
fixes it — not a pass/fail table.

**Authorization gate — check before scanning.** A scan sends live requests
to the project, writes canary data and may create test accounts. If the
user's message establishes the project is theirs or in scope ("our app",
"my staging project", "the engagement we run"), proceed. If it could be a
third party's project, ask first. Prefer a staging project or the Emulator
Suite when the user has one.

## Workflow

1. **Collect the config.** You need the app's `firebaseConfig` (or at
   least `projectId` + `apiKey`) and, for Hosting, the site origin. If the
   user only has a URL, use `firebase-config-recon` to find it.

2. **Baseline scan — non-intrusive, always first.**

   ```sh
   baasguard scan --project-id <id> --api-key <key> --app-id <appId> \
     --messaging-sender-id <number> --database-url <url> --storage-bucket <bucket> \
     --hosting-url <origin> --output report.json --output-format json
   ```

3. **Deepen with consent.** Ask before each, and say what it does:
   - `--anon` or two `--id-token uid:token` — authenticated and cross-user
     checks (ownership is where most real Firestore/Storage bugs hide).
   - `--allow-account-creation` — sign-up, password policy, unverified
     email checks (test accounts are deleted).
   - `--account email:password --aggressive` — brute-force throttling and
     session revocation (the account's password is changed, then restored).
   - `--aggressive` — injection, traversal, type confusion, upload probes.

4. **Read the JSON report.** Vulnerable findings have `status: "active"`;
   `extra.finding_id` is the finding ID; `extra.detail` explains what was observed:

   ```sh
   jq -r '.findings[] | select(.status=="active") | "\(.severity)\t\(.extra.finding_id)\t\(.id)\t\(.extra.detail)"' report.json
   ```

   Look at `coverage.skipped` too: a clean section is only clean if its
   checks ran. Say which sections were skipped and what would enable them.

5. **Interpret, don't relay.** For each active finding, look the finding ID up in
   `references/remediation.md` and explain it for *this* project: which
   collection/path/function, what an attacker gets, the exact rule or
   setting that fixes it. "firestore-global-public-read High" is less useful than "the
   `users` collection, with emails and phone numbers, is readable by anyone;
   replace the test-mode rule with `allow read: if request.auth.uid ==
   userId`."

6. **Rank.** Lead with what exposes or corrupts data now — open
   read/write (FS-001/002, RTDB-001/002, STOR-001), leaked credentials
   (APIK-005, RC-002, FUNC-007), unauthenticated functions (FUNC-001/002) —
   then account takeover paths (AUTH-008, AUTH-012/013), then hardening
   (headers, App Check, enumeration). Findings tagged `tentative` are
   inferred: say so and tell the user how to confirm them.

## Pitfalls

- **Info items are not findings.** Checks with severity Info (FUNC-008/009/010,
  APIK-002/004, HOST-004, RC-004, …) are manual-review reminders; list
  them separately as things to check by hand.
- **The web config is public by design.** An exposed `apiKey` is not a
  vulnerability; an *unrestricted* key (APIK-001) or a service-account key
  (APIK-005) is.
- **App Check is defence in depth.** It raises the bar for scripts but does
  not replace security rules; never present it as the fix for open rules.
- **Connection errors are not results.** Lines like `[!] check: ... dial
  tcp` mean the check did not run; do not report them as clean.

## Delivering the audit

Structure: **verdict per finding** (vulnerable / not vulnerable / not
tested and why) → **impact for this project** → **fix** (rule snippet,
console setting or code change, adapted from `references/remediation.md`)
→ **top two or three things to fix first**. For a shareable artifact, add
`--output report.md --output-format markdown` (or `sarif` for GitHub code
scanning), and still write the interpretation on top: the report itself
does not include remediation.
