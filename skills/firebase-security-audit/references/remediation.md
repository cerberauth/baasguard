# Firebase findings — meaning and remediation

Every BaaSGuard check, by the finding ID in `extra.finding_id` of a finding. Severity follows the check's CVSS 4.0 score; Info items are manual-review reminders the scan cannot prove from outside.


## Cloud Firestore

| Code | Finding ID | Finding | Severity | Fix |
|---|---|---|---|---|
| FS-001 | `firestore-global-public-read` | Firestore Global Public Read | High | Replace `allow read: if true` with per-collection rules tied to `request.auth.uid`; never grant at `/{document=**}`. |
| FS-002 | `firestore-global-public-write` | Firestore Global Public Write | High | Remove public `allow write`; require `request.auth != null` plus ownership (`request.auth.uid == resource.data.owner`) and validate `request.resource.data`. |
| FS-003 | `firestore-expired-test-mode` | Firestore Expired Test-Mode Rules | Critical | Delete the test-mode `request.time < timestamp.date(...)` rule and deploy real rules; expired test rules often get 'fixed' by extending the date. |
| FS-004 | `firestore-cross-user-overwrite` | Firestore Missing Ownership Check | High | Check ownership on update/delete: `allow update, delete: if request.auth.uid == resource.data.owner` (and that `owner` cannot be changed). |
| FS-005 | `firestore-field-exposure` | Firestore Field-Level Exposure | Medium | Split public and private fields into separate documents/collections; rules are per document, not per field. |
| FS-006 | `firestore-recursive-wildcard` | Firestore Recursive Wildcard Over-Grant | High | Avoid `match /{path=**}` grants; recursive wildcards also open every subcollection added later. |
| FS-007 | `firestore-type-confusion` | Firestore Existence-Only Validation (Type Confusion) | Medium | Validate types and shapes: `request.resource.data.owner is string`, `.keys().hasOnly([...])`, size limits. |
| FS-008 | `firestore-email-verified` | Firestore email_verified Not Enforced | High | Require `request.auth.token.email_verified == true` wherever access depends on the email address. |
| FS-009 | `firestore-cross-project-token` | Firestore Over-Broad auth != null | High | `request.auth != null` admits any signed-in user, including anonymous ones; check uid, custom claims or membership instead. |
| FS-010 | `firestore-toctou-race` | Firestore get()-based TOCTOU Race | Medium | Do not rely on `get()`/`exists()` of mutable documents for authorization of concurrent writes; use transactions or server-side writes. |
| FS-011 | `firestore-path-traversal` | Firestore Document-Path Traversal | Medium | Never build document paths from user input in clients or functions; constrain IDs in rules (`docId.matches('^[A-Za-z0-9_-]{1,64}$')`). |
| FS-012 | `firestore-unrestricted-list` | Firestore Unrestricted List | High | Separate `get` from `list`: `allow get: if ...; allow list: if request.query.limit <= 50 && <owner filter>`. |

## Realtime Database

| Code | Finding ID | Finding | Severity | Fix |
|---|---|---|---|---|
| RTDB-001 | `rtdb-root-public-read` | RTDB Root Public Read | High | Replace root `".read": true` with path rules such as `"users": {"$uid": {".read": "auth.uid === $uid"}}`. |
| RTDB-002 | `rtdb-root-public-write` | RTDB Root Public Write | High | Replace root `".write": true`; grant writes only on owned paths and add `.validate` rules. |
| RTDB-003 | `rtdb-unauth-rest-endpoint` | RTDB Unauthenticated REST Endpoint | High | The REST endpoint obeys the same rules: lock the rules; there is no separate REST switch. |
| RTDB-004 | `rtdb-cascade-trap` | RTDB Cascade Trap | High | Rules cascade: a `.read`/`.write` granted on a parent cannot be revoked below it. Grant at the deepest path possible. |
| RTDB-005 | `rtdb-wildcard-overbroad` | RTDB Over-Broad $variable Wildcard | Medium | Constrain `$variable` rules with `auth.uid === $uid` rather than `auth != null`. |
| RTDB-006 | `rtdb-missing-validate` | RTDB Missing .validate | Medium | Add `.validate` rules (`newData.hasChildren([...])`, `newData.isString()`, length limits) on every writable path. |
| RTDB-007 | `rtdb-no-read-rate-limit` | RTDB Single-Request Full Dump | Medium | Deny root reads; a single `GET /.json` must not return the whole database. |
| RTDB-008 | `rtdb-shallow-enumeration` | RTDB Structure Enumeration via shallow=true | Medium | Deny reads on parent nodes so `?shallow=true` cannot list keys. |
| RTDB-009 | `rtdb-indexon-sensitive` | RTDB .indexOn Reveals Sensitive Queryable Fields | Medium | Do not index sensitive fields queryable by untrusted users, or deny the queries in rules (`query.orderByChild`). |

## Cloud Storage

| Code | Finding ID | Finding | Severity | Fix |
|---|---|---|---|---|
| STOR-001 | `storage-public-read-write` | Cloud Storage Public Read/Write | Critical | Replace `allow read, write: if true` with per-user paths: `match /users/{uid}/{file} { allow read, write: if request.auth.uid == uid; }`. |
| STOR-002 | `storage-test-mode-rules` | Cloud Storage Test-Mode Rules Still Active | Critical | Delete the test-mode rules (`request.time < timestamp.date(...)`) and deploy real rules. |
| STOR-003 | `storage-missing-ownership` | Cloud Storage Missing Ownership Check | High | Tie object paths to the owner: `request.auth.uid == uid` on `/users/{uid}/...`. |
| STOR-004 | `storage-no-filetype-validation` | Cloud Storage No File-Type Validation | Medium | Restrict types: `request.resource.contentType.matches('image/.*')`. |
| STOR-005 | `storage-no-filesize-limit` | Cloud Storage No File-Size Limit | Medium | Cap size: `request.resource.size < 5 * 1024 * 1024`. |
| STOR-006 | `storage-contenttype-not-validated` | Cloud Storage contentType Not Validated (MIME Spoofing) | Low | The client sets `contentType`; validate content server-side (Cloud Function on finalize) for anything served back. |
| STOR-007 | `storage-predictable-path-enum` | Cloud Storage Predictable Path Enumeration | Medium | Use unguessable object names (UUIDs) and deny `list` on shared prefixes. |
| STOR-008 | `storage-insecure-download-urls` | Cloud Storage Long-Lived Download URLs | Medium | Download tokens never expire: revoke tokens of sensitive objects, prefer short-lived signed URLs from the backend. |
| STOR-009 | `storage-no-cors-restriction` | Cloud Storage No CORS Restriction | Medium | Set a bucket CORS config (`gsutil cors set`) limited to your app origins. |
| STOR-010 | `storage-default-bucket-exposed` | Cloud Storage Default Bucket Reachable | Info | Informational: the default bucket name is predictable; rely on rules, not obscurity. |

## Authentication

| Code | Finding ID | Finding | Severity | Fix |
|---|---|---|---|---|
| AUTH-001 | `auth-anonymous-enabled` | Anonymous Authentication Enabled | Medium | Disable Anonymous sign-in if unused; otherwise exclude anonymous users in rules (`request.auth.token.firebase.sign_in_provider != 'anonymous'`). |
| AUTH-002 | `auth-email-verification-not-enforced` | Email Verification Not Enforced Before Data Access | High | Gate data access on `email_verified` in rules and backend code. |
| AUTH-003 | `auth-self-registration-open` | Open Self-Registration | Medium | If the app is invite-only, disable sign-up (Identity Platform 'Allow users to sign up' off, or a blocking function). |
| AUTH-004 | `auth-weak-password-policy` | Weak Password Policy | Medium | Enable the Identity Platform password policy (minimum length, character classes, enforce on sign-in). |
| AUTH-005 | `auth-account-enumeration` | Account Enumeration via Distinct Errors | Medium | Enable email enumeration protection (Authentication > Settings > User actions). |
| AUTH-006 | `auth-no-bruteforce-ratelimit` | No Brute-Force Rate Limiting on Sign-In | Medium | Keep Identity Platform's abuse protection on, add reCAPTCHA Enterprise / App Check, and alert on failed sign-in bursts. |
| AUTH-007 | `auth-overprivileged-custom-token` | Over-Privileged signInWithCustomToken | High | Mint custom tokens only server-side with least-privilege claims; never let clients choose claims. |
| AUTH-008 | `auth-oauth-open-redirect` | OAuth Open Redirect / Unvalidated continueUri | Medium | Restrict Authorized domains to your own; validate `continueUrl` in action-code settings. |
| AUTH-009 | `auth-sms-pumping` | Phone-Auth SMS Pumping | High | Restrict SMS regions (SMS region policy), enforce App Check/reCAPTCHA on phone auth, set quotas and alerts. |
| AUTH-010 | `auth-email-verified-missing-rules` | email_verified Missing in Rules | High | Add `request.auth.token.email_verified == true` to rules that trust email. |
| AUTH-011 | `auth-google-signin-no-domain` | Google Sign-In Without Domain Restriction | Medium | Restrict Google Sign-In to your hosted domain server-side (check the `hd` claim in a blocking function), not only in the UI. |
| AUTH-012 | `auth-session-not-invalidated` | Session Not Invalidated After Password Change | Medium | Revoke sessions on credential change: `admin.auth().revokeRefreshTokens(uid)` and check `auth.token.auth_time` in rules. |
| AUTH-013 | `auth-refresh-not-revoked` | Refresh Token Not Revoked on Credential Change | Medium | Call `revokeRefreshTokens` on password change/logout and verify ID tokens with `checkRevoked: true`. |
| AUTH-014 | `auth-appcheck-not-enforced` | App Check Not Enforced on Auth Endpoints | Medium | Enforce App Check on Identity Platform (Authentication > Settings > App Check). |
| AUTH-015 | `auth-dynamic-links-deprecated` | Deprecated Firebase Dynamic Links in Auth | Medium | Migrate email-link flows off Firebase Dynamic Links (shut down) to Hosting-based action links. |

## Cloud Functions

| Code | Finding ID | Finding | Severity | Fix |
|---|---|---|---|---|
| FUNC-001 | `functions-http-no-auth` | HTTP Function With No Auth | Medium | Verify the Firebase ID token (`admin.auth().verifyIdToken`) or require IAM invoker auth on HTTP functions. |
| FUNC-002 | `functions-callable-no-auth` | Callable Function Not Enforcing context.auth | Medium | Check `request.auth` (v2) / `context.auth` (v1) at the start of every callable and reject when absent. |
| FUNC-003 | `functions-callable-no-appcheck` | App Check Not Enforced on Callables | Medium | Set `enforceAppCheck: true` on callables (and `consumeAppCheckToken` for sensitive ones). |
| FUNC-004 | `functions-name-enumeration` | Cloud Function Name Enumeration | Medium | Low on its own: function names are discoverable; make sure each one authenticates. |
| FUNC-005 | `functions-ssrf` | SSRF via User-Supplied URL Fetch | High | Never fetch user-supplied URLs; if required, allowlist hosts and block private/metadata IP ranges. |
| FUNC-006 | `functions-query-injection` | Injection into Firestore Queries from Unsanitised Input | Medium | Validate and type-check input before building queries; never pass raw objects into `where()`. |
| FUNC-007 | `functions-secrets-in-errors` | Secrets Leaked in Function Error Output | Medium | Return generic errors; log details server-side; keep secrets in Secret Manager, never in error text. |
| FUNC-008 | `functions-autoscaling-dos` | Auto-Scaling / Concurrency Cost Amplification | Info | Set `maxInstances`, concurrency and budgets with alerts on public functions. |
| FUNC-009 | `functions-trigger-loop` | Trigger-Chaining Infinite Loop | Info | Guard triggers against re-triggering themselves (marker fields, idempotency). |
| FUNC-010 | `functions-admin-sdk-broad` | Admin SDK With Over-Broad Service Account | Info | Run functions with a dedicated least-privilege service account instead of the default editor account. |
| FUNC-011 | `functions-prototype-pollution` | Prototype Pollution / Node Injection | Medium | Never deep-merge request bodies into objects; reject `__proto__`/`constructor` keys or use `Object.create(null)`. |
| FUNC-012 | `functions-cors-misconfig` | CORS Misconfiguration on HTTP Functions | Medium | Allow only your app origins in `cors`; never reflect `Origin` with credentials. |

## Remote Config

| Code | Finding ID | Finding | Severity | Fix |
|---|---|---|---|---|
| RC-001 | `remoteconfig-fetch-no-appcheck` | Remote Config Fetch Without App Check | Medium | Enforce App Check on Remote Config fetches. |
| RC-002 | `remoteconfig-sensitive-parameters` | Sensitive Parameters in Remote Config | High | Remote Config is public to every client: move secrets to Secret Manager and rotate any exposed value. |
| RC-003 | `remoteconfig-conditional-values-exposed` | Conditional Values Exposed to Anonymous Clients | Medium | Do not rely on conditions to hide values; anything in a template must be safe for every client. |
| RC-004 | `remoteconfig-no-parameter-validation` | Remote Config Values Are Client-Overridable | Info | Treat Remote Config values as client-controlled; enforce limits and entitlements server-side. |

## API Keys & Project Configuration

| Code | Finding ID | Finding | Severity | Fix |
|---|---|---|---|---|
| APIK-001 | `apikeys-unrestricted` | Unrestricted API Key | Medium | Restrict the key in Google Cloud console: HTTP referrers / app restrictions and an API allowlist. |
| APIK-002 | `apikeys-service-account-in-repo` | google-services.json / GoogleService-Info.plist in Public Repo | Info | Config files are public by design, but check repos for real secrets next to them (service accounts, server keys). |
| APIK-003 | `apikeys-web-config-in-js` | Web Config Embedded in Client JS | Info | The web config is public by design; make sure nothing beyond it (service accounts, server keys) is bundled. |
| APIK-004 | `apikeys-gcp-overexposure` | GCP Project Over-Exposure (Broad IAM) | Info | Review IAM: remove `allUsers`/`allAuthenticatedUsers` bindings and broad roles. |
| APIK-005 | `apikeys-service-account-key-exposed` | Admin SDK Service-Account Key Publicly Served | Critical | Rotate the service-account key immediately, delete it from the site, and audit its usage logs. |

## Hosting

| Code | Finding ID | Finding | Severity | Fix |
|---|---|---|---|---|
| HOST-001 | `hosting-missing-security-headers` | Missing Security Headers | Low | Add CSP, `X-Frame-Options`/`frame-ancestors`, HSTS and `X-Content-Type-Options` via `firebase.json` `headers`. |
| HOST-002 | `hosting-rewrite-auth-bypass` | firebase.json Rewrite Bypassing Auth | Medium | Do not rely on rewrites for auth; protect admin data server-side and avoid catch-all rewrites for privileged routes. |
| HOST-003 | `hosting-init-json-leak` | /__/firebase/init.json Config | Medium | Expected: `init.json` serves the public config; ensure nothing sensitive is in it. |
| HOST-004 | `hosting-no-cdn-rate-limit` | No Rate Limiting on CDN | Info | Put a rate-limited backend (Cloud Armor via a load balancer, or App Check) in front of expensive endpoints. |

## App Check

| Code | Finding ID | Finding | Severity | Fix |
|---|---|---|---|---|
| APPCHECK-001 | `appcheck-not-enabled-any` | App Check Not Enabled on Any Service | Medium | Enable App Check enforcement on Firestore, RTDB, Storage, Functions and Remote Config after monitoring metrics. |
| APPCHECK-002 | `appcheck-debug-token-in-prod` | App Check Debug Token Left in Production | Info | Remove debug tokens from production builds and revoke them in the console. |
| APPCHECK-003 | `appcheck-partial-enforcement-gap` | App Check Partial Enforcement Gap | Medium | Enforce App Check on every service the app uses; attackers go through the unenforced one. |

## Deploying the fixes

- Security rules: edit `firestore.rules`, `database.rules.json`, `storage.rules`, test them with the Emulator Suite and `@firebase/rules-unit-testing`, then `firebase deploy --only firestore:rules,database,storage`.
- Auth settings: Firebase console > Authentication > Settings (or Identity Platform in Google Cloud).
- API keys and IAM: Google Cloud console > APIs & Services > Credentials, and IAM & Admin.
- Hosting headers and rewrites: `firebase.json` > `hosting.headers` / `hosting.rewrites`, then `firebase deploy --only hosting`.
- Re-run the same `baasguard scan` afterwards: a fixed finding turns `mitigated`.
