# Firebase findings — meaning and remediation

Every BaaSGuard check, by the spec code in `tags[0]` of a finding. Severity follows the check's CVSS 4.0 score; Info items are manual-review reminders the scan cannot prove from outside.


## Cloud Firestore

| Code | Finding | Severity | Fix |
|---|---|---|---|
| FS-001 | Firestore Global Public Read | Critical | Replace `allow read: if true` with per-collection rules tied to `request.auth.uid`; never grant at `/{document=**}`. |
| FS-002 | Firestore Global Public Write | Critical | Remove public `allow write`; require `request.auth != null` plus ownership (`request.auth.uid == resource.data.owner`) and validate `request.resource.data`. |
| FS-003 | Firestore Expired Test-Mode Rules | High | Delete the test-mode `request.time < timestamp.date(...)` rule and deploy real rules; expired test rules often get 'fixed' by extending the date. |
| FS-004 | Firestore Missing Ownership Check | High | Check ownership on update/delete: `allow update, delete: if request.auth.uid == resource.data.owner` (and that `owner` cannot be changed). |
| FS-005 | Firestore Field-Level Exposure | Medium | Split public and private fields into separate documents/collections; rules are per document, not per field. |
| FS-006 | Firestore Recursive Wildcard Over-Grant | High | Avoid `match /{path=**}` grants; recursive wildcards also open every subcollection added later. |
| FS-007 | Firestore Existence-Only Validation (Type Confusion) | Medium | Validate types and shapes: `request.resource.data.owner is string`, `.keys().hasOnly([...])`, size limits. |
| FS-008 | Firestore email_verified Not Enforced | High | Require `request.auth.token.email_verified == true` wherever access depends on the email address. |
| FS-009 | Firestore Over-Broad auth != null | High | `request.auth != null` admits any signed-in user, including anonymous ones; check uid, custom claims or membership instead. |
| FS-010 | Firestore get()-based TOCTOU Race | Low | Do not rely on `get()`/`exists()` of mutable documents for authorization of concurrent writes; use transactions or server-side writes. |
| FS-011 | Firestore Document-Path Traversal | Medium | Never build document paths from user input in clients or functions; constrain IDs in rules (`docId.matches('^[A-Za-z0-9_-]{1,64}$')`). |
| FS-012 | Firestore Unrestricted List | High | Separate `get` from `list`: `allow get: if ...; allow list: if request.query.limit <= 50 && <owner filter>`. |

## Realtime Database

| Code | Finding | Severity | Fix |
|---|---|---|---|
| RTDB-001 | RTDB Root Public Read | Critical | Replace root `".read": true` with path rules such as `"users": {"$uid": {".read": "auth.uid === $uid"}}`. |
| RTDB-002 | RTDB Root Public Write | Critical | Replace root `".write": true`; grant writes only on owned paths and add `.validate` rules. |
| RTDB-003 | RTDB Unauthenticated REST Endpoint | High | The REST endpoint obeys the same rules: lock the rules; there is no separate REST switch. |
| RTDB-004 | RTDB Cascade Trap | High | Rules cascade: a `.read`/`.write` granted on a parent cannot be revoked below it. Grant at the deepest path possible. |
| RTDB-005 | RTDB Over-Broad $variable Wildcard | Medium | Constrain `$variable` rules with `auth.uid === $uid` rather than `auth != null`. |
| RTDB-006 | RTDB Missing .validate | Medium | Add `.validate` rules (`newData.hasChildren([...])`, `newData.isString()`, length limits) on every writable path. |
| RTDB-007 | RTDB Single-Request Full Dump | High | Deny root reads; a single `GET /.json` must not return the whole database. |
| RTDB-008 | RTDB Structure Enumeration via shallow=true | Medium | Deny reads on parent nodes so `?shallow=true` cannot list keys. |
| RTDB-009 | RTDB .indexOn Reveals Sensitive Queryable Fields | Low | Do not index sensitive fields queryable by untrusted users, or deny the queries in rules (`query.orderByChild`). |

## Cloud Storage

| Code | Finding | Severity | Fix |
|---|---|---|---|
| STOR-001 | Cloud Storage Public Read/Write | Critical | Replace `allow read, write: if true` with per-user paths: `match /users/{uid}/{file} { allow read, write: if request.auth.uid == uid; }`. |
| STOR-002 | Cloud Storage Test-Mode Rules Still Active | High | Delete the test-mode rules (`request.time < timestamp.date(...)`) and deploy real rules. |
| STOR-003 | Cloud Storage Missing Ownership Check | High | Tie object paths to the owner: `request.auth.uid == uid` on `/users/{uid}/...`. |
| STOR-004 | Cloud Storage No File-Type Validation | Medium | Restrict types: `request.resource.contentType.matches('image/.*')`. |
| STOR-005 | Cloud Storage No File-Size Limit | Medium | Cap size: `request.resource.size < 5 * 1024 * 1024`. |
| STOR-006 | Cloud Storage contentType Not Validated (MIME Spoofing) | Low | The client sets `contentType`; validate content server-side (Cloud Function on finalize) for anything served back. |
| STOR-007 | Cloud Storage Predictable Path Enumeration | Medium | Use unguessable object names (UUIDs) and deny `list` on shared prefixes. |
| STOR-008 | Cloud Storage Long-Lived Download URLs | Medium | Download tokens never expire: revoke tokens of sensitive objects, prefer short-lived signed URLs from the backend. |
| STOR-009 | Cloud Storage No CORS Restriction | Low | Set a bucket CORS config (`gsutil cors set`) limited to your app origins. |
| STOR-010 | Cloud Storage Default Bucket Reachable | Info | Informational: the default bucket name is predictable; rely on rules, not obscurity. |

## Authentication

| Code | Finding | Severity | Fix |
|---|---|---|---|
| AUTH-001 | Anonymous Authentication Enabled | Medium | Disable Anonymous sign-in if unused; otherwise exclude anonymous users in rules (`request.auth.token.firebase.sign_in_provider != 'anonymous'`). |
| AUTH-002 | Email Verification Not Enforced Before Data Access | High | Gate data access on `email_verified` in rules and backend code. |
| AUTH-003 | Open Self-Registration | Medium | If the app is invite-only, disable sign-up (Identity Platform 'Allow users to sign up' off, or a blocking function). |
| AUTH-004 | Weak Password Policy | Low | Enable the Identity Platform password policy (minimum length, character classes, enforce on sign-in). |
| AUTH-005 | Account Enumeration via Distinct Errors | Medium | Enable email enumeration protection (Authentication > Settings > User actions). |
| AUTH-006 | No Brute-Force Rate Limiting on Sign-In | Medium | Keep Identity Platform's abuse protection on, add reCAPTCHA Enterprise / App Check, and alert on failed sign-in bursts. |
| AUTH-007 | Over-Privileged signInWithCustomToken | High | Mint custom tokens only server-side with least-privilege claims; never let clients choose claims. |
| AUTH-008 | OAuth Open Redirect / Unvalidated continueUri | High | Restrict Authorized domains to your own; validate `continueUrl` in action-code settings. |
| AUTH-009 | Phone-Auth SMS Pumping | High | Restrict SMS regions (SMS region policy), enforce App Check/reCAPTCHA on phone auth, set quotas and alerts. |
| AUTH-010 | email_verified Missing in Rules | High | Add `request.auth.token.email_verified == true` to rules that trust email. |
| AUTH-011 | Google Sign-In Without Domain Restriction | Medium | Restrict Google Sign-In to your hosted domain server-side (check the `hd` claim in a blocking function), not only in the UI. |
| AUTH-012 | Session Not Invalidated After Password Change | Medium | Revoke sessions on credential change: `admin.auth().revokeRefreshTokens(uid)` and check `auth.token.auth_time` in rules. |
| AUTH-013 | Refresh Token Not Revoked on Credential Change | Medium | Call `revokeRefreshTokens` on password change/logout and verify ID tokens with `checkRevoked: true`. |
| AUTH-014 | App Check Not Enforced on Auth Endpoints | Medium | Enforce App Check on Identity Platform (Authentication > Settings > App Check). |
| AUTH-015 | Deprecated Firebase Dynamic Links in Auth | Low | Migrate email-link flows off Firebase Dynamic Links (shut down) to Hosting-based action links. |

## Cloud Functions

| Code | Finding | Severity | Fix |
|---|---|---|---|
| FUNC-001 | HTTP Function With No Auth | High | Verify the Firebase ID token (`admin.auth().verifyIdToken`) or require IAM invoker auth on HTTP functions. |
| FUNC-002 | Callable Function Not Enforcing context.auth | High | Check `request.auth` (v2) / `context.auth` (v1) at the start of every callable and reject when absent. |
| FUNC-003 | App Check Not Enforced on Callables | Medium | Set `enforceAppCheck: true` on callables (and `consumeAppCheckToken` for sensitive ones). |
| FUNC-004 | Cloud Function Name Enumeration | Low | Low on its own: function names are discoverable; make sure each one authenticates. |
| FUNC-005 | SSRF via User-Supplied URL Fetch | High | Never fetch user-supplied URLs; if required, allowlist hosts and block private/metadata IP ranges. |
| FUNC-006 | Injection into Firestore Queries from Unsanitised Input | Medium | Validate and type-check input before building queries; never pass raw objects into `where()`. |
| FUNC-007 | Secrets Leaked in Function Error Output | Medium | Return generic errors; log details server-side; keep secrets in Secret Manager, never in error text. |
| FUNC-008 | Auto-Scaling / Concurrency Cost Amplification | Info | Set `maxInstances`, concurrency and budgets with alerts on public functions. |
| FUNC-009 | Trigger-Chaining Infinite Loop | Info | Guard triggers against re-triggering themselves (marker fields, idempotency). |
| FUNC-010 | Admin SDK With Over-Broad Service Account | Info | Run functions with a dedicated least-privilege service account instead of the default editor account. |
| FUNC-011 | Prototype Pollution / Node Injection | Medium | Never deep-merge request bodies into objects; reject `__proto__`/`constructor` keys or use `Object.create(null)`. |
| FUNC-012 | CORS Misconfiguration on HTTP Functions | Medium | Allow only your app origins in `cors`; never reflect `Origin` with credentials. |

## Remote Config

| Code | Finding | Severity | Fix |
|---|---|---|---|
| RC-001 | Remote Config Fetch Without App Check | Medium | Enforce App Check on Remote Config fetches. |
| RC-002 | Sensitive Parameters in Remote Config | High | Remote Config is public to every client: move secrets to Secret Manager and rotate any exposed value. |
| RC-003 | Conditional Values Exposed to Anonymous Clients | Medium | Do not rely on conditions to hide values; anything in a template must be safe for every client. |
| RC-004 | Remote Config Values Are Client-Overridable | Info | Treat Remote Config values as client-controlled; enforce limits and entitlements server-side. |

## API Keys & Project Configuration

| Code | Finding | Severity | Fix |
|---|---|---|---|
| APIK-001 | Unrestricted API Key | Medium | Restrict the key in Google Cloud console: HTTP referrers / app restrictions and an API allowlist. |
| APIK-002 | google-services.json / GoogleService-Info.plist in Public Repo | Info | Config files are public by design, but check repos for real secrets next to them (service accounts, server keys). |
| APIK-003 | Web Config Embedded in Client JS | Info | The web config is public by design; make sure nothing beyond it (service accounts, server keys) is bundled. |
| APIK-004 | GCP Project Over-Exposure (Broad IAM) | Info | Review IAM: remove `allUsers`/`allAuthenticatedUsers` bindings and broad roles. |
| APIK-005 | Admin SDK Service-Account Key Publicly Served | Critical | Rotate the service-account key immediately, delete it from the site, and audit its usage logs. |

## Hosting

| Code | Finding | Severity | Fix |
|---|---|---|---|
| HOST-001 | Missing Security Headers | Low | Add CSP, `X-Frame-Options`/`frame-ancestors`, HSTS and `X-Content-Type-Options` via `firebase.json` `headers`. |
| HOST-002 | firebase.json Rewrite Bypassing Auth | Medium | Do not rely on rewrites for auth; protect admin data server-side and avoid catch-all rewrites for privileged routes. |
| HOST-003 | /__/firebase/init.json Config | Low | Expected: `init.json` serves the public config; ensure nothing sensitive is in it. |
| HOST-004 | No Rate Limiting on CDN | Info | Put a rate-limited backend (Cloud Armor via a load balancer, or App Check) in front of expensive endpoints. |

## App Check

| Code | Finding | Severity | Fix |
|---|---|---|---|
| APPCHECK-001 | App Check Not Enabled on Any Service | Medium | Enable App Check enforcement on Firestore, RTDB, Storage, Functions and Remote Config after monitoring metrics. |
| APPCHECK-002 | App Check Debug Token Left in Production | Info | Remove debug tokens from production builds and revoke them in the console. |
| APPCHECK-003 | App Check Partial Enforcement Gap | Medium | Enforce App Check on every service the app uses; attackers go through the unenforced one. |

## Deploying the fixes

- Security rules: edit `firestore.rules`, `database.rules.json`, `storage.rules`, test them with the Emulator Suite and `@firebase/rules-unit-testing`, then `firebase deploy --only firestore:rules,database,storage`.
- Auth settings: Firebase console > Authentication > Settings (or Identity Platform in Google Cloud).
- API keys and IAM: Google Cloud console > APIs & Services > Credentials, and IAM & Admin.
- Hosting headers and rewrites: `firebase.json` > `hosting.headers` / `hosting.rewrites`, then `firebase deploy --only hosting`.
- Re-run the same `baasguard scan` afterwards: a fixed finding turns `mitigated`.
