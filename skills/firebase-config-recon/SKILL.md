---
name: firebase-config-recon
description: Find a web or mobile app's Firebase configuration (apiKey, projectId, appId, databaseURL, storageBucket, messagingSenderId) from what the app already ships — page HTML, JavaScript bundles, /__/firebase/init.json on Firebase Hosting, google-services.json, GoogleService-Info.plist — and turn it into a ready `baasguard scan` command. Use when someone asks "what Firebase project does our app use", "get the firebaseConfig from our site", "how do I scan our app with baasguard, I only have the URL", or hands over an APK/IPA/site URL they own. Read-only: it fetches public files and never probes the backends; scanning is the `baasguard` and `firebase-security-audit` skills' job.
---

# firebase-config-recon

Every Firebase client ships a public config object. This skill recovers
it from the app's own artifacts and maps it onto `baasguard scan` flags.
It only reads what the app already serves; it sends nothing to Firestore,
Auth or any other backend.

**Scope.** Fetching an app's public files is ordinary browsing, but the
next step — scanning — needs the project owner's authorization. When you
hand over the command, say so if the app is not clearly the user's.

## Where the config lives

Try these in order and stop at the first complete config:

1. **Firebase Hosting auto-config** — sites on Hosting serve it as JSON:

   ```sh
   curl -s https://<site>/__/firebase/init.json
   ```

2. **The page and its bundles** — the config is usually inlined in a JS
   bundle:

   ```sh
   curl -s https://<site>/ | grep -oE 'src="[^"]+\.js"'
   curl -s https://<site>/<bundle>.js | grep -oE '(apiKey|authDomain|databaseURL|projectId|storageBucket|messagingSenderId|appId)["'"'"']?\s*:\s*["'"'"'][^"'"'"']+'
   ```

   An API key always starts with `AIza`; `appId` looks like
   `1:<number>:web:<hex>`.

3. **Android** — `google-services.json` (in the repo, or `res/values/strings.xml`
   of a decoded APK: `google_api_key`, `project_id`, `google_app_id`,
   `firebase_database_url`, `google_storage_bucket`, `gcm_defaultSenderId`).

4. **iOS** — `GoogleService-Info.plist` (`API_KEY`, `PROJECT_ID`,
   `GOOGLE_APP_ID`, `DATABASE_URL`, `STORAGE_BUCKET`, `GCM_SENDER_ID`).

If several configs appear (staging and production), report all of them and
ask which project to scan.

## Build the scan command

| Config key | Android / iOS key | Flag |
|---|---|---|
| `apiKey` | `current_key` / `API_KEY` | `--api-key` |
| `projectId` | `project_id` / `PROJECT_ID` | `--project-id` |
| `appId` | `mobilesdk_app_id` / `GOOGLE_APP_ID` | `--app-id` |
| `messagingSenderId` | `project_number` / `GCM_SENDER_ID` | `--messaging-sender-id` |
| `databaseURL` | `firebase_url` / `DATABASE_URL` | `--database-url` |
| `storageBucket` | `storage_bucket` / `STORAGE_BUCKET` | `--storage-bucket` |
| `authDomain` | — | `--auth-domain` |
| site origin | — | `--hosting-url` |

```sh
baasguard scan --project-id <projectId> --api-key <apiKey> --app-id <appId> \
  --messaging-sender-id <messagingSenderId> --database-url <databaseURL> \
  --storage-bucket <storageBucket> --hosting-url https://<site>
```

Leave out flags whose value is missing. Older projects without a
`databaseURL` may still have the default Realtime Database at
`https://<projectId>-default-rtdb.firebaseio.com` (or
`https://<projectId>.firebaseio.com`); mention it as a candidate rather
than asserting it exists.

## What to tell the user

- The config is public by design: finding the `apiKey` is not a
  vulnerability. Security depends on rules, Auth settings, key
  restrictions and App Check — what the scan checks.
- If anything *beyond* the standard keys shows up in client code
  (`private_key`, `client_email` of a service account, server keys), flag
  it immediately: that is a real leak (BaaSGuard APIK-003 / APIK-005).
