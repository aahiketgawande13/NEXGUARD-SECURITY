# NEXGUARD SECURITY 1.0 — Firebase edition

This fresh-deployment edition keeps the public product name and version **NEXGUARD SECURITY 1.0** and moves durable application data to Firebase Cloud Firestore.

## Storage model

- Firestore is the durable source of truth.
- Collections: `users`, `scans`, `scan_jobs`, `finding_reviews`, `user_settings`, `scan_schedules` in Firestore; `cve_records` and `cve_sync_state` in Supabase PostgreSQL.
- The existing Flask SQL query layer is preserved through a process-local SQLite `:memory:` cache. Every committed row change is mirrored to Firestore; startup hydrates the cache from Firestore.
- No SQLite file or Render persistent disk is required.
- Configure one Render instance and exactly one Gunicorn worker. The cache is process-local and this release is not designed for multi-worker or multi-instance concurrency.

## Firebase configuration

Required Render environment variables:

```text
FIREBASE_PROJECT_ID=your-firebase-project-id
FIREBASE_SERVICE_ACCOUNT_BASE64=base64-encoded-service-account-json
```

Optional:

```text
NVD_API_KEY=
SMTP_HOST=
SMTP_PORT=587
SMTP_USERNAME=
SMTP_PASSWORD=
SMTP_FROM=
SMTP_STARTTLS=true
AI_API_KEY=
AI_API_BASE_URL=https://api.openai.com/v1
AI_MODEL=gpt-4o-mini
```

Create a Firebase project, create a Cloud Firestore database in Production mode, generate a service-account private key, and Base64-encode the JSON locally. Never commit the JSON or Base64 secret to GitHub. Firebase Admin SDK runs on the backend; no Firebase web API key is required by this server-rendered app. Admin SDK requests bypass Firestore client security rules.

## Retained features

- Registration/login with PBKDF2 password hashing, CSRF protection and per-user scan history.
- Live scan progress, scan comparison, PDF/CSV/JSON reports.
- False-positive management, rescan/fix comparison, schedules, SMTP notifications and optional AI security assistant.
- NVD CVE API 2.0 incremental sync with duplicate-safe CVE IDs and Firestore storage.

## Limitations and operations

- Fresh deployment starts with empty Firestore collections; there is no prior SQLite data to migrate.
- Render Free services can sleep. In-process scheduled scans and NVD sync run only while the app process is awake; the maintenance thread checks for due syncs after startup/wake.
- Firestore free quotas apply. Monitor usage and keep the dataset within the Spark plan limits.
- This app does not perform automatic Firestore managed backups. Export data separately; managed backup/PITR functionality may require billing.
- Firestore documents have a 1 MiB size limit. Typical scan records are expected to remain below this; very large scan results may need a future attachment/chunk storage feature.
- The NVD first sync covers the most recent 120 days of modified CVEs, not the complete historical archive.
- CVE presence is intelligence context, not proof that the scanned website is vulnerable. Exact CPE/affected-version correlation is not included.

## Render

Use the included `render.yaml` Blueprint. It provisions a Free web service without a disk and starts Gunicorn with one worker. After deployment, set `FIREBASE_PROJECT_ID` and `FIREBASE_SERVICE_ACCOUNT_BASE64` in Render Environment and redeploy.


## Performance update (1.1.1)
- Firestore initialization and cache hydration now run in a background startup thread. Public landing/about/guide pages can respond while this work continues. Database-backed routes wait for readiness and show a controlled 503 message if initialization is still in progress or failed.
- Static assets receive a one-day browser cache policy; HTML/authenticated responses remain `no-store`.
- Added an SVG favicon to avoid the previous `/favicon.ico` missing-resource request when the browser uses the declared SVG icon.
- This reduces perceived homepage wait during cold starts; it does not remove Render Free sleep/wake delays or speed up a slow client network.


## CVE storage separation
- CVE records and sync state now use Supabase PostgreSQL via `SUPABASE_DB_URL`.
- Firestore hydration and write mirroring now exclude both CVE collections.
- Existing Firestore CVE documents are not deleted or automatically migrated.
- Configure `SUPABASE_DB_URL` in Render before using CVE sync. The first NVD sync seeds the latest 120 days.
