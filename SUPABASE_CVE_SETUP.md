# Supabase CVE storage setup

NEXGUARD keeps Firebase for user accounts, scans, scan jobs, schedules, settings and finding reviews. CVE records and NVD sync state are stored in Supabase PostgreSQL.

## Render variable

Add this secret in Render → service → Environment:

```text
SUPABASE_DB_URL=postgresql://postgres:YOUR_DATABASE_PASSWORD@db.xbnhhkqkoqtrbixiblni.supabase.co:5432/postgres?sslmode=require
```

Replace `YOUR_DATABASE_PASSWORD` locally with the password chosen when creating the Supabase project. If the password contains reserved URL characters, percent-encode the password portion. Do not send the completed URI in chat, commit it to GitHub, or place it in source code.

`SUPABASE_URL` is not required by this server-side PostgreSQL implementation. The supplied project URL identifies the Supabase project, while the PostgreSQL URI is what the application uses.

## Deployment and one-time legacy migration

1. Add `SUPABASE_DB_URL` to Render Environment and deploy the updated repository.
2. Sign in to NEXGUARD and open Vulnerabilities → Sync now (or wait for the scheduled sync).
3. The application creates the `cve_records` and `cve_sync_state` tables in Supabase.
4. Before fetching current NVD changes, it copies the existing Firestore `cve_records` collection into Supabase in chunks of 250. It uses CVE IDs as primary keys, so a retry is safe and does not create duplicates.
5. Verify the record count on the Vulnerabilities page and in Supabase Table Editor. Only after verification should you consider manually deleting the old Firestore CVE collection. Keeping it temporarily is recommended as a rollback copy.

## Data separation

- Firebase: users, scans, scan_jobs, finding_reviews, user_settings, scan_schedules.
- Supabase: cve_records, cve_sync_state.
- CVE rows are excluded from Firestore startup hydration and Firestore write mirroring. New NVD sync writes go to Supabase only.

## Limits and safety

Supabase Free database storage is finite (commonly 500 MB; check current plan limits in the dashboard). Monitor database size. This release does not download the complete historical NVD archive: the initial NVD API sync requests the most recent 120 days, while existing Firestore CVE records are copied as-is. Supabase Free projects may pause after inactivity; a paused project can make CVE pages/sync unavailable until resumed. Firebase user/login and scan data remain in Firebase.
