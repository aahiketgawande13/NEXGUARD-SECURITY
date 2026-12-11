# NEXGUARD SECURITY 1.0 — Advanced Web & Network Security Assessment

NEXGUARD SECURITY 1.0 is a Flask-based web security assessment application. This edition uses **Cloud Firestore for application/user data** and **Supabase PostgreSQL for CVE intelligence**. A process-local SQLite `:memory:` cache preserves the existing SQL query layer; no SQLite database file or Render persistent disk is required. This package is intended for a fresh deployment.

## Product identity

- Website / product name: **NEXGUARD SECURITY**
- Public version: **1.0**
- Durable Firestore collections: `users`, `scans`, `scan_jobs`, `finding_reviews`, `user_settings`, and `scan_schedules`. CVE intelligence records and sync state are stored separately in Supabase PostgreSQL.

## In-app operator guide

The website includes a public **User guide** page at `/guide`, linked in the navigation and dashboard. It explains required scan inputs, optional test-session details, external tool prerequisites, result interpretation, sensitive information not to submit, and current unsupported input types.

## Included features

### Built-in web assessment
- Same-host bounded crawler (35 pages, 100 total built-in HTTP requests, 90-second crawl budget, 1.2 MB response cap).
- Public-IP target validation, restricted web ports, redirects disabled in built-in requests and TLS certificate verification.
- Security headers, CSP quality, cookies, CORS, clickjacking, cache-header and information-disclosure observations.
- Form inventory, password form method checks, CSRF-token-name heuristic and upload-form discovery.
- API/GraphQL/OpenAPI, JavaScript, robots.txt, sitemap.xml, security.txt and technology discovery.
- TLS protocol/cipher metadata and certificate expiry inspection.
- Database error disclosure signatures (heuristic; not SQL injection confirmation).
- Optional inert input-canary reflection checks on up to five discovered query URLs (no executable XSS payloads).

### Advanced safe-audit modules
- Blind-SQLi candidate parameter inventory; no timing or SQL injection payloads.
- Stored-XSS-capable POST form inventory; no form submission or stored payload.
- SSRF-like URL parameter discovery; no internal-network requests or external callback attempts.
- XML/SOAP route discovery for XXE review; no external entity payloads.
- Admin/debug/management route discovery for RCE exposure review; no command execution.
- Optional IDOR/BOLA object URL access check using a disposable low-privilege test cookie and optional object-owner test cookie.
- Optional restricted-route / privilege review using disposable low/high privilege cookies and a user-designated GET endpoint.
- Login form and visible rate-limit-header inventory; no password attempts.
- State-changing form inventory for race-condition review; no concurrent mutations.
- Proxy/transfer-header inventory for HTTP request-smuggling review; no malformed HTTP framing.
- Benign unique-query cache-header observation; no cache poisoning payload.
- Test cookies are used in memory only and are not stored in the scan result or database. Use HTTPS and disposable test accounts only.

These advanced modules provide safe triage and limited read-only checks. They do **not** confirm blind SQLi, stored XSS, SSRF, XXE, RCE, race conditions, request smuggling or cache poisoning.

### Optional external security tools
These integrations are opt-in. A tool must already be installed and available on the host's PATH; NEXGUARD does not silently download or install third-party tools.
- **OWASP ZAP baseline:** `zap-baseline.py` spidering and passive rules only. It does not invoke ZAP's active attack scanner.
- **Nuclei:** fixed `misconfig,headers,ssl,tech` tags with rate/concurrency/time limits, no Interactsh and redirects disabled. No user-supplied template path or arbitrary command is accepted.
- **Nmap:** top-20 TCP connect/service discovery by default. A separate checkbox enables a full TCP 1–65535 connect/service scan with a bounded host timeout. It does not run Nmap NSE vulnerability scripts. Full scans can take several minutes and should only be used on explicitly authorized hosts.

### Dependency intelligence
- Optional OSV.dev exact-version matching and NVD API 2.0 keyword candidates for a small set of explicitly versioned public asset URLs.
- NVD keyword matches are candidates only. This is not full CPE/affected-range correlation or an SBOM scan.

### Workspace and reports
- Registration/login, PBKDF2 password hashing, CSRF protection and per-user scan history.
- Existing scan comparison, posture score, PDF, CSV and JSON export.
- Responsive dashboard with external-tool availability status and scan coverage summary.
- Existing V3-compatible `users` and `scans` database tables retained.

## Advanced vulnerability coverage: exact limits

| Feature | NEXGUARD 1.0 coverage |
|---|---|
| Active SQL injection | Database error disclosure and parameter triage only; no SQLi payload confirmation |
| Active XSS | Inert reflection canary only; no executable payload or browser execution |
| Blind SQLi | Parameter candidate triage only; no time-delay payloads |
| Stored XSS confirmation | POST form inventory only; no submission or stored payload |
| SSRF exploitation | URL-like parameter candidates only; no internal requests or callbacks |
| XXE | XML/SOAP surface discovery only; no entity payload |
| RCE | Management/debug route triage only; no command execution |
| IDOR / BOLA | Optional read-only operator-designated object URL check with low-privilege and optional owner test cookies; manual ownership validation required |
| Privilege escalation | Optional read-only operator-designated restricted-route check; optional low/high role comparison |
| Authenticated multi-role scanning | Limited to operator-supplied disposable sessions on explicitly designated GET routes; not a full authenticated crawler |
| Brute-force testing | Login form and visible rate-limit-header inventory only; no password attempts by design |
| Full port scanning | Optional Nmap full TCP 1–65535 scan when separately selected and network authorization confirmed |
| Full NVD/CVE correlation | Not implemented; OSV exact-version matches + NVD keyword candidates only |
| Race-condition testing | State-changing form inventory only; no concurrent mutations |
| HTTP request smuggling | Proxy/transfer-header surface triage only; no malformed framing requests |
| Cache poisoning confirmation | Benign unique-query cache-header observation only; no poisoning payload |

A finding is an observation, heuristic or external-tool result—not proof of exploitability. No scanner can guarantee detection of every known or unknown vulnerability.

## Windows setup

1. Extract the ZIP to a new folder and open the project root in VS Code.
2. Open Terminal → New Terminal and run:

```powershell
py -m venv venv
.\venv\Scripts\activate
python -m pip install --upgrade pip
pip install -r requirements.txt
$env:SECRET_KEY = "replace-with-a-long-random-secret"
$env:COOKIE_SECURE = "false"
python app.py
```

3. Open `http://127.0.0.1:5000` and sign in with your existing account or register.
4. `COOKIE_SECURE=false` is only for local HTTP development. Use `true` on HTTPS hosting.

## Optional tool installation

- **Nmap (Windows):** install the official Nmap Windows package and ensure `nmap.exe` is on PATH. Restart VS Code after installation.
- **Nuclei:** install the official ProjectDiscovery Nuclei binary, run its template update command once, and ensure `nuclei.exe` is on PATH. NEXGUARD invokes only its fixed safe tags.
- **OWASP ZAP:** install ZAP and make the `zap-baseline.py` wrapper available on PATH. The ZAP checkbox invokes the baseline passive profile only.

If a tool is absent, its scan result will say `not_installed`; the built-in scanning, login and reporting continue to work. Optional tools are not bundled in this ZIP.

## Firebase + GitHub + Render (fresh deployment)

### 1. Create Firebase project
1. Open https://console.firebase.google.com/ and create a project.
2. Open **Build → Firestore Database → Create database**.
3. Choose **Production mode** and select a nearby region (for example `asia-south1` if offered). Firestore location cannot be changed after creation.
4. Open **Project settings → Service accounts → Generate new private key**. Keep the downloaded JSON secret; never upload it to GitHub.
5. For this server-only app, Firestore client rules may deny all direct client access. Firebase Admin SDK access from Render uses the service account and bypasses client security rules.

### 2. Encode the service-account JSON on Windows PowerShell
Run this in the folder containing the downloaded JSON (replace its filename if needed):

```powershell
[Convert]::ToBase64String([IO.File]::ReadAllBytes(".\nexguard-firebase-adminsdk.json"))
```

Copy the full single-line output. Do not paste it into source code or commit it.


### 3. Configure Supabase CVE storage
1. Create a Supabase project and open **Project Settings → Database → Connection string → URI**.
2. Copy the PostgreSQL URI. Replace `[YOUR-DATABASE-PASSWORD]` locally with your database password; do not share the completed URI or commit it to GitHub.
3. In Render → Environment, add `SUPABASE_DB_URL` with the full PostgreSQL URI. The app enforces TLS (`sslmode=require`).
4. `SUPABASE_URL` is not needed by this backend integration; the PostgreSQL connection URI is the required setting.
5. On the first successful CVE sync, the app creates `cve_records` and `cve_sync_state` in Supabase and performs a one-time, idempotent copy of legacy `cve_records` from the existing Firestore collection. Do not delete the old Firestore collection until you verify the record count in Supabase.
6. After confirming the migration, you may leave the old Firestore CVE collection as a temporary backup. The application no longer hydrates it into memory or writes new CVE rows to Firestore.

### 4. Upload to GitHub
1. Create a repository, for example `NEXGUARD-SECURITY`.
2. Upload the contents of this project folder to the repository root (so `app.py` and `render.yaml` are at the root).
3. Confirm the service-account JSON file is NOT in the repository.

### 5. Deploy on Render
1. Open Render → **New → Blueprint** and connect the GitHub repository.
2. Render reads `render.yaml`. The service is configured as Free and uses one Gunicorn worker; do not increase workers or instances because the in-memory SQL cache is process-local.
3. In the Render service → **Environment**, add:
   - `FIREBASE_PROJECT_ID` = your Firebase project ID (Firebase Project settings → General).
   - `FIREBASE_SERVICE_ACCOUNT_BASE64` = the one-line Base64 output from PowerShell.
   - `NVD_API_KEY` = optional NVD API key.
4. Save and deploy. `SECRET_KEY` is generated by Render and `COOKIE_SECURE=true` is already configured.
5. Open the Render URL, create your first account, sign in, and test a scan. Firestore collections are created automatically as the app writes its first records.

### Important free-tier behavior
- No Render persistent disk is used; Firestore is the durable data store.
- Render Free web services can sleep after inactivity. In-process scheduled scans and automatic NVD synchronization only run while the web process is awake. When the service starts/wakes, the maintenance thread checks whether a CVE sync is due.
- Firestore Spark quotas apply. Monitor usage in Firebase Console. This adapter loads Firestore records into memory at process startup; keep a single Render instance and one worker.
- The Firestore database is not automatically backed up by this app. Export important data separately; managed backup/PITR features may require billing.
- Keep the service-account private key secret and rotate it if it is ever exposed.

The Python Render service does not automatically install Nmap, Nuclei or ZAP. Optional tool integrations show `not_installed` unless those binaries are separately installed in the runtime environment. Full Nmap scanning on a hosted service may be unavailable or restricted by the hosting provider.

## Database architecture

Firestore is the durable source of truth. Each collection document represents one row from the existing application data model. The app loads documents into a process-local SQLite in-memory cache at startup to keep existing query and report behavior. Writes are mirrored to Firestore on each commit. This deployment is designed for one Render web instance and one Gunicorn worker. A fresh deployment starts with empty collections; no SQLite database import is needed.

## Authorized use and safety

Only scan systems you own or have explicit written permission to assess. Nmap requires a separate network-authorization checkbox; full TCP scanning generates more traffic than the default top-20 scan. ZAP is baseline/passive. Nuclei is restricted to fixed safe tags. Built-in checks do not attempt SQLi/XSS exploitation, SSRF, XXE, RCE, brute force, authentication bypass, malformed HTTP framing or destructive state changes. IDOR/role checks are read-only GET requests and require operator-supplied disposable test sessions and URLs. These safeguards reduce risk but do not replace written scope, change approval or professional security review.


## PDF report design
The PDF export uses a structured A4 report layout with an executive summary, scan metadata, severity counts, detailed findings, evidence, recommendations, technical observations, advanced module status and page numbering.

## NEXGUARD 1.0 workspace enhancements
This consolidated update keeps the public brand/version label at **NEXGUARD SECURITY 1.0** and retains the existing application features using Firestore collections.

- **False-positive management:** each user can mark a finding as false positive or reopen it, with an optional note. Reviews are scoped to the user's target and finding fingerprint. A false-positive label is a human review status, not automatic proof that the scanner result is wrong.
- **Rescan and fix verification:** a report can start a fresh standard scan. The new report compares finding title/category fingerprints against the selected previous scan and reports no-longer-seen, remaining and newly seen observations. This is a triage comparison, not proof that the underlying root cause is fixed.
- **Cloud persistence:** account data, scan records, jobs, settings, schedules, review states and CVE records are mirrored to Firestore. This edition does not create local SQLite backup files.
- **Live scan progress:** scans run in a background thread and the progress page polls a user-scoped status endpoint. Progress is stage-based (crawl, discovery, TLS, tools, report); long-running external tools may hold at a stage until they finish.
- **Email notifications:** users can configure a notification address in Settings. The operator must configure `SMTP_HOST`, `SMTP_PORT` (default 587), `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM`, and optionally `SMTP_STARTTLS=true`. Emails contain a short summary only, not report evidence, cookies or credentials.
- **Scheduled scans:** users can schedule daily or weekly standard scans. Schedules run in UTC while the app process is online. The background scheduler is in-process; keep one Gunicorn worker as configured in `render.yaml` to avoid duplicate scheduler runners. Scheduled jobs use the standard safe profile and do not reuse interactive test cookies or external-tool options.
- **AI Security Assistant:** report explanation is available when the operator configures `AI_API_KEY`, optional `AI_API_BASE_URL` (default OpenAI-compatible `/v1` base URL), and `AI_MODEL`. Only minimized finding metadata and remediation recommendations are sent; raw page bodies, target cookies and session values are not sent. AI output is advisory and should be reviewed.

### New operator environment variables

```text
FIREBASE_PROJECT_ID=your-project-id
FIREBASE_SERVICE_ACCOUNT_BASE64=base64-service-account-json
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

Configure secrets in Render Environment, not in source code. Email and AI features remain unavailable until their corresponding service settings are configured. The existing app can still scan and generate reports without them.

### Operational notes
- Firestore is the durable store; no Render persistent disk or `DATABASE_PATH` is required.
- Scheduled scans and live progress are process-backed. The included Render configuration uses one Gunicorn worker; do not increase worker count without moving job scheduling/queueing to a shared service.
- Firestore data should be exported separately for disaster recovery; the app does not currently automate Firestore exports.
- Review false-positive labels and rescan comparisons manually. Matching is based on normalized finding title/category, so changed wording can affect comparison.


### Automatic CVE database updates
NEXGUARD stores recent NVD CVE records locally and updates them automatically every 24 hours. See `UPGRADE_NOTES.md` for first-sync scope and the optional `NVD_API_KEY` setting. The initial seed covers the latest 120 days; it is not a complete historical CVE archive.


## CVE storage architecture
- Firebase remains the durable store for accounts, scan results, jobs, schedules, settings and finding reviews.
- CVE records and sync metadata are stored in Supabase PostgreSQL, not Firestore. The Firestore adapter excludes CVE tables from startup hydration and write mirroring.
- NVD sync uses PostgreSQL upserts and skips unchanged rows based on `last_modified` and `raw_json`.
- Existing Firestore `cve_records` are copied once to Supabase on first successful CVE sync. The migration is idempotent and marks completion only after the copy succeeds.
- The Supabase project must have sufficient free storage for the CVE dataset. Supabase Free database storage is limited; monitor usage and avoid assuming the entire historical NVD archive fits.
