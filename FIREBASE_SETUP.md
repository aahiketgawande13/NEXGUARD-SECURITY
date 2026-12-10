# Firebase setup for NEXGUARD SECURITY 1.0

## A. Create Firestore database

1. Open Firebase Console: https://console.firebase.google.com/
2. Create a project for NEXGUARD.
3. Select **Build → Firestore Database → Create database**.
4. Select **Production mode**.
5. Choose the closest available region. The database location cannot be changed later.
6. Keep the database on the Spark plan and monitor the free quota.

## B. Create a backend service account key

1. Open **Project settings → Service accounts**.
2. Select **Generate new private key** and download the JSON file.
3. Do not upload this file to GitHub, share it, or place it in the website's static folder.
4. In Windows PowerShell, run the following command from the folder containing the downloaded key (replace the filename):

```powershell
[Convert]::ToBase64String([IO.File]::ReadAllBytes(".\your-project-firebase-adminsdk.json"))
```

5. Copy the complete single-line output.

## C. Render environment

In Render → NEXGUARD service → Environment, set:

```text
FIREBASE_PROJECT_ID=your-project-id
FIREBASE_SERVICE_ACCOUNT_BASE64=paste-the-base64-output
```

Optionally set `NVD_API_KEY`. Save and redeploy.

## D. Firestore security rules

This is a server-rendered Flask application. The browser does not connect directly to Firestore. The backend uses Firebase Admin SDK with the service account. You can keep client rules locked down:

```text
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /{document=**} {
      allow read, write: if false;
    }
  }
}
```

Admin SDK server requests are authenticated with the service account and are not governed by client SDK security rules. Keep the private key secure.

## E. Verify

1. Wait for Render deployment to finish.
2. Open the public Render URL.
3. Create a new user account and sign in.
4. Check Firebase Console → Firestore Data. A `users` collection should appear after registration.
5. Run a scan. `scans` and `scan_jobs` collections should receive records.

## Important

- This is a fresh deployment. Existing SQLite data import is not needed.
- The app is configured for one Render instance and one Gunicorn worker.
- Render Free services sleep after inactivity. In-process scheduled scans and automatic NVD sync only run while the service is awake; the app checks for due syncs after startup/wake.
- Firestore Spark free quota is limited (currently 1 GiB stored data, 50,000 document reads/day, 20,000 writes/day, 20,000 deletes/day, and 10 GiB monthly outbound transfer). Verify current quotas in Firebase documentation.
- Managed Firestore backup/PITR and restore operations require billing. This package does not run automatic managed Firestore backups.
