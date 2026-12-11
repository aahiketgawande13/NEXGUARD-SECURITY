"""Dedicated Supabase PostgreSQL storage for NVD CVE intelligence.

CVE data is intentionally isolated from the Firestore-backed application store.
Set SUPABASE_DB_URL to the Supabase PostgreSQL connection URI in the host's
secret environment settings. Never commit database credentials.
"""
import os


def is_configured():
    return bool(os.environ.get("SUPABASE_DB_URL", "").strip())


def cve_conn():
    dsn = os.environ.get("SUPABASE_DB_URL", "").strip()
    if not dsn:
        raise RuntimeError("Supabase CVE storage is not configured. Set SUPABASE_DB_URL in Render Environment.")
    try:
        import psycopg
        from psycopg.rows import dict_row
    except ImportError as exc:
        raise RuntimeError("PostgreSQL driver is missing. Install requirements.txt again.") from exc
    return psycopg.connect(dsn, row_factory=dict_row, connect_timeout=15, sslmode="require")


def init_cve_tables():
    if not is_configured():
        return False
    with cve_conn() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS cve_records (
            cve_id TEXT PRIMARY KEY, source_identifier TEXT, published TEXT,
            last_modified TEXT, description TEXT, severity TEXT, cvss_score DOUBLE PRECISION,
            cvss_version TEXT, cwe_ids TEXT, affected_products TEXT, references_json TEXT,
            raw_json TEXT, updated_at TEXT NOT NULL)""")
        c.execute("""CREATE TABLE IF NOT EXISTS cve_sync_state (
            id INTEGER PRIMARY KEY CHECK (id=1), last_success TEXT, last_attempt TEXT,
            status TEXT, message TEXT, total_records BIGINT DEFAULT 0, next_sync TEXT)""")
        c.execute("INSERT INTO cve_sync_state(id,status,message,total_records) VALUES(1,'never','Not synced yet',0) ON CONFLICT(id) DO NOTHING")
    return True
