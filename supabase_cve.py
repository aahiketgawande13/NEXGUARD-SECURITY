"""Supabase PostgreSQL storage for NEXGUARD CVE intelligence."""
import os, json
from contextlib import contextmanager

class SupabaseNotConfigured(RuntimeError): pass

def _dsn():
    value=os.environ.get('SUPABASE_DB_URL','').strip()
    if not value: raise SupabaseNotConfigured('Set SUPABASE_DB_URL in Render Environment.')
    return value

@contextmanager
def connection():
    try:
        import psycopg2
    except ImportError as exc:
        raise RuntimeError('psycopg2-binary is missing. Install requirements.txt.') from exc
    conn=psycopg2.connect(_dsn(), connect_timeout=12, sslmode='require')
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback(); raise
    finally: conn.close()

DDL='''
CREATE TABLE IF NOT EXISTS cve_records (
 cve_id TEXT PRIMARY KEY, source_identifier TEXT, published TIMESTAMPTZ,
 last_modified TIMESTAMPTZ, description TEXT, severity TEXT NOT NULL DEFAULT 'UNKNOWN',
 cvss_score DOUBLE PRECISION, cvss_version TEXT, cwe_ids TEXT,
 affected_products JSONB NOT NULL DEFAULT '[]'::jsonb,
 references_json JSONB NOT NULL DEFAULT '[]'::jsonb,
 raw_json JSONB NOT NULL DEFAULT '{}'::jsonb, updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_cve_last_modified ON cve_records(last_modified DESC);
CREATE INDEX IF NOT EXISTS idx_cve_severity ON cve_records(severity);
CREATE TABLE IF NOT EXISTS cve_sync_state (
 id SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id=1), last_success TIMESTAMPTZ,
 last_attempt TIMESTAMPTZ, status TEXT, message TEXT, total_records BIGINT DEFAULT 0,
 next_sync TIMESTAMPTZ, legacy_migration_done BOOLEAN NOT NULL DEFAULT FALSE
);
INSERT INTO cve_sync_state(id,status,message,total_records) VALUES(1,'never','Not synced yet',0) ON CONFLICT(id) DO NOTHING;
'''

def initialize():
    with connection() as c:
        with c.cursor() as cur: cur.execute(DDL)

def upsert_rows(rows):
    if not rows: return 0
    from psycopg2.extras import execute_values
    values=[]
    for r in rows:
        values.append((r[0],r[1],r[2],r[3],r[4],r[5],r[6],r[7],r[8],r[9],r[10],r[11],r[12]))
    sql='''INSERT INTO cve_records(cve_id,source_identifier,published,last_modified,description,severity,cvss_score,cvss_version,cwe_ids,affected_products,references_json,raw_json,updated_at)
    VALUES %s ON CONFLICT(cve_id) DO UPDATE SET source_identifier=EXCLUDED.source_identifier,published=EXCLUDED.published,last_modified=EXCLUDED.last_modified,description=EXCLUDED.description,severity=EXCLUDED.severity,cvss_score=EXCLUDED.cvss_score,cvss_version=EXCLUDED.cvss_version,cwe_ids=EXCLUDED.cwe_ids,affected_products=EXCLUDED.affected_products,references_json=EXCLUDED.references_json,raw_json=EXCLUDED.raw_json,updated_at=EXCLUDED.updated_at
    WHERE cve_records.last_modified IS DISTINCT FROM EXCLUDED.last_modified OR cve_records.raw_json IS DISTINCT FROM EXCLUDED.raw_json'''
    with connection() as c:
        with c.cursor() as cur:
            execute_values(cur,sql,values,page_size=250)
    return len(rows)

def get_state():
    with connection() as c:
        with c.cursor() as cur:
            cur.execute('SELECT last_success,last_attempt,status,message,total_records,next_sync,legacy_migration_done FROM cve_sync_state WHERE id=1')
            r=cur.fetchone()
    if not r: return None
    out=dict(zip(('last_success','last_attempt','status','message','total_records','next_sync','legacy_migration_done'),r))
    for key in ('last_success','last_attempt','next_sync'):
        if out.get(key) is not None: out[key]=out[key].isoformat() if hasattr(out[key],'isoformat') else str(out[key])
    return out

def set_state(**kw):
    allowed={'last_success','last_attempt','status','message','total_records','next_sync','legacy_migration_done'}
    kw={k:v for k,v in kw.items() if k in allowed}
    if not kw: return
    sets=', '.join(f'{k}=%s' for k in kw)
    with connection() as c:
        with c.cursor() as cur: cur.execute(f'UPDATE cve_sync_state SET {sets} WHERE id=1',tuple(kw.values()))

def summary():
    with connection() as c:
        with c.cursor() as cur:
            cur.execute('SELECT COUNT(*) FROM cve_records'); total=cur.fetchone()[0]
            cur.execute('SELECT severity,COUNT(*) FROM cve_records GROUP BY severity'); counts=dict(cur.fetchall())
            from psycopg2.extras import RealDictCursor
            cur2=c.cursor(cursor_factory=RealDictCursor)
            cur2.execute('SELECT cve_id,published,last_modified,description,severity,cvss_score FROM cve_records ORDER BY last_modified DESC NULLS LAST LIMIT 30')
            recent=cur2.fetchall()
            for row in recent:
                for key in ('published','last_modified'):
                    if row.get(key) is not None: row[key]=row[key].isoformat() if hasattr(row[key],'isoformat') else str(row[key])
            cur2.close()
    return total,counts,recent

def migrate_firestore_collection(client, progress=None):
    """One-time migration of old Firestore CVE documents; idempotent/upsert-safe."""
    state=get_state()
    if state and state['legacy_migration_done']: return 0
    batch=[]; migrated=0
    for doc in client.collection('cve_records').stream():
        d=doc.to_dict() or {}; key=d.get('cve_id') or doc.id
        def j(v, default):
            if isinstance(v,str):
                try: return json.loads(v)
                except Exception: return default
            return v if v is not None else default
        row=(key,d.get('source_identifier'),d.get('published'),d.get('last_modified'),d.get('description') or '',d.get('severity') or 'UNKNOWN',d.get('cvss_score'),d.get('cvss_version'),d.get('cwe_ids') or '',json.dumps(j(d.get('affected_products'),[])),json.dumps(j(d.get('references_json'),[])),json.dumps(j(d.get('raw_json'),{})),d.get('updated_at'))
        batch.append(row)
        if len(batch)>=250:
            upsert_rows(batch); migrated+=len(batch); batch=[]
            if progress: progress(migrated)
    if batch: upsert_rows(batch); migrated+=len(batch)
    set_state(legacy_migration_done=True,message=f'Legacy Firestore CVE migration complete: {migrated} records copied.')
    return migrated
