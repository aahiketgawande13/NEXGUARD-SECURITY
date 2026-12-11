"""NVD CVE API 2.0 synchronizer backed by Firestore."""
import time, json, requests
from datetime import datetime, timezone, timedelta
from database import conn, store as firestore_store
from supabase_cve import initialize as init_supabase, upsert_rows, get_state, set_state, migrate_firestore_collection
NVD_URL="https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE=2000
MAX_WINDOW_DAYS=120

def init_cve_tables():
    with conn() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS cve_records(
            cve_id TEXT PRIMARY KEY, source_identifier TEXT, published TEXT, last_modified TEXT,
            description TEXT, severity TEXT, cvss_score REAL, cvss_version TEXT,
            cwe_ids TEXT, affected_products TEXT, references_json TEXT, raw_json TEXT,
            updated_at TEXT NOT NULL)""")
        c.execute("""CREATE TABLE IF NOT EXISTS cve_sync_state(
            id INTEGER PRIMARY KEY CHECK(id=1), last_success TEXT, last_attempt TEXT,
            status TEXT, message TEXT, total_records INTEGER DEFAULT 0, next_sync TEXT)""")
        c.execute("INSERT OR IGNORE INTO cve_sync_state(id,status,message,total_records) VALUES(1,'never','Not synced yet',0)")
        c.commit()

def _extract(item):
    cve=item.get("cve",item); descriptions=cve.get("descriptions") or []
    desc=next((x.get("value","") for x in descriptions if x.get("lang")=="en"),"")
    metrics=cve.get("metrics") or {}; candidates=[]
    for key in ("cvssMetricV40","cvssMetricV31","cvssMetricV30","cvssMetricV2"):
        for metric in metrics.get(key,[]) or []:
            cv=metric.get("cvssData") or {}; score=cv.get("baseScore")
            if score is not None: candidates.append((float(score),str(cv.get("version") or key),str(metric.get("baseSeverity") or cv.get("baseSeverity") or "")))
        if candidates: break
    score,version,severity=candidates[0] if candidates else (None,None,"")
    if not severity and score is not None: severity="CRITICAL" if score>=9 else "HIGH" if score>=7 else "MEDIUM" if score>=4 else "LOW"
    cwes=[]
    for weakness in cve.get("weaknesses",[]) or []:
        for d in weakness.get("description",[]) or []:
            if str(d.get("value","")).startswith("CWE-"): cwes.append(d["value"])
    products=[]
    for node in cve.get("configurations",[]) or []:
        stack=[node]
        while stack:
            n=stack.pop()
            if isinstance(n,dict):
                if n.get("cpe"): products.append(n["cpe"])
                stack.extend(n.get("nodes",[]) or []); stack.extend(n.get("children",[]) or [])
                products.extend(m.get("criteria") for m in n.get("cpeMatch",[]) or [] if m.get("criteria"))
    refs=[r.get("url") for r in cve.get("references",[]) or [] if r.get("url")]
    return (cve.get("id"),cve.get("sourceIdentifier"),cve.get("published"),cve.get("lastModified"),desc,severity or "UNKNOWN",score,version,",".join(sorted(set(cwes)),),json.dumps(sorted(set(products))),json.dumps(refs),json.dumps(cve,ensure_ascii=True),datetime.now(timezone.utc).isoformat())

def sync_nvd(db_path=None,api_key=None,session=None,progress=None):
    init_cve_tables()
    init_supabase()
    now=datetime.now(timezone.utc)
    set_state(last_attempt=now,status='running',message='Connecting to NVD CVE API')
    try:
        # Copy existing Firestore CVEs once before new NVD sync. Safe to retry.
        migrated=migrate_firestore_collection(firestore_store.client)
        state=get_state(); last=state['last_success'] if state else None
        start=datetime.fromisoformat(last.replace('Z','+00:00'))-timedelta(minutes=5) if last else now-timedelta(days=120)
        if start.tzinfo is None: start=start.replace(tzinfo=timezone.utc)
        end=now; headers={'User-Agent':'NEXGUARD-SECURITY/1.0 CVE intelligence sync'}
        if api_key: headers['apiKey']=api_key
        client=session or requests; saved=0; cursor=start
        while cursor<end:
            window_end=min(cursor+timedelta(days=MAX_WINDOW_DAYS),end)
            params={'lastModStartDate':cursor.strftime('%Y-%m-%dT%H:%M:%S.000Z'),'lastModEndDate':window_end.strftime('%Y-%m-%dT%H:%M:%S.000Z'),'resultsPerPage':PAGE_SIZE}
            start_index=0
            while True:
                params['startIndex']=start_index
                response=client.get(NVD_URL,params=params,headers=headers,timeout=45)
                if response.status_code==429 or response.status_code>=500:
                    time.sleep(min(30,2**min(start_index//PAGE_SIZE,4)))
                    response=client.get(NVD_URL,params=params,headers=headers,timeout=45)
                response.raise_for_status(); payload=response.json(); vulns=payload.get('vulnerabilities',[]) or []
                rows=[_extract(item) for item in vulns]
                upsert_rows(rows)
                saved+=len(rows); total=int(payload.get('totalResults',0))
                if progress: progress(saved,total)
                start_index+=len(vulns)
                if not vulns or start_index>=total: break
                time.sleep(0.7 if api_key else 6.2)
            cursor=window_end
        with __import__('supabase_cve').connection() as c:
            with c.cursor() as cur: cur.execute('SELECT COUNT(*) FROM cve_records'); count=cur.fetchone()[0]
        set_state(last_success=now,status='completed',message=f'Sync complete. {saved} records received/updated; {migrated} legacy records migrated.',total_records=count,next_sync=now+timedelta(hours=24))
        return {'status':'completed','received':saved,'migrated':migrated,'total_records':count}
    except Exception as exc:
        try: set_state(status='error',message=str(exc)[:500],next_sync=now+timedelta(hours=6))
        except Exception: pass
        raise
