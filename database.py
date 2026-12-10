"""Firestore-backed persistence with a process-local SQLite query cache.

Firestore is the durable source of truth. A single-worker Flask process keeps a
SQLite :memory: cache for the application's existing SQL queries and mirrors
changed rows to Firestore on every commit. Never run multiple web workers or
multiple Render instances with this adapter.
"""
import base64, json, os, sqlite3, threading
from contextlib import AbstractContextManager

TABLE_KEYS = {
    "users": "id", "scans": "id", "scan_jobs": "id",
    "finding_reviews": "id", "user_settings": "user_id",
    "scan_schedules": "id", "cve_records": "cve_id",
    "cve_sync_state": "id",
}

class FirestoreNotConfigured(RuntimeError):
    pass

class FirestoreSQLiteConnection(AbstractContextManager):
    def __init__(self, store): self.store=store; self.raw=store.raw
    def __enter__(self): self.store.lock.acquire(); return self
    def __exit__(self, typ, value, tb):
        try:
            if typ is None: self.commit()
            else: self.raw.rollback()
        finally: self.store.lock.release()
        return False
    def execute(self, *a, **kw): return self.raw.execute(*a, **kw)
    def executemany(self, *a, **kw): return self.raw.executemany(*a, **kw)
    def commit(self):
        self.raw.commit()
        self.store.flush_changes()
    def rollback(self): self.raw.rollback()
    def close(self): pass

class FirestoreStore:
    def __init__(self):
        self.lock=threading.RLock(); self.raw=None; self.client=None; self.ready=False
    def initialize(self):
        if self.ready: return
        try:
            import firebase_admin
            from firebase_admin import credentials, firestore
            encoded=os.environ.get("FIREBASE_SERVICE_ACCOUNT_BASE64", "").strip()
            raw_json=os.environ.get("FIREBASE_SERVICE_ACCOUNT_JSON", "").strip()
            project=os.environ.get("FIREBASE_PROJECT_ID", "").strip()
            if encoded:
                info=json.loads(base64.b64decode(encoded).decode("utf-8"))
            elif raw_json:
                info=json.loads(raw_json)
            else:
                raise FirestoreNotConfigured("Set FIREBASE_SERVICE_ACCOUNT_BASE64 or FIREBASE_SERVICE_ACCOUNT_JSON in Render Environment.")
            cred=credentials.Certificate(info)
            options={"projectId": project or info.get("project_id")}
            try: firebase_admin.get_app()
            except ValueError: firebase_admin.initialize_app(cred, options)
            self.client=firestore.client()
            self.raw=sqlite3.connect(":memory:",check_same_thread=False,timeout=30)
            self.raw.row_factory=sqlite3.Row
            self.raw.execute("PRAGMA foreign_keys=ON")
            self.raw.execute("CREATE TABLE IF NOT EXISTS _firestore_changes(table_name TEXT NOT NULL,row_key TEXT NOT NULL,operation TEXT NOT NULL,PRIMARY KEY(table_name,row_key))")
            self.ready=True
        except FirestoreNotConfigured: raise
        except Exception as exc:
            raise RuntimeError("Firebase initialization failed. Check the service-account JSON and Firestore database setup: "+str(exc)) from exc
    def connection(self):
        if not self.ready: self.initialize()
        return FirestoreSQLiteConnection(self)
    def hydrate(self):
        """Load Firestore documents into the local query cache at startup."""
        with self.lock:
            for table, pk in TABLE_KEYS.items():
                rows=[]
                for doc in self.client.collection(table).stream():
                    data=doc.to_dict() or {}
                    data.setdefault(pk, doc.id)
                    rows.append(data)
                if not rows: continue
                columns=sorted({k for row in rows for k in row.keys() if k != "_firestore_id"})
                # Table schema is created by app/cve initialization before hydration.
                existing={r[1] for r in self.raw.execute(f"PRAGMA table_info({table})").fetchall()}
                columns=[c for c in columns if c in existing]
                if not columns: continue
                placeholders=",".join("?" for _ in columns)
                names=",".join('"'+c+'"' for c in columns)
                for row in rows:
                    vals=[self._sqlite_value(row.get(c)) for c in columns]
                    self.raw.execute(f"INSERT OR REPLACE INTO {table} ({names}) VALUES ({placeholders})",vals)
            self.raw.commit()
            self.install_triggers()
    @staticmethod
    def _sqlite_value(v):
        if isinstance(v,(dict,list)): return json.dumps(v,ensure_ascii=False)
        if isinstance(v,bool): return int(v)
        return v
    def install_triggers(self):
        for table,pk in TABLE_KEYS.items():
            for suffix in ("insert","update","delete"):
                self.raw.execute(f"DROP TRIGGER IF EXISTS fs_{table}_{suffix}")
            self.raw.execute(f"CREATE TRIGGER fs_{table}_insert AFTER INSERT ON {table} BEGIN INSERT OR REPLACE INTO _firestore_changes VALUES('{table}',CAST(NEW.{pk} AS TEXT),'upsert'); END")
            self.raw.execute(f"CREATE TRIGGER fs_{table}_update AFTER UPDATE ON {table} BEGIN INSERT OR REPLACE INTO _firestore_changes VALUES('{table}',CAST(NEW.{pk} AS TEXT),'upsert'); END")
            self.raw.execute(f"CREATE TRIGGER fs_{table}_delete AFTER DELETE ON {table} BEGIN INSERT OR REPLACE INTO _firestore_changes VALUES('{table}',CAST(OLD.{pk} AS TEXT),'delete'); END")
        self.raw.commit()
    def flush_changes(self):
        changes=self.raw.execute("SELECT table_name,row_key,operation FROM _firestore_changes").fetchall()
        if not changes: return
        # Firestore batches are capped at 500 writes. Process bounded batches.
        for offset in range(0,len(changes),450):
            batch=self.client.batch()
            for item in changes[offset:offset+450]:
                table,key,op=item["table_name"],item["row_key"],item["operation"]
                ref=self.client.collection(table).document(str(key))
                if op=="delete": batch.delete(ref); continue
                pk=TABLE_KEYS[table]
                row=self.raw.execute(f'SELECT * FROM "{table}" WHERE CAST("{pk}" AS TEXT)=?',(key,)).fetchone()
                if row is None: batch.delete(ref)
                else:
                    payload={k:v for k,v in dict(row).items()}
                    # Firestore does not accept NaN/Infinity values.
                    batch.set(ref,payload)
            batch.commit()
        self.raw.execute("DELETE FROM _firestore_changes")
        self.raw.commit()

store=FirestoreStore()
def conn(): return store.connection()
def initialize_firestore(): store.initialize()
def hydrate_firestore(): store.hydrate()
