import sqlite3, unittest
from database import FirestoreStore

class FakeDoc:
    def __init__(self, coll, key): self.coll=coll; self.id=key
    def set(self,data): self.coll.data[self.id]=dict(data)
    def delete(self): self.coll.data.pop(self.id,None)
    def get(self): return self
    def to_dict(self): return self.coll.data.get(self.id)
class FakeCollection:
    def __init__(self): self.data={}
    def document(self,key): return FakeDoc(self,str(key))
    def stream(self):
        for key in list(self.data):
            d=FakeDoc(self,key); yield d
class FakeBatch:
    def __init__(self): self.ops=[]
    def set(self,ref,data): self.ops.append(("set",ref,data))
    def delete(self,ref): self.ops.append(("delete",ref,None))
    def commit(self):
        for op,ref,data in self.ops:
            if op=="set": ref.set(data)
            else: ref.delete()
class FakeClient:
    def __init__(self): self.cols={}
    def collection(self,name): return self.cols.setdefault(name,FakeCollection())
    def batch(self): return FakeBatch()

class FirestoreMirrorTests(unittest.TestCase):
    def setUp(self):
        self.s=FirestoreStore(); self.s.ready=True; self.s.client=FakeClient()
        self.s.raw=sqlite3.connect(":memory:",check_same_thread=False); self.s.raw.row_factory=sqlite3.Row
        self.s.raw.execute("CREATE TABLE _firestore_changes(table_name TEXT NOT NULL,row_key TEXT NOT NULL,operation TEXT NOT NULL,PRIMARY KEY(table_name,row_key))")
        self.s.raw.execute("CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, created TEXT)")
        self.s.raw.execute("CREATE TABLE scans(id INTEGER PRIMARY KEY,user_id INTEGER,target TEXT,created TEXT,score INTEGER,grade TEXT,pages INTEGER,result TEXT)")
        self.s.raw.execute("CREATE TABLE scan_jobs(id INTEGER PRIMARY KEY,user_id INTEGER,target TEXT,status TEXT,progress INTEGER,stage TEXT,error TEXT,scan_id INTEGER,parent_scan_id INTEGER,created TEXT,updated TEXT)")
        self.s.raw.execute("CREATE TABLE finding_reviews(id INTEGER PRIMARY KEY,user_id INTEGER,target TEXT,fingerprint TEXT,status TEXT,note TEXT,updated TEXT)")
        self.s.raw.execute("CREATE TABLE user_settings(user_id INTEGER PRIMARY KEY,notification_email TEXT,email_enabled INTEGER)")
        self.s.raw.execute("CREATE TABLE scan_schedules(id INTEGER PRIMARY KEY,user_id INTEGER,target TEXT,frequency TEXT,next_run TEXT,active INTEGER,created TEXT,last_run TEXT)")
        self.s.raw.execute("CREATE TABLE cve_records(cve_id TEXT PRIMARY KEY,source_identifier TEXT,published TEXT,last_modified TEXT,description TEXT,severity TEXT,cvss_score REAL,cvss_version TEXT,cwe_ids TEXT,affected_products TEXT,references_json TEXT,raw_json TEXT,updated_at TEXT)")
        self.s.raw.execute("CREATE TABLE cve_sync_state(id INTEGER PRIMARY KEY,last_success TEXT,last_attempt TEXT,status TEXT,message TEXT,total_records INTEGER,next_sync TEXT)")
        self.s.raw.commit(); self.s.install_triggers()
    def test_insert_is_mirrored_and_hydrated(self):
        with self.s.connection() as c:
            c.execute("INSERT INTO users(username,password,created) VALUES(?,?,?)",("demo","hash","now")); c.commit()
        self.assertEqual(self.s.client.collection("users").data["1"]["username"],"demo")
        other=FirestoreStore(); other.ready=True; other.client=self.s.client
        other.raw=sqlite3.connect(":memory:"); other.raw.row_factory=sqlite3.Row
        other.raw.execute("CREATE TABLE _firestore_changes(table_name TEXT NOT NULL,row_key TEXT NOT NULL,operation TEXT NOT NULL,PRIMARY KEY(table_name,row_key))")
        other.raw.execute("CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, created TEXT)")
        other.raw.execute("CREATE TABLE scans(id INTEGER PRIMARY KEY,user_id INTEGER,target TEXT,created TEXT,score INTEGER,grade TEXT,pages INTEGER,result TEXT)")
        other.raw.execute("CREATE TABLE scan_jobs(id INTEGER PRIMARY KEY,user_id INTEGER,target TEXT,status TEXT,progress INTEGER,stage TEXT,error TEXT,scan_id INTEGER,parent_scan_id INTEGER,created TEXT,updated TEXT)")
        other.raw.execute("CREATE TABLE finding_reviews(id INTEGER PRIMARY KEY,user_id INTEGER,target TEXT,fingerprint TEXT,status TEXT,note TEXT,updated TEXT)")
        other.raw.execute("CREATE TABLE user_settings(user_id INTEGER PRIMARY KEY,notification_email TEXT,email_enabled INTEGER)")
        other.raw.execute("CREATE TABLE scan_schedules(id INTEGER PRIMARY KEY,user_id INTEGER,target TEXT,frequency TEXT,next_run TEXT,active INTEGER,created TEXT,last_run TEXT)")
        other.raw.execute("CREATE TABLE cve_records(cve_id TEXT PRIMARY KEY,source_identifier TEXT,published TEXT,last_modified TEXT,description TEXT,severity TEXT,cvss_score REAL,cvss_version TEXT,cwe_ids TEXT,affected_products TEXT,references_json TEXT,raw_json TEXT,updated_at TEXT)")
        other.raw.execute("CREATE TABLE cve_sync_state(id INTEGER PRIMARY KEY,last_success TEXT,last_attempt TEXT,status TEXT,message TEXT,total_records INTEGER,next_sync TEXT)")
        other.hydrate()
        self.assertEqual(other.raw.execute("SELECT username FROM users").fetchone()[0],"demo")

if __name__=="__main__": unittest.main()
