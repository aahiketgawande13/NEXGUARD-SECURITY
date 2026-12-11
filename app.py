import os, re, json, sqlite3, secrets, hashlib, csv, threading, time, smtplib, traceback
from datetime import datetime, timezone, timedelta
from functools import wraps
from io import BytesIO, StringIO
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort, send_file, make_response
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_LEFT, TA_RIGHT, TA_CENTER
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, KeepTogether
from xml.sax.saxutils import escape
from email.message import EmailMessage
import requests
from scanner import scan_site, normalize_target, ScanError
from integrations import tool_status
from cve_sync import init_cve_tables, sync_nvd
from cve_database import cve_conn, is_configured as cve_storage_configured
from database import conn, initialize_firestore, hydrate_firestore, store as firestore_store

BASE=os.path.dirname(os.path.abspath(__file__))
app=Flask(__name__)
app.secret_key=os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE","false").lower()=="true", MAX_CONTENT_LENGTH=2*1024*1024)

# Keep public pages responsive while the durable Firestore cache hydrates.
_db_ready = threading.Event()
_db_init_error = None

# Firestore is the durable database; SQLite is only an in-memory SQL query cache.
def init_db():
    initialize_firestore()
    with conn() as c:
        c.execute("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,username TEXT UNIQUE,password TEXT,created TEXT)")
        c.execute("CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY,user_id INTEGER,target TEXT,created TEXT,score INTEGER,grade TEXT,pages INTEGER,result TEXT)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_scans_user_created ON scans(user_id, created DESC)")
        c.execute("CREATE TABLE IF NOT EXISTS scan_jobs(id INTEGER PRIMARY KEY,user_id INTEGER,target TEXT,status TEXT,progress INTEGER,stage TEXT,error TEXT,scan_id INTEGER,parent_scan_id INTEGER,created TEXT,updated TEXT)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_scan_jobs_user ON scan_jobs(user_id, id DESC)")
        c.execute("CREATE TABLE IF NOT EXISTS finding_reviews(id INTEGER PRIMARY KEY,user_id INTEGER,target TEXT,fingerprint TEXT,status TEXT,note TEXT,updated TEXT,UNIQUE(user_id,target,fingerprint))")
        c.execute("CREATE TABLE IF NOT EXISTS user_settings(user_id INTEGER PRIMARY KEY,notification_email TEXT,email_enabled INTEGER DEFAULT 0)")
        c.execute("CREATE TABLE IF NOT EXISTS scan_schedules(id INTEGER PRIMARY KEY,user_id INTEGER,target TEXT,frequency TEXT,next_run TEXT,active INTEGER DEFAULT 1,created TEXT,last_run TEXT)")
        c.commit()
    # CVE records live in Supabase; never hydrate them from Firestore.
    if cve_storage_configured():
        try:
            init_cve_tables()
        except Exception:
            # A temporary Supabase outage must not block login or scan history.
            app.logger.exception("NEXGUARD Supabase CVE storage initialization failed")
    hydrate_firestore()

def passhash(pw,salt=None):
    salt=salt or secrets.token_hex(16)
    return salt+"$"+hashlib.pbkdf2_hmac("sha256",pw.encode(),salt.encode(),260000).hex()

def checkpw(pw,stored):
    try:
        s,h=stored.split("$",1); return secrets.compare_digest(passhash(pw,s),s+"$"+h)
    except Exception: return False

def login_required(fn):
    @wraps(fn)
    def inner(*a,**k):
        if not session.get("uid"): return redirect(url_for("login"))
        return fn(*a,**k)
    return inner

@app.before_request
def csrf_protect():
    if request.method=="POST":
        supplied=request.form.get("csrf_token", "")
        expected=session.get("csrf_token", "")
        if not expected or not secrets.compare_digest(supplied,expected): abort(400,description="Security token expired. Refresh the page and try again.")

@app.before_request
def wait_for_database_when_needed():
    # The landing, guide and about pages do not query Firestore. Let them render
    # immediately; database-backed routes wait for the one-time hydration.
    public_without_db = {"home", "about", "guide", "static"}
    if request.endpoint in public_without_db or (request.endpoint in {"login", "register"} and request.method == "GET"):
        return None
    if not _db_ready.wait(timeout=180):
        return render_template("error.html", code=503,
                               message="Database is still starting. Please refresh in a few seconds."), 503
    if _db_init_error is not None:
        app.logger.error("Database initialization failed: %s", _db_init_error)
        return render_template("error.html", code=503,
                               message="Database initialization failed. Check the Render logs and Firebase settings."), 503
    return None

@app.after_request
def security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options","nosniff")
    resp.headers.setdefault("X-Frame-Options","DENY")
    resp.headers.setdefault("Referrer-Policy","strict-origin-when-cross-origin")
    resp.headers.setdefault("Permissions-Policy","camera=(), microphone=(), geolocation=()")
    # HTML and authenticated responses remain private; static assets can be cached.
    if request.endpoint == "static":
        resp.headers["Cache-Control"] = "public, max-age=86400"
    else:
        resp.headers["Cache-Control"] = "no-store"
    if request.is_secure: resp.headers.setdefault("Strict-Transport-Security","max-age=31536000; includeSubDomains")
    return resp

@app.context_processor
def inject_csrf():
    if "csrf_token" not in session: session["csrf_token"]=secrets.token_urlsafe(32)
    return {"csrf_token":session["csrf_token"]}

@app.route("/")
def home(): return render_template("home.html")

@app.route("/register",methods=["GET","POST"])
def register():
    if request.method=="POST":
        u=request.form.get("username","").strip(); p=request.form.get("password","")
        if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}",u): flash("Username must be 3–32 characters (letters, numbers, dot, underscore or hyphen).","error")
        elif len(p)<12: flash("Use a password with at least 12 characters.","error")
        else:
            try:
                with conn() as c:
                    c.execute("INSERT INTO users(username,password,created) VALUES(?,?,?)",(u,passhash(p),datetime.now(timezone.utc).isoformat())); c.commit()
                flash("Account created. Sign in now.","success"); return redirect(url_for("login"))
            except sqlite3.IntegrityError: flash("Username already exists.","error")
    return render_template("auth.html",mode="Create account")

@app.route("/login",methods=["GET","POST"])
def login():
    if request.method=="POST":
        with conn() as c: u=c.execute("SELECT * FROM users WHERE username=?",(request.form.get("username","").strip(),)).fetchone()
        if u and checkpw(request.form.get("password",""),u["password"]):
            session.clear(); session["uid"]=u["id"]; session["username"]=u["username"]; session["csrf_token"]=secrets.token_urlsafe(32)
            return redirect(url_for("dashboard"))
        flash("Invalid username or password.","error")
    return render_template("auth.html",mode="Sign in")

@app.route("/logout",methods=["POST"])
@login_required
def logout(): session.clear(); return redirect(url_for("home"))

@app.route("/dashboard")
@login_required
def dashboard():
    with conn() as c:
        rows=c.execute("SELECT * FROM scans WHERE user_id=? ORDER BY id DESC LIMIT 8",(session["uid"],)).fetchall()
        stats=c.execute("SELECT COUNT(*) total, COALESCE(AVG(score),0) avg_score, COALESCE(SUM(pages),0) pages FROM scans WHERE user_id=?",(session["uid"],)).fetchone()
    with conn() as c: jobs=c.execute("SELECT * FROM scan_jobs WHERE user_id=? ORDER BY id DESC LIMIT 5",(session["uid"],)).fetchall()
    return render_template("dashboard.html",scans=rows,stats=stats,tools=tool_status(),jobs=jobs)

def update_job(job_id, **fields):
    allowed={"status","progress","stage","error","scan_id","updated"}
    fields={k:v for k,v in fields.items() if k in allowed}
    if not fields: return
    fields["updated"]=datetime.now(timezone.utc).isoformat()
    sql="UPDATE scan_jobs SET "+", ".join(k+"=?" for k in fields)+" WHERE id=?"
    with conn() as c: c.execute(sql, tuple(fields.values())+(job_id,)); c.commit()


def finding_fingerprint(finding):
    raw=(str(finding.get("title",""))+"|"+str(finding.get("category",""))).lower().strip()
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def send_scan_email(user_id, scan_row, result):
    with conn() as c: setting=c.execute("SELECT * FROM user_settings WHERE user_id=?",(user_id,)).fetchone()
    if not setting or not setting["email_enabled"] or not setting["notification_email"]: return
    host=os.environ.get("SMTP_HOST"); user=os.environ.get("SMTP_USERNAME"); password=os.environ.get("SMTP_PASSWORD")
    sender=os.environ.get("SMTP_FROM") or user
    if not host or not sender: return
    high=sum(1 for f in result.get("findings",[]) if f.get("severity") in ("Critical","High"))
    msg=EmailMessage(); msg["Subject"]=f"NEXGUARD scan completed: {scan_row['target']}"
    msg["From"]=sender; msg["To"]=setting["notification_email"]
    msg.set_content(f"Your NEXGUARD security scan has completed.\n\nTarget: {scan_row['target']}\nScore: {scan_row['score']}/100 (Grade {scan_row['grade']})\nFindings: {len(result.get('findings',[]))}\nCritical/High observations: {high}\n\nSign in to NEXGUARD to review the report. This email does not include cookies, credentials, or scan evidence.")
    port=int(os.environ.get("SMTP_PORT","587")); timeout=12
    with smtplib.SMTP(host,port,timeout=timeout) as server:
        if os.environ.get("SMTP_STARTTLS","true").lower()=="true": server.starttls()
        if user and password: server.login(user,password)
        server.send_message(msg)


def run_scan_job(job_id, user_id, target, options=None, parent_scan_id=None):
    try:
        update_job(job_id,status="running",progress=2,stage="Starting security assessment")
        def progress(value, stage): update_job(job_id,progress=value,stage=stage)
        result=scan_site(target, options or {}, progress_callback=progress)
        if parent_scan_id:
            with conn() as c: parent=c.execute("SELECT result FROM scans WHERE id=? AND user_id=?",(parent_scan_id,user_id)).fetchone()
            if parent:
                try:
                    old=json.loads(parent["result"]); oldset={finding_fingerprint(f) for f in old.get("findings",[])}
                    newset={finding_fingerprint(f) for f in result.get("findings",[])}
                    result["fix_verification"]={"previous_scan_id":parent_scan_id,"resolved_count":len(oldset-newset),"remaining_count":len(oldset&newset),"new_count":len(newset-oldset),"resolved_fingerprints":list(oldset-newset),"remaining_fingerprints":list(oldset&newset),"new_fingerprints":list(newset-oldset)}
                except Exception: result["fix_verification"]={"status":"comparison_unavailable"}
        with conn() as c:
            cur=c.execute("INSERT INTO scans(user_id,target,created,score,grade,pages,result) VALUES(?,?,?,?,?,?,?)",(user_id,target,datetime.now(timezone.utc).isoformat(),result["score"],result["grade"],result["pages"],json.dumps(result)))
            sid=cur.lastrowid; c.commit()
            scanrow=c.execute("SELECT * FROM scans WHERE id=?",(sid,)).fetchone()
        update_job(job_id,status="completed",progress=100,stage="Report ready",scan_id=sid)
        try: send_scan_email(user_id,scanrow,result)
        except Exception: app.logger.warning("NEXGUARD email notification failed: %s", traceback.format_exc(limit=1))
    except Exception as exc:
        app.logger.exception("NEXGUARD scan job failed")
        update_job(job_id,status="failed",progress=100,stage="Scan failed",error=str(exc)[:500])


def create_job(user_id,target,options=None,parent_scan_id=None):
    now=datetime.now(timezone.utc).isoformat()
    with conn() as c:
        cur=c.execute("INSERT INTO scan_jobs(user_id,target,status,progress,stage,created,updated,parent_scan_id) VALUES(?,?,?,?,?,?,?,?)",(user_id,target,"queued",0,"Waiting to start",now,now,parent_scan_id))
        jid=cur.lastrowid; c.commit()
    threading.Thread(target=run_scan_job,args=(jid,user_id,target,options,parent_scan_id),daemon=True).start()
    return jid


@app.route("/scan",methods=["POST"])
@login_required
def scan():
    try:
        target=normalize_target(request.form.get("target"))
        if request.form.get("authorized")!="yes": raise ScanError("Confirm that you own this website or have explicit written permission.")
        nmap_enabled=request.form.get("nmap_enabled")=="yes"
        if nmap_enabled and request.form.get("network_authorized")!="yes": raise ScanError("Confirm separate authorization for network/port assessment before selecting Nmap.")
        options={"osv_enabled":request.form.get("osv_enabled")=="yes","canary_enabled":request.form.get("canary_enabled")=="yes","nmap_enabled":nmap_enabled,
                 "nmap_full_enabled":request.form.get("nmap_full_enabled")=="yes","network_authorized":request.form.get("network_authorized")=="yes",
                 "nuclei_enabled":request.form.get("nuclei_enabled")=="yes","zap_enabled":request.form.get("zap_enabled")=="yes",
                 "access_test_authorized":request.form.get("access_test_authorized")=="yes","privileged_url":request.form.get("privileged_url",""),
                 "low_priv_cookie":request.form.get("low_priv_cookie",""),"high_priv_cookie":request.form.get("high_priv_cookie",""),
                 "idor_owner_cookie":request.form.get("idor_owner_cookie",""),"idor_test_authorized":request.form.get("idor_test_authorized")=="yes",
                 "idor_test_url":request.form.get("idor_test_url",""),"idor_test_cookie":request.form.get("idor_test_cookie","")}
        jid=create_job(session["uid"],target,options)
        return redirect(url_for("scan_progress",job_id=jid))
    except Exception as e:
        flash(str(e),"error"); return redirect(url_for("dashboard"))


@app.route("/scan/<int:job_id>/progress")
@login_required
def scan_progress(job_id):
    with conn() as c: job=c.execute("SELECT * FROM scan_jobs WHERE id=? AND user_id=?",(job_id,session["uid"])).fetchone()
    if not job: abort(404)
    return render_template("progress.html",job=job)


@app.route("/api/scan/<int:job_id>/status")
@login_required
def scan_status(job_id):
    with conn() as c: job=c.execute("SELECT * FROM scan_jobs WHERE id=? AND user_id=?",(job_id,session["uid"])).fetchone()
    if not job: abort(404)
    return {"status":job["status"],"progress":job["progress"],"stage":job["stage"],"error":job["error"],"report_url":url_for("report",sid=job["scan_id"]) if job["scan_id"] else None}


@app.route("/report/<int:sid>/rescan",methods=["POST"])
@login_required
def rescan(sid):
    row,data=owned_scan(sid)
    jid=create_job(session["uid"],row["target"],{"canary_enabled":True},parent_scan_id=sid)
    flash("A fresh standard scan has started. Its report will include a fix-verification comparison.","success")
    return redirect(url_for("scan_progress",job_id=jid))


@app.route("/report/<int:sid>/finding-review",methods=["POST"])
@login_required
def finding_review(sid):
    row,data=owned_scan(sid)
    try:
        index=int(request.form.get("finding_index","-1"))
        if index < 0 or index >= len(data.get("findings",[])): raise ValueError("out of range")
        finding=data.get("findings",[])[index]
    except Exception: abort(400,description="Invalid finding selection.")
    status=request.form.get("status","open")
    if status not in ("open","false_positive"): abort(400)
    note=request.form.get("note","").strip()[:500]
    fp=finding_fingerprint(finding)
    with conn() as c:
        c.execute("INSERT INTO finding_reviews(user_id,target,fingerprint,status,note,updated) VALUES(?,?,?,?,?,?) ON CONFLICT(user_id,target,fingerprint) DO UPDATE SET status=excluded.status,note=excluded.note,updated=excluded.updated",(session["uid"],row["target"],fp,status,note,datetime.now(timezone.utc).isoformat())); c.commit()
    flash("Finding review status updated.","success")
    return redirect(url_for("report",sid=sid)+"#finding-"+str(index))



_cve_sync_lock=threading.Lock()
_cve_sync_thread=None

def launch_cve_sync():
    global _cve_sync_thread
    if not _cve_sync_lock.acquire(blocking=False):
        return False
    def worker():
        try:
            sync_nvd(api_key=os.environ.get("NVD_API_KEY"))
        except Exception:
            app.logger.warning("NEXGUARD NVD CVE sync failed: %s",traceback.format_exc(limit=1))
        finally:
            _cve_sync_lock.release()
    _cve_sync_thread=threading.Thread(target=worker,name="nexguard-cve-sync",daemon=True)
    _cve_sync_thread.start()
    return True

@app.route("/vulnerabilities")
@login_required
def vulnerabilities():
    if not cve_storage_configured():
        state={"status":"not configured","last_success":None,"message":"Supabase CVE storage is not configured. Add SUPABASE_DB_URL in Render Environment.","next_sync":None}
        return render_template("vulnerabilities.html",state=state,total=0,counts={},recent=[],api_key_ready=bool(os.environ.get("NVD_API_KEY")),storage_ready=False)
    try:
        with cve_conn() as c:
            state=c.execute("SELECT * FROM cve_sync_state WHERE id=1").fetchone()
            total=c.execute("SELECT COUNT(*) AS total FROM cve_records").fetchone()["total"]
            counts={r["severity"]:r["n"] for r in c.execute("SELECT severity,COUNT(*) AS n FROM cve_records GROUP BY severity").fetchall()}
            recent=c.execute("SELECT cve_id,published,last_modified,description,severity,cvss_score FROM cve_records ORDER BY last_modified DESC LIMIT 30").fetchall()
        return render_template("vulnerabilities.html",state=state,total=total,counts=counts,recent=recent,api_key_ready=bool(os.environ.get("NVD_API_KEY")),storage_ready=True)
    except Exception as exc:
        app.logger.warning("NEXGUARD Supabase CVE query failed: %s",str(exc)[:180])
        state={"status":"database unavailable","last_success":None,"message":"Supabase CVE database is temporarily unavailable. Check SUPABASE_DB_URL and the Supabase project status.","next_sync":None}
        return render_template("vulnerabilities.html",state=state,total=0,counts={},recent=[],api_key_ready=bool(os.environ.get("NVD_API_KEY")),storage_ready=False)

@app.route("/vulnerabilities/sync",methods=["POST"])
@login_required
def vulnerabilities_sync():
    if not cve_storage_configured():
        flash("Supabase CVE storage is not configured. Add SUPABASE_DB_URL in Render Environment.","error")
        return redirect(url_for("vulnerabilities"))
    if launch_cve_sync():
        flash("NVD CVE database sync started in the background.","success")
    else:
        flash("A CVE database sync is already running.","info")
    return redirect(url_for("vulnerabilities"))

@app.route("/api/vulnerabilities/status")
@login_required
def vulnerabilities_status():
    if not cve_storage_configured():
        return {"status":"not_configured","message":"Set SUPABASE_DB_URL in Render Environment.","last_success":None,"next_sync":None,"total_records":0}, 503
    try:
        with cve_conn() as c:
            state=c.execute("SELECT * FROM cve_sync_state WHERE id=1").fetchone()
            total=c.execute("SELECT COUNT(*) AS total FROM cve_records").fetchone()["total"]
        return {"status":state["status"],"message":state["message"],"last_success":state["last_success"],"next_sync":state["next_sync"],"total_records":total}
    except Exception as exc:
        app.logger.warning("NEXGUARD Supabase CVE status unavailable: %s",str(exc)[:180])
        return {"status":"unavailable","message":"Supabase CVE database is temporarily unavailable.","last_success":None,"next_sync":None,"total_records":0}, 503

@app.route("/settings",methods=["GET","POST"])
@login_required
def settings():
    if request.method=="POST":
        email=request.form.get("notification_email","").strip()[:254]
        enabled=1 if request.form.get("email_enabled")=="yes" else 0
        if email and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+",email): flash("Enter a valid notification email address.","error")
        else:
            with conn() as c: c.execute("INSERT INTO user_settings(user_id,notification_email,email_enabled) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET notification_email=excluded.notification_email,email_enabled=excluded.email_enabled",(session["uid"],email,enabled)); c.commit()
            flash("Notification preferences saved. SMTP must also be configured by the site operator.","success")
            return redirect(url_for("settings"))
    with conn() as c: setting=c.execute("SELECT * FROM user_settings WHERE user_id=?",(session["uid"],)).fetchone()
    return render_template("settings.html",setting=setting,backup_count=0,backup_latest=None,ai_ready=bool(os.environ.get("AI_API_KEY")))


@app.route("/report/<int:sid>/assistant",methods=["POST"])
@login_required
def ai_assistant(sid):
    row,data=owned_scan(sid)
    api_key=os.environ.get("AI_API_KEY"); base=os.environ.get("AI_API_BASE_URL","https://api.openai.com/v1").rstrip("/"); model=os.environ.get("AI_MODEL","gpt-4o-mini")
    if not api_key:
        flash("AI assistant is not configured yet. The site operator must set AI_API_KEY and AI_MODEL.","error")
        return redirect(url_for("report",sid=sid)+"#assistant")
    # Send only minimized finding metadata and remediation text; never send cookies, sessions, raw pages or evidence.
    summary=[{"title":f.get("title"),"severity":f.get("severity"),"category":f.get("category"),"confidence":f.get("confidence"),"recommendation":f.get("fix")} for f in data.get("findings",[])[:40]]
    prompt="Explain these web security assessment findings in simple language. Separate confirmed observations from heuristic candidates. Give prioritized defensive remediation steps. Do not claim exploitability unless the supplied data proves it. Findings JSON: "+json.dumps(summary,ensure_ascii=True)
    try:
        resp=requests.post(base+"/chat/completions",headers={"Authorization":"Bearer "+api_key,"Content-Type":"application/json"},json={"model":model,"messages":[{"role":"system","content":"You are a defensive application security assistant. Provide safe remediation guidance only."},{"role":"user","content":prompt}],"temperature":0.2},timeout=35)
        resp.raise_for_status(); answer=resp.json()["choices"][0]["message"]["content"]
    except Exception as exc:
        app.logger.warning("AI assistant request failed: %s",str(exc)[:180]); flash("AI service request failed. Check the server AI configuration.","error"); return redirect(url_for("report",sid=sid)+"#assistant")
    return render_template("assistant.html",scan=row,answer=answer)


@app.route("/schedules",methods=["GET","POST"])
@login_required
def schedules():
    if request.method=="POST":
        try:
            target=normalize_target(request.form.get("target")); frequency=request.form.get("frequency")
            if frequency not in ("daily","weekly"): raise ValueError("Choose daily or weekly scheduling.")
            if request.form.get("authorized")!="yes": raise ValueError("Confirm permission to scan this website.")
            delta=timedelta(days=1 if frequency=="daily" else 7); now=datetime.now(timezone.utc)
            with conn() as c: c.execute("INSERT INTO scan_schedules(user_id,target,frequency,next_run,active,created) VALUES(?,?,?,?,1,?)",(session["uid"],target,frequency,(now+delta).isoformat(),now.isoformat())); c.commit()
            flash("Scheduled scan created. It will run when the NEXGUARD service is online.","success")
        except Exception as exc: flash(str(exc),"error")
        return redirect(url_for("schedules"))
    with conn() as c: rows=c.execute("SELECT * FROM scan_schedules WHERE user_id=? ORDER BY id DESC",(session["uid"],)).fetchall()
    return render_template("schedules.html",schedules=rows)


@app.route("/schedules/<int:schedule_id>/toggle",methods=["POST"])
@login_required
def schedule_toggle(schedule_id):
    with conn() as c:
        row=c.execute("SELECT active FROM scan_schedules WHERE id=? AND user_id=?",(schedule_id,session["uid"])).fetchone()
        if not row: abort(404)
        c.execute("UPDATE scan_schedules SET active=? WHERE id=? AND user_id=?",(0 if row["active"] else 1,schedule_id,session["uid"])); c.commit()
    return redirect(url_for("schedules"))


@app.route("/schedules/<int:schedule_id>/delete",methods=["POST"])
@login_required
def schedule_delete(schedule_id):
    with conn() as c: c.execute("DELETE FROM scan_schedules WHERE id=? AND user_id=?",(schedule_id,session["uid"])); c.commit()
    return redirect(url_for("schedules"))


_scheduler_lock=threading.Lock()
def background_maintenance():
    while True:
        try:
            # NVD incremental update: first run seeds the latest 120 days; then checks daily.
            cve_state=None
            if cve_storage_configured():
                try:
                    with cve_conn() as c:
                        cve_state=c.execute("SELECT last_success,status FROM cve_sync_state WHERE id=1").fetchone()
                except Exception as exc:
                    app.logger.warning("NEXGUARD Supabase CVE status check failed: %s",str(exc)[:180])
            last_ok=cve_state["last_success"] if cve_state else None
            due_sync=cve_storage_configured() and not last_ok
            if last_ok:
                try: due_sync=(datetime.now(timezone.utc)-datetime.fromisoformat(last_ok.replace("Z","+00:00"))).total_seconds()>=86400
                except Exception: due_sync=True
            if due_sync and not _cve_sync_lock.locked(): launch_cve_sync()
            if _scheduler_lock.acquire(blocking=False):
                try:
                    now=datetime.now(timezone.utc)
                    with conn() as c: due=c.execute("SELECT * FROM scan_schedules WHERE active=1 AND next_run<=? ORDER BY next_run LIMIT 5",(now.isoformat(),)).fetchall()
                    for item in due:
                        delta=timedelta(days=1 if item["frequency"]=="daily" else 7)
                        with conn() as c: c.execute("UPDATE scan_schedules SET next_run=?,last_run=? WHERE id=?",((now+delta).isoformat(),now.isoformat(),item["id"])); c.commit()
                        create_job(item["user_id"],item["target"],{"canary_enabled":True})
                finally: _scheduler_lock.release()
        except Exception: app.logger.warning("NEXGUARD background maintenance issue: %s",traceback.format_exc(limit=1))
        time.sleep(60)

def owned_scan(sid):
    with conn() as c: row=c.execute("SELECT * FROM scans WHERE id=? AND user_id=?",(sid,session["uid"])).fetchone()
    if not row: abort(404)
    try: data=json.loads(row["result"])
    except Exception: abort(500,description="This scan record could not be decoded.")
    return row,data

@app.route("/report/<int:sid>")
@login_required
def report(sid):
    row,data=owned_scan(sid)
    with conn() as c: reviews=c.execute("SELECT fingerprint,status,note FROM finding_reviews WHERE user_id=? AND target=?",(session["uid"],row["target"])).fetchall()
    review_map={r["fingerprint"]:dict(r) for r in reviews}
    for finding in data.get("findings",[]):
        review=review_map.get(finding_fingerprint(finding),{})
        finding["review_status"]=review.get("status","open")
        finding["review_note"]=review.get("note","")
    verification=data.get("fix_verification")
    return render_template("report.html",scan=row,data=data,review_map=review_map,verification=verification)

@app.route("/history")
@login_required
def history():
    with conn() as c: rows=c.execute("SELECT * FROM scans WHERE user_id=? ORDER BY id DESC",(session["uid"],)).fetchall()
    return render_template("history.html",scans=rows)

@app.route("/report/<int:sid>/json")
@login_required
def json_export(sid):
    row,data=owned_scan(sid)
    return send_file(BytesIO(json.dumps({"scan_id":sid,"target":row["target"],"created":row["created"],"score":row["score"],"grade":row["grade"],"result":data},indent=2).encode()),as_attachment=True,download_name=f"nexguard-{sid}.json",mimetype="application/json")

@app.route("/report/<int:sid>/csv")
@login_required
def csv_export(sid):
    row,data=owned_scan(sid); out=StringIO(); w=csv.writer(out)
    w.writerow(["Target","Severity","Category","Finding","Confidence","Evidence","Recommendation","CWE"])
    def safe_cell(value):
        value="" if value is None else str(value)
        return "'"+value if value.startswith(("=","+","-","@","\t","\r")) else value
    for f in data.get("findings",[]): w.writerow([safe_cell(x) for x in [row["target"],f.get("severity"),f.get("category"),f.get("title"),f.get("confidence"),f.get("evidence"),f.get("fix"),f.get("cwe")]])
    return send_file(BytesIO(out.getvalue().encode("utf-8-sig")),as_attachment=True,download_name=f"nexguard-{sid}.csv",mimetype="text/csv")

@app.route("/report/<int:sid>/pdf")
@login_required
def pdf(sid):
    row, data = owned_scan(sid)
    output = BytesIO()
    navy = colors.HexColor("#10243A")
    blue = colors.HexColor("#147DAB")
    cyan = colors.HexColor("#20B8C8")
    pale = colors.HexColor("#EEF5F9")
    muted = colors.HexColor("#5B6B78")
    border = colors.HexColor("#D8E2E9")

    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="Brand", parent=styles["Title"], fontName="Helvetica-Bold", fontSize=22, leading=26, textColor=navy, spaceAfter=3))
    styles.add(ParagraphStyle(name="SubBrand", parent=styles["Normal"], fontSize=9, leading=13, textColor=muted))
    styles.add(ParagraphStyle(name="SectionN", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=12, leading=16, textColor=navy, spaceBefore=12, spaceAfter=7))
    styles.add(ParagraphStyle(name="BodyN", parent=styles["BodyText"], fontSize=8.5, leading=12, textColor=colors.HexColor("#243746"), spaceAfter=3, wordWrap="CJK"))
    styles.add(ParagraphStyle(name="SmallN", parent=styles["BodyText"], fontSize=7.5, leading=10, textColor=muted, wordWrap="CJK"))
    styles.add(ParagraphStyle(name="FindingTitleN", parent=styles["Heading3"], fontSize=10, leading=13, textColor=navy, spaceAfter=4))
    styles.add(ParagraphStyle(name="WhiteN", parent=styles["Normal"], fontSize=8, leading=10, textColor=colors.white))

    def para(value, style="BodyN"):
        text = "Not provided" if value is None or value == "" else str(value)
        text = text.encode("latin-1", "replace").decode("latin-1")
        return Paragraph(escape(text).replace("\n", "<br/>").replace(" ", " "), styles[style])

    def draw_page(canvas_obj, doc):
        canvas_obj.saveState()
        width, height = A4
        canvas_obj.setFillColor(navy)
        canvas_obj.rect(0, height - 13*mm, width, 13*mm, fill=1, stroke=0)
        canvas_obj.setFillColor(colors.white)
        canvas_obj.setFont("Helvetica-Bold", 8.5)
        canvas_obj.drawString(18*mm, height - 8.5*mm, "NEXGUARD SECURITY")
        canvas_obj.setFont("Helvetica", 7)
        canvas_obj.drawRightString(width - 18*mm, height - 8.5*mm, "WEBSITE SECURITY ASSESSMENT  |  VERSION 1.0")
        canvas_obj.setStrokeColor(border)
        canvas_obj.line(18*mm, 15*mm, width - 18*mm, 15*mm)
        canvas_obj.setFillColor(muted)
        canvas_obj.setFont("Helvetica", 7)
        canvas_obj.drawString(18*mm, 10*mm, "Confidential assessment report · Authorized testing only")
        canvas_obj.drawRightString(width - 18*mm, 10*mm, f"Page {doc.page}")
        canvas_obj.restoreState()

    doc = SimpleDocTemplate(output, pagesize=A4, rightMargin=18*mm, leftMargin=18*mm, topMargin=21*mm, bottomMargin=21*mm, title=f"NEXGUARD Security Assessment - {row['target']}", author="NEXGUARD SECURITY")
    story = []
    story.append(Spacer(1, 4*mm))
    story.append(Paragraph("NEXGUARD SECURITY", styles["Brand"]))
    story.append(Paragraph("WEBSITE SECURITY ASSESSMENT REPORT · VERSION 1.0", styles["SubBrand"]))
    story.append(Spacer(1, 7*mm))

    findings = data.get("findings", [])
    severity_order = ["Critical", "High", "Medium", "Low", "Info"]
    counts = {sev: sum(1 for item in findings if str(item.get("severity", "Info")).title() == sev) for sev in severity_order}
    summary_data = [
        [Paragraph("SECURITY SCORE", styles["SmallN"]), Paragraph("GRADE", styles["SmallN"]), Paragraph("PAGES", styles["SmallN"]), Paragraph("FINDINGS", styles["SmallN"])],
        [Paragraph(f"<b>{int(row['score'])}/100</b>", styles["Brand"]), Paragraph(f"<b>{escape(str(row['grade']))}</b>", styles["Brand"]), Paragraph(f"<b>{int(row['pages'] or 0)}</b>", styles["Brand"]), Paragraph(f"<b>{len(findings)}</b>", styles["Brand"])],
    ]
    summary = Table(summary_data, colWidths=[42*mm]*4, rowHeights=[8*mm, 15*mm])
    summary.setStyle(TableStyle([("BACKGROUND", (0,0), (-1,-1), pale), ("BOX",(0,0),(-1,-1),0.6,border), ("INNERGRID",(0,0),(-1,-1),0.4,border), ("VALIGN",(0,0),(-1,-1),"MIDDLE"), ("LEFTPADDING",(0,0),(-1,-1),8), ("RIGHTPADDING",(0,0),(-1,-1),5)]))
    story.append(summary)
    story.append(Paragraph("1. Assessment overview", styles["SectionN"]))
    overview = [
        [para("Target website", "SmallN"), para(row["target"])],
        [para("Assessment date", "SmallN"), para(str(row["created"]).replace("T", " "))],
        [para("Assessment engine", "SmallN"), para(data.get("engine", "NEXGUARD Security Scanner 1.0"))],
        [para("Pages / requests / forms", "SmallN"), para(f"{data.get('pages', row['pages'])} / {data.get('requests', 'N/A')} / {data.get('forms', 'N/A')}")],
        [para("Scope", "SmallN"), para(data.get("scope", "Same-host, bounded assessment"))],
    ]
    tbl = Table(overview, colWidths=[48*mm, 120*mm])
    tbl.setStyle(TableStyle([("BACKGROUND",(0,0),(0,-1),pale),("GRID",(0,0),(-1,-1),0.4,border),("VALIGN",(0,0),(-1,-1),"TOP"),("LEFTPADDING",(0,0),(-1,-1),7),("RIGHTPADDING",(0,0),(-1,-1),7),("TOPPADDING",(0,0),(-1,-1),6),("BOTTOMPADDING",(0,0),(-1,-1),6)]))
    story.append(tbl)

    story.append(Paragraph("2. Findings summary", styles["SectionN"]))
    sev_cells = [[Paragraph("SEVERITY", styles["WhiteN"]), Paragraph("COUNT", styles["WhiteN"])]]
    sev_cells += [[para(sev), para(counts[sev])] for sev in severity_order]
    sev_tbl = Table(sev_cells, colWidths=[55*mm, 25*mm], hAlign="LEFT")
    sev_tbl.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),navy),("GRID",(0,0),(-1,-1),0.4,border),("ROWBACKGROUNDS",(0,1),(-1,-1),[colors.white,pale]),("ALIGN",(1,0),(1,-1),"CENTER"),("LEFTPADDING",(0,0),(-1,-1),7),("TOPPADDING",(0,0),(-1,-1),5),("BOTTOMPADDING",(0,0),(-1,-1),5)]))
    story.append(sev_tbl)

    story.append(Paragraph("3. Detailed findings and recommendations", styles["SectionN"]))
    if not findings:
        story.append(para("No findings were recorded by the enabled checks. This does not prove that the website is free of vulnerabilities."))
    for index, finding in enumerate(findings, 1):
        severity = str(finding.get("severity", "Info")).upper()
        title = f"{index:02d}. [{severity}] {finding.get('title', 'Untitled observation')}"
        block = [Paragraph(escape(title), styles["FindingTitleN"])]
        details = [
            ("Category / confidence", f"{finding.get('category', 'N/A')} / {finding.get('confidence', 'N/A')}"),
            ("Description", finding.get("detail", "")),
            ("Evidence", finding.get("evidence", "")),
            ("Recommended action", finding.get("fix", "")),
        ]
        if finding.get("cwe"):
            details.append(("Reference", finding.get("cwe")))
        rows = [[para(label, "SmallN"), para(value)] for label, value in details]
        ft = Table(rows, colWidths=[39*mm, 129*mm])
        ft.setStyle(TableStyle([("BACKGROUND",(0,0),(0,-1),pale),("GRID",(0,0),(-1,-1),0.35,border),("VALIGN",(0,0),(-1,-1),"TOP"),("LEFTPADDING",(0,0),(-1,-1),6),("RIGHTPADDING",(0,0),(-1,-1),6),("TOPPADDING",(0,0),(-1,-1),5),("BOTTOMPADDING",(0,0),(-1,-1),5)]))
        block.append(ft)
        block.append(Spacer(1, 4*mm))
        story.append(KeepTogether(block))

    story.append(Paragraph("4. Additional security observations", styles["SectionN"]))
    tls = data.get("tls") or {}
    extra_rows = [
        [para("TLS protocol", "SmallN"), para(tls.get("protocol", "Not available"))],
        [para("TLS cipher", "SmallN"), para(tls.get("cipher", "Not available"))],
        [para("Certificate expiry", "SmallN"), para(tls.get("certificate_expiry", "Not available"))],
        [para("API candidates", "SmallN"), para(len(data.get("api_candidates", [])))],
        [para("JavaScript files", "SmallN"), para(len(data.get("js_files", [])))],
        [para("Detected technologies", "SmallN"), para(", ".join(data.get("technologies", [])) or "None identified")],
    ]
    et = Table(extra_rows, colWidths=[48*mm, 120*mm])
    et.setStyle(TableStyle([("BACKGROUND",(0,0),(0,-1),pale),("GRID",(0,0),(-1,-1),0.4,border),("VALIGN",(0,0),(-1,-1),"TOP"),("LEFTPADDING",(0,0),(-1,-1),7),("TOPPADDING",(0,0),(-1,-1),5),("BOTTOMPADDING",(0,0),(-1,-1),5)]))
    story.append(et)

    advanced = data.get("advanced_audit", {})
    if advanced:
        story.append(Paragraph("5. Advanced module status", styles["SectionN"]))
        rows = [[Paragraph("MODULE", styles["WhiteN"]), Paragraph("STATUS", styles["WhiteN"]), Paragraph("NOTES", styles["WhiteN"])]]
        for key, item in advanced.items():
            if isinstance(item, dict):
                rows.append([para(key.replace("_", " ").title()), para(item.get("status", "Not run")), para(item.get("note", ""))])
        at = Table(rows, colWidths=[48*mm, 35*mm, 85*mm], repeatRows=1)
        at.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),navy),("GRID",(0,0),(-1,-1),0.35,border),("ROWBACKGROUNDS",(0,1),(-1,-1),[colors.white,pale]),("VALIGN",(0,0),(-1,-1),"TOP"),("LEFTPADDING",(0,0),(-1,-1),6),("TOPPADDING",(0,0),(-1,-1),5),("BOTTOMPADDING",(0,0),(-1,-1),5)]))
        story.append(at)

    story.append(Paragraph("6. Methodology and important limitations", styles["SectionN"]))
    disclaimer = ("This report records observations from the checks enabled for this assessment. Some results are heuristic or candidate indicators and require manual validation. "
                  "A missing finding does not establish that a vulnerability is absent. This report is not a penetration-test certificate, compliance attestation or guarantee of security. "
                  "Only the target and scope authorized by the website owner should be tested. Review evidence, confirm impact safely and validate fixes with a follow-up assessment.")
    note = Table([[para(disclaimer)]], colWidths=[168*mm])
    note.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,-1),pale),("BOX",(0,0),(-1,-1),0.6,border),("LEFTPADDING",(0,0),(-1,-1),9),("RIGHTPADDING",(0,0),(-1,-1),9),("TOPPADDING",(0,0),(-1,-1),9),("BOTTOMPADDING",(0,0),(-1,-1),9)]))
    story.append(note)

    doc.build(story, onFirstPage=draw_page, onLaterPages=draw_page)
    output.seek(0)
    return send_file(output, as_attachment=True, download_name=f"nexguard-security-report-{sid}.pdf", mimetype="application/pdf")

@app.route("/compare/<int:first>/<int:second>")
@login_required
def compare(first,second):
    a,da=owned_scan(first); b,db=owned_scan(second)
    if a["target"].lower()!=b["target"].lower(): flash("Compare scans of the same target for meaningful results.","error")
    def counts(d):
        return {sev:sum(1 for f in d.get("findings",[]) if f.get("severity")==sev) for sev in ("Critical","High","Medium","Low","Info")}
    ca,cb=counts(da),counts(db)
    old={(f.get("title"),f.get("category")) for f in da.get("findings",[])}
    new={(f.get("title"),f.get("category")) for f in db.get("findings",[])}
    return render_template("compare.html",a=a,b=b,ca=ca,cb=cb,resolved=sorted(old-new),added=sorted(new-old))

@app.route("/about")
def about(): return render_template("about.html")

@app.route("/guide")
def guide(): return render_template("guide.html")

@app.errorhandler(400)
def bad_request(e): return render_template("error.html",code=400,message=getattr(e,"description","Bad request.")),400
@app.errorhandler(404)
def not_found(e): return render_template("error.html",code=404,message="The requested resource was not found."),404
@app.errorhandler(500)
def server_error(e): return render_template("error.html",code=500,message="An internal error occurred. Check the application logs."),500

def _initialize_services():
    global _db_init_error
    try:
        init_db()
        maintenance = threading.Thread(target=background_maintenance,
                                       name="nexguard-maintenance", daemon=True)
        maintenance.start()
    except Exception as exc:
        _db_init_error = exc
        app.logger.exception("NEXGUARD database initialization failed")
    finally:
        _db_ready.set()


# Run expensive Firestore hydration outside the web-server import path so the
# public landing page can respond while the cache is being prepared.
threading.Thread(target=_initialize_services, name="nexguard-db-init", daemon=True).start()
if __name__=="__main__": app.run(host="0.0.0.0",port=int(os.environ.get("PORT",5000)),debug=False)
