"""Blockchain-Based Exam Paper Leakage Prevention System - Flask backend."""
import base64, io, os, sqlite3, time, uuid
from datetime import datetime, timedelta
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   send_file, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

import blockchain as bc
import crypto_utils as cu

BASE = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE, "examchain.db")
STORE = os.path.join(BASE, "secure_storage")          # encrypted PDFs live here (off-chain)
MAX_MB = 10
RELEASE_OFFSET_MIN = int(os.environ.get("RELEASE_OFFSET_MIN", "0"))  # release N min before exam
os.makedirs(STORE, exist_ok=True)


def load_secret(name):
    """Persistent random secrets kept in files outside DB and blockchain."""
    p = os.path.join(BASE, name)
    if not os.path.exists(p):
        with open(p, "wb") as f:
            f.write(base64.b64encode(os.urandom(32)))
        try: os.chmod(p, 0o600)
        except OSError: pass
    return base64.b64decode(open(p, "rb").read())


app = Flask(__name__)
app.secret_key = load_secret(".flask_secret")
MASTER_KEY = load_secret(".master_key")               # wraps every per-paper AES key
app.config.update(MAX_CONTENT_LENGTH=MAX_MB * 1024 * 1024, SESSION_COOKIE_HTTPONLY=True,
                  SESSION_COOKIE_SAMESITE="Lax", PERMANENT_SESSION_LIFETIME=timedelta(minutes=30))

# ----------------------------------------------------------------- database
SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
  full_name TEXT, password_hash TEXT NOT NULL, role TEXT NOT NULL, active INTEGER DEFAULT 1,
  eth_address TEXT, created_at INTEGER);
CREATE TABLE IF NOT EXISTS exams(id INTEGER PRIMARY KEY, name TEXT, subject TEXT, code TEXT,
  semester TEXT, exam_ts INTEGER, created_by INTEGER);
CREATE TABLE IF NOT EXISTS papers(paper_id TEXT PRIMARY KEY, exam_id INTEGER, filename TEXT,
  enc_path TEXT, nonce BLOB, wrapped_key BLOB, sha256 TEXT, enc_sha256 TEXT, release_ts INTEGER,
  tx_hash TEXT, block_number INTEGER, uploader_id INTEGER, uploader_address TEXT, created_at INTEGER);
CREATE TABLE IF NOT EXISTS audit_logs(id INTEGER PRIMARY KEY, ts INTEGER, user_id INTEGER,
  username TEXT, action TEXT, detail TEXT, ip TEXT);
"""


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    d = g.pop("db", None)
    if d: d.close()


def query(sql, args=(), one=False):
    rows = db().execute(sql, args).fetchall()
    return (rows[0] if rows else None) if one else rows


def execute(sql, args=()):
    cur = db().execute(sql, args)
    db().commit()
    return cur.lastrowid


def init_db():
    con = sqlite3.connect(DB_PATH)
    con.executescript(SCHEMA)
    if not con.execute("SELECT 1 FROM users WHERE role='admin'").fetchone():
        con.execute("INSERT INTO users(username,full_name,password_hash,role,created_at) VALUES(?,?,?,?,?)",
                    ("admin", "System Administrator", generate_password_hash("Admin@123"), "admin", int(time.time())))
    con.commit(); con.close()


def log(action, detail=""):
    u = g.get("user")
    execute("INSERT INTO audit_logs(ts,user_id,username,action,detail,ip) VALUES(?,?,?,?,?,?)",
            (int(time.time()), u["id"] if u else None, u["username"] if u else session.get("attempt", "-"),
             action, detail, request.remote_addr))


# ----------------------------------------------------------------- security
@app.before_request
def load_user():
    g.user = None
    if session.get("uid"):
        u = query("SELECT * FROM users WHERE id=?", (session["uid"],), one=True)
        if u and u["active"]: g.user = u
        else: session.clear()
    if request.method == "POST" and request.form.get("csrf_token") != session.get("csrf"):
        abort(400, "Invalid CSRF token")


@app.context_processor
def inject():
    def csrf_token():
        if "csrf" not in session: session["csrf"] = uuid.uuid4().hex
        return session["csrf"]
    return {"csrf_token": csrf_token, "now": int(time.time())}


@app.template_filter("dt")
def fmt_dt(ts):
    return datetime.fromtimestamp(ts).strftime("%d %b %Y, %H:%M") if ts else "-"


@app.after_request
def headers(r):
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["X-Frame-Options"] = "DENY"
    r.headers["Cache-Control"] = "no-store"
    return r


def role_required(*roles):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **k):
            if not g.user: return redirect(url_for("login"))
            if g.user["role"] not in roles:
                log("UNAUTHORIZED_ACCESS", request.path); abort(403)
            return fn(*a, **k)
        return wrapper
    return deco


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(413)
def err(e):
    return render_template("error.html", e=e), e.code


# ----------------------------------------------------------------- auth
@app.route("/")
def index():
    return redirect(url_for("dashboard"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        name = request.form.get("username", "").strip()
        session["attempt"] = name
        recent = query("SELECT COUNT(*) c FROM audit_logs WHERE action='LOGIN_FAILED' AND username=? AND ts>?",
                       (name, int(time.time()) - 600), one=True)["c"]
        u = query("SELECT * FROM users WHERE username=?", (name,), one=True)
        if recent >= 5:
            flash("Too many failed attempts. Try again in 10 minutes.", "danger")
        elif u and u["active"] and check_password_hash(u["password_hash"], request.form.get("password", "")):
            session.clear(); session.permanent = True
            session["uid"] = u["id"]; g.user = u
            log("LOGIN", u["role"])
            return redirect(url_for("dashboard"))
        else:
            log("LOGIN_FAILED"); flash("Invalid credentials.", "danger")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    if g.user: log("LOGOUT")
    session.clear()
    return redirect(url_for("login"))


@app.route("/dashboard")
def dashboard():
    if not g.user: return redirect(url_for("login"))
    return redirect({"admin": "/admin", "expert": "/expert", "controller": "/controller"}[g.user["role"]])


# ----------------------------------------------------------------- admin
@app.route("/admin")
@role_required("admin")
def admin_home():
    stats = {"experts": query("SELECT COUNT(*) c FROM users WHERE role='expert'", one=True)["c"],
             "controllers": query("SELECT COUNT(*) c FROM users WHERE role='controller'", one=True)["c"],
             "exams": query("SELECT COUNT(*) c FROM exams", one=True)["c"],
             "papers": query("SELECT COUNT(*) c FROM papers", one=True)["c"],
             "chain": bc.connected()}
    logs = query("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 8")
    return render_template("admin_home.html", stats=stats, logs=logs)


@app.route("/admin/users", methods=["GET", "POST"])
@role_required("admin")
def admin_users():
    if request.method == "POST":
        f = request.form
        username, pw, role = f.get("username", "").strip(), f.get("password", ""), f.get("role")
        if role not in ("expert", "controller") or not username or len(pw) < 8:
            flash("Valid username, role and password (min 8 chars) required.", "danger")
        elif query("SELECT 1 FROM users WHERE username=?", (username,), one=True):
            flash("Username already exists.", "danger")
        else:
            addr = None
            if role == "expert" and bc.connected():     # assign a Ganache account to this expert
                n = query("SELECT COUNT(*) c FROM users WHERE role='expert'", one=True)["c"]
                accts = bc.w3.eth.accounts
                addr = accts[1 + n % (len(accts) - 1)] if len(accts) > 1 else accts[0]
            execute("INSERT INTO users(username,full_name,password_hash,role,eth_address,created_at) VALUES(?,?,?,?,?,?)",
                    (username, f.get("full_name", ""), generate_password_hash(pw), role, addr, int(time.time())))
            log("USER_CREATED", f"{username} ({role})"); flash("User created.", "success")
        return redirect(url_for("admin_users"))
    return render_template("admin_users.html", users=query("SELECT * FROM users ORDER BY id"))


@app.route("/admin/users/<int:uid>/toggle", methods=["POST"])
@role_required("admin")
def toggle_user(uid):
    u = query("SELECT * FROM users WHERE id=?", (uid,), one=True)
    if not u or u["role"] == "admin": abort(404)
    execute("UPDATE users SET active=? WHERE id=?", (0 if u["active"] else 1, uid))
    log("USER_TOGGLED", f"{u['username']} -> {'disabled' if u['active'] else 'enabled'}")
    return redirect(url_for("admin_users"))


@app.route("/admin/exams", methods=["GET", "POST"])
@role_required("admin")
def admin_exams():
    if request.method == "POST":
        f = request.form
        try: ts = int(datetime.strptime(f["exam_dt"], "%Y-%m-%dT%H:%M").timestamp())
        except (KeyError, ValueError):
            flash("Invalid date/time.", "danger"); return redirect(url_for("admin_exams"))
        if not all(f.get(k, "").strip() for k in ("name", "subject", "code", "semester")):
            flash("All fields are required.", "danger")
        else:
            execute("INSERT INTO exams(name,subject,code,semester,exam_ts,created_by) VALUES(?,?,?,?,?,?)",
                    (f["name"].strip(), f["subject"].strip(), f["code"].strip(), f["semester"].strip(), ts, g.user["id"]))
            log("EXAM_CREATED", f["name"]); flash("Examination scheduled.", "success")
        return redirect(url_for("admin_exams"))
    exams = query("SELECT e.*, (SELECT COUNT(*) FROM papers p WHERE p.exam_id=e.id) papers FROM exams e ORDER BY exam_ts")
    return render_template("admin_exams.html", exams=exams)


PAPER_SQL = """SELECT p.*, e.name exam_name, e.subject, e.code, e.semester, e.exam_ts, u.full_name expert
               FROM papers p JOIN exams e ON e.id=p.exam_id JOIN users u ON u.id=p.uploader_id"""


@app.route("/admin/papers")
@role_required("admin")
def admin_papers():
    return render_template("admin_papers.html", papers=query(PAPER_SQL + " ORDER BY p.created_at DESC"))


@app.route("/admin/blockchain")
@role_required("admin")
def admin_blockchain():
    ctx = {"error": None, "info": None, "registry": [], "blocks": [], "compare": {}}
    try:
        ctx["info"] = bc.contract_info()
        ctx["registry"] = bc.verify_registry()
        ctx["blocks"] = bc.recent_blocks()
        for p in query("SELECT paper_id, sha256, release_ts FROM papers"):
            rec = bc.get_record(p["paper_id"])
            ctx["compare"][p["paper_id"]] = bool(rec and rec["file_hash"] == p["sha256"] and rec["release_time"] == p["release_ts"])
        log("CHAIN_VERIFIED", f"{len(ctx['registry'])} records")
    except Exception as ex:
        ctx["error"] = str(ex)
    papers = query(PAPER_SQL + " ORDER BY p.created_at DESC")
    return render_template("admin_blockchain.html", papers=papers, **ctx)


@app.route("/admin/audit")
@role_required("admin")
def admin_audit():
    return render_template("admin_audit.html", logs=query("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 500"))


# ----------------------------------------------------------------- subject expert
@app.route("/expert")
@role_required("expert")
def expert_home():
    papers = query(PAPER_SQL + " WHERE p.uploader_id=? ORDER BY p.created_at DESC", (g.user["id"],))
    return render_template("expert_home.html", papers=papers)


@app.route("/expert/upload", methods=["GET", "POST"])
@role_required("expert")
def expert_upload():
    exams = query("SELECT * FROM exams WHERE exam_ts>? ORDER BY exam_ts", (int(time.time()),))
    if request.method == "GET":
        return render_template("expert_upload.html", exams=exams)

    def fail(msg):
        log("UPLOAD_FAILED", msg); flash(msg, "danger")
        return redirect(url_for("expert_upload"))

    f = request.files.get("pdf")
    if not f or not f.filename: return fail("Please choose a PDF file.")
    if not f.filename.lower().endswith(".pdf"): return fail("Only .pdf files are allowed.")
    data = f.read()
    if not data.startswith(b"%PDF-"): return fail("File content is not a valid PDF.")
    if len(data) > MAX_MB * 1024 * 1024: return fail(f"File exceeds {MAX_MB} MB.")
    if not g.user["eth_address"] or not bc.connected():
        return fail("Blockchain unavailable or no Ethereum account assigned. Start Ganache and ask admin to recreate this user.")

    form = request.form
    if form.get("exam_id"):
        ex = query("SELECT * FROM exams WHERE id=?", (form["exam_id"],), one=True)
        if not ex: return fail("Unknown examination.")
        exam_id, exam_ts = ex["id"], ex["exam_ts"]
        name, subject, code, sem = ex["name"], ex["subject"], ex["code"], ex["semester"]
    else:
        name, subject, code, sem = (form.get(k, "").strip() for k in ("name", "subject", "code", "semester"))
        try: exam_ts = int(datetime.strptime(form.get("exam_dt", ""), "%Y-%m-%dT%H:%M").timestamp())
        except ValueError: return fail("Invalid examination date/time.")
        if not all((name, subject, code, sem)): return fail("All examination details are required.")
        exam_id = None

    release_ts = exam_ts - RELEASE_OFFSET_MIN * 60
    if release_ts <= time.time() + 30: return fail("Examination/release time must be in the future.")

    paper_id = "QP-" + datetime.now().strftime("%Y%m%d") + "-" + uuid.uuid4().hex[:8].upper()
    plain_hash = cu.sha256_hex(data)
    ct, nonce, wrapped = cu.encrypt_pdf(data, paper_id, MASTER_KEY)
    enc_path = os.path.join(STORE, paper_id + ".enc")
    try:
        tx_hash, block_no = bc.store_paper(g.user["eth_address"], paper_id, plain_hash,
                                           name, code, sem, release_ts)
    except Exception as ex:
        return fail(f"Blockchain transaction failed: {ex}")
    with open(enc_path, "wb") as fh: fh.write(ct)
    if exam_id is None:
        exam_id = execute("INSERT INTO exams(name,subject,code,semester,exam_ts,created_by) VALUES(?,?,?,?,?,?)",
                          (name, subject, code, sem, exam_ts, g.user["id"]))
    execute("INSERT INTO papers VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (paper_id, exam_id, os.path.basename(f.filename), enc_path, nonce, wrapped, plain_hash,
             cu.sha256_hex(ct), release_ts, tx_hash, block_no, g.user["id"], g.user["eth_address"], int(time.time())))
    log("PAPER_UPLOADED", f"{paper_id} tx={tx_hash}")
    flash(f"Paper {paper_id} encrypted and recorded on blockchain (block {block_no}).", "success")
    return redirect(url_for("expert_home"))


# ----------------------------------------------------------------- exam controller
class Denied(Exception):
    pass


def authorize_and_decrypt(p):
    """Time-lock check against the BLOCKCHAIN record, then decrypt + integrity verification."""
    rec = bc.get_record(p["paper_id"])
    if rec is None: raise Denied("No blockchain record exists for this paper.")
    if time.time() < rec["release_time"]:
        raise Denied("Paper is locked until " + fmt_dt(rec["release_time"]))
    if rec["release_time"] != p["release_ts"] or rec["file_hash"] != p["sha256"]:
        raise Denied("Database and blockchain disagree - tampering suspected. Access blocked.")
    ct = open(p["enc_path"], "rb").read()
    if cu.sha256_hex(ct) != p["enc_sha256"]: raise Denied("Encrypted file was modified on disk.")
    try: plain = cu.decrypt_pdf(ct, p["nonce"], p["wrapped_key"], p["paper_id"], MASTER_KEY)
    except ValueError as ex: raise Denied(str(ex))
    computed = cu.sha256_hex(plain)
    if computed != rec["file_hash"]: raise Denied("SHA-256 of decrypted PDF does not match blockchain hash.")
    return plain, rec, computed


@app.route("/controller")
@role_required("controller")
def controller_home():
    rows = query("""SELECT e.*, p.paper_id, p.release_ts FROM exams e
                    LEFT JOIN papers p ON p.exam_id=e.id ORDER BY e.exam_ts""")
    return render_template("controller_home.html", rows=rows)


def get_paper_or_404(pid):
    p = query(PAPER_SQL + " WHERE p.paper_id=?", (pid,), one=True)
    if not p: abort(404)
    return p


@app.route("/controller/paper/<pid>")
@role_required("controller")
def controller_paper(pid):
    p = get_paper_or_404(pid)
    if time.time() < p["release_ts"]:
        log("ACCESS_DENIED_EARLY", pid)
    return render_template("controller_paper.html", p=p)


@app.route("/controller/paper/<pid>/verify", methods=["POST"])
@role_required("controller")
def controller_verify(pid):
    p = get_paper_or_404(pid)
    try:
        _, rec, h = authorize_and_decrypt(p)
        log("INTEGRITY_VERIFIED", pid)
        flash(f"Integrity verified. SHA-256 {h} matches the blockchain record.", "success")
    except Denied as ex:
        log("ACCESS_DENIED", f"{pid}: {ex}"); flash(str(ex), "danger")
    except Exception as ex:
        flash(f"Verification error: {ex}", "danger")
    return redirect(url_for("controller_paper", pid=pid))


@app.route("/controller/paper/<pid>/download", methods=["POST"])
@role_required("controller")
def controller_download(pid):
    p = get_paper_or_404(pid)
    try:
        plain, _, _ = authorize_and_decrypt(p)
    except Denied as ex:
        log("ACCESS_DENIED", f"{pid}: {ex}"); flash(str(ex), "danger")
        return redirect(url_for("controller_paper", pid=pid))
    except Exception as ex:
        flash(f"Error: {ex}", "danger"); return redirect(url_for("controller_paper", pid=pid))
    log("PAPER_DOWNLOADED", pid)
    return send_file(io.BytesIO(plain), mimetype="application/pdf", as_attachment=True,
                     download_name=f"{p['code']}_{pid}.pdf")


init_db()

if __name__ == "__main__":
    print("Default admin -> username: admin | password: Admin@123  (change after first login)")
    try:
        if bc.connected():
            print("Contract:", bc.get_contract().address)
        else:
            print("WARNING: Ganache not reachable at", bc.GANACHE_URL)
    except Exception as ex:
        print("WARNING: contract deployment failed:", ex)
    app.run(debug=False, port=5000)
