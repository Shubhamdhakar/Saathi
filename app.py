"""SAATHI - A Friend When You Need Support.
University self-service support portal (student innovation competition prototype).

Students: choose a support category, submit a request, get a reference number, track status.
Staff:    log in at /admin to view, search, filter and update requests.
"""
import hmac
import logging
import os
import re
import secrets
import sqlite3
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   session, url_for)
from markupsafe import Markup
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = Path(__file__).resolve().parent


def _load_dotenv():
    """Tiny .env reader so settings can live in a file (real environment variables win)."""
    env = BASE_DIR / ".env"
    if env.exists():
        for line in env.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


_load_dotenv()
DATA_DIR = Path(os.environ.get("SAATHI_DATA_DIR", BASE_DIR / "data"))
DB_PATH = Path(os.environ.get("SAATHI_DB", DATA_DIR / "saathi.db"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH.parent.mkdir(parents=True, exist_ok=True)

log = logging.getLogger("saathi")
logging.basicConfig(level=logging.INFO)

# ----------------------------------------------------------------------------
# Content: categories, statuses and choices
# ----------------------------------------------------------------------------
CATEGORIES = {
    "academic": {
        "label": "Academic Support", "icon": "book",
        "desc": "Help with studies, exams, deadlines, course choices and learning skills.",
        "hint": "e.g. Struggling with exam preparation",
    },
    "wellbeing": {
        "label": "Mental Wellbeing", "icon": "heart",
        "desc": "Talk to someone about stress, worry, sleep, or feeling low or overwhelmed.",
        "hint": "e.g. Feeling stressed before exams",
    },
    "financial": {
        "label": "Financial Assistance", "icon": "wallet",
        "desc": "Guidance on fees, scholarships, bursaries and money worries.",
        "hint": "e.g. Help paying this term's fees",
    },
    "career": {
        "label": "Career Guidance", "icon": "briefcase",
        "desc": "Support with CVs, internships, interviews and planning your next step.",
        "hint": "e.g. Need feedback on my CV",
    },
    "other": {
        "label": "Other Concerns", "icon": "help",
        "desc": "Not sure where your concern fits? Tell us and we will point you the right way.",
        "hint": "e.g. Not sure who to ask",
    },
}
STATUSES = [
    ("received", "Request Received"),
    ("review", "Under Review"),
    ("connected", "Connected to Support"),
    ("resolved", "Resolved"),
]
STATUS_LABEL = dict(STATUSES)
STATUS_INDEX = {k: i for i, (k, _) in enumerate(STATUSES)}
DEPARTMENTS = [
    "Arts and Humanities", "Business and Management", "Computer Science and IT",
    "Engineering", "Health Sciences", "Law", "Natural Sciences", "Social Sciences", "Other",
]
CONTACTS = {
    "email": "Email", "phone": "Phone call", "in_person": "In person", "online": "Online meeting",
}

# ----------------------------------------------------------------------------
# App setup and security configuration
# ----------------------------------------------------------------------------
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 32 * 1024  # forms are tiny; refuse large bodies
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("SAATHI_INSECURE_COOKIES") != "1"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=2)
if os.environ.get("TRUST_PROXY") == "1":  # running behind Render/Railway/etc.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)


def _load_secret_key():
    key = os.environ.get("SECRET_KEY")
    if key:
        return key
    path = DATA_DIR / ".secret_key"  # persisted so sessions survive restarts
    if path.exists():
        return path.read_text().strip()
    key = secrets.token_hex(32)
    path.write_text(key)
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return key


app.secret_key = _load_secret_key()

ADMIN_USER = os.environ.get("ADMIN_USERNAME", "admin")
_admin_pw = os.environ.get("ADMIN_PASSWORD")
if not _admin_pw:
    _admin_pw = secrets.token_urlsafe(12)
    log.warning("ADMIN_PASSWORD is not set. Temporary admin password for this run: %s", _admin_pw)
ADMIN_PW_HASH = generate_password_hash(_admin_pw)
del _admin_pw


@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
        "base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    if request.endpoint in ("admin_dashboard", "admin_login", "track", "submitted"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


# ---- CSRF ------------------------------------------------------------------
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(24)
    return session["csrf"]


@app.before_request
def csrf_protect():
    if request.method == "POST":
        sent = request.form.get("csrf_token", "")
        if not sent or not hmac.compare_digest(sent, session.get("csrf", "")):
            abort(400, "Your session expired. Please go back, refresh the page and try again.")


# ---- Rate limiting (in memory; the app runs as one process) -----------------
class RateLimiter:
    def __init__(self):
        self.hits = defaultdict(deque)

    def allow(self, key, limit, window):
        now = time.time()
        q = self.hits[key]
        while q and q[0] < now - window:
            q.popleft()
        if len(q) >= limit:
            return False
        q.append(now)
        return True

    def count(self, key, window):
        now = time.time()
        q = self.hits[key]
        while q and q[0] < now - window:
            q.popleft()
        return len(q)

    def add(self, key):
        self.hits[key].append(time.time())

    def reset(self):
        self.hits.clear()


limiter = RateLimiter()

# ----------------------------------------------------------------------------
# Database
# ----------------------------------------------------------------------------
SCHEMA = """
CREATE TABLE IF NOT EXISTS requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ref TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    department TEXT NOT NULL,
    category TEXT NOT NULL,
    topic TEXT NOT NULL,
    description TEXT NOT NULL,
    contact_method TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'received',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS status_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id INTEGER NOT NULL REFERENCES requests(id),
    status TEXT NOT NULL,
    changed_at TEXT NOT NULL,
    changed_by TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_requests_category ON requests(category);
CREATE INDEX IF NOT EXISTS idx_requests_status ON requests(status);
"""


def connect():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def get_db():
    if "db" not in g:
        g.db = connect()
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# Fictional demonstration data only.
DEMO_ROWS = [
    ("SAA-2041", "Priya Demo", "priya.demo@example.com", "Computer Science and IT", "wellbeing",
     "Feeling stressed before exams", "Demo data: I feel anxious about my exams and find it hard to sleep.", "email", "received", 1),
    ("SAA-3178", "Arjun Sample", "arjun.sample@example.com", "Engineering", "academic",
     "Help with exam preparation", "Demo data: I am struggling to plan my revision for three subjects.", "online", "review", 2),
    ("SAA-4410", "Meera Example", "meera.example@example.com", "Business and Management", "financial",
     "Scholarship information", "Demo data: I would like to know which scholarships I can apply for.", "email", "connected", 3),
    ("SAA-5823", "Rahul Test", "rahul.test@example.com", "Natural Sciences", "career",
     "CV feedback", "Demo data: Please review my CV before my internship application.", "in_person", "resolved", 5),
    ("SAA-6307", "Sana Fictional", "sana.fictional@example.com", "Arts and Humanities", "other",
     "Not sure who to ask", "Demo data: I have a question about changing my course module.", "phone", "received", 0),
    ("SAA-7152", "Dev Sample", "dev.sample@example.com", "Law", "academic",
     "Extension for assignment", "Demo data: I need help understanding the extension rules.", "email", "review", 1),
]


def init_db():
    with connect() as db:
        db.executescript(SCHEMA)
        if os.environ.get("SAATHI_SEED", "1") == "1":
            if db.execute("SELECT COUNT(*) FROM requests").fetchone()[0] == 0:
                for ref, name, email, dept, cat, topic, desc, contact, status, days in DEMO_ROWS:
                    ts = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
                    cur = db.execute(
                        "INSERT INTO requests (ref,name,email,department,category,topic,description,"
                        "contact_method,status,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                        (ref, name, email, dept, cat, topic, desc, contact, status, ts, ts))
                    db.execute("INSERT INTO status_history (request_id,status,changed_at,changed_by) VALUES (?,?,?,?)",
                               (cur.lastrowid, status, ts, "demo-seed"))
                log.info("Inserted fictional demo requests.")


init_db()

# ----------------------------------------------------------------------------
# Helpers: validation, references, templates
# ----------------------------------------------------------------------------
CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]{2,}$")
NAME_RE = re.compile(r"^[^\W\d_][\w .'\-]*$", re.UNICODE)
REF_RE = re.compile(r"^SAA-?(\d{4,6})$")


def clean(value):
    return CONTROL.sub("", (value or "")).strip()


def validate_request(form):
    data = {
        "name": clean(form.get("name")),
        "email": clean(form.get("email")).lower(),
        "department": clean(form.get("department")),
        "category": clean(form.get("category")),
        "topic": clean(form.get("topic")),
        "description": clean(form.get("description")),
        "contact_method": clean(form.get("contact_method")),
        "consent": form.get("consent") == "yes",
    }
    errors = {}
    if not data["name"]:
        errors["name"] = "Please enter your name."
    elif len(data["name"]) < 2 or len(data["name"]) > 80 or not NAME_RE.match(data["name"]):
        errors["name"] = "Please enter a valid name (2 to 80 letters)."
    if not data["email"]:
        errors["email"] = "Please enter your email address."
    elif len(data["email"]) > 120 or not EMAIL_RE.match(data["email"]):
        errors["email"] = "This email does not look right. Example: name@university.edu"
    if data["department"] not in DEPARTMENTS:
        errors["department"] = "Please choose your department from the list."
    if data["category"] not in CATEGORIES:
        errors["category"] = "Please choose the type of support you need."
    if not data["topic"]:
        errors["topic"] = "Please write a short topic, for example: Exam stress."
    elif len(data["topic"]) < 3 or len(data["topic"]) > 80:
        errors["topic"] = "Your topic should be between 3 and 80 characters."
    if not data["description"]:
        errors["description"] = "Please tell us a little about what you need help with."
    elif len(data["description"]) < 10:
        errors["description"] = "Please write at least 10 characters so we can understand."
    elif len(data["description"]) > 1000:
        errors["description"] = "Please keep this under 1000 characters."
    if data["contact_method"] not in CONTACTS:
        errors["contact_method"] = "Please choose how you would like us to contact you."
    if not data["consent"]:
        errors["consent"] = "Please tick this box to confirm you understand this is a demo."
    return data, errors


def create_request(data):
    db = get_db()
    ts = now_iso()
    for attempt in range(40):
        digits = 4 if attempt < 15 else 5  # widen the number range if many refs are taken
        ref = "SAA-%d" % (secrets.randbelow(9 * 10 ** (digits - 1)) + 10 ** (digits - 1))
        try:
            cur = db.execute(
                "INSERT INTO requests (ref,name,email,department,category,topic,description,"
                "contact_method,status,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (ref, data["name"], data["email"], data["department"], data["category"], data["topic"],
                 data["description"], data["contact_method"], "received", ts, ts))
            db.execute("INSERT INTO status_history (request_id,status,changed_at,changed_by) VALUES (?,?,?,?)",
                       (cur.lastrowid, "received", ts, "student"))
            db.commit()
            return ref
        except sqlite3.IntegrityError:
            db.rollback()
    raise RuntimeError("Could not generate a unique reference number")


def normalise_ref(text):
    m = REF_RE.match(clean(text).upper().replace(" ", ""))
    return "SAA-" + m.group(1) if m else None


def client_ip():
    return request.remote_addr or "unknown"


ICONS = {
    "book": '<path d="M2 3h6a4 4 0 0 1 4 4v14a3 3 0 0 0-3-3H2z"/><path d="M22 3h-6a4 4 0 0 0-4 4v14a3 3 0 0 1 3-3h7z"/>',
    "heart": '<path d="M20.84 4.61a5.5 5.5 0 0 0-7.78 0L12 5.67l-1.06-1.06a5.5 5.5 0 0 0-7.78 7.78l1.06 1.06L12 21.23l7.78-7.78 1.06-1.06a5.5 5.5 0 0 0 0-7.78z"/>',
    "wallet": '<rect x="1" y="4" width="22" height="16" rx="2" ry="2"/><line x1="1" y1="10" x2="23" y2="10"/>',
    "briefcase": '<rect x="2" y="7" width="20" height="14" rx="2" ry="2"/><path d="M16 21V5a2 2 0 0 0-2-2h-4a2 2 0 0 0-2 2v16"/>',
    "help": '<circle cx="12" cy="12" r="10"/><path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"/><line x1="12" y1="17" x2="12.01" y2="17"/>',
    "search": '<circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>',
    "check-circle": '<path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/>',
    "check": '<polyline points="20 6 9 17 4 12"/>',
    "arrow": '<line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/>',
    "shield": '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
    "lock": '<rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
    "info": '<circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/>',
    "phone": '<path d="M22 16.92v3a2 2 0 0 1-2.18 2 19.79 19.79 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6 19.79 19.79 0 0 1-3.07-8.67A2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72 12.84 12.84 0 0 0 .7 2.81 2 2 0 0 1-.45 2.11L8.09 9.91a16 16 0 0 0 6 6l1.27-1.27a2 2 0 0 1 2.11-.45 12.84 12.84 0 0 0 2.81.7A2 2 0 0 1 22 16.92z"/>',
    "list": '<line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><line x1="3" y1="6" x2="3.01" y2="6"/><line x1="3" y1="12" x2="3.01" y2="12"/><line x1="3" y1="18" x2="3.01" y2="18"/>',
    "copy": '<rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
    "logout": '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/>',
}


@app.context_processor
def inject_helpers():
    def icon(name, cls=""):
        return Markup('<svg class="icon %s" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
                      'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" '
                      'aria-hidden="true" focusable="false">%s</svg>' % (cls, ICONS[name]))
    return dict(icon=icon, csrf_token=csrf_token, CATEGORIES=CATEGORIES, STATUSES=STATUSES,
                STATUS_LABEL=STATUS_LABEL, CONTACTS=CONTACTS, DEPARTMENTS=DEPARTMENTS)


@app.template_filter("pretty_date")
def pretty_date(value):
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").strftime("%d %b %Y, %H:%M UTC")
    except (TypeError, ValueError):
        return value or ""


@app.template_filter("bar_class")
def bar_class(count, total):
    pct = 0 if not total else round(count * 100 / total / 5) * 5
    return "w-%d" % max(0, min(100, pct))


# ----------------------------------------------------------------------------
# Student pages
# ----------------------------------------------------------------------------
@app.route("/")
def home():
    return render_template("index.html")


@app.route("/request", methods=["GET", "POST"])
def request_support():
    if request.method == "GET":
        cat = request.args.get("category", "")
        values = {"category": cat if cat in CATEGORIES else ""}
        return render_template("request.html", values=values, errors={})
    if not limiter.allow("submit:" + client_ip(), 10, 3600):
        abort(429, "You have sent several requests in a short time. Please try again later.")
    data, errors = validate_request(request.form)
    if errors:
        return render_template("request.html", values=data, errors=errors), 400
    ref = create_request(data)
    session["last_ref"] = ref
    session["last_cat"] = data["category"]
    return redirect(url_for("submitted"))


@app.route("/submitted")
def submitted():
    ref = session.get("last_ref")
    if not ref:
        return redirect(url_for("home"))
    return render_template("submitted.html", ref=ref, category=CATEGORIES.get(session.get("last_cat")))


@app.route("/track")
def track():
    raw = request.args.get("ref", "")
    result, error = None, None
    if raw:
        if not limiter.allow("track:" + client_ip(), 30, 600):
            abort(429, "Too many look-ups. Please wait a few minutes and try again.")
        ref = normalise_ref(raw)
        if not ref:
            error = "That reference number does not look right. It should look like SAA-2041."
        else:
            row = get_db().execute(
                "SELECT ref, category, status, created_at, updated_at FROM requests WHERE ref = ?", (ref,)).fetchone()
            if row is None:
                error = "We could not find that reference number. Please check it and try again."
            else:
                result = dict(row)
    return render_template("track.html", raw=raw, result=result, error=error,
                           step=STATUS_INDEX.get(result["status"], 0) if result else 0)


# ----------------------------------------------------------------------------
# Administrator area
# ----------------------------------------------------------------------------
def admin_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not session.get("admin"):
            return redirect(url_for("admin_login"))
        return view(*args, **kwargs)
    return wrapper


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if session.get("admin"):
        return redirect(url_for("admin_dashboard"))
    error = None
    if request.method == "POST":
        key = "login:" + client_ip()
        if limiter.count(key, 900) >= 5:
            abort(429, "Too many failed sign-in attempts. Please wait 15 minutes.")
        user_ok = hmac.compare_digest(clean(request.form.get("username")).encode(), ADMIN_USER.encode())
        pw_ok = check_password_hash(ADMIN_PW_HASH, request.form.get("password", ""))
        if user_ok and pw_ok:
            csrf = session.get("csrf")
            session.clear()  # new session on login
            session["csrf"] = csrf or secrets.token_urlsafe(24)
            session["admin"] = True
            session.permanent = True
            return redirect(url_for("admin_dashboard"))
        limiter.add(key)
        error = "Incorrect username or password."
    return render_template("admin_login.html", error=error), (401 if error else 200)


@app.route("/admin/logout", methods=["POST"])
def admin_logout():
    session.clear()
    return redirect(url_for("home"))


@app.route("/admin")
@admin_required
def admin_dashboard():
    db = get_db()
    q = clean(request.args.get("q")).upper()[:20]
    category = request.args.get("category", "")
    status = request.args.get("status", "")
    sql, params = "SELECT * FROM requests WHERE 1=1", []
    if q:
        sql += " AND ref LIKE ? ESCAPE '\\'"
        params.append("%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
    if category in CATEGORIES:
        sql += " AND category = ?"
        params.append(category)
    else:
        category = ""
    if status in STATUS_LABEL:
        sql += " AND status = ?"
        params.append(status)
    else:
        status = ""
    rows = db.execute(sql + " ORDER BY created_at DESC, id DESC LIMIT 200", params).fetchall()
    total = db.execute("SELECT COUNT(*) FROM requests").fetchone()[0]
    by_cat = {r["category"]: r["n"] for r in db.execute("SELECT category, COUNT(*) n FROM requests GROUP BY category")}
    by_status = {r["status"]: r["n"] for r in db.execute("SELECT status, COUNT(*) n FROM requests GROUP BY status")}
    return render_template("admin.html", rows=rows, total=total, by_cat=by_cat, by_status=by_status,
                           q=request.args.get("q", ""), f_cat=category, f_status=status)


@app.route("/admin/requests/<ref>/status", methods=["POST"])
@admin_required
def admin_update_status(ref):
    new_status = request.form.get("status", "")
    if new_status not in STATUS_LABEL:
        abort(400, "Unknown status.")
    ref = normalise_ref(ref)
    db = get_db()
    row = db.execute("SELECT id FROM requests WHERE ref = ?", (ref,)).fetchone() if ref else None
    if row is None:
        abort(404)
    ts = now_iso()
    db.execute("UPDATE requests SET status = ?, updated_at = ? WHERE id = ?", (new_status, ts, row["id"]))
    db.execute("INSERT INTO status_history (request_id,status,changed_at,changed_by) VALUES (?,?,?,?)",
               (row["id"], new_status, ts, ADMIN_USER))
    db.commit()
    flash("%s is now '%s'." % (ref, STATUS_LABEL[new_status]))
    back = request.form.get("back", "")
    return redirect(back if back.startswith("/admin") and "//" not in back else url_for("admin_dashboard"))


# ----------------------------------------------------------------------------
# Errors
# ----------------------------------------------------------------------------
@app.errorhandler(400)
@app.errorhandler(404)
@app.errorhandler(405)
@app.errorhandler(413)
@app.errorhandler(429)
def friendly_error(err):
    code = getattr(err, "code", 500)
    messages = {404: "We could not find that page.", 413: "That request was too large."}
    msg = getattr(err, "description", None) if code in (400, 429) else messages.get(code, "Something went wrong.")
    return render_template("error.html", code=code, message=msg), code


@app.errorhandler(500)
def server_error(_err):
    return render_template("error.html", code=500, message="Something went wrong on our side. Please try again."), 500


@app.route("/healthz")
def healthz():
    get_db().execute("SELECT 1")
    return "ok"


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)), debug=False)
