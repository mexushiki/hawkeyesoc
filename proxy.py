from flask import Flask, request, jsonify, session, redirect, send_from_directory
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from datetime import datetime, timedelta, timezone
import re, requests, urllib3, smtplib, threading, sqlite3, os, sys, time, getpass, secrets, ipaddress
import hmac, hashlib, struct, base64, json
from urllib.parse import quote
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

urllib3.disable_warnings()
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# ── Load secrets from a .env file next to this script (never hardcode them) ──
def load_env(path=os.path.join(BASE_DIR, ".env")):
    if not os.path.exists(path):
        return
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip())
load_env()

WAZUH          = os.environ.get("WAZUH_URL", "https://192.168.56.10:55000")
OS             = os.environ.get("OS_URL",    "https://192.168.56.10:9200")
WAZUH_WUI_PASS = os.environ.get("WAZUH_WUI_PASS", "")
OS_PASS        = os.environ.get("OS_PASS", "")

# ── Email config ─────────────────────────────────────────────
SMTP_HOST       = "smtp.gmail.com"
SMTP_PORT       = 587
SMTP_USER       = os.environ.get("SMTP_USER", "")
SMTP_PASS       = os.environ.get("SMTP_PASS", "")   # Gmail App Password
EMAIL_TO        = os.environ.get("EMAIL_TO", "")
ALERT_THRESHOLD = 12        # send email for level 12+
CRITICAL_LEVEL  = 15        # level 15 = CRITICAL, 12-14 = HIGH
EMAIL_COOLDOWN  = int(os.environ.get("EMAIL_COOLDOWN", "300"))     # 5 min per attacker per priority
EMAIL_MAX_AGE   = int(os.environ.get("EMAIL_MAX_AGE", "600"))      # only email alerts newer than this (10 min)
EMAIL_POLL_SECONDS = int(os.environ.get("EMAIL_POLL_SECONDS", "10"))  # background check every 10 s
_last_email     = {}        # (priority, attacker) -> time of last email
_alerted_ids    = {}        # alert id -> time first seen (so each alert is checked once)
_email_lock     = threading.Lock()

# ── Login config ─────────────────────────────────────────────
DB_PATH          = os.path.join(BASE_DIR, "hawkeye.db")
MAX_FAILS        = 5        # failed logins allowed per IP ...
FAIL_WINDOW      = 300      # ... within this many seconds
_failed_logins   = {}       # ip -> [timestamps]

# ── 2FA (TOTP, works with Google Authenticator / Microsoft Authenticator) ──
ADMIN_2FA        = os.environ.get("ADMIN_2FA", "on").lower() != "off"   # admins must use 2FA
TOTP_ISSUER      = "HawkeyeSOC"
PENDING_TIMEOUT  = 300      # seconds to enter the code after the password
MAX_2FA_FAILS    = 5        # wrong codes before the user must start again
_pending_setup   = {}       # username -> new secret (kept on the server, never in the cookie)

# ── IP blocking config ───────────────────────────────────────
# "!firewall-drop" = block until removed by hand. If your manager's
# /var/ossec/etc/shared/ar.conf lists "firewall-drop180", set
# BLOCK_COMMAND=firewall-drop180 in .env so manual blocks expire after 180 s.
BLOCK_COMMAND    = os.environ.get("BLOCK_COMMAND", "!firewall-drop")
# IPs that must never be blocked (your laptop, the Wazuh manager, localhost)
WIN_BLOCK_COMMAND = os.environ.get("WIN_BLOCK_COMMAND", "!netsh")   # Windows agents (Windows Firewall)
UNBLOCK_COMMAND  = os.environ.get("UNBLOCK_COMMAND", "!unblock-ip")   # custom script on the agent
QDELETE_COMMAND  = os.environ.get("QDELETE_COMMAND", "!quarantine-delete")   # custom script on the agent
PROTECTED_IPS    = set(x.strip() for x in os.environ.get(
    "PROTECTED_IPS", "127.0.0.1,192.168.56.1,192.168.56.10").split(",") if x.strip())

app = Flask(__name__, static_folder=None)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,      # JavaScript can't read the cookie
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
)

_jwt = None


# ═════════════════════════ Database ═════════════════════════
def db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con

def init_db():
    with db() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('admin','analyst')),
            created_at TEXT NOT NULL)""")
        con.execute("""CREATE TABLE IF NOT EXISTS login_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT, ip TEXT, success INTEGER, time TEXT)""")
        con.execute("""CREATE TABLE IF NOT EXISTS blocked_ips (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT NOT NULL, agent_id TEXT, agent_name TEXT,
            reason TEXT, blocked_by TEXT, time TEXT, result TEXT)""")
        con.execute("""CREATE TABLE IF NOT EXISTS quarantine_actions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            q_file TEXT, agent_id TEXT, action TEXT, done_by TEXT, time TEXT, result TEXT)""")
        con.execute("""CREATE TABLE IF NOT EXISTS email_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id TEXT, rule_id TEXT, level INTEGER, priority TEXT, attacker TEXT,
            alert_time TEXT, sent_time TEXT, seconds REAL)""")
        cols = [r[1] for r in con.execute("PRAGMA table_info(users)")]
        if "totp_secret" not in cols:
            con.execute("ALTER TABLE users ADD COLUMN totp_secret TEXT")
        if "totp_last" not in cols:
            con.execute("ALTER TABLE users ADD COLUMN totp_last INTEGER DEFAULT 0")

def create_user(username, password, role):
    with db() as con:
        con.execute("INSERT OR REPLACE INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)",
                    (username, generate_password_hash(password), role, datetime.now().isoformat()))

def reset_2fa(username):
    with db() as con:
        return con.execute("UPDATE users SET totp_secret=NULL, totp_last=0 WHERE username=?", (username,)).rowcount

def log_login(username, ip, success):
    with db() as con:
        con.execute("INSERT INTO login_log(username,ip,success,time) VALUES(?,?,?,?)",
                    (username, ip, int(success), datetime.now().isoformat()))


# ═════════════════════════ 2FA (TOTP, RFC 6238) ═════════════════════════
def totp_new_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")

def totp_code(secret, step):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    num = struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF
    return f"{num % 1_000_000:06d}"

def totp_match(secret, code, last_step=0):
    """Return the time step the code belongs to, or None.
    Accepts 30 s either side for clock drift, and refuses a code that was
    already used (stops someone replaying a code they saw)."""
    if not re.fullmatch(r"\d{6}", code or ""):
        return None
    now = int(time.time() // 30)
    for step in (now - 1, now, now + 1):
        if step > (last_step or 0) and hmac.compare_digest(totp_code(secret, step), code):
            return step
    return None

def totp_uri(username, secret):
    label = quote(f"{TOTP_ISSUER}:{username}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={TOTP_ISSUER}&digits=6&period=30"

def finish_login(row, ip):
    session.clear()                      # new session after login (stops session fixation)
    session.permanent = True
    session["user"] = row["username"]
    session["role"] = row["role"]
    _failed_logins.pop(ip, None)
    log_login(row["username"], ip, True)
    print(f"[LOGIN OK] {row['username']} ({row['role']}) from {ip}")
    return jsonify({"ok": True, "user": row["username"], "role": row["role"]})


# ═════════════════════════ Auth helpers ═════════════════════════
def login_required(f):
    @wraps(f)
    def wrapper(*a, **kw):
        if "user" not in session:
            return jsonify({"error": "not logged in"}), 401
        return f(*a, **kw)
    return wrapper

def admin_required(f):
    @wraps(f)
    def wrapper(*a, **kw):
        if "user" not in session:
            return jsonify({"error": "not logged in"}), 401
        if session.get("role") != "admin":
            return jsonify({"error": "admin only"}), 403
        return f(*a, **kw)
    return wrapper

def client_ip():
    """Real visitor IP. Through the Cloudflare tunnel every request comes from
    127.0.0.1, so trust Cloudflare's CF-Connecting-IP header, but ONLY when the
    request really comes from this PC (the tunnel). Anyone else can't fake it."""
    ip = request.remote_addr
    if ip in ("127.0.0.1", "::1"):
        cf = request.headers.get("CF-Connecting-IP", "").strip()
        try:
            ipaddress.ip_address(cf)
            return cf
        except ValueError:
            pass
    return ip


def too_many_fails(ip):
    now = time.time()
    recent = [t for t in _failed_logins.get(ip, []) if now - t < FAIL_WINDOW]
    _failed_logins[ip] = recent
    return len(recent) >= MAX_FAILS


# ═════════════════════════ Pages ═════════════════════════
@app.route("/")
def index():
    return redirect("/hawkeye-dashboard.html" if "user" in session else "/login.html")

@app.route("/login.html")
def login_page():
    return send_from_directory(BASE_DIR, "login.html")

@app.route("/hawkeye-dashboard.html")
def dashboard_page():
    if "user" not in session:              # server-side check: can't skip the login
        return redirect("/login.html")
    return send_from_directory(BASE_DIR, "hawkeye-dashboard.html")

@app.route("/hawkeye-kpis.js")
def kpis_script():
    if "user" not in session:
        return "", 401
    return send_from_directory(BASE_DIR, "hawkeye-kpis.js")


# ═════════════════════════ Login API ═════════════════════════
@app.route("/api/login", methods=["POST"])
def login():
    ip = client_ip()
    if too_many_fails(ip):
        return jsonify({"error": "Too many failed attempts. Try again in 5 minutes."}), 429

    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))

    with db() as con:
        row = con.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()

    if row and check_password_hash(row["password_hash"], password):
        if not (ADMIN_2FA and row["role"] == "admin"):
            return finish_login(row, ip)
        # Admin: password is right, but not logged in until the 6-digit code is checked
        session.clear()
        session["pending_user"] = row["username"]
        session["pending_time"] = time.time()
        session["pending_fails"] = 0
        if row["totp_secret"]:
            print(f"[2FA] {username} password OK, waiting for code")
            return jsonify({"need_2fa": True})
        secret = totp_new_secret()
        _pending_setup[row["username"]] = secret
        print(f"[2FA] {username} has no 2FA yet, showing setup")
        return jsonify({"setup_2fa": True, "secret": secret, "uri": totp_uri(row["username"], secret)})

    _failed_logins.setdefault(ip, []).append(time.time())
    log_login(username, ip, False)
    print(f"[LOGIN FAIL] {username!r} from {ip}")
    return jsonify({"error": "Invalid username or password."}), 401

@app.route("/api/login/2fa", methods=["POST"])
def login_2fa():
    ip = client_ip()
    if too_many_fails(ip):
        return jsonify({"error": "Too many failed attempts. Try again in 5 minutes."}), 429
    username = session.get("pending_user")
    if not username or time.time() - session.get("pending_time", 0) > PENDING_TIMEOUT:
        session.clear()
        return jsonify({"error": "Time ran out. Please sign in again.", "restart": True}), 401

    code = re.sub(r"\s", "", str((request.get_json(silent=True) or {}).get("code", "")))
    with db() as con:
        row = con.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if not row:
        session.clear()
        return jsonify({"error": "Account not found. Please sign in again.", "restart": True}), 401

    secret = row["totp_secret"] or _pending_setup.get(username)
    if not secret:
        session.clear()
        return jsonify({"error": "2FA setup expired. Please sign in again.", "restart": True}), 401

    step = totp_match(secret, code, row["totp_last"] or 0)
    if step is None:
        _failed_logins.setdefault(ip, []).append(time.time())
        session["pending_fails"] = session.get("pending_fails", 0) + 1
        log_login(f"{username} (2FA code)", ip, False)
        print(f"[2FA FAIL] {username} from {ip}")
        if session["pending_fails"] >= MAX_2FA_FAILS:
            session.clear()
            return jsonify({"error": "Too many wrong codes. Please sign in again.", "restart": True}), 401
        return jsonify({"error": "Wrong code. Check the time on your phone and try again."}), 401

    with db() as con:
        if not row["totp_secret"]:
            con.execute("UPDATE users SET totp_secret=?, totp_last=? WHERE username=?", (secret, step, username))
            _pending_setup.pop(username, None)
            print(f"[2FA] {username} turned on 2FA")
        else:
            con.execute("UPDATE users SET totp_last=? WHERE username=?", (step, username))
    return finish_login(row, ip)

@app.route("/api/logout", methods=["POST"])
def logout():
    session.clear()
    return jsonify({"ok": True})

@app.route("/api/me")
@login_required
def me():
    return jsonify({"user": session["user"], "role": session["role"]})

@app.route("/api/login-log")
@admin_required
def login_log():
    with db() as con:
        rows = con.execute("SELECT username,ip,success,time FROM login_log ORDER BY id DESC LIMIT 500").fetchall()
    return jsonify([dict(r) for r in rows])


# ═════════════════════════ Wazuh / OpenSearch ═════════════════════════
def get_token():
    global _jwt
    r = requests.get(f"{WAZUH}/security/user/authenticate",
                     auth=("wazuh-wui", WAZUH_WUI_PASS), verify=False)
    _jwt = r.json()["data"]["token"]
    return _jwt


def alert_priority(level):
    return "CRITICAL" if level >= CRITICAL_LEVEL else "HIGH"


def send_email(alert):
    """Send a priority email for a high/critical alert."""
    try:
        level       = alert.get("rule", {}).get("level", 0)
        description = alert.get("rule", {}).get("description", "N/A")
        agent       = alert.get("agent", {}).get("name", "unknown")
        agent_ip    = alert.get("agent", {}).get("ip", "unknown")
        src_ip_     = src_ip(alert) or "N/A"
        rule_id     = alert.get("rule", {}).get("id", "N/A")
        timestamp   = alert.get("timestamp", datetime.now().isoformat())

        priority = alert_priority(level)
        subject = f"[SOC ALERT] {priority} - Level {level} - {description}"
        body = f"""
SOC DASHBOARD ALERT NOTIFICATION
==================================
Priority  : {priority}
Level     : {level}
Rule ID   : {rule_id}
Description : {description}

Agent     : {agent}
Agent IP  : {agent_ip}
Source IP : {src_ip_}
Time      : {timestamp}

Action Required: Review this alert immediately in your SOC Dashboard.
(More alerts of this priority from the same source are held for {EMAIL_COOLDOWN // 60} minutes.)
==================================
This is an automated alert from your Hawkeye SOC Dashboard.
        """.strip()

        msg = MIMEMultipart()
        msg["From"]    = SMTP_USER
        msg["To"]      = EMAIL_TO
        msg["Subject"] = subject
        msg.attach(MIMEText(body, "plain"))

        with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as server:
            server.starttls()
            server.login(SMTP_USER, SMTP_PASS)
            server.send_message(msg)

        print(f"[EMAIL SENT] {datetime.now():%H:%M:%S} Level {level} alert: {description}")
        log_email(alert, priority)
    except Exception as e:
        print(f"[EMAIL ERROR] {e}")


def parse_ts(ts):
    """Read a Wazuh / OpenSearch time string into a datetime with a time zone.
    A time with no zone (like the ones hawkeye.db saves) is this PC's local time."""
    if not ts:
        return None
    try:
        t = str(ts).strip().replace(" ", "T").replace("Z", "+00:00")
        if len(t) > 5 and t[-5] in "+-" and t[-3] != ":":   # +0000 -> +00:00
            t = t[:-2] + ":" + t[-2:]
        dt = datetime.fromisoformat(t)
    except Exception:
        return None
    return dt if dt.tzinfo else dt.astimezone()


def alert_age_seconds(ts):
    """Seconds since the alert happened, or None if the time can't be read."""
    dt = parse_ts(ts)
    return None if dt is None else (datetime.now(timezone.utc) - dt).total_seconds()


def log_email(alert, priority):
    """Save when the email went out, so the dashboard can show the avg email time."""
    try:
        sent = datetime.now(timezone.utc)
        at = parse_ts(alert.get("@timestamp") or alert.get("timestamp"))
        secs = round((sent - at).total_seconds(), 2) if at else None
        with db() as con:
            con.execute("INSERT INTO email_log(alert_id,rule_id,level,priority,attacker,alert_time,sent_time,seconds) "
                        "VALUES(?,?,?,?,?,?,?,?)",
                        (str(alert.get("id", "")), str(alert.get("rule", {}).get("id", "")),
                         alert.get("rule", {}).get("level", 0), priority, attacker_key(alert),
                         at.astimezone(timezone.utc).isoformat() if at else None, sent.isoformat(), secs))
    except Exception as e:
        print(f"[EMAIL LOG ERROR] {e}")


def src_ip(source):
    """Attacker IP of an alert. Linux alerts use data.srcip; Windows logon
    alerts (event 4625) keep it in data.win.eventdata.ipAddress."""
    data = source.get("data", {}) or {}
    ip = data.get("srcip") or (((data.get("win") or {}).get("eventdata") or {}).get("ipAddress"))
    if not ip or ip in ("-", "::1", "127.0.0.1"):
        return None
    return ip


def attacker_key(source):
    """Who the alert is about: the attacker IP, or the agent name when there is
    no source IP (for example a malware file alert)."""
    src = src_ip(source)
    if src:
        return src
    return "agent:" + str(source.get("agent", {}).get("name") or source.get("agent", {}).get("id") or "unknown")


def check_and_alert(hits):
    """Check new alerts and send an email for high/critical ones.
    Cooldown: at most 1 email per attacker per priority every EMAIL_COOLDOWN seconds,
    so a Hydra burst sends 1 email, but a Critical alert still gets its own email."""
    now = time.time()
    to_send = []
    with _email_lock:
        # forget alert ids we no longer need (they are older than the search window)
        for k in [k for k, t in _alerted_ids.items() if now - t > EMAIL_MAX_AGE * 2]:
            _alerted_ids.pop(k, None)
        for hit in hits:
            alert_id = hit.get("_id")
            source   = hit.get("_source", {})
            level    = source.get("rule", {}).get("level", 0)
            if level < ALERT_THRESHOLD or alert_id in _alerted_ids:
                continue
            _alerted_ids[alert_id] = now
            age = alert_age_seconds(source.get("@timestamp") or source.get("timestamp"))
            if age is None or age > EMAIL_MAX_AGE:
                continue   # old alert (e.g. seen again after a restart): don't email it
            key = (alert_priority(level), attacker_key(source))
            if now - _last_email.get(key, 0) >= EMAIL_COOLDOWN:
                _last_email[key] = now
                to_send.append(source)
            else:
                print(f"[EMAIL HELD] {key[0]} from {key[1]} (cooldown)")
    for source in to_send:
        threading.Thread(target=send_email, args=(source,), daemon=True).start()


def email_watcher():
    """Background checker: asks the indexer for new level 12+ alerts every
    EMAIL_POLL_SECONDS seconds, whether or not the dashboard is open."""
    query = {
        "size": 500,
        "sort": [{"@timestamp": {"order": "asc"}}],
        "query": {"bool": {
            "filter": [
                {"range": {"rule.level": {"gte": ALERT_THRESHOLD}}},
                {"range": {"@timestamp": {"gte": f"now-{EMAIL_MAX_AGE}s"}}},
            ],
            "must_not": [{"term": {"rule.groups": "hawkeye_mitigation"}}],
        }},
    }
    print(f"[EMAIL WATCHER] checking for level {ALERT_THRESHOLD}+ alerts every {EMAIL_POLL_SECONDS} s")
    while True:
        try:
            r = requests.post(f"{OS}/wazuh-alerts-*/_search", json=query,
                              auth=("admin", OS_PASS), verify=False, timeout=10)
            r.raise_for_status()
            hits = r.json().get("hits", {}).get("hits", [])
            if hits:
                check_and_alert(hits)
        except Exception as e:
            print(f"[EMAIL WATCHER ERROR] {e}")
        time.sleep(EMAIL_POLL_SECONDS)


def agent_is_windows(agent_id):
    """True if the Wazuh API says this agent runs Windows."""
    try:
        r = requests.get(f"{WAZUH}/agents", params={"agents_list": agent_id, "select": "os.platform,os.name"},
                         headers={"Authorization": f"Bearer {get_token()}"}, verify=False, timeout=10)
        items = r.json().get("data", {}).get("affected_items", [])
        os_info = (items[0].get("os") or {}) if items else {}
        return "windows" in (str(os_info.get("platform", "")) + str(os_info.get("name", ""))).lower()
    except Exception as e:
        print(f"[AGENT OS ERROR] {e}")
        return False


@app.route("/api/agents")
@login_required
def agents():
    r = requests.get(f"{WAZUH}/agents?status=active&limit=500",
                     headers={"Authorization": f"Bearer {get_token()}"}, verify=False)
    return jsonify(r.json())


@app.route("/api/search", methods=["POST"])
@login_required
def search():
    # Emails are now sent by email_watcher(), not here.
    try:
        r = requests.post(f"{OS}/wazuh-alerts-*/_search", json=request.json,
                          auth=("admin", OS_PASS), verify=False, timeout=10)
        r.raise_for_status()
        result = r.json()
    except Exception as e:
        print(f"[OPENSEARCH ERROR] {e}")
        return jsonify({"hits": {"hits": [], "total": {"value": 0}}, "error": str(e)}), 200
    return jsonify(result)


# ═════════════════════════ IP blocking ═════════════════════════
@app.route("/api/block", methods=["POST"])
@login_required
def block_ip():
    data       = request.get_json(silent=True) or {}
    ip         = str(data.get("ip", "")).strip()
    agent_id   = str(data.get("agent_id", "")).strip()
    agent_name = str(data.get("agent_name", "")).strip()[:64]
    reason     = str(data.get("reason", "")).strip()[:200] or "No reason given"

    # 1. Check the input before touching any firewall
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return jsonify({"error": "Not a valid IP address."}), 400
    if ip in PROTECTED_IPS:
        return jsonify({"error": f"{ip} is protected and can't be blocked."}), 400
    if not agent_id.isdigit():
        return jsonify({"error": "Missing agent ID."}), 400

    # 2. Ask the Wazuh manager to run firewall-drop on that agent
    try:
        r = requests.put(f"{WAZUH}/active-response",
                         params={"agents_list": agent_id},
                         json={"command": WIN_BLOCK_COMMAND if agent_is_windows(agent_id) else BLOCK_COMMAND,
                               "alert": {"data": {"srcip": ip}}},
                         headers={"Authorization": f"Bearer {get_token()}"},
                         verify=False, timeout=10)
        body = r.json()
        ok = r.status_code == 200 and body.get("data", {}).get("total_affected_items", 0) > 0
        result = "blocked" if ok else f"failed: {body.get('message') or body.get('detail') or r.status_code}"
    except Exception as e:
        ok, result = False, f"failed: {e}"

    # 3. Save who blocked what, when and why (audit log)
    with db() as con:
        con.execute("INSERT INTO blocked_ips(ip,agent_id,agent_name,reason,blocked_by,time,result) VALUES(?,?,?,?,?,?,?)",
                    (ip, agent_id, agent_name, reason, session["user"], datetime.now().isoformat(), result))
    print(f"[BLOCK] {session['user']} -> {ip} on agent {agent_id}: {result}")

    if ok:
        return jsonify({"ok": True, "ip": ip})
    return jsonify({"error": f"Wazuh did not block {ip} ({result})."}), 502

def run_ar(command, ip, agent_id, data=None):
    """Ask the Wazuh manager to run an active-response script on one agent."""
    try:
        r = requests.put(f"{WAZUH}/active-response",
                         params={"agents_list": agent_id},
                         json={"command": command, "alert": {"data": data or {"srcip": ip}}},
                         headers={"Authorization": f"Bearer {get_token()}"},
                         verify=False, timeout=10)
        body = r.json()
        ok = r.status_code == 200 and body.get("data", {}).get("total_affected_items", 0) > 0
        return ok, ("ok" if ok else f"failed: {body.get('message') or body.get('detail') or r.status_code}")
    except Exception as e:
        return False, f"failed: {e}"

@app.route("/api/unblock", methods=["POST"])
@admin_required                       # only admins can lift a block
def unblock_ip():
    data = request.get_json(silent=True) or {}
    ip   = str(data.get("ip", "")).strip()
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return jsonify({"error": "Not a valid IP address."}), 400
    with db() as con:
        row = con.execute("SELECT agent_id, agent_name FROM blocked_ips WHERE ip=? AND result='blocked' ORDER BY id DESC LIMIT 1", (ip,)).fetchone()
    if not row:
        return jsonify({"error": f"{ip} is not in the blocked list."}), 404
    if agent_is_windows(row["agent_id"]):
        return jsonify({"error": f"Unblock is not supported on Windows agents yet. Remove the rule "
                                 f"'WAZUH ACTIVE RESPONSE BLOCKED IP' for {ip} in Windows Firewall."}), 400

    ok, msg = run_ar(UNBLOCK_COMMAND, ip, row["agent_id"])
    result = "unblocked" if ok else msg
    with db() as con:
        con.execute("INSERT INTO blocked_ips(ip,agent_id,agent_name,reason,blocked_by,time,result) VALUES(?,?,?,?,?,?,?)",
                    (ip, row["agent_id"], row["agent_name"], "Unblocked from dashboard", session["user"], datetime.now().isoformat(), result))
    print(f"[UNBLOCK] {session['user']} -> {ip} on agent {row['agent_id']}: {result}")
    if ok:
        return jsonify({"ok": True, "ip": ip})
    return jsonify({"error": f"Wazuh did not unblock {ip} ({msg})."}), 502

@app.route("/api/blocks")
@login_required
def list_blocks():
    with db() as con:
        rows = con.execute("SELECT ip,agent_name,reason,blocked_by,time,result FROM blocked_ips ORDER BY id DESC LIMIT 200").fetchall()
    out = [dict(r) for r in rows]
    if session.get("role") != "admin":      # analysts see the blocks, not who made them
        for r in out:
            r.pop("blocked_by", None)
    return jsonify({"role": session.get("role"), "blocks": out})


# ═════════════════════════ Quarantine (Critical mitigation) ═════════════════════════
QFILE_RE = re.compile(r"[A-Za-z0-9._-]{1,140}")

def quarantine_items():
    """Read the confirm alerts (rules 100020/100021) and build the quarantine list, newest first."""
    body = {"size": 500, "sort": [{"@timestamp": {"order": "desc"}}],
            "query": {"bool": {"filter": [
                {"terms": {"rule.id": ["100020", "100021"]}},
                {"range": {"@timestamp": {"gte": "now-30d"}}}]}}}
    r = requests.post(f"{OS}/wazuh-alerts-*/_search", json=body,
                      auth=("admin", OS_PASS), verify=False, timeout=10)
    r.raise_for_status()
    hits = [h["_source"] for h in r.json().get("hits", {}).get("hits", [])]
    deleted = {}                          # (agent_id, q_file) -> time deleted
    for a in hits:
        d = a.get("data", {})
        if d.get("hawkeye_action") == "deleted":
            deleted.setdefault((a.get("agent", {}).get("id"), d.get("q_file")), a.get("@timestamp"))
    items = []
    for a in hits:
        d = a.get("data", {})
        if d.get("hawkeye_action") != "quarantined":
            continue
        key = (a.get("agent", {}).get("id"), d.get("q_file"))
        items.append({
            "time": a.get("@timestamp"), "agent_id": key[0],
            "agent_name": a.get("agent", {}).get("name", ""),
            "q_src": d.get("q_src", ""), "q_file": d.get("q_file", ""),
            "q_dest": d.get("q_dest", ""), "q_sha256": d.get("q_sha256", ""),
            "status": "deleted" if key in deleted else "quarantined",
            "deleted_time": deleted.get(key)})
    return items

@app.route("/api/quarantine")
@login_required
def list_quarantine():
    try:
        items = quarantine_items()
    except Exception as e:
        print(f"[QUARANTINE ERROR] {e}")
        return jsonify({"role": session.get("role"), "items": [], "error": "Could not read quarantine alerts."}), 200
    if session.get("role") != "admin":      # analysts see what was quarantined, not the hash or location
        for i in items:
            i.pop("q_sha256", None); i.pop("q_dest", None)
    return jsonify({"role": session.get("role"), "items": items})

@app.route("/api/quarantine/delete", methods=["POST"])
@admin_required                       # deleting for good can't be undone, so admins only
def delete_quarantine():
    data     = request.get_json(silent=True) or {}
    q_file   = str(data.get("q_file", "")).strip()
    agent_id = str(data.get("agent_id", "")).strip()
    if not QFILE_RE.fullmatch(q_file) or ".." in q_file or not agent_id.isdigit():
        return jsonify({"error": "Bad file name or agent."}), 400
    try:
        match = [i for i in quarantine_items()
                 if i["q_file"] == q_file and i["agent_id"] == agent_id and i["status"] == "quarantined"]
    except Exception:
        return jsonify({"error": "Could not read quarantine alerts."}), 502
    if not match:
        return jsonify({"error": f"{q_file} is not in quarantine on agent {agent_id}."}), 404
    ok, msg = run_ar(QDELETE_COMMAND, None, agent_id, data={"qfile": q_file})
    with db() as con:
        con.execute("INSERT INTO quarantine_actions(q_file,agent_id,action,done_by,time,result) VALUES(?,?,?,?,?,?)",
                    (q_file, agent_id, "delete", session["user"], datetime.now().isoformat(), "deleted" if ok else msg))
    print(f"[QDELETE] {session['user']} -> {q_file} on agent {agent_id}: {msg}")
    if ok:
        return jsonify({"ok": True})
    return jsonify({"error": f"Wazuh did not delete the file ({msg})."}), 502


# ═════════════════════════ KPIs (detection, response and email time) ═════════════════════════
# These numbers feed the 3 KPI cards on the Alerts page (GET /api/kpis).
DETECT_WINDOW = int(os.environ.get("DETECT_WINDOW", "120"))  # rule 100001 timeframe: look back this far for the first failed login
AUTO_IP_WINDOW = int(os.environ.get("AUTO_IP_WINDOW", "120"))  # auto block matched by IP (no alert id) must come within 2 min
MATCH_WINDOW  = int(os.environ.get("MATCH_WINDOW", "600"))   # a block or quarantine must come within 10 min of the alert to count
KPI_MAX_ALERTS = 2000                                        # most alerts checked in one request
# Attack filter for the KPI cards: which custom rule ids belong to each attack
ATTACK_RULES = {
    "ssh":     ["100001"],   # SSH brute force (Linux agent, Hydra)
    "malware": ["100012"],   # malware file dropped in /tmp (Linux agent)
    "smb":     ["100030"],   # SMB brute force (Windows agent, netexec)
}

def iso_utc(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"

def dig(d, path, default=None):
    """dig(alert, "data.srcip") -> alert["data"]["srcip"], or default if missing."""
    for k in path.split("."):
        if not isinstance(d, dict) or k not in d:
            return default
        d = d[k]
    return d

def os_search_all(query, fields, limit=KPI_MAX_ALERTS):
    """Every matching alert, oldest first, 1000 per page (search_after)."""
    out, after = [], None
    while len(out) < limit:
        size = min(1000, limit - len(out))
        body = {"size": size, "track_total_hits": False, "_source": fields, "query": query,
                "sort": [{"@timestamp": {"order": "asc"}}, {"id": {"order": "asc"}}]}
        if after:
            body["search_after"] = after
        r = requests.post(f"{OS}/wazuh-alerts-*/_search", json=body,
                          auth=("admin", OS_PASS), verify=False, timeout=15)
        r.raise_for_status()
        page = r.json().get("hits", {}).get("hits", [])
        out.extend(page)
        if len(page) < size:
            break
        after = page[-1].get("sort")
    return out

def os_msearch(bodies):
    """Many small searches in one request (used for the detection time)."""
    lines = []
    for b in bodies:
        lines.append(json.dumps({"index": "wazuh-alerts-*"}))
        lines.append(json.dumps(b))
    r = requests.post(f"{OS}/_msearch", data="\n".join(lines) + "\n",
                      headers={"Content-Type": "application/x-ndjson"},
                      auth=("admin", OS_PASS), verify=False, timeout=20)
    r.raise_for_status()
    return r.json().get("responses", [])

def kpi_stats(values):
    vals = [v for v in values if v is not None and v >= 0]
    if not vals:
        return {"count": 0, "avg": None, "min": None, "max": None}
    return {"count": len(vals), "avg": round(sum(vals) / len(vals), 2),
            "min": round(min(vals), 2), "max": round(max(vals), 2)}

def kpi_alerts(start, end, rules=None):
    """The High and Critical alerts (level 12+) in the time range, without HawkEye's own confirm alerts.
    rules = list of rule ids to keep (Attack filter), or None for all attacks."""
    query = {"bool": {"filter": [
                {"range": {"rule.level": {"gte": ALERT_THRESHOLD}}},
                {"range": {"@timestamp": {"gte": iso_utc(start), "lte": iso_utc(end)}}}],
             "must_not": [{"term": {"rule.groups": "hawkeye_mitigation"}}]}}
    if rules:
        query["bool"]["filter"].append({"terms": {"rule.id": rules}})
    fields = ["@timestamp", "id", "rule.id", "rule.level", "data.srcip", "data.win.eventdata.ipAddress", "agent.id", "agent.name",
              "syscheck.path", "syscheck.mtime_after"]
    out = []
    for h in os_search_all(query, fields):
        s = h.get("_source", {})
        t = parse_ts(s.get("@timestamp"))
        if not t:
            continue
        out.append({"id": str(s.get("id", "")), "t": t, "rule": str(dig(s, "rule.id", "")),
                    "level": int(dig(s, "rule.level", 0) or 0), "srcip": src_ip(s),
                    "agent": str(dig(s, "agent.id", "")), "path": dig(s, "syscheck.path"),
                    "mtime": dig(s, "syscheck.mtime_after")})
    return out

def kpi_detection(alerts):
    """Detection time = alert time minus the first related event.
    - Attacks with a source IP (e.g. SSH brute force, rule 100001): the first lower-level
      event (failed login) from the same IP on the same agent in the DETECT_WINDOW before
      the alert (and after that IP's previous alert of the same rule).
    - Malware file alerts: the file's modified time (syscheck.mtime_after)."""
    values, jobs, prev = [], [], {}
    for a in alerts:                                   # alerts are oldest first
        if a["srcip"]:
            key = (a["rule"], a["srcip"], a["agent"])
            lower = a["t"] - timedelta(seconds=DETECT_WINDOW)
            if key in prev and prev[key] > lower:
                lower = prev[key]
            prev[key] = a["t"]
            jobs.append((a, {"size": 0, "query": {"bool": {"filter": [
                    {"bool": {"should": [{"term": {"data.srcip": a["srcip"]}},
                                         {"term": {"data.win.eventdata.ipAddress": a["srcip"]}}],
                              "minimum_should_match": 1}},
                    {"term": {"agent.id": a["agent"]}},
                    {"range": {"rule.level": {"lt": a["level"]}}},
                    {"range": {"@timestamp": {"gt": iso_utc(lower), "lte": iso_utc(a["t"])}}}],
                 "must_not": [{"terms": {"rule.groups": ["hawkeye_mitigation", "active_response"]}}]}},
                "aggs": {"first": {"min": {"field": "@timestamp"}}}}))
        elif a["path"] and a["mtime"]:
            raw = str(a["mtime"])
            m = parse_ts(raw)
            if m is None:
                continue
            d = (a["t"] - m).total_seconds()
            if not re.search(r"(Z|[+-]\d\d:?\d\d)$", raw) and not 0 <= d <= MATCH_WINDOW:
                # mtime has no time zone: try it as UTC instead of local time
                d = (a["t"] - m.replace(tzinfo=timezone.utc)).total_seconds()
            if 0 <= d <= MATCH_WINDOW:
                values.append(d)
    for i in range(0, len(jobs), 100):               # 100 small searches per request
        batch = jobs[i:i + 100]
        for (a, _), resp in zip(batch, os_msearch([b for _, b in batch])):
            v = dig(resp, "aggregations.first.value")
            if v is None:
                continue
            first = datetime.fromtimestamp(v / 1000, timezone.utc)
            values.append((a["t"] - first).total_seconds())
    return kpi_stats(values)

def kpi_response(alerts, start, end):
    """Response time (MTTR) = alert time to the first mitigation of that alert:
    - auto block: Wazuh firewall-drop Active Response alert (rule 651), linked by the alert id
      it carries, or by source IP + agent if it has none
    - manual block from this dashboard (hawkeye.db blocked_ips), linked by source IP + agent
    - quarantine (rule 100020, hawkeye_action=quarantined), linked by file path + agent"""
    stop = end + timedelta(seconds=MATCH_WINDOW)
    rng = {"range": {"@timestamp": {"gte": iso_utc(start), "lte": iso_utc(stop)}}}
    actions = []        # (time, kind, agent, srcip, path, alert_id)
    ar_query = {"bool": {"filter": [rng], "should": [
                    {"terms": {"rule.id": ["651", "657"]}},
                    {"term": {"rule.groups": "active_response"}}], "minimum_should_match": 1}}
    for h in os_search_all(ar_query, ["@timestamp", "rule.id", "agent.id", "data"], limit=5000):
        s = h.get("_source", {})
        program = str(dig(s, "data.parameters.program", "") or dig(s, "data.program", "") or "")
        command = str(dig(s, "data.command", "") or "")
        is_block = str(dig(s, "rule.id", "")) == "651" or (command == "add" and ("firewall-drop" in program or "netsh" in program))
        t = parse_ts(s.get("@timestamp"))
        if not is_block or not t or command == "delete":
            continue
        srcip = (dig(s, "data.srcip") or dig(s, "data.parameters.alert.data.srcip")
                 or dig(s, "data.parameters.alert.data.win.eventdata.ipAddress"))
        actions.append((t, "auto", str(dig(s, "agent.id", "")), srcip, None,
                        dig(s, "data.parameters.alert.id")))
    q_query = {"bool": {"filter": [rng, {"term": {"rule.id": "100020"}}]}}
    for h in os_search_all(q_query, ["@timestamp", "agent.id", "data.hawkeye_action", "data.q_src"], limit=5000):
        s = h.get("_source", {})
        t = parse_ts(s.get("@timestamp"))
        if t and dig(s, "data.hawkeye_action") == "quarantined":
            actions.append((t, "quarantine", str(dig(s, "agent.id", "")), None, dig(s, "data.q_src"), None))
    with db() as con:
        rows = con.execute("SELECT ip, agent_id, time FROM blocked_ips WHERE result='blocked'").fetchall()
    for r in rows:
        t = parse_ts(r["time"])
        if t and start <= t <= stop:
            actions.append((t, "manual", str(r["agent_id"] or ""), r["ip"], None, None))
    actions.sort(key=lambda x: x[0])

    values, kinds = [], {"auto": 0, "manual": 0, "quarantine": 0}
    for a in alerts:
        best = None
        for t, kind, agent, srcip, path, alert_id in actions:
            d = (t - a["t"]).total_seconds()
            if d < -1 or d > MATCH_WINDOW:          # -1 s allows for rounding of the times
                continue
            hit = (bool(alert_id) and str(alert_id) == a["id"]) \
                or (bool(srcip) and srcip == a["srcip"] and (not agent or agent == a["agent"])
                    and (kind != "auto" or d <= AUTO_IP_WINDOW)) \
                or (bool(path) and path == a["path"] and agent == a["agent"])
            if hit:
                best = (max(d, 0), kind)
                break                               # actions are sorted, so the first hit is the earliest
        if best:
            values.append(best[0])
            kinds[best[1]] += 1
    out = kpi_stats(values)
    out.update(kinds)
    out["alerts"] = len(alerts)
    out["actions_found"] = len(actions)     # block/quarantine records seen (for checking)
    if alerts and not values:
        print(f"[KPI MTTR] {len(alerts)} alerts, {len(actions)} actions, none matched. "
              f"first alert id={alerts[0]['id']} ip={alerts[0]['srcip']} agent={alerts[0]['agent']}; "
              f"actions={[(str(x[0]), x[1], x[2], x[3], x[5]) for x in actions[:3]]}")
    return out

def kpi_email(start, end, rules=None):
    """Email time = alert time to when proxy.py sent the email (email_log table)."""
    with db() as con:
        rows = con.execute("SELECT alert_time, seconds, rule_id FROM email_log ORDER BY id DESC LIMIT 5000").fetchall()
    values = []
    for r in rows:
        if rules and str(r["rule_id"]) not in rules:
            continue
        t = parse_ts(r["alert_time"])
        if t and start <= t <= end and r["seconds"] is not None:
            values.append(r["seconds"])
    return kpi_stats(values)

@app.route("/api/kpis")
@login_required                       # analysts and admins both see the KPI cards
def kpis():
    now = datetime.now(timezone.utc)
    start, end = parse_ts(request.args.get("from")), parse_ts(request.args.get("to"))
    if not (start and end and start < end):
        try:
            hours = min(max(float(request.args.get("hours", 24)), 0.1), 720)
        except ValueError:
            hours = 24
        start, end = now - timedelta(hours=hours), now
    attack = request.args.get("attack", "all")
    rules = ATTACK_RULES.get(attack)          # None = all attacks
    if not rules:
        attack = "all"
    result = {"from": iso_utc(start), "to": iso_utc(end), "attack": attack, "errors": []}
    try:
        alerts = kpi_alerts(start, end, rules)
        result["detection"] = kpi_detection(alerts)
        result["response"] = kpi_response(alerts, start, end)
    except Exception as e:
        print(f"[KPI ERROR] {e}")
        result["errors"].append("Could not read alerts from the indexer.")
    try:
        result["email"] = kpi_email(start, end, rules)
    except Exception as e:
        print(f"[KPI ERROR] {e}")
        result["errors"].append("Could not read the email log.")
    return jsonify(result)


# ═════════════════════════ Start ═════════════════════════

if __name__ == "__main__":
    init_db()
    # Create or reset an account:  python proxy.py adduser <username> <admin|analyst>
    if len(sys.argv) == 4 and sys.argv[1] == "adduser" and sys.argv[3] in ("admin", "analyst"):
        pw = getpass.getpass(f"Password for {sys.argv[2]}: ")
        if len(pw) < 8:
            sys.exit("Password must be at least 8 characters.")
        create_user(sys.argv[2], pw, sys.argv[3])
        print(f"User '{sys.argv[2]}' saved as {sys.argv[3]}.")
        sys.exit(0)

    # Lost phone? Turn 2FA off so the next login shows the QR code again:
    #   python proxy.py reset2fa <username>
    if len(sys.argv) == 3 and sys.argv[1] == "reset2fa":
        n = reset_2fa(sys.argv[2])
        print(f"2FA reset for '{sys.argv[2]}'. Next login shows a new QR code." if n else f"No user '{sys.argv[2]}'.")
        sys.exit(0)

    with db() as con:
        if con.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            print("No users yet. Create them first:")
            print("  python proxy.py adduser admin admin")
            print("  python proxy.py adduser analyst analyst")
            sys.exit(1)
    if not os.environ.get("SECRET_KEY"):
        print("[WARN] SECRET_KEY not set in .env, so logins reset when the server restarts.")
    if SMTP_USER and SMTP_PASS and EMAIL_TO:
        threading.Thread(target=email_watcher, daemon=True).start()
    else:
        print("[WARN] SMTP_USER, SMTP_PASS or EMAIL_TO missing in .env, so no email alerts.")
    app.run(host="127.0.0.1", port=5000, debug=False)
