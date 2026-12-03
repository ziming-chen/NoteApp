"""NotesApp - a small grades application.

Deliberately insecure teaching app for the EPITA Computer Security course.
Do not deploy this anywhere real.
"""
import base64
import csv
import hashlib
import hmac
import io
import json
import os
import secrets
import subprocess
import time

import psycopg2
import psycopg2.extras
from flask import (
    Flask,
    Response,
    abort,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from comment_crypto import CommentCipher, CommentCryptoError
from comment_migration import migrate_comments
from export_hmac import ExportAuthenticator, ExportIntegrityError
from password_storage import check_password

# --- Configuration ------------------------------------------------------------
# All configuration comes from the environment (set in docker-compose.yml).
# Flaw #12 is closed here: the three secrets have no default in the code. A missing
# value is a KeyError at startup instead of a silent fallback to a value that Git
# still remembers.
DB_HOST = os.environ.get("DB_HOST", "db")
DB_NAME = os.environ.get("DB_NAME", "notesapp")
DB_USER = os.environ.get("DB_USER", "notesapp")
DB_PASSWORD = os.environ["POSTGRES_PASSWORD"]
JWT_SECRET = os.environ["JWT_SECRET"]
if len(JWT_SECRET.encode()) < 32:
    raise RuntimeError("JWT_SECRET must be at least 32 bytes")
SECRET_KEY = os.environ["SECRET_KEY"]

app = Flask(__name__)
app.secret_key = SECRET_KEY
MAX_VERIFY_UPLOAD = 8 * 1024 * 1024
app.config["MAX_CONTENT_LENGTH"] = MAX_VERIFY_UPLOAD

# --- CSRF protection (flaw #11) ----------------------------------------------
# A session cookie proves *who* the browser belongs to. It says nothing about
# whether that person meant to send this request, and the browser attaches it to
# requests another site asked for. So every state-changing POST must also carry a
# secret that only this app's own pages print.
# SameSite=Lax is defence in depth, not the fix: localhost:9000 and localhost:8080
# are the same *site* (ports do not count), so a form on another port still ships
# the cookie.
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"


def csrf_token():
    """One random secret per session; our own forms print it, other sites cannot."""
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def check_csrf():
    """Refuse a state-changing POST that cannot show the session's token."""
    # Logging in cannot carry a token yet. /verify-export already enforces its own
    # per-session token since the Class 4 upload check (see verify_export()).
    if request.method != "POST" or request.endpoint in ("login", "verify_export"):
        return None
    # Not signed in: the route itself redirects to the login page.
    if "user_id" not in session:
        return None
    expected = session.get("csrf")
    sent = request.form.get("csrf_token", "")
    # `not expected` is required: without it, "" would equal "" and a session with
    # no token yet would accept a forged request. Fail closed.
    if not expected or not hmac.compare_digest(sent, expected):
        abort(400, "CSRF token missing or wrong")
    return None

comment_cipher = CommentCipher.from_key_file(
    os.environ.get("NOTESAPP_COMMENT_KEY_FILE", "/run/secrets/comment_key")
)
export_authenticator = ExportAuthenticator.from_key_file(
    os.environ.get("NOTESAPP_EXPORT_HMAC_KEY_FILE", "/run/secrets/export_hmac_key")
)

LOG_FILE = os.environ.get("NOTESAPP_LOG", "/var/log/notesapp/app.log")


def log(msg):
    """Very small access log. No rotation, no policy (see flaw #14)."""
    try:
        with open(LOG_FILE, "a") as fh:
            fh.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}\n")
    except OSError:
        pass


# --- Database -----------------------------------------------------------------
def get_db():
    conn = psycopg2.connect(
        host=DB_HOST, dbname=DB_NAME, user=DB_USER, password=DB_PASSWORD,
        cursor_factory=psycopg2.extras.RealDictCursor,
    )
    conn.autocommit = True
    return conn


def initialize_comments():
    """Migrate once at startup; subsequent runs authenticate the stored data."""
    conn = get_db()
    try:
        result = migrate_comments(conn, comment_cipher)
    finally:
        conn.close()
    log(f"comment migration migrated={result['migrated']} verified={result['verified']}")
    return result


def decrypt_notes(notes):
    for note in notes:
        note["comment"] = comment_cipher.decrypt(note["comment"], note["id"])
    return notes


@app.errorhandler(CommentCryptoError)
def comment_authentication_error(error):
    log("comment authentication failure")
    return jsonify({"error": "Comment authentication failed; contact the administrator."}), 500


# --- Minimal JWT --------------------------------------------------------------
def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(s: str) -> bytes:
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)


def make_jwt(payload: dict) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    h = _b64url(json.dumps(header).encode())
    p = _b64url(json.dumps(payload).encode())
    signing_input = f"{h}.{p}".encode()
    sig = hmac.new(JWT_SECRET.encode(), signing_input, hashlib.sha256).digest()
    return f"{h}.{p}.{_b64url(sig)}"


def verify_jwt(token: str) -> dict | None:
    """Return the claims of a JWT authenticated with the server's HS256 key."""
    try:
        h_b64, p_b64, sig_b64 = token.split(".")
        header = json.loads(_b64url_decode(h_b64))
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        signature = sig_b64.encode("ascii")
    except (ValueError, RecursionError):
        return None

    if not isinstance(header, dict) or header.get("alg") != "HS256":
        return None
    digest = hmac.new(JWT_SECRET.encode(), signing_input, hashlib.sha256).digest()
    expected = _b64url(digest).encode("ascii")
    if not hmac.compare_digest(expected, signature):
        return None

    try:
        payload = json.loads(_b64url_decode(p_b64))
    except (ValueError, RecursionError):
        return None
    return payload if isinstance(payload, dict) else None


def current_identity():
    """Authenticate a supplied Bearer credential or use the cookie session."""
    scheme, _, token = request.headers.get("Authorization", "").partition(" ")
    if scheme.lower() == "bearer":
        return verify_jwt(token.strip())
    if "user_id" in session:
        return {"user_id": session["user_id"], "username": session.get("username"),
                "role": session.get("role")}
    return None


# --- Auth helpers -------------------------------------------------------------
def login_required(role=None):
    if "user_id" not in session:
        return False
    if role and session.get("role") != role:
        return False
    return True


# --- Routes -------------------------------------------------------------------
@app.route("/")
def index():
    if "user_id" in session:
        role = session.get("role")
        if role == "student":
            return redirect(url_for("dashboard"))
        if role == "teacher":
            return redirect(url_for("teacher"))
        if role == "admin":
            return redirect(url_for("admin"))
    return redirect(url_for("login"))


# --- Login attempt counter (flaw #5) ------------------------------------------
# A wrong password must cost time. The server counts the wrong tries and, after a
# few of them, stops checking for one minute: 429 Too Many Requests.
MAX_TRIES = 5        # wrong tries allowed for one account...
MAX_TRIES_IP = 20    # ...and for one address (a whole class can share one address)
WINDOW = 60          # ...in this many seconds
_tries = {}          # key -> the times of the recent wrong tries


def recent_tries(key):
    """The wrong tries for this key in the last WINDOW seconds."""
    now = time.time()
    _tries[key] = [t for t in _tries.get(key, []) if now - t < WINDOW]
    return _tries[key]


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        # Checked before the password is read: a blocked account costs the server
        # nothing, and the attacker learns nothing. Two counters: one account
        # cannot be guessed five times a minute, and one address cannot try twenty
        # times a minute even when it walks from account to account.
        user_key = "user:" + username
        ip_key = "ip:" + (request.remote_addr or "")
        if (len(recent_tries(user_key)) >= MAX_TRIES
                or len(recent_tries(ip_key)) >= MAX_TRIES_IP):
            log(f"login blocked username={username!r}")
            error = "Too many attempts. Wait one minute."
            return render_template("login.html", error=error), 429
        # Fixed (flaw #8): parameterised query. The username is passed as a
        # value, never spliced into the SQL text, so quotes or -- inside it are
        # treated as data and cannot change the query's structure.
        # Password verification is handled separately so legacy values can migrate.
        query = "SELECT id, username, role, password FROM users WHERE username = %s"
        conn = get_db()
        authenticated = False
        try:
            cur = conn.cursor()
            try:
                cur.execute(query, (username,))
                row = cur.fetchone()
            except Exception as e:
                # Keep the raw error visible - helps the SQLi session.
                error = f"Query error: {e}"
                row = None
            if row:
                authenticated, replacement = check_password(row["password"], password)
                if authenticated and replacement is not None:
                    cur.execute(
                        "UPDATE users SET password = %s WHERE id = %s",
                        (replacement, row["id"]),
                    )
                    conn.commit()
                    log(f"upgraded {row['username']} to argon2")
        finally:
            conn.close()
        if authenticated:
            session["user_id"] = row["id"]
            session["username"] = row["username"]
            session["role"] = row["role"]
            # Issue the JWT the dashboard uses to call the API.
            session["token"] = make_jwt({
                "user_id": row["id"], "username": row["username"], "role": row["role"],
            })
            log(f"login success user={row['username']} role={row['role']}")
            return redirect(url_for("index"))
        if not error:
            error = "Invalid credentials."
        recent_tries(user_key).append(time.time())
        recent_tries(ip_key).append(time.time())
        log(f"login failure username={username!r}")
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/dashboard")
def dashboard():
    if not login_required():
        return redirect(url_for("login"))
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "SELECT n.id, n.grade, n.comment, c.name AS class_name "
        "FROM notes n JOIN classes c ON c.id = n.class_id "
        "WHERE n.student_id = %s ORDER BY c.name",
        (session["user_id"],),
    )
    notes = cur.fetchall()
    conn.close()
    decrypt_notes(notes)
    return render_template("dashboard.html", notes=notes, token=session.get("token"))


@app.route("/api/notes/<int:note_id>")
def api_notes(note_id):
    ident = current_identity()
    if not ident:
        return jsonify({"error": "unauthorized"}), 401
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "SELECT n.id, n.student_id, n.class_id, n.grade, n.comment, "
        "u.username AS student, c.name AS class_name "
        "FROM notes n JOIN users u ON u.id = n.student_id "
        "JOIN classes c ON c.id = n.class_id WHERE n.id = %s",
        (note_id,),
    )
    note = cur.fetchone()
    conn.close()
    if not note:
        return jsonify({"error": "not found"}), 404
    if (
        note["student_id"] != ident.get("user_id")
        and ident.get("role") not in ("teacher", "admin")
    ):
        return jsonify({"error": "not found"}), 404
    decrypt_notes([note])
    note["grade"] = float(note["grade"]) if note["grade"] is not None else None
    return jsonify(note)


@app.route("/teacher")
def teacher():
    if not login_required("teacher"):
        return redirect(url_for("login"))
    conn = get_db()
    cur = conn.cursor()
    # A teacher sees every class (no owner scoping - broken access control).
    cur.execute("SELECT id, name, teacher_id FROM classes ORDER BY name")
    classes = cur.fetchall()
    cur.execute(
        "SELECT n.id, n.grade, n.comment, n.student_id, n.class_id, "
        "u.username AS student, c.name AS class_name "
        "FROM notes n JOIN users u ON u.id = n.student_id "
        "JOIN classes c ON c.id = n.class_id ORDER BY c.name, u.username"
    )
    notes = cur.fetchall()
    cur.execute("SELECT id, username FROM users WHERE role = 'student' ORDER BY username")
    students = cur.fetchall()
    conn.close()
    decrypt_notes(notes)
    return render_template("teacher.html", classes=classes, notes=notes, students=students)


@app.route("/grades", methods=["POST"])
def grades():
    # Flaw #11: no CSRF token checked on this state-changing POST.
    if not login_required("teacher"):
        return redirect(url_for("login"))
    note_id = request.form.get("note_id", "").strip()
    student_id = request.form.get("student_id")
    class_id = request.form.get("class_id")
    grade = request.form.get("grade")
    comment = request.form.get("comment", "")
    if note_id:
        try:
            note_id = int(note_id)
            if note_id <= 0:
                abort(400)
        except ValueError:
            abort(400)
    conn = get_db()
    conn.autocommit = False
    try:
        with conn:
            with conn.cursor() as cur:
                if note_id:
                    cur.execute(
                        "UPDATE notes SET grade = %s, comment = %s WHERE id = %s",
                        (grade, comment_cipher.encrypt(comment, note_id), note_id),
                    )
                else:
                    # Allocate the ID first so AAD binds the ciphertext to this row.
                    # No plaintext comment is ever inserted, even temporarily.
                    cur.execute("SELECT nextval(pg_get_serial_sequence('notes', 'id')) AS id")
                    new_id = cur.fetchone()["id"]
                    cur.execute(
                        "INSERT INTO notes (id, student_id, class_id, grade, comment) "
                        "VALUES (%s, %s, %s, %s, %s)",
                        (new_id, student_id, class_id, grade,
                         comment_cipher.encrypt(comment, new_id)),
                    )
    finally:
        conn.close()
    log(f"grade write by {session.get('username')} note_id={note_id or 'new'}")
    return redirect(url_for("teacher"))


@app.route("/export.csv")
def export_csv():
    if not login_required("teacher"):
        return redirect(url_for("login"))
    class_id = request.args.get("class_id")
    conn = get_db()
    cur = conn.cursor()
    if class_id:
        cur.execute(
            "SELECT n.id, u.username AS student, c.name AS class, n.grade, n.comment "
            "FROM notes n JOIN users u ON u.id = n.student_id "
            "JOIN classes c ON c.id = n.class_id WHERE n.class_id = %s "
            "ORDER BY u.username",
            (class_id,),
        )
    else:
        cur.execute(
            "SELECT n.id, u.username AS student, c.name AS class, n.grade, n.comment "
            "FROM notes n JOIN users u ON u.id = n.student_id "
            "JOIN classes c ON c.id = n.class_id ORDER BY c.name, u.username"
        )
    rows = cur.fetchall()
    conn.close()
    decrypt_notes(rows)
    buf = io.StringIO(newline="")
    writer = csv.writer(buf)
    writer.writerow(["student", "class", "grade", "comment"])
    for r in rows:
        writer.writerow([r["student"], r["class"], r["grade"], r["comment"]])
    return Response(
        export_authenticator.sign(buf.getvalue().encode("utf-8")), mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=grades.csv"},
    )


@app.route("/verify-export", methods=["GET", "POST"])
def verify_export():
    if not login_required("teacher"):
        return redirect(url_for("login"))
    if "export_verify_csrf" not in session:
        session["export_verify_csrf"] = secrets.token_urlsafe(32)
    error = None
    verified = False
    status = 200
    if request.method == "POST":
        expected = session["export_verify_csrf"].encode("utf-8")
        supplied = request.form.get("csrf_token", "").encode("utf-8")
        if not hmac.compare_digest(expected, supplied):
            abort(400)
        upload = request.files.get("file")
        if upload is None or not upload.filename:
            error = "Choose an exported CSV file."
            status = 400
        else:
            content = upload.read(MAX_VERIFY_UPLOAD + 1)
            if len(content) > MAX_VERIFY_UPLOAD:
                abort(413)
            try:
                export_authenticator.verify(content)
                verified = True
            except ExportIntegrityError:
                error = (
                    "Verification failed. The file is unsigned, has changed, "
                    "or was authenticated with a different key."
                )
                status = 400
    return render_template(
        "verify_export.html", error=error, verified=verified,
        csrf_token=session["export_verify_csrf"],
    ), status


@app.errorhandler(413)
def upload_too_large(error):
    if request.endpoint == "verify_export":
        return render_template(
            "verify_export.html", verified=False,
            error="The upload is too large. Maximum request size: 8 MiB.",
            csrf_token=session.get("export_verify_csrf", ""),
        ), 413
    return error


@app.route("/admin")
def admin():
    if not login_required("admin"):
        return redirect(url_for("login"))
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id, username, role, teacher_id FROM users ORDER BY id")
    users = cur.fetchall()
    cur.execute("SELECT id, name, teacher_id FROM classes ORDER BY id")
    classes = cur.fetchall()
    conn.close()
    return render_template("admin.html", users=users, classes=classes,
                           ping_result=request.args.get("ping_result"))


@app.route("/admin/ping", methods=["POST"])
def admin_ping():
    # Flaw #11: no CSRF token. Flaw #9: command injection via os/system shell.
    if not login_required("admin"):
        return redirect(url_for("login"))
    host = request.form.get("host", "")
    # Fixed (flaw #9): pass an argument list and drop shell=True. The whole host
    # value becomes a single argument to ping, so ; | & $() cannot start a new
    # command - the input is data, never shell syntax.
    try:
        result = subprocess.run(
            ["ping", "-c", "1", host], capture_output=True, text=True, timeout=10,
        )
        output = result.stdout + result.stderr
    except Exception as e:
        output = str(e)
    log(f"admin ping host={host!r}")
    return render_template("admin.html", users=_all_users(), classes=_all_classes(),
                           ping_result=output)


def _all_users():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id, username, role, teacher_id FROM users ORDER BY id")
    rows = cur.fetchall()
    conn.close()
    return rows


def _all_classes():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id, name, teacher_id FROM classes ORDER BY id")
    rows = cur.fetchall()
    conn.close()
    return rows


@app.route("/admin/users", methods=["POST"])
def admin_users():
    if not login_required("admin"):
        return redirect(url_for("login"))
    action = request.form.get("action")
    conn = get_db()
    cur = conn.cursor()
    if action == "create":
        cur.execute(
            "INSERT INTO users (username, password, role, teacher_id) "
            "VALUES (%s, %s, %s, %s)",
            (request.form.get("username"), request.form.get("password"),
             request.form.get("role", "student"), None),
        )
    elif action == "delete":
        cur.execute("DELETE FROM users WHERE id = %s", (request.form.get("user_id"),))
    conn.close()
    return redirect(url_for("admin"))


@app.route("/healthz")
def healthz():
    try:
        conn = get_db()
        conn.close()
        return "ok", 200
    except Exception as e:
        return f"db error: {e}", 500


if __name__ == "__main__":
    initialize_comments()
    # Plain HTTP on purpose (flaw #3). Nginx + TLS is added in a later lab.
    app.run(host="0.0.0.0", port=5000, debug=True)
