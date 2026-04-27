from flask import Flask, request, jsonify, render_template_string, redirect, session
import sqlite3, bcrypt, jwt, datetime, uuid, logging, time
from functools import wraps

app = Flask(__name__)
app.secret_key = "troque_essa_chave"

SECRET = "troque_jwt"
DB = "app.db"

# ================= LOG =================
logging.basicConfig(filename="server.log", level=logging.INFO)

# ================= DB =================
def db():
    return sqlite3.connect(DB)

def init():
    conn = db()
    c = conn.cursor()

    c.execute("""
    CREATE TABLE IF NOT EXISTS users (
        username TEXT PRIMARY KEY,
        password BLOB,
        is_admin INTEGER DEFAULT 0
    )
    """)

    c.execute("""
    CREATE TABLE IF NOT EXISTS keys (
        key TEXT PRIMARY KEY,
        dias INTEGER,
        hwid TEXT,
        expira TEXT,
        created_at TEXT,
        activated_at TEXT,
        last_ip TEXT
    )
    """)

    conn.commit()
    conn.close()

init()

# ================= RATE LIMIT =================
requests_log = {}

def rate_limit(ip):
    now = time.time()
    if ip not in requests_log:
        requests_log[ip] = []

    requests_log[ip] = [t for t in requests_log[ip] if now - t < 10]

    if len(requests_log[ip]) > 20:
        return False

    requests_log[ip].append(now)
    return True

# ================= JWT =================
def create_token(user, admin):
    return jwt.encode(
        {"user": user, "admin": admin, "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=6)},
        SECRET,
        algorithm="HS256"
    )

def verify(token):
    try:
        return jwt.decode(token, SECRET, algorithms=["HS256"])
    except:
        return None

def auth(f):
    @wraps(f)
    def wrapper(*a, **k):
        token = request.headers.get("Authorization","").replace("Bearer ","")
        data = verify(token)

        if not data:
            return jsonify({"status":"unauthorized"})

        request.user = data
        return f(*a, **k)
    return wrapper

# ================= AUTH WEB =================
def login_required(f):
    @wraps(f)
    def wrapper(*a, **k):
        if not session.get("user"):
            return redirect("/login_page")
        return f(*a, **k)
    return wrapper

def admin_required(f):
    @wraps(f)
    def wrapper(*a, **k):
        if not session.get("admin"):
            return "Acesso negado"
        return f(*a, **k)
    return wrapper

# ================= REGISTER =================
@app.route("/register", methods=["POST"])
def register():
    if not rate_limit(request.remote_addr):
        return jsonify({"status":"rate_limited"})

    d = request.json or {}
    user = d.get("user")
    password = d.get("pass")

    conn = db()
    c = conn.cursor()

    try:
        hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt())
        c.execute("INSERT INTO users VALUES (?,?,0)", (user, hashed))
        conn.commit()
        return jsonify({"status":"ok"})
    except:
        return jsonify({"status":"exists"})

# ================= LOGIN =================
@app.route("/login", methods=["POST"])
def login():
    if not rate_limit(request.remote_addr):
        return jsonify({"status":"rate_limited"})

    d = request.json or {}
    user = d.get("user")
    password = d.get("pass")

    conn = db()
    c = conn.cursor()
    c.execute("SELECT password, is_admin FROM users WHERE username=?", (user,))
    res = c.fetchone()

    if not res or not bcrypt.checkpw(password.encode(), res[0]):
        return jsonify({"status":"invalid"})

    token = create_token(user, res[1])
    return jsonify({"status":"ok","token":token})

# ================= VALIDAR =================
@app.route("/validar", methods=["POST"])
@auth
def validar():
    if not rate_limit(request.remote_addr):
        return jsonify({"status":"rate_limited"})

    d = request.json
    key = d.get("key")
    hwid = d.get("hwid")

    conn = db()
    c = conn.cursor()
    c.execute("SELECT dias, hwid, expira FROM keys WHERE key=?", (key,))
    res = c.fetchone()

    if not res:
        return jsonify({"status":"invalid"})

    dias, hwid_db, expira = res
    now = datetime.datetime.utcnow()

    if not hwid_db:
        exp = now + datetime.timedelta(days=dias)
        c.execute("""
        UPDATE keys SET hwid=?, expira=?, activated_at=?, last_ip=?
        WHERE key=?
        """, (hwid, exp.isoformat(), now.isoformat(), request.remote_addr, key))
        conn.commit()
        return jsonify({"status":"ok"})

    if hwid != hwid_db:
        return jsonify({"status":"blocked"})

    if now > datetime.datetime.fromisoformat(expira):
        return jsonify({"status":"expired"})

    c.execute("UPDATE keys SET last_ip=? WHERE key=?", (request.remote_addr, key))
    conn.commit()

    return jsonify({"status":"ok"})

# ================= WEB LOGIN =================
@app.route("/login_page", methods=["GET","POST"])
def login_page():
    if request.method == "POST":
        user = request.form["user"]
        password = request.form["pass"]

        conn = db()
        c = conn.cursor()
        c.execute("SELECT password, is_admin FROM users WHERE username=?", (user,))
        res = c.fetchone()

        if res and bcrypt.checkpw(password.encode(), res[0]):
            session["user"] = user
            session["admin"] = res[1]
            return redirect("/admin")

    return """
    <h2>Login</h2>
    <form method="post">
        User: <input name="user"><br>
        Pass: <input name="pass" type="password"><br>
        <button>Login</button>
    </form>
    """

# ================= PAINEL =================
@app.route("/admin")
@login_required
@admin_required
def painel():
    conn = db()
    c = conn.cursor()
    c.execute("SELECT * FROM keys")
    keys = c.fetchall()

    html = """
    <h1>Painel Admin</h1>

    <form method="post" action="/admin/gerar">
        Dias: <input name="dias">
        <button>Gerar Key</button>
    </form>

    <table border="1">
    <tr>
        <th>Key</th><th>Dias</th><th>HWID</th><th>Expira</th><th>IP</th>
    </tr>

    {% for k in keys %}
    <tr>
        <td>{{k[0]}}</td>
        <td>{{k[1]}}</td>
        <td>{{k[2]}}</td>
        <td>{{k[3]}}</td>
        <td>{{k[6]}}</td>
    </tr>
    {% endfor %}
    </table>
    """

    return render_template_string(html, keys=keys)

# ================= GERAR =================
@app.route("/admin/gerar", methods=["POST"])
@login_required
@admin_required
def gerar():
    dias = int(request.form.get("dias", 30))
    key = f"EZ-{dias}D-{uuid.uuid4().hex[:12].upper()}"

    conn = db()
    c = conn.cursor()

    c.execute("""
    INSERT INTO keys (key, dias, created_at)
    VALUES (?,?,?)
    """, (key, dias, datetime.datetime.utcnow().isoformat()))

    conn.commit()
    return redirect("/admin")

# ================= START =================
if __name__ == "__main__":
    print("🔥 SERVER ONLINE")
    app.run(host="0.0.0.0", port=5000)