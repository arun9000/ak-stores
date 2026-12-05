"""AK Stores backend. Run: python app.py  then open http://127.0.0.1:8000"""
import hashlib, hmac, json, os, re, secrets, sqlite3
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE = Path(__file__).parent
DB = os.environ.get("AK_DB", str(BASE / "akstores.db"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, salt BLOB NOT NULL, pw BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id));
CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY, category TEXT, icon TEXT, name TEXT UNIQUE, size TEXT, price INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), address TEXT NOT NULL, delivery INTEGER, total INTEGER, created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS order_items(order_id INTEGER NOT NULL REFERENCES orders(id), product_id INTEGER NOT NULL REFERENCES products(id), qty INTEGER, price INTEGER);
"""

class ApiError(Exception):
    def __init__(self, status, message):
        self.status, self.message = status, message

def connect():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    return con

def init_db():
    with closing(connect()) as con, con:
        con.executescript(SCHEMA)
        rows = json.loads((BASE / "products.json").read_text(encoding="utf-8"))
        con.executemany("INSERT OR IGNORE INTO products(category,icon,name,size,price) VALUES(?,?,?,?,?)", rows)

def hash_pw(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)

def new_session(con, user_id):
    token = secrets.token_urlsafe(32)
    con.execute("INSERT INTO sessions VALUES(?,?)", (token, user_id))
    return {"token": token}

def credentials(data):
    u, p = data.get("username"), data.get("password")
    if not isinstance(u, str) or not isinstance(p, str) or not 3 <= len(u.strip()) <= 30 or not 8 <= len(p) <= 100:
        raise ApiError(400, "Username needs 3-30 characters and password at least 8")
    return u.strip().lower(), p

def signup(con, data):
    u, p = credentials(data)
    salt = secrets.token_bytes(16)
    try:
        cur = con.execute("INSERT INTO users(username,salt,pw) VALUES(?,?,?)", (u, salt, hash_pw(p, salt)))
    except sqlite3.IntegrityError:
        raise ApiError(409, "That username is taken")
    return new_session(con, cur.lastrowid)

def login(con, data):
    u, p = credentials(data)
    row = con.execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
    if not row or not hmac.compare_digest(row["pw"], hash_pw(p, row["salt"])):
        raise ApiError(401, "Wrong username or password")
    return new_session(con, row["id"])

def place_order(con, user_id, data):
    address, items = data.get("address"), data.get("items")
    if not isinstance(address, str) or not 5 <= len(address.strip()) <= 300:
        raise ApiError(400, "Enter a delivery address")
    if not isinstance(items, dict) or not items:
        raise ApiError(400, "Your cart is empty")
    lines, subtotal = [], 0
    for pid, qty in items.items():
        if type(qty) is not int or not 1 <= qty <= 50:
            raise ApiError(400, "Quantity must be between 1 and 50")
        row = con.execute("SELECT id,price FROM products WHERE id=?", (pid,)).fetchone()
        if not row:
            raise ApiError(400, "Unknown product")
        lines.append((row["id"], qty, row["price"]))
        subtotal += row["price"] * qty  # price always comes from the database
    delivery = 0 if subtotal >= 199 else 25
    oid = con.execute("INSERT INTO orders(user_id,address,delivery,total) VALUES(?,?,?,?)",
                      (user_id, address.strip(), delivery, subtotal + delivery)).lastrowid
    con.executemany("INSERT INTO order_items VALUES(?,?,?,?)", [(oid, *l) for l in lines])
    return {"order_id": oid, "total": subtotal + delivery}

def order_history(con, user_id):
    orders = [dict(r) for r in con.execute(
        "SELECT id,address,delivery,total,created FROM orders WHERE user_id=? ORDER BY id DESC", (user_id,))]
    for o in orders:
        o["items"] = [dict(r) for r in con.execute(
            "SELECT p.name,p.size,i.qty,i.price FROM order_items i JOIN products p ON p.id=i.product_id WHERE i.order_id=?",
            (o["id"],))]
    return orders

class Handler(BaseHTTPRequestHandler):
    def send(self, status, body, ctype="application/json"):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def user(self, con):
        token = self.headers.get("Authorization", "").removeprefix("Bearer ")
        row = con.execute("SELECT user_id FROM sessions WHERE token=?", (token,)).fetchone()
        if not row:
            raise ApiError(401, "Please log in")
        return row["user_id"]

    def handle_api(self, method):
        try:
            data = {}
            if method == "POST":
                if self.headers.get_content_type() != "application/json":
                    raise ApiError(415, "Send JSON")
                size = int(self.headers.get("Content-Length", 0))
                if not 0 < size <= 10_000:
                    raise ApiError(400, "Invalid request size")
                data = json.loads(self.rfile.read(size))
                if not isinstance(data, dict):
                    raise ApiError(400, "Invalid request")
            with closing(connect()) as con, con:
                route = (method, self.path)
                if route == ("GET", "/api/products"):
                    out = [dict(r) for r in con.execute("SELECT * FROM products ORDER BY id")]
                elif route == ("POST", "/api/signup"):
                    out = signup(con, data)
                elif route == ("POST", "/api/login"):
                    out = login(con, data)
                elif route == ("POST", "/api/orders"):
                    out = place_order(con, self.user(con), data)
                elif route == ("GET", "/api/orders"):
                    out = order_history(con, self.user(con))
                elif route == ("POST", "/api/logout"):
                    self.user(con)
                    token = self.headers.get("Authorization", "").removeprefix("Bearer ")
                    con.execute("DELETE FROM sessions WHERE token=?", (token,))
                    out = {"ok": True}
                else:
                    raise ApiError(404, "Not found")
            self.send(200, out)
        except ApiError as e:
            self.send(e.status, {"error": e.message})
        except ValueError:
            self.send(400, {"error": "Invalid request"})

    def do_GET(self):
        if self.path == "/":
            self.send(200, (BASE / "static" / "index.html").read_bytes(), "text/html")
        elif m := re.fullmatch(r"/images/([a-z0-9-]+)\.jpg", self.path):
            photo = BASE / "static" / "images" / f"{m[1]}.jpg"
            if photo.is_file():
                self.send(200, photo.read_bytes(), "image/jpeg")
            else:
                self.send(404, {"error": "No photo"})
        else:
            self.handle_api("GET")

    def do_POST(self):
        self.handle_api("POST")

if __name__ == "__main__":
    init_db()
    port = int(os.environ.get("AK_PORT", 8000))
    print(f"AK Stores running at http://127.0.0.1:{port}")
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
