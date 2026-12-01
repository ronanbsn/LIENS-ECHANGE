import hashlib
import hmac
import http.server
import json
import os
import random
import sqlite3
import time
import uuid
from urllib.parse import parse_qs, urlparse

PORT = int(os.environ.get("PORT", 3000))
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PUBLIC_DIR = os.path.join(BASE_DIR, "public")
DB_PATH = os.path.join(BASE_DIR, "database.db")

active_visits = {}
sessions = {}


def get_db():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            points INTEGER NOT NULL DEFAULT 5
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS links (
            id TEXT PRIMARY KEY,
            owner_id TEXT NOT NULL,
            title TEXT NOT NULL,
            url TEXT NOT NULL,
            reward INTEGER NOT NULL DEFAULT 1,
            created_at REAL NOT NULL
        )
    """)
    cur.execute("SELECT COUNT(*) AS cnt FROM links")
    if cur.fetchone()["cnt"] == 0:
        cur.execute(
            "INSERT INTO links (id, owner_id, title, url, reward, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            ("1", "system", "Exemple de lien à visiter", "https://example.com", 1, time.time())
        )
    conn.commit()
    conn.close()


def hash_password(password: str, salt: str = None) -> str:
    if salt is None:
        salt = uuid.uuid4().hex
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100000).hex()
    return f"{salt}${digest}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt, digest = stored.split("$", 1)
    except ValueError:
        return False
    computed = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100000).hex()
    return hmac.compare_digest(computed, digest)


class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=PUBLIC_DIR, **kwargs)

    def _send_json(self, status_code, payload, extra_headers=None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        return json.loads(raw.decode("utf-8"))

    def _get_current_user(self):
        cookie_header = self.headers.get("Cookie", "")
        token = None
        for part in cookie_header.split(";"):
            part = part.strip()
            if part.startswith("session_token="):
                token = part.split("=", 1)[1]
                break
        if not token or token not in sessions:
            return None
        user_id = sessions[token]
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT id, username, points FROM users WHERE id = ?", (user_id,))
        row = cur.fetchone()
        conn.close()
        return dict(row) if row else None

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/api/dashboard":
            user = self._get_current_user()
            conn = get_db()
            cur = conn.cursor()
            cur.execute("SELECT id, title, url, reward FROM links ORDER BY created_at DESC")
            links = [dict(r) for r in cur.fetchall()]
            conn.close()
            self._send_json(200, {
                "loggedIn": bool(user),
                "username": user["username"] if user else None,
                "points": user["points"] if user else 0,
                "links": links
            })
            return
        if path == "/":
            self.path = "/index.html"
        return super().do_GET()

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            data = self._read_json()
        except Exception:
            self._send_json(400, {"error": "JSON invalide."})
            return

        if path == "/api/register":
            username = (data.get("username") or "").strip()
            password = data.get("password") or ""
            if len(username) < 3 or len(password) < 4:
                self._send_json(400, {"error": "Pseudo (3 caractères min.) et mot de passe (4 caractères min.) requis."})
                return
            user_id = str(uuid.uuid4())
            pw_hash = hash_password(password)
            conn = get_db()
            cur = conn.cursor()
            try:
                cur.execute(
                    "INSERT INTO users (id, username, password_hash, points) VALUES (?, ?, ?, 5)",
                    (user_id, username, pw_hash)
                )
                conn.commit()
            except sqlite3.IntegrityError:
                conn.close()
                self._send_json(400, {"error": "Ce pseudo est déjà pris."})
                return
            conn.close()
            token = uuid.uuid4().hex
            sessions[token] = user_id
            self._send_json(
                200,
                {"success": True, "username": username, "points": 5},
                {"Set-Cookie": f"session_token={token}; Path=/; HttpOnly; SameSite=Lax"}
            )
            return

        if path == "/api/login":
            username = (data.get("username") or "").strip()
            password = data.get("password") or ""
            conn = get_db()
            cur = conn.cursor()
            cur.execute("SELECT id, username, password_hash, points FROM users WHERE username = ?", (username,))
            row = cur.fetchone()
            conn.close()
            if not row or not verify_password(password, row["password_hash"]):
                self._send_json(401, {"error": "Identifiants incorrects."})
                return
            token = uuid.uuid4().hex
            sessions[token] = row["id"]
            self._send_json(
                200,
                {"success": True, "username": row["username"], "points": row["points"]},
                {"Set-Cookie": f"session_token={token}; Path=/; HttpOnly; SameSite=Lax"}
            )
            return

        if path == "/api/logout":
            cookie_header = self.headers.get("Cookie", "")
            for part in cookie_header.split(";"):
                part = part.strip()
                if part.startswith("session_token="):
                    token = part.split("=", 1)[1]
                    sessions.pop(token, None)
            self._send_json(
                200,
                {"success": True},
                {"Set-Cookie": "session_token=; Path=/; Max-Age=0"}
            )
            return

        user = self._get_current_user()
        if not user:
            self._send_json(401, {"error": "Connecte-toi ou inscris-toi d'abord."})
            return

        if path == "/api/links":
            title = (data.get("title") or "").strip()
            url = (data.get("url") or "").strip()
            if not title or not url.startswith("https://"):
                self._send_json(400, {"error": "Titre et URL valide en https:// requis."})
                return

            conn = get_db()
            cur = conn.cursor()
            cur.execute("SELECT points FROM users WHERE id = ?", (user["id"],))
            current_points = cur.fetchone()["points"]
            if current_points < 2:
                conn.close()
                self._send_json(400, {"error": "Il faut au moins 2 points pour ajouter un lien."})
                return

            new_points = current_points - 2
            new_link = {
                "id": str(uuid.uuid4()),
                "title": title,
                "url": url,
                "reward": 1
            }
            cur.execute("UPDATE users SET points = ? WHERE id = ?", (new_points, user["id"]))
            cur.execute(
                "INSERT INTO links (id, owner_id, title, url, reward, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (new_link["id"], user["id"], new_link["title"], new_link["url"], new_link["reward"], time.time())
            )
            conn.commit()
            conn.close()
            self._send_json(200, {"success": True, "points": new_points, "link": new_link})
            return

        if path == "/api/visit/start":
            link_id = data.get("linkId")
            conn = get_db()
            cur = conn.cursor()
            cur.execute("SELECT id, url, reward FROM links WHERE id = ?", (link_id,))
            link = cur.fetchone()
            conn.close()
            if not link:
                self._send_json(404, {"error": "Lien introuvable."})
                return
            a = random.randint(1, 9)
            b = random.randint(1, 9)
            token = str(uuid.uuid4())
            active_visits[token] = {
                "user_id": user["id"],
                "reward": link["reward"],
                "started_at": time.time(),
                "answer": a + b
            }
            self._send_json(200, {
                "token": token,
                "url": link["url"],
                "waitSeconds": 10,
                "captchaQuestion": f"{a} + {b} = ?"
            })
            return

        if path == "/api/visit/claim":
            token = data.get("token")
            captcha_answer = data.get("captchaAnswer")
            visit = active_visits.get(token)
            if not visit or visit["user_id"] != user["id"]:
                self._send_json(400, {"error": "Session de visite invalide ou déjà utilisée."})
                return
            elapsed = time.time() - visit["started_at"]
            if elapsed < 10:
                self._send_json(400, {"error": "Attends la fin des 10 secondes avant de valider."})
                return
            try:
                if int(captcha_answer) != visit["answer"]:
                    self._send_json(400, {"error": "Réponse au captcha incorrecte."})
                    return
            except (TypeError, ValueError):
                self._send_json(400, {"error": "Entre un nombre valide pour le captcha."})
                return

            del active_visits[token]
            conn = get_db()
            cur = conn.cursor()
            cur.execute("UPDATE users SET points = points + ? WHERE id = ?", (visit["reward"], user["id"]))
            cur.execute("SELECT points FROM users WHERE id = ?", (user["id"],))
            new_points = cur.fetchone()["points"]
            conn.commit()
            conn.close()
            self._send_json(200, {"success": True, "points": new_points, "added": visit["reward"]})
            return

        self._send_json(404, {"error": "Route introuvable."})


if __name__ == "__main__":
    init_db()
    server = http.server.ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"Site disponible sur http://localhost:{PORT}", flush=True)
    server.serve_forever()
