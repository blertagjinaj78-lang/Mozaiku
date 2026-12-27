#!/usr/bin/env python3
"""Serveri i "Mozaiku i identitetit kombëtar". Vetëm Python 3.8+, pa librari të tjera dhe pa databazë.
Nisja:  python server.py [porta]
Të dhënat ruhen në dosjen data/, ose te DATA_DIR (p.sh. disku i Render). Një DATA_DIR bosh mbushet nga data/."""
import csv, hmac, io, ipaddress, json, os, re, secrets, shutil, sys, threading, time, zipfile
from datetime import datetime
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
SEED, PUBLIC = HERE / "data", HERE / "public"
DATA = Path(os.environ.get("DATA_DIR") or SEED).resolve()
UPLOADS = DATA / "uploads"
UPLOADS.mkdir(parents=True, exist_ok=True)
if DATA != SEED:             # hera e parë në një disk të ri: merren llogaritë, tekstet dhe fotot fillestare
    for f in [*SEED.glob("*.csv"), *SEED.glob("*.json"), *SEED.glob("uploads/*.*")]:
        if not (DATA / f.relative_to(SEED)).exists():
            shutil.copyfile(f, DATA / f.relative_to(SEED))
USERS, VISITORS, RESULTS, EDITS = (DATA / n for n in ("users.csv", "visitors.csv", "results.csv", "edits.json"))
ONLINE_SECONDS = 60          # pa sinjal për kaq sekonda = nuk është më online (faqja dërgon sinjal çdo 20 s)
SESSION_HOURS = 12
MAX_BODY = 15 * 1024 * 1024
ON_RENDER = os.environ.get("RENDER") == "true"       # Render e vendos vetë
TRUST_PROXY = os.environ.get("TRUST_PROXY") == "1"   # vetëm kur serveri është pas një proxy tënd, p.sh. nginx
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD")    # nëse jepet, zëvendëson fjalëkalimin e administratorëve
TEMPORARY = ON_RENDER and DATA == SEED               # Render pa disk: të dhënat fshihen kur riniset

lock = threading.RLock()
sessions = {}                # token -> {user, ip, start, seen}
failures = {}                # ip -> kohët e hyrjeve të gabuara
now = lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ---------- skedarët ----------
def read_csv(path):
    """Lexon CSV me ; ose , (Excel ruan shpesh me pikëpresje)."""
    if not path.exists():
        return []
    text = path.read_text("utf-8-sig")
    first = text.split("\n", 1)[0]
    rows = csv.DictReader(text.splitlines(), delimiter=";" if ";" in first else ",")
    return [{(k or "").strip(): (v or "").strip() for k, v in r.items() if isinstance(v, (str, type(None)))} for r in rows]


def write_atomic(path, text):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(text, "utf-8", newline="")
    os.replace(tmp, path)


def write_csv(path, fields, rows):
    out = [";".join(fields)] + [";".join(str(r[f]) for f in fields) for r in rows]
    write_atomic(path, "\ufeff" + "\r\n".join(out) + "\r\n")


def users():
    all_ = {u["username"]: u for u in read_csv(USERS) if u.get("username") and u.get("password")}
    if ADMIN_PASSWORD:
        for u in all_.values():
            if u.get("role") == "admin":
                u["password"] = ADMIN_PASSWORD
    return all_


VF = ["ip", "hera_e_pare", "hera_e_fundit", "vizita"]
RF = ["koha", "perdoruesi", "seksioni", "gjetur", "gjithsej"]
visitors = {r["ip"]: r for r in read_csv(VISITORS) if r.get("ip")}
edits = json.loads(EDITS.read_text("utf-8")) if EDITS.exists() else {}


# ---------- kërkesat ----------
class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 30

    def log_message(self, *a):
        pass

    def reply(self, code, body=b"", ctype="application/json; charset=utf-8", headers=()):
        if not isinstance(body, bytes):
            body = json.dumps(body, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        for k, v in headers or [("Cache-Control", "no-store")]:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def error(self, code, text):
        self.reply(code, {"error": text})

    def ip(self):
        # Te Render IP-ja e vërtetë vjen nga Cloudflare; X-Forwarded-For mund ta shkruajë vetë vizitori
        found = [self.headers.get("CF-Connecting-IP"), self.headers.get("True-Client-IP")] if ON_RENDER else []
        if TRUST_PROXY:
            found.append(self.headers.get("X-Forwarded-For", "").split(",")[-1])
        for x in found:
            try:
                return str(ipaddress.ip_address((x or "").strip()))
            except ValueError:
                pass
        return self.client_address[0]

    def cookie(self, value, age):
        secure = "; Secure" if self.headers.get("X-Forwarded-Proto") == "https" else ""
        return [("Set-Cookie", f"sesioni={value}; Path=/; Max-Age={age}; HttpOnly; SameSite=Lax{secure}")]

    def token(self):
        try:
            c = SimpleCookie(self.headers.get("Cookie", "")).get("sesioni")
        except Exception:
            c = None
        return c.value if c else ""

    def me(self):
        """(përdoruesi, roli) i sesionit, ose (None, None). Një llogari e fshirë nga users.csv del menjëherë."""
        with lock:
            s = sessions.get(self.token())
            if not s:
                return None, None
            u = users().get(s["user"])
            if not u or time.time() - s["start"] > SESSION_HOURS * 3600:
                sessions.pop(self.token(), None)
                return None, None
            s["seen"] = time.time()
            return s["user"], "admin" if u.get("role") == "admin" else "user"

    def body(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = -1
        if not 0 <= n <= MAX_BODY:
            self.close_connection = True
            return None
        return self.rfile.read(n)

    def route(self, method):
        path = self.path.split("?", 1)[0]
        raw = self.body()
        if raw is None:
            return self.error(413, "Skedari është shumë i madh (maksimumi 15 MB).")
        # vetëm faqja jonë mund të dërgojë ndryshime
        origin = self.headers.get("Origin")
        if method != "GET" and origin and origin.split("://", 1)[-1] != self.headers.get("Host"):
            return self.error(403, "Kërkesa nuk vjen nga kjo faqe.")
        if method == "GET":
            if path == "/healthz":
                return self.reply(200, {"ok": True})
            if path in ("/", "/index.html"):
                return self.file(PUBLIC / "index.html")
            if path == "/admin":
                if self.me()[1] != "admin":
                    return self.reply(302, b"", headers=[("Location", "/")])
                return self.file(PUBLIC / "admin.html")
            m = re.fullmatch(r"/uploads/([0-9a-f]{24}\.(?:jpg|png|webp|gif))", path)
            if m:
                return self.file(UPLOADS / m[1], [("Cache-Control", "public, max-age=31536000, immutable")])
        if path.startswith("/api/"):
            return self.api(method, path[5:], raw)
        self.error(404, "Nuk u gjet.")

    def file(self, path, headers=()):
        types = {".html": "text/html; charset=utf-8", ".jpg": "image/jpeg", ".png": "image/png", ".webp": "image/webp", ".gif": "image/gif"}
        if not path.is_file():
            return self.error(404, "Nuk u gjet.")
        self.reply(200, path.read_bytes(), types[path.suffix], headers or [("Cache-Control", "no-cache")])

    def api(self, method, name, raw):
        user, role = self.me()
        call = (method, name)
        if call == ("GET", "me"):
            return self.reply(200, {"user": user, "role": role})
        if call == ("GET", "edits"):
            with lock:
                return self.reply(200, edits)
        if call == ("POST", "visit"):       # kërkesë boshe: ruhet IP-ja, nëse nuk ekziston
            with lock:
                ip, t = self.ip(), now()
                v = visitors.setdefault(ip, {"ip": ip, "hera_e_pare": t, "vizita": 0})
                v["hera_e_fundit"], v["vizita"] = t, int(v["vizita"] or 0) + 1
                write_csv(VISITORS, VF, visitors.values())
            return self.reply(200, {})
        if call == ("POST", "ping"):
            return self.reply(200, {}) if user else self.error(401, "Sesioni mbaroi. Hyr përsëri.")
        if call == ("POST", "logout"):
            with lock:
                sessions.pop(self.token(), None)
            return self.reply(200, {}, headers=self.cookie("", 0))

        data = None
        if raw and name != "upload":
            try:
                data = json.loads(raw)
            except ValueError:
                pass
            if not isinstance(data, dict):
                return self.error(400, "Të dhënat nuk lexohen.")
        if call == ("POST", "login"):
            return self.login(data or {})
        if call == ("POST", "result"):
            d = data or {}
            s, n = d.get("s"), d.get("n")
            if d.get("sec") not in ("gjuha", "letersia", "historia", "kultura") or type(s) is not int or type(n) is not int or not 0 <= s <= n <= 200:
                return self.error(400, "Rezultat i pavlefshëm.")
            with lock:
                new = not RESULTS.exists()
                with RESULTS.open("a", encoding="utf-8-sig" if new else "utf-8", newline="") as f:
                    w = csv.writer(f, delimiter=";")
                    if new:
                        w.writerow(RF)
                    w.writerow([now(), user or "vizitor", d["sec"], s, n])
            return self.reply(200, {})

        # ---------- nga këtu poshtë vetëm administratori ----------
        if not user:
            return self.error(401, "Sesioni mbaroi. Hyr përsëri.")
        if role != "admin":
            return self.error(403, "Vetëm administratori mund ta bëjë këtë.")
        if call == ("GET", "stats"):
            return self.reply(200, self.stats())
        if call == ("GET", "backup"):       # kopje e të dhënave, pa llogaritë
            b = io.BytesIO()
            with lock, zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
                for f in [VISITORS, RESULTS, EDITS, *UPLOADS.glob("*.*")]:
                    if f.exists():
                        z.write(f, "data/" + f.relative_to(DATA).as_posix())
            name = datetime.now().strftime("mozaiku-%Y-%m-%d.zip")
            return self.reply(200, b.getvalue(), "application/zip", [("Content-Disposition", f'attachment; filename="{name}"'), ("Cache-Control", "no-store")])
        if call == ("POST", "upload"):
            kind = ("jpg" if raw[:3] == b"\xff\xd8\xff" else "png" if raw[:8] == b"\x89PNG\r\n\x1a\n" else
                    "gif" if raw[:4] == b"GIF8" else "webp" if raw[:4] == b"RIFF" and raw[8:12] == b"WEBP" else None)
            if not kind:
                return self.error(400, "Skedari nuk është foto JPG, PNG, WebP ose GIF.")
            fn = f"{secrets.token_hex(12)}.{kind}"
            (UPLOADS / fn).write_bytes(raw)
            return self.reply(200, {"u": "/uploads/" + fn})
        m = re.fullmatch(r"edits/([a-z]+(?:-[a-z0-9]+)?)", name)
        if m and method in ("PUT", "DELETE"):
            if method == "PUT" and not data:
                return self.error(400, "Mungojnë të dhënat.")
            with lock:
                if method == "PUT":
                    edits[m[1]] = data
                else:
                    edits.pop(m[1], None)
                write_atomic(EDITS, json.dumps(edits, ensure_ascii=False, indent=1))
            return self.reply(200, {})
        self.error(404, "Nuk u gjet.")

    def login(self, d):
        ip, name, pw = self.ip(), str(d.get("u", "")).strip(), str(d.get("p", ""))
        with lock:
            bad = failures[ip] = [t for t in failures.get(ip, []) if time.time() - t < 300]
            if len(bad) >= 20:
                return self.error(429, "Shumë përpjekje. Provo përsëri pas 5 minutash.")
            u = users().get(name)
            if not u or not hmac.compare_digest(u["password"].encode(), pw.encode()):
                bad.append(time.time())
                return self.error(400, "Username ose password i gabuar.")
            sessions.pop(self.token(), None)
            tok = secrets.token_urlsafe(32)
            sessions[tok] = {"user": name, "ip": ip, "start": time.time(), "seen": time.time()}
        self.reply(200, {"user": name, "role": "admin" if u.get("role") == "admin" else "user"},
                   headers=self.cookie(tok, SESSION_HOURS * 3600))

    def stats(self):
        t, clock = time.time(), lambda x: datetime.fromtimestamp(x).strftime("%H:%M:%S")
        with lock:
            for k in [k for k, s in sessions.items() if t - s["start"] > SESSION_HOURS * 3600]:
                del sessions[k]
            on = [s for s in sessions.values() if t - s["seen"] <= ONLINE_SECONDS]
            vs = sorted(visitors.values(), key=lambda v: v["hera_e_fundit"], reverse=True)
            return {
                "temporary": TEMPORARY,
                "online": [{"user": s["user"], "ip": s["ip"], "start": clock(s["start"]), "seen": clock(s["seen"])} for s in on],
                "online_users": len({s["user"] for s in on}),
                "unique": len(vs), "visits": sum(int(v["vizita"] or 0) for v in vs), "visitors": vs[:200],
                "results": read_csv(RESULTS)[-100:][::-1],
                "accounts": [{"user": n, "role": "admin" if u.get("role") == "admin" else "user"} for n, u in users().items()],
            }

    def do_GET(self): self.route("GET")
    def do_HEAD(self): self.route("GET")
    def do_POST(self): self.route("POST")
    def do_PUT(self): self.route("PUT")
    def do_DELETE(self): self.route("DELETE")


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):   # shfletuesi e mbylli lidhjen
            super().handle_error(request, client_address)


if __name__ == "__main__":
    port = int(sys.argv[1] if len(sys.argv) > 1 else os.environ.get("PORT", 8000))
    if not users():
        sys.exit("Mungon data/users.csv ose nuk ka asnjë llogari.")
    if ON_RENDER and not ADMIN_PASSWORD:
        sys.exit("Mungon ADMIN_PASSWORD. Vendose te Render, Environment, para se ta nisësh në internet.")
    print(f"Website-i: http://localhost:{port}    Paneli: http://localhost:{port}/admin    (Ctrl+C për ta ndalur)", flush=True)
    try:
        Server(("0.0.0.0", port), Handler).serve_forever()
    except KeyboardInterrupt:
        print("U ndal.")
