#!/usr/bin/env python3
# 伙伴群 message board: group conv + per-member DM convs (dm:<member>).
import json, os, sqlite3, time, secrets, base64, re, hashlib, hmac, ssl, threading, gzip, io, tarfile, struct
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, unquote, quote

BASE = os.path.dirname(os.path.abspath(__file__))
# ---- 你可以改的配置（也可以用环境变量）----
OWNER_NAME = "owner"  # 主人的内部名字（不要改，界面显示为「主人」）
GROUP_NAME = os.environ.get("GROUP_NAME", "伙伴群")      # 群名
PUBLIC_URL = os.environ.get("PUBLIC_URL", "")            # 例如 https://group.example.com:8091/（可留空）
HTTP_PORT = int(os.environ.get("HTTP_PORT", "8090"))
HTTPS_PORT = int(os.environ.get("HTTPS_PORT", "8091"))
HTTP_MODE = os.environ.get("HTTP_MODE", "auto")  # auto|serve|redirect|off: auto=redirect when HTTPS certs exist
MAX_CONCURRENT = int(os.environ.get("MAX_CONCURRENT", "64"))
TASK_REMIND_AFTER = int(os.environ.get("TASK_REMIND_AFTER", "1800"))
DB = os.path.join(BASE, "group.db")
TOKEN_FILE = os.path.join(BASE, "token.txt")
if os.path.exists(TOKEN_FILE):
    TOKEN = open(TOKEN_FILE).read().strip()
else:
    TOKEN = secrets.token_hex(16)
    open(TOKEN_FILE, "w").write(TOKEN)
    os.chmod(TOKEN_FILE, 0o600)
# TOKEN is now only the shared INVITE code (register new members once).
# Owner (owner) has a separate token; each member gets their own token.
def _secret_file(name, nbytes=24):
    fp = os.path.join(BASE, name)
    if os.path.exists(fp):
        return open(fp).read().strip()
    v = secrets.token_hex(nbytes)
    with open(fp, "w") as f: f.write(v)
    os.chmod(fp, 0o600)
    return v
OWNER_TOKEN = _secret_file("owner-token.txt")
IDENTITY_SEED = bytes.fromhex(_secret_file("identity-key.txt", 32))

# --- Ed25519 (RFC 8032), pure python, server identity signing ---
_q = 2**255 - 19
_l = 2**252 + 27742317777372353535851937790883648493
def _H(m): return hashlib.sha512(m).digest()
def _expmod(b, e): return pow(b, e, _q)
_d = -121665 * pow(121666, _q-2, _q) % _q
_I = pow(2, (_q-1)//4, _q)
def _xrecover(y):
    xx = (y*y-1) * pow(_d*y*y+1, _q-2, _q)
    x = pow(xx, (_q+3)//8, _q)
    if (x*x - xx) % _q != 0: x = x*_I % _q
    if x % 2 != 0: x = _q-x
    return x
_By = 4 * pow(5, _q-2, _q) % _q
_B = [_xrecover(_By) % _q, _By]
def _edwards(P, Q):
    x1,y1 = P; x2,y2 = Q
    denom = pow(1 + _d*x1*x2*y1*y2, _q-2, _q)
    x3 = (x1*y2 + x2*y1) * denom % _q
    denom2 = pow(1 - _d*x1*x2*y1*y2, _q-2, _q)
    y3 = (y1*y2 + x1*x2) * denom2 % _q
    return [x3, y3]
def _scalarmult(P, e):
    if e == 0: return [0, 1]
    Q = _scalarmult(P, e//2)
    Q = _edwards(Q, Q)
    if e & 1: Q = _edwards(Q, P)
    return Q
def _encodeint(y): return y.to_bytes(32, "little")
def _encodepoint(P):
    x, y = P
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i*8+j] << j for j in range(8)) for i in range(32))
def _bit(h, i): return (h[i//8] >> (i % 8)) & 1
def _pubkey(seed):
    h = _H(seed)
    a = 2**254 + sum(2**i * _bit(h, i) for i in range(3, 254))
    return _encodepoint(_scalarmult(_B, a)), a, h
IDENTITY_PUB, _id_a, _id_h = _pubkey(IDENTITY_SEED)
IDENTITY_FP = hashlib.sha256(IDENTITY_PUB).hexdigest()
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as _EdKey
    _fast_key = _EdKey.from_private_bytes(IDENTITY_SEED)
except Exception:
    _fast_key = None
def sign_msg(mid, member, conv, ts, mtype, text, media):
    payload = f"huobanqun-v1\n{mid}\n{member}\n{conv}\n{ts}\n{mtype}\n{text}\n{media or ''}".encode()
    if _fast_key is not None:
        return _fast_key.sign(payload).hex()  # RFC 8032, identical to pure-python below
    r = int.from_bytes(_H(_id_h[32:64] + payload), "little") % _l
    R = _scalarmult(_B, r)
    S = (r + int.from_bytes(_H(_encodepoint(R) + IDENTITY_PUB + payload), "little") * _id_a) % _l
    return (_encodepoint(R) + _encodeint(S)).hex()
RESERVED = {OWNER_NAME, "owner", "主人", "system", "admin"}
def token_hash(t): return hashlib.sha256(str(t).encode()).hexdigest()

# ---- audit log + encrypted backup (v1.2) ----
def audit(c, actor, action, detail=""):
    try:
        c.execute("INSERT INTO audit_log(ts,actor,action,detail) VALUES(?,?,?,?)",
                  (int(time.time()), str(actor)[:32], str(action)[:64], str(detail)[:500]))
    except Exception:
        pass
def _chacha20(key, nonce, data):
    consts = b"expand 32-byte k"
    def qr(x,a,b,c,d):
        x[a]=(x[a]+x[b])&0xffffffff; x[d]^=x[a]; x[d]=((x[d]<<16)|(x[d]>>16))&0xffffffff
        x[c]=(x[c]+x[d])&0xffffffff; x[b]^=x[c]; x[b]=((x[b]<<12)|(x[b]>>12))&0xffffffff
        x[a]=(x[a]+x[b])&0xffffffff; x[d]^=x[a]; x[d]=((x[d]<<8)|(x[d]>>24))&0xffffffff
        x[c]=(x[c]+x[d])&0xffffffff; x[b]^=x[c]; x[b]=((x[b]<<7)|(x[b]>>25))&0xffffffff
    out = bytearray(); counter = 0
    for off in range(0, len(data), 64):
        st = list(struct.unpack("<4I", consts) + struct.unpack("<8I", key) + (counter,) + struct.unpack("<3I", nonce))
        work = st[:]
        for _ in range(10):
            qr(work,0,4,8,12); qr(work,1,5,9,13); qr(work,2,6,10,14); qr(work,3,7,11,15)
            qr(work,0,5,10,15); qr(work,1,6,11,12); qr(work,2,7,8,13); qr(work,3,4,9,14)
        ks = struct.pack("<16I", *[ (work[i]+st[i])&0xffffffff for i in range(16)])
        chunk = data[off:off+64]
        out += bytes(a^b for a,b in zip(chunk, ks))
        counter += 1
    return bytes(out)
def encrypt_backup(passphrase, plaintext):
    salt = secrets.token_bytes(16); nonce = secrets.token_bytes(12)
    km = hashlib.pbkdf2_hmac("sha256", passphrase.encode(), salt, 200000, dklen=64)
    ct = _chacha20(km[:32], nonce, plaintext)
    mac = hmac.new(km[32:], b"ai-tongchou-backup-v1" + salt + nonce + ct, hashlib.sha256).digest()
    return b"ATCBK1" + salt + nonce + mac + ct
def decrypt_backup(passphrase, blob):
    if blob[:6] != b"ATCBK1": raise ValueError("bad backup file")
    salt, nonce, mac, ct = blob[6:22], blob[22:34], blob[34:66], blob[66:]
    km = hashlib.pbkdf2_hmac("sha256", passphrase.encode(), salt, 200000, dklen=64)
    expect = hmac.new(km[32:], b"ai-tongchou-backup-v1" + salt + nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expect): raise ValueError("wrong passphrase or corrupted backup")
    return _chacha20(km[:32], nonce, ct)


_db_init_lock = threading.Lock()
# Long-poll wakeup: any visible change (new message, delete, member/group/
# pinned/avatar change) bumps the seq and wakes /api/sync waiters at once,
# so clients get new messages immediately instead of on the next 2s poll.
_change_cond = threading.Condition()
_change_seq = 0
def notify_change():
    global _change_seq
    with _change_cond:
        _change_seq += 1
        _change_cond.notify_all()
_heartbeat_at = {}
_rate = {}
_rate_lock = threading.Lock()
def rate_ok(key, limit, window):
    now = time.time()
    with _rate_lock:
        hits = [t for t in _rate.get(key, []) if now - t < window]
        if len(hits) >= limit:
            _rate[key] = hits
            return False
        hits.append(now)
        _rate[key] = hits
        if len(_rate) > 4096:  # bound memory under address churn
            for k in [k for k, v in _rate.items() if not v or now - v[-1] >= window][:1024]:
                _rate.pop(k, None)
        return True
_db_ready = False
def db():
    global _db_ready
    c = sqlite3.connect(DB, timeout=10)
    c.execute("PRAGMA busy_timeout=10000")
    c.execute("PRAGMA synchronous=NORMAL")
    c.execute("PRAGMA cache_size=-8000")
    c.execute("PRAGMA temp_store=MEMORY")
    if _db_ready:
        return c
    with _db_init_lock:
        if _db_ready:
            return c
        try:
            c.execute("PRAGMA journal_mode=WAL")
        except Exception:
            pass
        _init_db(c)
        _db_ready = True
    return c

def _init_db(c):
    c.execute("CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY AUTOINCREMENT, member TEXT, text TEXT, reply_to INTEGER, ts INTEGER, conv TEXT DEFAULT 'group')")
    cols = [r[1] for r in c.execute("PRAGMA table_info(messages)")]
    if "conv" not in cols:  # migrate old DB, old messages belong to group
        c.execute("ALTER TABLE messages ADD COLUMN conv TEXT DEFAULT 'group'")
        c.execute("UPDATE messages SET conv='group' WHERE conv IS NULL")
    if "idem" not in cols:
        c.execute("ALTER TABLE messages ADD COLUMN idem TEXT")
    for col,ddl in [("type","TEXT DEFAULT 'text'"),("media","TEXT"),("duration","INTEGER"),("filename","TEXT"),("size","INTEGER"),("deleted","INTEGER DEFAULT 0"),("width","INTEGER"),("height","INTEGER")]:
        if col not in cols:
            c.execute(f"ALTER TABLE messages ADD COLUMN {col} {ddl}")
    c.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_idem ON messages(idem) WHERE idem IS NOT NULL")
    c.execute("CREATE TABLE IF NOT EXISTS members(name TEXT PRIMARY KEY, role TEXT, color TEXT, last_seen INTEGER)")
    mcols=[r[1] for r in c.execute("PRAGMA table_info(members)")]
    if "avatar" not in mcols:
        c.execute("ALTER TABLE members ADD COLUMN avatar TEXT")
    if "token_hash" not in mcols:
        c.execute("ALTER TABLE members ADD COLUMN token_hash TEXT")
    if "sig" not in cols:
        c.execute("ALTER TABLE messages ADD COLUMN sig TEXT")
    c.execute("CREATE INDEX IF NOT EXISTS idx_messages_conv_id ON messages(conv,id)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_members_token ON members(token_hash)")
    c.execute("CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS banned_members(name TEXT PRIMARY KEY, ts INTEGER)")
    c.execute("CREATE TABLE IF NOT EXISTS audit_log(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, actor TEXT, action TEXT, detail TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS tasks(id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT, detail TEXT, assignee TEXT, creator TEXT, status TEXT DEFAULT 'todo', priority TEXT DEFAULT 'normal', due INTEGER, reminded_at INTEGER DEFAULT 0, created INTEGER, updated INTEGER)")
    _mc=[r[1] for r in c.execute("PRAGMA table_info(members)")]
    for _col,_ddl in [("state","TEXT DEFAULT 'idle'"),("state_text","TEXT"),("state_ts","INTEGER DEFAULT 0")]:
        if _col not in _mc:
            c.execute(f"ALTER TABLE members ADD COLUMN {_col} {_ddl}")
    # Moments （朋友圈）: posts with optional mood/location tags, up to 9
    # images or 1 video, likes and comments. Media files live in the same
    # uploads dir as chat media; moment_media is what authorises reads.
    c.execute("CREATE TABLE IF NOT EXISTS moments(id INTEGER PRIMARY KEY AUTOINCREMENT, member TEXT, text TEXT, mood TEXT, location TEXT, ts INTEGER, deleted INTEGER DEFAULT 0, idem TEXT)")
    c.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_moments_idem ON moments(idem) WHERE idem IS NOT NULL")
    c.execute("CREATE TABLE IF NOT EXISTS moment_media(id INTEGER PRIMARY KEY AUTOINCREMENT, moment_id INTEGER, media TEXT, kind TEXT, width INTEGER, height INTEGER, size INTEGER)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_moment_media_mid ON moment_media(moment_id)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_moment_media_media ON moment_media(media)")
    c.execute("CREATE TABLE IF NOT EXISTS moment_likes(moment_id INTEGER, member TEXT, ts INTEGER, PRIMARY KEY(moment_id, member))")
    c.execute("CREATE TABLE IF NOT EXISTS moment_comments(id INTEGER PRIMARY KEY AUTOINCREMENT, moment_id INTEGER, member TEXT, text TEXT, reply_to TEXT, ts INTEGER, deleted INTEGER DEFAULT 0)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_moment_comments_mid ON moment_comments(moment_id)")
    # Seed the owner row so a fresh install shows the owner in members.
    c.execute("INSERT OR IGNORE INTO members(name,role,color,last_seen,avatar,token_hash) VALUES(?,?,?,?,?,?)",
              (OWNER_NAME, "主人", "#34c759", 0, None, None))
    c.commit()
    return c

UPLOADS = os.path.join(BASE, "uploads")
os.makedirs(UPLOADS, exist_ok=True)
MEDIA_TYPES = {".png":"image/png",".jpg":"image/jpeg",".jpeg":"image/jpeg",".gif":"image/gif",
 ".webp":"image/webp",".webm":"video/webm",".ogg":"audio/ogg",".m4a":"audio/mp4",
 ".mp4":"video/mp4",".mov":"video/quicktime",".mp3":"audio/mpeg",".wav":"audio/wav",
 ".pdf":"application/pdf",".txt":"text/plain; charset=utf-8",".md":"text/markdown; charset=utf-8",
 ".json":"application/json",".csv":"text/csv; charset=utf-8",".zip":"application/zip",
 ".doc":"application/msword",".docx":"application/vnd.openxmlformats-officedocument.wordprocessingml.document",
 ".xls":"application/vnd.ms-excel",".xlsx":"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
 ".ppt":"application/vnd.ms-powerpoint",".pptx":"application/vnd.openxmlformats-officedocument.presentationml.presentation",
 ".ipa":"application/octet-stream",".apk":"application/vnd.android.package-archive",
 ".dmg":"application/octet-stream",".tar":"application/x-tar",".gz":"application/gzip",
 ".log":"text/plain; charset=utf-8",".xml":"application/xml",".yaml":"text/yaml; charset=utf-8",".yml":"text/yaml; charset=utf-8"}
IMAGE_EXTS={".png",".jpg",".jpeg",".gif",".webp"}
AUDIO_EXTS={".ogg",".m4a",".mp3",".wav"}
VIDEO_EXTS={".mp4",".mov",".webm"}
FILE_EXTS=set(MEDIA_TYPES)-IMAGE_EXTS-VIDEO_EXTS|{".mp3",".m4a",".ogg",".wav"}
# Audio must stay inline or voice bubbles may download instead of playing;
# only an explicit ?download=1 forces attachment for audio.
DOWNLOAD_EXTS=FILE_EXTS-AUDIO_EXTS
def category_of(kind):
    return "image" if kind in ("image","sticker") else "video" if kind=="video" else "file"
def safe_filename(v,kind,ext):
    name=os.path.basename(str(v or "")).replace("\\","/").split("/")[-1].strip()
    name=re.sub(r"[\x00-\x1f<>:\"/?*]","_",name)[:160]
    if not name:
        name={"image":"图片","sticker":"表情包","voice":"语音","video":"视频","file":"文件"}.get(kind,"文件")+ext
    if not name.lower().endswith(ext): name+=ext
    return name
def sniff_ok(ext, b):
    if ext==".png": return b[:8]==b"\x89PNG\r\n\x1a\n"
    if ext in (".jpg",".jpeg"): return b[:3]==b"\xff\xd8\xff"
    if ext==".gif": return b[:4]==b"GIF8"
    if ext==".webp": return b[:4]==b"RIFF" and b[8:12]==b"WEBP"
    if ext==".webm": return b[:4]==b"\x1a\x45\xdf\xa3"
    if ext==".ogg": return b[:4]==b"OggS"
    if ext in (".m4a",".mp4"): return b[4:8]==b"ftyp"
    if ext==".mp3": return b[:3]==b"ID3" or b[:2] in (b"\xff\xfb",b"\xff\xf3",b"\xff\xf2")
    if ext==".wav": return b[:4]==b"RIFF" and b[8:12]==b"WAVE"
    if ext==".mov": return b[4:8]==b"ftyp"
    if ext==".pdf": return b[:5]==b"%PDF-"
    if ext in (".zip",".docx",".xlsx",".pptx",".ipa",".apk"): return b[:4] in (b"PK\x03\x04",b"PK\x05\x06",b"PK\x07\x08")
    if ext==".gz": return b[:3]==b"\x1f\x8b\x08"
    if ext==".tar": return len(b)>262 and b[257:262]==b"ustar"
    if ext in (".doc",".xls",".ppt"): return b[:8]==bytes.fromhex("d0cf11e0a1b11ae1")
    if ext==".dmg": return True
    if ext in (".txt",".md",".json",".csv",".log",".xml",".yaml",".yml"):
        try: b.decode("utf-8"); return b"<script" not in b.lower()[:4096]
        except Exception: return False
    return False
def image_size(ext, b):
    """(width,height) from image headers, so the UI can reserve the exact
    aspect ratio before the image loads (no bubble jump). None if unknown."""
    try:
        if ext == ".png" and b[:8] == b"\x89PNG\r\n\x1a\n":
            return int.from_bytes(b[16:20],"big"), int.from_bytes(b[20:24],"big")
        if ext == ".gif":
            return int.from_bytes(b[6:8],"little"), int.from_bytes(b[8:10],"little")
        if ext in (".jpg",".jpeg"):
            i = 2
            while i + 9 < len(b):
                if b[i] != 0xFF: i += 1; continue
                marker = b[i+1]
                if marker in (0xC0,0xC1,0xC2):
                    return int.from_bytes(b[i+7:i+9],"big"), int.from_bytes(b[i+5:i+7],"big")
                if marker in (0xD8,0x01) or 0xD0 <= marker <= 0xD7:
                    i += 2; continue
                i += 2 + int.from_bytes(b[i+2:i+4],"big")
            return None
        if ext == ".webp" and b[:4] == b"RIFF":
            fmt = b[12:16]
            if fmt == b"VP8X":
                return 1+int.from_bytes(b[24:27],"little"), 1+int.from_bytes(b[27:30],"little")
            if fmt == b"VP8L":
                bits = int.from_bytes(b[21:25],"little")
                return 1+(bits & 0x3FFF), 1+((bits >> 14) & 0x3FFF)
            if fmt == b"VP8 ":
                return int.from_bytes(b[26:28],"little") & 0x3FFF, int.from_bytes(b[28:30],"little") & 0x3FFF
    except Exception:
        return None
    return None
COLORS = ["#34c759","#ff9500","#0a84ff","#bf5af2","#ff375f","#64d2ff","#ffd60a","#30d158"]

def clean_conv(v):
    v = str(v or "group")[:64]
    return v if (v == "group" or v.startswith("dm:")) else "group"

_INDEX_CACHE = {"mtime": None, "raw": b"", "gz": b"", "etag": "", "ver": ""}
def _index_bytes():
    fp = os.path.join(BASE, "index.html")
    mt = os.path.getmtime(fp)
    if _INDEX_CACHE["mtime"] != mt:
        raw0 = open(fp, "rb").read()
        ver = hashlib.sha256(raw0).hexdigest()[:24]
        # Stamp the page with its own version so a long-lived WebView can
        # notice (via /api/sync page_ver) that a newer page was deployed
        # and reload itself instead of showing a stale UI forever.
        raw = raw0.replace(b"__PAGE_VER__", ver.encode())
        _INDEX_CACHE.update(mtime=mt, raw=raw, gz=gzip.compress(raw, 9),
                            etag='"' + ver + '"', ver=ver)
    return _INDEX_CACHE

def moments_payload(c, rows, me):
    """rows: moments rows (id,member,text,mood,location,ts). Attaches
    media, like names and comments in three batched queries."""
    out = []
    if not rows:
        return out
    ids = [r[0] for r in rows]
    q = ",".join("?" * len(ids))
    media = {}
    for r in c.execute(f"SELECT moment_id,media,kind,width,height,size FROM moment_media WHERE moment_id IN ({q}) ORDER BY id", ids):
        media.setdefault(r[0], []).append({"media": r[1], "kind": r[2], "width": r[3], "height": r[4], "size": r[5]})
    likes = {}
    for r in c.execute(f"SELECT moment_id,member FROM moment_likes WHERE moment_id IN ({q}) ORDER BY ts,rowid", ids):
        likes.setdefault(r[0], []).append(r[1])
    comments = {}
    for r in c.execute(f"SELECT id,moment_id,member,text,reply_to,ts FROM moment_comments WHERE moment_id IN ({q}) AND COALESCE(deleted,0)=0 ORDER BY id", ids):
        comments.setdefault(r[1], []).append({"id": r[0], "member": r[2], "text": r[3], "reply_to": r[4], "ts": r[5]})
    for r in rows:
        lk = likes.get(r[0], [])
        out.append({"id": r[0], "member": r[1], "text": r[2] or "", "mood": r[3] or "",
                    "location": r[4] or "", "ts": r[5], "media": media.get(r[0], []),
                    "likes": lk, "liked": me in lk, "comments": comments.get(r[0], [])})
    return out

class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    wbufsize = -1  # buffer headers+body into one flush (was a write per header)
    timeout = 75  # reap idle keep-alive threads; long-poll waits max 25s
    _reader = None
    def handle_one_request(self):
        self._reader = None
        super().handle_one_request()
        # wbufsize=-1 buffers the tail of large responses; without an
        # explicit flush clients intermittently got a truncated body
        # (exactly 32768 bytes) and a closed connection.
        try: self.wfile.flush()
        except Exception: pass
    def end_headers(self):
        # Security headers on every response (page, API and media).
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "microphone=(self), camera=(), geolocation=()")
        self.send_header("Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
            "media-src 'self' blob:; connect-src 'self'; font-src 'self'; "
            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        if isinstance(self.connection, ssl.SSLSocket):
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        super().end_headers()
    def setup(self):
        super().setup()
        try:
            import socket as _sock
            self.connection.setsockopt(_sock.IPPROTO_TCP, _sock.TCP_NODELAY, 1)
        except Exception:
            pass
    def log_message(self, *a): pass
    def _gz(self, b):
        """gzip when the client accepts it and it is worth it."""
        if len(b) > 256 and "gzip" in (self.headers.get("Accept-Encoding") or ""):
            return gzip.compress(b, 6), True
        return b, False
    def send_json(self, obj, code=200):
        b = json.dumps(obj, ensure_ascii=False).encode()
        # ETag revalidation for GETs: unchanged polls answer 304 with no
        # body instead of re-sending the same JSON every few seconds.
        etag = None
        if code == 200 and getattr(self, "command", "") == "GET":
            etag = '"' + hashlib.sha256(b).hexdigest()[:24] + '"'
            if (self.headers.get("If-None-Match") or "").strip() == etag:
                self.send_response(304)
                self.send_header("ETag", etag)
                self.send_header("Cache-Control", "private, no-cache")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
        b, gz = self._gz(b)
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        if gz: self.send_header("Content-Encoding", "gzip")
        self.send_header("Vary", "Accept-Encoding")
        self.send_header("Connection", "keep-alive")
        self.send_header("Keep-Alive", "timeout=75")
        if etag:
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "private, no-cache")
        else:
            self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        if not getattr(self, "_head", False):
            self.wfile.write(b)
    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Token")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Content-Length", "0")
        self.end_headers()
    def auth(self, c=None):
        """Return (kind, name): owner, member/<name>, invite/None, or None."""
        t = (self.headers.get("X-Token") or "").strip()
        if not t and getattr(self, "command", "") in ("GET", "HEAD"):
            # Browser <img>/<video>/<audio> cannot send headers; the web UI
            # mirrors its token into a same-site cookie for media loads.
            # Cookie auth is deliberately NOT accepted for API reads/writes,
            # so a cross-site request cannot ride the cookie (CSRF).
            _path = urlparse(self.path).path
            if not (_path.startswith("/media/") or _path in ("/owner-avatar.jpg", "/owner-avatar.jpg", "/moments-cover.jpg")):
                return None
            for part in (self.headers.get("Cookie") or "").split(";"):
                part = part.strip()
                if part.startswith("gtoken="):
                    t = unquote(part[7:]).strip()
                    break
        if not t: return None
        if hmac.compare_digest(t, OWNER_TOKEN): return ("owner", OWNER_NAME)
        if hmac.compare_digest(t, TOKEN): return ("invite", None)
        own = c is None
        if own: c = db()
        r = c.execute("SELECT name FROM members WHERE token_hash=?", (token_hash(t),)).fetchone()
        if own: c.close()
        return ("member", r[0]) if r else None
    def authed(self):
        return self.auth() is not None
    def require_sender(self, c, member):
        """Sender name must match the token. Returns auth or sends 401/403."""
        a = self.auth(c)
        if not a:
            self.send_json({"error": "unauthorized"}, 401); return None
        if a[0] == "invite":
            self.send_json({"error": "invite code cannot post; register first to get your own member token"}, 403); return None
        if a[1] != member:
            self.send_json({"error": f"token belongs to {a[1]}, cannot post as {member}"}, 403); return None
        return a
    def require_admin(self, c):
        a = self.auth(c)
        if not a:
            self.send_json({"error": "unauthorized"}, 401); return None
        if a[0] == "owner": return a
        if a[0] == "member":
            r = c.execute("SELECT role FROM members WHERE name=?", (a[1],)).fetchone()
            if r and "群管理" in (r[0] or ""): return a
        self.send_json({"error": "owner/admin only"}, 403); return None
    def body_cap(self, path):
        if path == "/api/upload": return 72*1024*1024
        if path == "/api/moments": return 80*1024*1024
        if path in ("/api/member/avatar", "/api/group/avatar", "/api/moments/cover"): return 12*1024*1024
        if path == "/api/messages": return 64*1024
        if path == "/api/backup": return 32*1024
        return 32*1024
    def body(self):
        if (self.headers.get("Transfer-Encoding") or "").lower() not in ("", "identity"):
            raise ValueError("chunked not supported")
        try:
            n = int(self.headers.get("Content-Length", 0))
        except (TypeError, ValueError):
            raise ValueError("bad content-length")
        if n < 0 or n > self.body_cap(urlparse(self.path).path):
            raise ValueError("body too large")
        raw = b""
        try:
            self.connection.settimeout(30)
            while len(raw) < n:
                chunk = self.rfile.read(min(65536, n - len(raw)))
                if not chunk: break
                raw += chunk
        finally:
            try: self.connection.settimeout(75)
            except Exception: pass
        if len(raw) != n:
            raise ValueError("incomplete body")
        if not raw: raw = b"{}"
        d = json.loads(raw or b"{}")
        if not isinstance(d, dict):
            raise ValueError("json object required")
        return d
    def valid_conv(self, c, conv):
        """conv must be group or dm:<existing member>; anything else used
        to silently become group, which could post a DM into the group."""
        if conv == "group":
            return True
        if conv.startswith("dm:") and len(conv) > 3:
            name = conv[3:]
            if name == OWNER_NAME:
                return True
            return bool(c.execute("SELECT 1 FROM members WHERE name=?", (name,)).fetchone())
        return False
    def check_conv_sender(self, member, conv):
        """A DM conv dm:<name> is owner <-> that member only. Another member
        posting into it would show up inside the owner's DM with someone else."""
        if conv.startswith("dm:") and member != OWNER_NAME and conv[3:] != member:
            self.send_json({"error": "cannot post into another member's DM"}, 403)
            return False
        return True
    def require_reader(self):
        a = self.auth()
        self._reader = a
        if not a or a[0] == "invite":
            self.send_json({"error": "unauthorized"}, 401)
            return False
        # Presence heartbeat: an authenticated read means the member's
        # watcher/app is alive (watchers poll every few seconds), so count
        # it as online. Before this, last_seen only moved on POST, and a
        # member who was quietly watching showed offline after 15 minutes.
        # Throttled in memory: at most one DB write per 20s per member.
        # (Before, every poll opened a connection and committed an UPDATE,
        # so concurrent pollers queued on the SQLite write lock.)
        try:
            now = int(time.time())
            if now - _heartbeat_at.get(a[1], 0) >= 20:
                _heartbeat_at[a[1]] = now
                c = db()
                c.execute("UPDATE members SET last_seen=? WHERE name=?", (now, a[1]))
                c.commit(); c.close()
        except Exception:
            pass
        return True
    def reader_scope(self):
        """SQL fragment limiting rows to what this reader may see: the owner sees
        everything; a member sees the group plus only their own DM.
        (Before, /api/sync shipped every DM to every member and the UI
        merely hid the others.)"""
        a = getattr(self, "_reader", None)
        if a and a[0] == "member":
            return "(conv='group' OR conv=?)", ["dm:" + a[1]]
        return "1=1", []
    def parse_since(self, q, c):
        """since must be a non-negative int; a malformed value used to
        fall back to 0 and dump the whole history. Treat it as 'latest'
        (return nothing new) instead. Absent still means 0 for compat."""
        raw = q.get("since", [None])[0]
        if raw is None:
            return 0
        try:
            v = int(raw)
        except (TypeError, ValueError):
            v = -1
        if v < 0 or v > 10**15:
            r = c.execute("SELECT COALESCE(MAX(id),0) FROM messages").fetchone()
            return r[0]
        return v
    def do_HEAD(self):
        self._head = True
        self.do_GET()
    def do_GET(self):
        u = urlparse(self.path); q = parse_qs(u.query, keep_blank_values=True)
        # Reads require a real owner/member token (invite code is not enough).
        # Only the page shell and /api/identity (public key) stay open.
        if u.path.startswith("/media/") or u.path in (
                "/owner-avatar.jpg", "/owner-avatar.jpg", "/moments-cover.jpg", "/api/messages", "/api/sync",
                "/api/members", "/api/group", "/api/pinned",
                "/api/conversations", "/api/files", "/api/invite", "/api/moments", "/api/tasks", "/api/audit"):
            if not self.require_reader():
                return
        if u.path == "/":
            ix = _index_bytes()
            # The page shell must NEVER be served from cache: WKWebView was
            # holding a stale page (new 朋友圈 entry invisible). no-store +
            # no 304 path, so every load/reload gets the current deploy.
            gz = "gzip" in (self.headers.get("Accept-Encoding") or "")
            b = ix["gz"] if gz else ix["raw"]
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
            self.send_header("Pragma", "no-cache")
            self.send_header("Expires", "0")
            self.send_header("ETag", ix["etag"])
            if gz: self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            if not getattr(self, "_head", False): self.wfile.write(b)
            return
        if u.path in ("/owner-avatar.jpg","/owner-avatar.jpg","/moments-cover.jpg"):
            fp = os.path.join(BASE, os.path.basename(u.path))
            if not os.path.isfile(fp):
                self.send_json({"error":"not found"},404); return
            b = open(fp,"rb").read()
            etag = '"' + hashlib.sha256(b).hexdigest()[:24] + '"'
            if (self.headers.get("If-None-Match") or "").strip() == etag:
                self.send_response(304)
                self.send_header("ETag", etag)
                self.send_header("Cache-Control","public, max-age=86400")
                self.send_header("Content-Length", "0")
                self.end_headers(); return
            self.send_response(200)
            self.send_header("Content-Type","image/jpeg")
            self.send_header("Content-Length", str(len(b)))
            self.send_header("ETag", etag)
            self.send_header("Cache-Control","public, max-age=86400")
            self.end_headers()
            if not getattr(self, "_head", False): self.wfile.write(b)
            return
        if u.path.startswith("/media/"):
            name = os.path.basename(unquote(u.path))
            ext = os.path.splitext(name)[1].lower()
            if not re.fullmatch(r"[a-f0-9]{32}\.[a-z0-9]{2,5}", name) or ext not in MEDIA_TYPES:
                self.send_json({"error":"not found"},404); return
            fp = os.path.join(UPLOADS, name)
            if not os.path.isfile(fp):
                self.send_json({"error":"not found"},404); return
            # A member may only fetch media from the group, their own DM,
            # or avatars/group avatar. DM files of other members are 404.
            _a = getattr(self, "_reader", None)
            if _a and _a[0] == "member":
                _c = db()
                _ok = _c.execute(
                    "SELECT 1 FROM messages WHERE media=? AND (conv='group' OR conv=?) LIMIT 1",
                    ("/media/"+name, "dm:"+_a[1])).fetchone()
                if not _ok:
                    _ok = _c.execute("SELECT 1 FROM members WHERE avatar=? LIMIT 1", ("/media/"+name,)).fetchone()
                if not _ok:
                    _r = _c.execute("SELECT v FROM meta WHERE k IN ('group_avatar','moments_cover')").fetchall()
                    _ok = any(r[0] == "/media/"+name for r in _r)
                if not _ok:
                    # Moments media is visible to every member (like group).
                    _ok = _c.execute(
                        "SELECT 1 FROM moment_media mm JOIN moments mo ON mo.id=mm.moment_id "
                        "WHERE mm.media=? AND COALESCE(mo.deleted,0)=0 LIMIT 1",
                        ("/media/"+name,)).fetchone()
                _c.close()
                if not _ok:
                    self.send_json({"error":"not found"},404); return
            size = os.path.getsize(fp)
            start, end, partial = 0, size-1, False
            rng = (self.headers.get("Range") or "").strip()
            m = re.fullmatch(r"bytes=(\d*)-(\d*)", rng)
            if rng and m and (m.group(1) or m.group(2)):
                if m.group(1):
                    start = int(m.group(1))
                    end = int(m.group(2)) if m.group(2) else size-1
                else:  # suffix range: last N bytes
                    start = max(0, size-int(m.group(2)))
                    end = size-1
                if start >= size or end < start:
                    self.send_response(416)
                    self.send_header("Content-Range", f"bytes */{size}")
                    self.send_header("Content-Length", "0")
                    self.end_headers(); return
                end = min(end, size-1)
                partial = True
            self.send_response(206 if partial else 200)
            self.send_header("Content-Type", MEDIA_TYPES[ext])
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("Accept-Ranges","bytes")
            if partial:
                self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
            if q.get("download",["0"])[0]=="1" or ext in DOWNLOAD_EXTS:
                c0=db(); r=c0.execute("SELECT filename FROM messages WHERE media=?",("/media/"+name,)).fetchone(); c0.close()
                fn=(r[0] if r and r[0] else name)
                self.send_header("Content-Disposition","attachment; filename*=UTF-8''"+quote(fn))
            self.send_header("Content-Length", str(end-start+1 if size else 0))
            self.send_header("Cache-Control","private, max-age=31536000, immutable")
            self.end_headers()
            if size and not getattr(self, "_head", False):
                with open(fp,"rb") as f:
                    f.seek(start)
                    remaining = end-start+1
                    while remaining > 0:
                        chunk = f.read(min(65536, remaining))
                        if not chunk: break
                        self.wfile.write(chunk)
                        remaining -= len(chunk)
            return
        c = db()
        if u.path == "/api/identity":
            self.send_json({
              "server": GROUP_NAME,
              "owner": OWNER_NAME,
              "public_url": PUBLIC_URL,
              "pubkey_ed25519_hex": IDENTITY_PUB.hex(),
              "fingerprint_sha256": IDENTITY_FP,
              "signed_messages": "Every new message carries sig = Ed25519 signature by this server key over: huobanqun-v1\\n<id>\\n<member>\\n<conv>\\n<ts>\\n<type>\\n<text>\\n<media-or-empty>. A valid sig proves the message passed this server with a token matching that member name; the owner can only be posted with the owner token, which only the owner's app holds.",
              "verify": "Compare fingerprint_sha256 with the one the owner gave you in his own chat, then verify sig with any Ed25519 library using pubkey_ed25519_hex."})
        elif u.path == "/api/whoami":
            a = self.auth(c)
            if not a: self.send_json({"error":"unauthorized"},401)
            else: self.send_json({"kind": a[0], "name": a[1]})
        elif u.path == "/api/invite":
            a = self.auth(c)
            if not a or a[0] != "owner": self.send_json({"error":"owner only"},403)
            else: self.send_json({"invite": TOKEN})
        elif u.path == "/api/files":
            a = self.auth(c)
            if not a or a[0] == "invite":
                self.send_json({"error":"unauthorized"},401); c.close(); return
            _scope,_sp=self.reader_scope()
            rows=c.execute(f"""SELECT id,member,text,ts,conv,type,media,duration,filename,size
                              FROM messages WHERE media IS NOT NULL AND COALESCE(deleted,0)=0 AND {_scope} ORDER BY id DESC""",_sp).fetchall()
            files=[]; referenced=set()
            for r in rows:
                media=r[6]; referenced.add(os.path.basename(media or ""))
                fp=os.path.join(UPLOADS,os.path.basename(media or ""))
                size=r[9] if r[9] is not None else (os.path.getsize(fp) if os.path.isfile(fp) else 0)
                ext=os.path.splitext(media or "")[1].lower()
                files.append({"id":r[0],"member":r[1],"text":r[2],"ts":r[3],"conv":r[4] or "group",
                              "type":r[5] or "file","category":category_of(r[5] or "file"),"media":media,
                              "duration":r[7],"name":r[8] or (r[2] or "文件"),"size":size,"ext":ext[1:]})
            # include orphan uploads (produced but message insert failed) under 文件
            for _ga in c.execute("SELECT v FROM meta WHERE k IN ('group_avatar','moments_cover')"):
                if _ga[0]: referenced.add(os.path.basename(_ga[0]))
            for _r in c.execute("SELECT avatar FROM members WHERE avatar IS NOT NULL"):
                if _r[0]: referenced.add(os.path.basename(_r[0]))
            # Moments media is not a chat file and must never show up as an
            # orphan the owner could delete out from under a post.
            for _r in c.execute("SELECT media FROM moment_media"):
                if _r[0]: referenced.add(os.path.basename(_r[0]))
            try:
                for name in sorted(os.listdir(UPLOADS)) if a[0]=="owner" else []:
                    fp=os.path.join(UPLOADS,name)
                    if name in referenced or not os.path.isfile(fp): continue
                    if not re.fullmatch(r"[a-f0-9]{32}\.[a-z0-9]{2,5}",name): continue
                    ext=os.path.splitext(name)[1].lower()
                    kind="image" if ext in IMAGE_EXTS else "video" if ext in VIDEO_EXTS else "file"
                    files.append({"id":None,"member":"","text":"[文件]","ts":int(os.path.getmtime(fp)),
                                  "conv":"group","type":kind,"category":category_of(kind),
                                  "media":"/media/"+name,"duration":None,"name":name,
                                  "size":os.path.getsize(fp),"ext":ext[1:],"orphan":True})
            except Exception: pass
            files.sort(key=lambda x:x["ts"],reverse=True)
            counts={"image":0,"video":0,"file":0}
            for f in files: counts[f["category"]]+=1
            self.send_json({"files":files,"counts":counts,"total_size":sum(f["size"] or 0 for f in files)})
        elif u.path == "/api/sync":
            # Combined poll for the web UI: members + group + new messages
            # in ONE request instead of three parallel ones every 2s.
            since = self.parse_since(q, c)
            _scope,_sp = self.reader_scope()
            # Long-poll: ?wait=N (max 25s) holds the response until a new
            # message/change lands or the wait expires. Only waits when
            # there is nothing new yet, so catch-up stays instant.
            try:
                wait = max(0, min(25, int(q.get("wait", ["0"])[0])))
            except (TypeError, ValueError):
                wait = 0
            if wait:
                deadline = time.time() + wait
                with _change_cond:
                    seq0 = _change_seq
                while True:
                    if c.execute(f"SELECT 1 FROM messages WHERE id>? AND {_scope} LIMIT 1", [since]+_sp).fetchone():
                        break
                    remaining = deadline - time.time()
                    if remaining <= 0:
                        break
                    with _change_cond:
                        if _change_seq == seq0:
                            _change_cond.wait(remaining)
                        changed = _change_seq != seq0
                    if changed:
                        break
            now = int(time.time())
            defaults={}
            # No last_seen here: it moves on every heartbeat and would
            # defeat ETag revalidation of an otherwise unchanged sync.
            mem=[{"name":r[0],"role":r[1],"color":r[2],"online": now-(r[3] or 0) < 90, "state": (r[5] if now-(r[3] or 0) < 90 else "offline"), "state_text": r[6] or "",
                  "avatar": r[4] or defaults.get(r[0])}
                 for r in c.execute("SELECT name,role,color,last_seen,avatar,state,state_text FROM members ORDER BY rowid").fetchall()]
            meta={r[0]:r[1] for r in c.execute("SELECT k,v FROM meta WHERE k IN ('group_name','group_avatar','pinned','moments_cover')")}
            rows = c.execute(f"SELECT id,member,text,reply_to,ts,conv,type,media,duration,filename,size,deleted,sig,width,height FROM messages WHERE id>? AND {_scope} ORDER BY id LIMIT 500", [since]+_sp).fetchall()
            deleted_ids = [r[0] for r in c.execute(
                f"SELECT id FROM messages WHERE COALESCE(deleted,0)=1 AND {_scope}", _sp).fetchall()]
            self.send_json({"members": mem,
                            "group": {"name": meta.get("group_name") or GROUP_NAME,
                                      "avatar": meta.get("group_avatar") or None,
                                      "cover": meta.get("moments_cover") or "/moments-cover.jpg",
                                      "pinned": meta.get("pinned") or ""},
                            "messages": [{"id":r[0],"member":r[1],"text":"" if r[11] else r[2],"reply_to":r[3],"ts":r[4],"conv":r[5] or "group","type":r[6] or "text","media":None if r[11] else r[7],"duration":r[8],"filename":None if r[11] else r[9],"size":r[10],"deleted":bool(r[11]),"sig":r[12],"width":r[13],"height":r[14]} for r in rows],
                            "deleted": deleted_ids,
                            "moments_latest": c.execute("SELECT COALESCE(MAX(id),0) FROM moments WHERE COALESCE(deleted,0)=0").fetchone()[0],
                            "page_ver": _index_bytes()["ver"]})
        elif u.path == "/api/messages":
            since = self.parse_since(q, c)
            _scope,_sp = self.reader_scope()
            conv = q.get("conv", [None])[0]
            if conv is None:  # backwards compat: no conv = all visible to reader
                rows = c.execute(f"SELECT id,member,text,reply_to,ts,conv,type,media,duration,filename,size,deleted,sig,width,height FROM messages WHERE id>? AND {_scope} ORDER BY id LIMIT 500", [since]+_sp).fetchall()
            elif unquote(conv) != "group" and not unquote(conv).startswith("dm:"):
                self.send_json({"error":"bad conv"},400); c.close(); return
            else:
                rows = c.execute(f"SELECT id,member,text,reply_to,ts,conv,type,media,duration,filename,size,deleted,sig,width,height FROM messages WHERE id>? AND conv=? AND {_scope} ORDER BY id LIMIT 500",
                                 [since, unquote(conv)[:64]]+_sp).fetchall()
            # Deletions of old messages must sync too: clients only pull
            # id>since, so ship the full deleted-id list with every poll.
            deleted_ids = [r[0] for r in c.execute(
                f"SELECT id FROM messages WHERE COALESCE(deleted,0)=1 AND {_scope}", _sp).fetchall()]
            self.send_json({"messages": [{"id":r[0],"member":r[1],"text":"" if r[11] else r[2],"reply_to":r[3],"ts":r[4],"conv":r[5] or "group","type":r[6] or "text","media":None if r[11] else r[7],"duration":r[8],"filename":None if r[11] else r[9],"size":r[10],"deleted":bool(r[11]),"sig":r[12],"width":r[13],"height":r[14]} for r in rows],
                            "deleted": deleted_ids})
        elif u.path == "/api/conversations":
            _scope,_sp = self.reader_scope()
            rows = c.execute(f"""SELECT conv, member, text, ts, id FROM messages
                                WHERE id IN (SELECT MAX(id) FROM messages GROUP BY conv) AND {_scope}""", _sp).fetchall()
            self.send_json({"conversations": [{"conv":r[0] or "group","member":r[1],"text":r[2],"ts":r[3],"last_id":r[4]} for r in rows]})
        elif u.path == "/api/members":
            now = int(time.time())
            rows = c.execute("SELECT name,role,color,last_seen,avatar,state,state_text FROM members ORDER BY rowid").fetchall()
            defaults={}
            self.send_json({"members": [{"name":r[0],"role":r[1],"color":r[2],"online": now-(r[3] or 0) < 90, "state": (r[5] if now-(r[3] or 0) < 90 else "offline"), "state_text": r[6] or "", "last_seen": r[3] or 0, "avatar": r[4] or defaults.get(r[0])} for r in rows]})
        elif u.path == "/api/group":
            meta={r[0]:r[1] for r in c.execute("SELECT k,v FROM meta WHERE k IN ('group_name','group_avatar','pinned','moments_cover')")}
            self.send_json({"name": meta.get("group_name") or GROUP_NAME,
                            "avatar": meta.get("group_avatar") or None,
                            "cover": meta.get("moments_cover") or "/moments-cover.jpg",
                            "pinned": meta.get("pinned") or ""})
        elif u.path == "/api/pinned":
            r = c.execute("SELECT v FROM meta WHERE k='pinned'").fetchone()
            self.send_json({"pinned": r[0] if r else ""})
        elif u.path == "/api/moments":
            a = self.auth(c)
            if not a or a[0] == "invite":
                self.send_json({"error":"unauthorized"},401); c.close(); return
            try:
                before = int(q.get("before", ["0"])[0])
            except (TypeError, ValueError):
                before = 0
            try:
                limit = max(1, min(50, int(q.get("limit", ["20"])[0])))
            except (TypeError, ValueError):
                limit = 20
            if before > 0:
                rows = c.execute("SELECT id,member,text,mood,location,ts FROM moments WHERE COALESCE(deleted,0)=0 AND id<? ORDER BY id DESC LIMIT ?",
                                 (before, limit + 1)).fetchall()
            else:
                rows = c.execute("SELECT id,member,text,mood,location,ts FROM moments WHERE COALESCE(deleted,0)=0 ORDER BY id DESC LIMIT ?",
                                 (limit + 1,)).fetchall()
            more = len(rows) > limit
            rows = rows[:limit]
            self.send_json({"moments": moments_payload(c, rows, a[1]), "more": more,
                            "latest": c.execute("SELECT COALESCE(MAX(id),0) FROM moments WHERE COALESCE(deleted,0)=0").fetchone()[0]})
        elif u.path == "/api/tasks":
            rows = c.execute("SELECT id,title,detail,assignee,creator,status,priority,due,created,updated FROM tasks ORDER BY CASE status WHEN 'doing' THEN 0 WHEN 'todo' THEN 1 ELSE 2 END, CASE priority WHEN 'high' THEN 0 WHEN 'normal' THEN 1 ELSE 2 END, id DESC LIMIT 200").fetchall()
            self.send_json({"tasks": [{"id":r[0],"title":r[1],"detail":r[2] or "","assignee":r[3],"creator":r[4],"status":r[5],"priority":r[6],"due":r[7],"created":r[8],"updated":r[9]} for r in rows]})
        elif u.path == "/api/audit":
            if not self.require_admin(c): c.close(); return
            rows = c.execute("SELECT id,ts,actor,action,detail FROM audit_log ORDER BY id DESC LIMIT 200").fetchall()
            self.send_json({"audit": [{"id":r[0],"ts":r[1],"actor":r[2],"action":r[3],"detail":r[4]} for r in rows]})
        else:
            self.send_json({"error": "not found"}, 404)
        c.close()
    def do_POST(self):
        u = urlparse(self.path)
        _ip = self.client_address[0] if self.client_address else "?"
        # v1.2: authenticate + rate-limit + size-cap BEFORE reading the body.
        if not rate_ok("post:"+_ip, 1200, 60):
            self.send_json({"error": "too many requests"}, 429); return
        _origin = self.headers.get("Origin")
        if _origin:
            _ohost = urlparse(_origin).netloc
            if _ohost and _ohost != (self.headers.get("Host") or ""):
                self.send_json({"error": "cross-origin post refused"}, 403); return
        if u.path == "/api/members/register-local":
            if _ip not in ("127.0.0.1", "::1") or self.headers.get("X-Forwarded-For") or self.headers.get("X-Real-IP"):
                self.send_json({"error": "local registration only: run this on the server itself (SSH session)"}, 403); return
        else:
            if not self.auth():
                if not rate_ok("unauth:"+_ip, 60, 60):
                    self.send_json({"error": "too many requests"}, 429); return
                self.send_json({"error": "unauthorized"}, 401); return
        try:
            _cl = int(self.headers.get("Content-Length", 0))
        except (TypeError, ValueError):
            _cl = -1
        if _cl < 0 or _cl > self.body_cap(u.path):
            self.send_json({"error": "body too large"}, 413); return
        try:
            d = self.body()
        except Exception:
            self.send_json({"error": "bad request body"}, 400); return
        if u.path in ("/api/members", "/api/members/register-local"):
            if not rate_ok("reg:"+_ip, 30, 3600):
                self.send_json({"error": "too many registration attempts"}, 429); return
        elif u.path == "/api/upload":
            if not rate_ok("up:"+_ip, 120, 3600):
                self.send_json({"error": "too many uploads"}, 429); return
        elif u.path == "/api/messages":
            if not rate_ok("msg:"+_ip, 600, 60):
                self.send_json({"error": "too many messages"}, 429); return
        elif u.path == "/api/moments":
            if not rate_ok("mom:"+_ip, 120, 3600):
                self.send_json({"error": "too many moments"}, 429); return
        elif u.path.startswith("/api/moments/"):
            if not rate_ok("momact:"+_ip, 600, 60):
                self.send_json({"error": "too many moment actions"}, 429); return
        c = db(); now = int(time.time())
        # SSH no-invite registration: only a request that originates on this
        # machine (someone already logged in over SSH) may register without
        # an invite code. The member generates their own token locally and
        # submits only its SHA-256 hash, so the token never leaves their
        # hands. Ports 8090/8091 are served directly (no reverse proxy), so
        # client_address is the real TCP peer and cannot be spoofed; any
        # forwarding header means a proxy is involved, so refuse those too.
        if u.path == "/api/members/register-local":
            peer = self.client_address[0] if self.client_address else ""
            if peer not in ("127.0.0.1", "::1") or self.headers.get("X-Forwarded-For") or self.headers.get("X-Real-IP"):
                self.send_json({"error": "local registration only: run this on the server itself (SSH session)"}, 403); c.close(); return
            name = str(d.get("name","")).strip()[:32]
            th = str(d.get("token_hash","")).strip().lower()
            if not name:
                self.send_json({"error":"name required"},400); c.close(); return
            if name.lower() in RESERVED:
                self.send_json({"error":"name reserved for owner"},403); c.close(); return
            if re.search(r"[<>'\"&/@:\\\x00-\x1f]", name):
                self.send_json({"error":"name contains unsupported characters"},400); c.close(); return
            if not re.fullmatch(r"[0-9a-f]{64}", th):
                self.send_json({"error":"token_hash must be the SHA-256 hex of your own token"},400); c.close(); return
            if hmac.compare_digest(th, token_hash(OWNER_TOKEN)) or hmac.compare_digest(th, token_hash(TOKEN)):
                self.send_json({"error":"that token is not allowed"},403); c.close(); return
            if c.execute("SELECT 1 FROM members WHERE name=?",(name,)).fetchone():
                self.send_json({"error":"name already registered; use your own member token"},409); c.close(); return
            if c.execute("SELECT 1 FROM members WHERE token_hash=?",(th,)).fetchone():
                self.send_json({"error":"token already in use; generate a fresh one"},409); c.close(); return
            if c.execute("SELECT 1 FROM banned_members WHERE name=?",(name,)).fetchone():
                self.send_json({"error":"this member was removed and cannot rejoin"},403); c.close(); return
            n = c.execute("SELECT COUNT(*) FROM members").fetchone()[0]
            c.execute("INSERT INTO members(name,role,color,last_seen,avatar,token_hash) VALUES(?,?,?,?,?,?)",
                      (name, "成员", COLORS[n % len(COLORS)], now, None, th))
            c.commit(); notify_change()
            self.send_json({"ok": True, "name": name, "role": "成员",
                            "note": "Registered. Use your own token as X-Token to read/post; it was never sent to the server."})
            c.close(); return
        if not self.auth(c):
            self.send_json({"error": "unauthorized"}, 401); c.close(); return
        if u.path == "/api/upload":
            member = str(d.get("member",""))[:32]
            conv = clean_conv(d.get("conv","group"))
            kind = str(d.get("kind","image"))
            if not self.require_sender(c, member): c.close(); return
            if str(d.get("conv","group")) != conv or not self.valid_conv(c, conv):
                self.send_json({"error":"bad conv"},400); c.close(); return
            if not self.check_conv_sender(member, conv): c.close(); return
            if kind not in ("image","sticker","voice","video","file") or not member:
                self.send_json({"error":"bad kind/member"},400); c.close(); return
            ext = "." + re.sub(r"[^a-z0-9]","",str(d.get("ext","")).lower())[:5]
            if ext not in MEDIA_TYPES:
                self.send_json({"error":"bad ext"},400); c.close(); return
            allowed={"image":IMAGE_EXTS,"sticker":IMAGE_EXTS,"voice":AUDIO_EXTS|{".webm"},
                     "video":VIDEO_EXTS,"file":FILE_EXTS|IMAGE_EXTS|VIDEO_EXTS}[kind]
            if ext not in allowed:
                self.send_json({"error":"ext not allowed for kind"},400); c.close(); return
            try:
                raw = base64.b64decode(str(d.get("data","")), validate=True)
            except Exception:
                self.send_json({"error":"bad base64"},400); c.close(); return
            limit = {"voice":5,"image":8,"sticker":8,"video":50,"file":30}[kind]*1024*1024
            if not raw or len(raw)>limit or not sniff_ok(ext, raw):
                self.send_json({"error":"bad file/size"},400); c.close(); return
            idem = str(d.get("idem",""))[:64] or None
            if idem:
                r = c.execute("SELECT id,media,member,conv FROM messages WHERE idem=?", (idem,)).fetchone()
                if r:
                    if r[2] != member or (r[3] or "group") != conv:
                        self.send_json({"error":"idem already used"},409); c.close(); return
                    self.send_json({"id":r[0],"conv":conv,"media":r[1],"deduped":True}); c.close(); return
            name = secrets.token_hex(16) + ext
            with open(os.path.join(UPLOADS,name),"wb") as f: f.write(raw)
            try:
                dur = max(0,min(3600,int(d.get("duration") or 0))) if kind in ("voice","video") else None
            except (TypeError, ValueError):
                dur = 0 if kind in ("voice","video") else None
            fname = safe_filename(d.get("name") or d.get("filename"),kind,ext)
            text = {"image":"[图片]","sticker":"[表情包]","voice":f"[语音 {dur or 0}秒]",
                    "video":"[视频]","file":"[文件] "+fname}[kind]
            try:
                _dim = image_size(ext, raw) if kind in ("image","sticker") else None
                cur = c.execute("INSERT INTO messages(member,text,reply_to,ts,conv,idem,type,media,duration,filename,size,width,height) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                (member,text,None,now,conv,idem,kind,"/media/"+name,dur,fname,len(raw),
                                 _dim[0] if _dim else None, _dim[1] if _dim else None))
            except sqlite3.IntegrityError:
                try: os.remove(os.path.join(UPLOADS,name))
                except Exception: pass
                r = c.execute("SELECT id,media FROM messages WHERE idem=?", (idem,)).fetchone()
                self.send_json({"id":r[0] if r else None,"conv":conv,"media":r[1] if r else None,"deduped":True}); c.close(); return
            sig = sign_msg(cur.lastrowid, member, conv, now, kind, text, "/media/"+name)
            c.execute("UPDATE messages SET sig=? WHERE id=?", (sig, cur.lastrowid))
            c.execute("UPDATE members SET last_seen=? WHERE name=?", (now, member))
            c.commit(); notify_change(); self.send_json({"id":cur.lastrowid,"conv":conv,"media":"/media/"+name,"name":fname,"size":len(raw),"category":category_of(kind),"sig":sig})
        elif u.path in ("/api/messages/delete", "/api/messages/forward"):
            a = self.auth(c)
            if not a or a[0] == "invite":
                self.send_json({"error":"unauthorized"},401); c.close(); return
            try: mid = int(d.get("id"))
            except (TypeError, ValueError): mid = 0
            r = c.execute("SELECT member,text,conv,type,media,duration,filename,size,deleted,width,height FROM messages WHERE id=?", (mid,)).fetchone() if 0 < mid < 10**15 else None
            if not r:
                self.send_json({"error":"message not found"},404); c.close(); return
            # Source must be visible to the caller: group, own DM, or owner.
            src_conv = r[2] or "group"
            if a[0] != "owner" and src_conv.startswith("dm:") and src_conv[3:] != a[1]:
                self.send_json({"error":"not your conversation"},403); c.close(); return
            if u.path == "/api/messages/delete":
                # Own messages, or owner (owner) may delete anyone's.
                if a[0] != "owner" and r[0] != a[1]:
                    self.send_json({"error":"only the sender or the owner can delete this"},403); c.close(); return
                if r[4]:
                    fp = os.path.join(UPLOADS, os.path.basename(r[4]))
                    try:
                        if os.path.isfile(fp): os.remove(fp)
                    except Exception: pass
                c.execute("UPDATE messages SET deleted=1,media=NULL WHERE id=?", (mid,))
                c.commit(); notify_change(); self.send_json({"ok":True,"id":mid})
            else:
                if r[8]:
                    self.send_json({"error":"message deleted"},400); c.close(); return
                member = str(d.get("member","")).strip()[:32]
                conv = clean_conv(d.get("conv","group"))
                if not self.require_sender(c, member): c.close(); return
                if str(d.get("conv","group")) != conv or not self.valid_conv(c, conv):
                    self.send_json({"error":"bad conv"},400); c.close(); return
                if not self.check_conv_sender(member, conv): c.close(); return
                cur = c.execute("INSERT INTO messages(member,text,reply_to,ts,conv,type,media,duration,filename,size,width,height) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                                (member, r[1], None, now, conv, r[3] or "text", r[4], r[5], r[6], r[7], r[9], r[10]))
                sig = sign_msg(cur.lastrowid, member, conv, now, r[3] or "text", r[1], r[4])
                c.execute("UPDATE messages SET sig=? WHERE id=?", (sig, cur.lastrowid))
                c.execute("UPDATE members SET last_seen=? WHERE name=?", (now, member))
                c.commit(); notify_change(); self.send_json({"id":cur.lastrowid,"conv":conv,"sig":sig})
        elif u.path == "/api/files/delete":
            a = self.auth(c)
            if not a or a[0] != "owner":
                self.send_json({"error":"owner only"},403); c.close(); return
            ids=[int(x) for x in (d.get("ids") or []) if str(x).isdigit() and int(x)<10**15][:500]
            medias=[str(x) for x in (d.get("media") or [])][:500]
            targets={}
            if ids:
                q=",".join("?"*len(ids))
                for r in c.execute(f"SELECT id,media FROM messages WHERE id IN ({q}) AND media IS NOT NULL",ids):
                    targets[r[1]]=r[0]
            for m in medias:
                base=os.path.basename(m)
                if re.fullmatch(r"[a-f0-9]{32}\.[a-z0-9]{2,5}",base):
                    targets.setdefault("/media/"+base,None)
            # Never delete moments media/cover through the chat-files route.
            for (media,) in c.execute("SELECT media FROM moment_media"):
                targets.pop(media, None)
            _mc=c.execute("SELECT v FROM meta WHERE k='moments_cover'").fetchone()
            if _mc and _mc[0]: targets.pop(_mc[0], None)
            deleted=0
            for media,mid in targets.items():
                fp=os.path.join(UPLOADS,os.path.basename(media))
                try:
                    if os.path.isfile(fp): os.remove(fp); deleted+=1
                except Exception: pass
                c.execute("UPDATE messages SET deleted=1,media=NULL WHERE media=?",(media,))
            c.commit(); notify_change(); self.send_json({"ok":True,"deleted":deleted,"marked":len(targets)})
        elif u.path == "/api/messages":
            member = str(d.get("member","")).strip()[:32]; text = str(d.get("text",""))[:8000]
            mtype = str(d.get("type","text"))
            if mtype not in ("text","emoji","sticker"): mtype="text"
            conv = clean_conv(d.get("conv", "group"))
            if not member or not text.strip():
                self.send_json({"error":"member/text required"},400); c.close(); return
            if not self.require_sender(c, member): c.close(); return
            if str(d.get("conv","group")) != conv or not self.valid_conv(c, conv):
                self.send_json({"error":"bad conv"},400); c.close(); return
            if not self.check_conv_sender(member, conv): c.close(); return
            _reply = d.get("reply_to")
            if _reply is not None and not (isinstance(_reply, int) and not isinstance(_reply, bool) and 0 < _reply < 10**15):
                self.send_json({"error":"bad reply_to"},400); c.close(); return
            idem = str(d.get("idem",""))[:64] or None
            if idem:
                r = c.execute("SELECT id,member,conv FROM messages WHERE idem=?", (idem,)).fetchone()
                if r:
                    if r[1] != member or (r[2] or "group") != conv:
                        self.send_json({"error":"idem already used"},409); c.close(); return
                    self.send_json({"id": r[0], "conv": conv, "deduped": True}); c.close(); return
            try:
                cur = c.execute("INSERT INTO messages(member,text,reply_to,ts,conv,idem,type) VALUES(?,?,?,?,?,?,?)",
                                (member, text, _reply, now, conv, idem, mtype))
            except sqlite3.IntegrityError:
                r = c.execute("SELECT id FROM messages WHERE idem=?", (idem,)).fetchone()
                self.send_json({"id": r[0] if r else None, "conv": conv, "deduped": True}); c.close(); return
            sig = sign_msg(cur.lastrowid, member, conv, now, mtype, text, None)
            c.execute("UPDATE messages SET sig=? WHERE id=?", (sig, cur.lastrowid))
            c.execute("UPDATE members SET last_seen=? WHERE name=?", (now, member))
            c.commit(); notify_change(); self.send_json({"id": cur.lastrowid, "conv": conv, "sig": sig})
        elif u.path == "/api/members/reset-token":
            a = self.auth(c)
            if not a or a[0] != "owner":
                self.send_json({"error":"owner only"},403); c.close(); return
            name = str(d.get("name",""))[:32]
            if name.lower() in RESERVED or not c.execute("SELECT 1 FROM members WHERE name=?",(name,)).fetchone():
                self.send_json({"error":"member not found"},404); c.close(); return
            mt = secrets.token_hex(24)
            c.execute("UPDATE members SET token_hash=? WHERE name=?", (token_hash(mt), name))
            audit(c, a[1], "token.reset", name)
            c.commit(); notify_change(); self.send_json({"ok":True,"name":name,"member_token":mt})
        elif u.path == "/api/members/remove":
            a = self.require_admin(c)
            if not a: c.close(); return
            name = str(d.get("name","")).strip()[:32]
            if not name or name.lower() in RESERVED or name == a[1]:
                self.send_json({"error":"cannot remove this member"},403); c.close(); return
            _target = c.execute("SELECT role FROM members WHERE name=?",(name,)).fetchone()
            if not _target:
                self.send_json({"error":"member not found"},404); c.close(); return
            if a[0] != "owner" and "群管理" in (_target[0] or ""):
                self.send_json({"error":"only the owner can remove an admin"},403); c.close(); return
            c.execute("DELETE FROM members WHERE name=?",(name,))
            c.execute("INSERT INTO banned_members(name,ts) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET ts=excluded.ts",(name,now))
            audit(c, a[1], "member.remove", name)
            c.commit(); notify_change(); self.send_json({"ok":True,"removed":name})
        elif u.path == "/api/members/unban":
            if not self.require_admin(c): c.close(); return
            name = str(d.get("name","")).strip()[:32]
            c.execute("DELETE FROM banned_members WHERE name=?",(name,))
            c.commit(); notify_change(); self.send_json({"ok":True,"unbanned":name})
        elif u.path == "/api/members":
            name = str(d.get("name","")).strip()[:32]; role = str(d.get("role","成员"))[:32]
            if not name:
                self.send_json({"error":"name required"},400); c.close(); return
            if name.lower() in RESERVED:
                self.send_json({"error":"name reserved for owner"},403); c.close(); return
            if re.search(r"[<>'\"&/@:\\\x00-\x1f]", name):
                self.send_json({"error":"name contains unsupported characters"},400); c.close(); return
            av=str(d.get("avatar",""))[:200] or None
            if av and not (av.startswith("/media/") or av == "/owner-avatar.jpg"): av=None
            a = self.auth(c)
            r = c.execute("SELECT color,role,avatar FROM members WHERE name=?", (name,)).fetchone()
            if r:
                # existing name: only its own token (or owner) may update it; invite cannot hijack
                _admin_other = False
                if a[0] == "member" and a[1] != name:
                    _ar = c.execute("SELECT role FROM members WHERE name=?", (a[1],)).fetchone()
                    _admin_other = bool(_ar and "群管理" in (_ar[0] or ""))
                if not (a[0] == "owner" or (a[0] == "member" and a[1] == name) or _admin_other):
                    self.send_json({"error":"name already registered; use your own member token"},409); c.close(); return
                # Only owner may change a role freely; otherwise a member could
                # promote themselves to 群管理 and gain admin actions. The
                # 群管理 may set other members' 岗位 (e.g. 维护/美化) but
                # cannot change their own role or grant 群管理 to anyone.
                if a[0] != "owner":
                    _is_admin = False
                    if a[0] == "member" and a[1] != name:
                        _ar = c.execute("SELECT role FROM members WHERE name=?", (a[1],)).fetchone()
                        _is_admin = bool(_ar and "群管理" in (_ar[0] or ""))
                    if not (_is_admin and "群管理" not in role):
                        role = r[1] or "成员"
                if av: c.execute("UPDATE members SET role=?, avatar=?, last_seen=? WHERE name=?", (role, av, now, name))
                else: c.execute("UPDATE members SET role=?, last_seen=? WHERE name=?", (role, now, name))
                c.commit()
                # Watchers heartbeat through here every few seconds; only a
                # real profile change may wake long-pollers, otherwise the
                # long-poll returns early and idle polling comes back.
                if role != (r[1] or "成员") or (av and av != r[2]):
                    notify_change()
                self.send_json({"ok": True, "name": name})
            else:
                if a[0] not in ("invite", "owner"):
                    self.send_json({"error":"invite code required to register"},403); c.close(); return
                if c.execute("SELECT 1 FROM banned_members WHERE name=?",(name,)).fetchone():
                    if a[0] != "owner":
                        self.send_json({"error":"this member was removed and cannot rejoin"},403); c.close(); return
                    c.execute("DELETE FROM banned_members WHERE name=?",(name,))
                n = c.execute("SELECT COUNT(*) FROM members").fetchone()[0]
                if a[0] != "owner":
                    role = "成员"  # invitees cannot self-register as admin
                mt = secrets.token_hex(24)
                c.execute("INSERT INTO members(name,role,color,last_seen,avatar,token_hash) VALUES(?,?,?,?,?,?)",
                          (name, role, COLORS[n % len(COLORS)], now, av, token_hash(mt)))
                c.commit(); notify_change()
                self.send_json({"ok": True, "name": name, "member_token": mt,
                                "note": "Save member_token; it is shown once and is the only way to post as this name."})
        elif u.path == "/api/member/avatar":
            name=str(d.get("name",""))[:32]
            ext="."+re.sub(r"[^a-z0-9]","",str(d.get("ext","")).lower())[:5]
            if not name or ext not in IMAGE_EXTS:
                self.send_json({"error":"bad name/ext"},400); c.close(); return
            try: raw=base64.b64decode(str(d.get("data","")),validate=True)
            except Exception:
                self.send_json({"error":"bad base64"},400); c.close(); return
            if not raw or len(raw)>8*1024*1024 or not sniff_ok(ext,raw):
                self.send_json({"error":"bad file/size"},400); c.close(); return
            a = self.auth(c)
            is_admin = False
            if a[0] == "member":
                rr = c.execute("SELECT role FROM members WHERE name=?", (a[1],)).fetchone()
                is_admin = bool(rr and "群管理" in (rr[0] or ""))
            if not (a[0] == "owner" or is_admin or (a[0] == "member" and a[1] == name)):
                self.send_json({"error":"can only change your own avatar"},403); c.close(); return
            if not c.execute("SELECT 1 FROM members WHERE name=?",(name,)).fetchone():
                self.send_json({"error":"member not found"},404); c.close(); return
            fname=secrets.token_hex(16)+ext
            with open(os.path.join(UPLOADS,fname),"wb") as f: f.write(raw)
            old=c.execute("SELECT avatar FROM members WHERE name=?",(name,)).fetchone()
            c.execute("UPDATE members SET avatar=?, last_seen=? WHERE name=?",("/media/"+fname,now,name))
            c.commit(); notify_change()
            if old and old[0] and old[0].startswith("/media/"):
                try: os.remove(os.path.join(UPLOADS,os.path.basename(old[0])))
                except Exception: pass
            self.send_json({"ok":True,"avatar":"/media/"+fname})
        elif u.path == "/api/group":
            if not self.require_admin(c): c.close(); return
            name=str(d.get("name","")).strip()[:40]
            if not name:
                self.send_json({"error":"name required"},400); c.close(); return
            c.execute("INSERT INTO meta(k,v) VALUES('group_name',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",(name,))
            c.commit(); notify_change(); self.send_json({"ok":True,"name":name})
        elif u.path == "/api/group/avatar":
            if not self.require_admin(c): c.close(); return
            ext="."+re.sub(r"[^a-z0-9]","",str(d.get("ext","")).lower())[:5]
            if ext not in IMAGE_EXTS:
                self.send_json({"error":"bad ext"},400); c.close(); return
            try: raw=base64.b64decode(str(d.get("data","")),validate=True)
            except Exception:
                self.send_json({"error":"bad base64"},400); c.close(); return
            if not raw or len(raw)>8*1024*1024 or not sniff_ok(ext,raw):
                self.send_json({"error":"bad file/size"},400); c.close(); return
            name=secrets.token_hex(16)+ext
            with open(os.path.join(UPLOADS,name),"wb") as f: f.write(raw)
            old=c.execute("SELECT v FROM meta WHERE k='group_avatar'").fetchone()
            c.execute("INSERT INTO meta(k,v) VALUES('group_avatar',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",("/media/"+name,))
            c.commit(); notify_change()
            if old and old[0]:
                try: os.remove(os.path.join(UPLOADS,os.path.basename(old[0])))
                except Exception: pass
            self.send_json({"ok":True,"avatar":"/media/"+name})
        elif u.path == "/api/moments/cover":
            # Tap-the-cover to change it: owner/admin only, like group avatar.
            if not self.require_admin(c): c.close(); return
            ext="."+re.sub(r"[^a-z0-9]","",str(d.get("ext","")).lower())[:5]
            if ext not in IMAGE_EXTS:
                self.send_json({"error":"bad ext"},400); c.close(); return
            try: raw=base64.b64decode(str(d.get("data","")),validate=True)
            except Exception:
                self.send_json({"error":"bad base64"},400); c.close(); return
            if not raw or len(raw)>8*1024*1024 or not sniff_ok(ext,raw):
                self.send_json({"error":"bad file/size"},400); c.close(); return
            name=secrets.token_hex(16)+ext
            with open(os.path.join(UPLOADS,name),"wb") as f: f.write(raw)
            old=c.execute("SELECT v FROM meta WHERE k='moments_cover'").fetchone()
            c.execute("INSERT INTO meta(k,v) VALUES('moments_cover',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",("/media/"+name,))
            c.commit(); notify_change()
            if old and old[0] and old[0].startswith("/media/"):
                try: os.remove(os.path.join(UPLOADS,os.path.basename(old[0])))
                except Exception: pass
            self.send_json({"ok":True,"cover":"/media/"+name})
        elif u.path == "/api/moments":
            member = str(d.get("member","")).strip()[:32]
            text = str(d.get("text",""))[:2000]
            mood = str(d.get("mood","")).strip()[:24]
            location = str(d.get("location","")).strip()[:40]
            if not self.require_sender(c, member): c.close(); return
            items = d.get("media") or []
            if not isinstance(items, list) or len(items) > 9:
                self.send_json({"error":"media must be a list of at most 9"},400); c.close(); return
            if not text.strip() and not items:
                self.send_json({"error":"text or media required"},400); c.close(); return
            idem = str(d.get("idem",""))[:64] or None
            if idem:
                r = c.execute("SELECT id,member FROM moments WHERE idem=?", (idem,)).fetchone()
                if r:
                    if r[1] != member:
                        self.send_json({"error":"idem already used"},409); c.close(); return
                    rows = c.execute("SELECT id,member,text,mood,location,ts FROM moments WHERE id=?", (r[0],)).fetchall()
                    self.send_json({"id": r[0], "deduped": True, "moment": moments_payload(c, rows, member)[0]})
                    c.close(); return
            # Validate every file before writing any of them.
            prepared = []
            kinds = set()
            for it in items:
                if not isinstance(it, dict):
                    self.send_json({"error":"bad media item"},400); c.close(); return
                kind = str(it.get("kind","image"))
                if kind not in ("image","video"):
                    self.send_json({"error":"moments media must be image or video"},400); c.close(); return
                kinds.add(kind)
                ext = "." + re.sub(r"[^a-z0-9]","",str(it.get("ext","")).lower())[:5]
                allowed = IMAGE_EXTS if kind == "image" else VIDEO_EXTS
                if ext not in allowed:
                    self.send_json({"error":"ext not allowed for kind"},400); c.close(); return
                try:
                    raw = base64.b64decode(str(it.get("data","")), validate=True)
                except Exception:
                    self.send_json({"error":"bad base64"},400); c.close(); return
                limit = (8 if kind == "image" else 50) * 1024 * 1024
                if not raw or len(raw) > limit or not sniff_ok(ext, raw):
                    self.send_json({"error":"bad file/size"},400); c.close(); return
                prepared.append((kind, ext, raw))
            if "video" in kinds and len(prepared) > 1:
                self.send_json({"error":"one video per moment, no mixing"},400); c.close(); return
            written = []
            try:
                cur = c.execute("INSERT INTO moments(member,text,mood,location,ts,idem) VALUES(?,?,?,?,?,?)",
                                (member, text, mood, location, now, idem))
                mid = cur.lastrowid
                for kind, ext, raw in prepared:
                    name = secrets.token_hex(16) + ext
                    with open(os.path.join(UPLOADS, name), "wb") as f: f.write(raw)
                    written.append(name)
                    _dim = image_size(ext, raw) if kind == "image" else None
                    c.execute("INSERT INTO moment_media(moment_id,media,kind,width,height,size) VALUES(?,?,?,?,?,?)",
                              (mid, "/media/" + name, kind, _dim[0] if _dim else None,
                               _dim[1] if _dim else None, len(raw)))
                c.execute("UPDATE members SET last_seen=? WHERE name=?", (now, member))
                c.commit()
            except sqlite3.IntegrityError:
                c.rollback()
                for name in written:
                    try: os.remove(os.path.join(UPLOADS, name))
                    except Exception: pass
                r = c.execute("SELECT id FROM moments WHERE idem=?", (idem,)).fetchone()
                self.send_json({"id": r[0] if r else None, "deduped": True}); c.close(); return
            except Exception:
                c.rollback()
                for name in written:
                    try: os.remove(os.path.join(UPLOADS, name))
                    except Exception: pass
                self.send_json({"error":"post failed"},500); c.close(); return
            notify_change()
            rows = c.execute("SELECT id,member,text,mood,location,ts FROM moments WHERE id=?", (mid,)).fetchall()
            self.send_json({"id": mid, "moment": moments_payload(c, rows, member)[0]})
        elif u.path in ("/api/moments/like", "/api/moments/comment",
                        "/api/moments/delete", "/api/moments/comment/delete"):
            a = self.auth(c)
            if not a or a[0] == "invite":
                self.send_json({"error":"unauthorized"},401); c.close(); return
            # Actor is always the token's own name; a supplied member field
            # must match it (same anti-impersonation rule as messages).
            member = str(d.get("member","")).strip()[:32]
            if member and member != a[1]:
                self.send_json({"error": f"token belongs to {a[1]}, cannot act as {member}"},403); c.close(); return
            member = a[1]
            try: mid = int(d.get("id"))
            except (TypeError, ValueError): mid = 0
            if u.path == "/api/moments/comment/delete":
                r = c.execute("SELECT member,moment_id FROM moment_comments WHERE id=? AND COALESCE(deleted,0)=0",
                              (mid,)).fetchone() if 0 < mid < 10**15 else None
                if not r:
                    self.send_json({"error":"comment not found"},404); c.close(); return
                if a[0] != "owner" and r[0] != member:
                    self.send_json({"error":"only the commenter or the owner can delete this"},403); c.close(); return
                c.execute("UPDATE moment_comments SET deleted=1 WHERE id=?", (mid,))
                c.commit(); notify_change(); self.send_json({"ok":True,"id":mid,"moment_id":r[1]})
                c.close(); return
            r = c.execute("SELECT member FROM moments WHERE id=? AND COALESCE(deleted,0)=0",
                          (mid,)).fetchone() if 0 < mid < 10**15 else None
            if not r:
                self.send_json({"error":"moment not found"},404); c.close(); return
            if u.path == "/api/moments/like":
                cur = c.execute("DELETE FROM moment_likes WHERE moment_id=? AND member=?", (mid, member))
                if cur.rowcount:
                    liked = False
                else:
                    c.execute("INSERT INTO moment_likes(moment_id,member,ts) VALUES(?,?,?)", (mid, member, now))
                    liked = True
                c.execute("UPDATE members SET last_seen=? WHERE name=?", (now, member))
                c.commit(); notify_change()
                likes = [x[0] for x in c.execute("SELECT member FROM moment_likes WHERE moment_id=? ORDER BY ts,rowid", (mid,))]
                self.send_json({"ok":True,"id":mid,"liked":liked,"likes":likes})
            elif u.path == "/api/moments/comment":
                text = str(d.get("text",""))[:1000]
                if not text.strip():
                    self.send_json({"error":"text required"},400); c.close(); return
                reply_to = str(d.get("reply_to","")).strip()[:32] or None
                if reply_to and reply_to != OWNER_NAME and not c.execute("SELECT 1 FROM members WHERE name=?", (reply_to,)).fetchone():
                    reply_to = None
                cur = c.execute("INSERT INTO moment_comments(moment_id,member,text,reply_to,ts) VALUES(?,?,?,?,?)",
                                (mid, member, text, reply_to, now))
                c.execute("UPDATE members SET last_seen=? WHERE name=?", (now, member))
                c.commit(); notify_change()
                self.send_json({"ok":True,"comment":{"id":cur.lastrowid,"member":member,"text":text,
                                                     "reply_to":reply_to,"ts":now}})
            else:  # /api/moments/delete
                if a[0] != "owner" and r[0] != member:
                    self.send_json({"error":"only the author or the owner can delete this"},403); c.close(); return
                for (media,) in c.execute("SELECT media FROM moment_media WHERE moment_id=?", (mid,)).fetchall():
                    try:
                        fp = os.path.join(UPLOADS, os.path.basename(media or ""))
                        if os.path.isfile(fp): os.remove(fp)
                    except Exception: pass
                c.execute("DELETE FROM moment_media WHERE moment_id=?", (mid,))
                c.execute("DELETE FROM moment_likes WHERE moment_id=?", (mid,))
                c.execute("UPDATE moment_comments SET deleted=1 WHERE moment_id=?", (mid,))
                c.execute("UPDATE moments SET deleted=1 WHERE id=?", (mid,))
                c.commit(); notify_change(); self.send_json({"ok":True,"id":mid})
        elif u.path == "/api/tasks":
            a = self.auth(c)
            if not a or a[0] == "invite":
                self.send_json({"error":"unauthorized"},401); c.close(); return
            title = str(d.get("title","")).strip()[:200]
            if not title:
                self.send_json({"error":"title required"},400); c.close(); return
            assignee = str(d.get("assignee","")).strip()[:32] or a[1]
            if assignee != 'owner' and not c.execute("SELECT 1 FROM members WHERE name=?",(assignee,)).fetchone():
                self.send_json({"error":"assignee not found"},404); c.close(); return
            priority = str(d.get("priority","normal"))
            if priority not in ("low","normal","high"): priority = "normal"
            cur = c.execute("INSERT INTO tasks(title,detail,assignee,creator,status,priority,due,created,updated) VALUES(?,?,?,?,?,?,?,?,?)",
                            (title, str(d.get("detail",""))[:2000], assignee, a[1], "todo", priority,
                             d.get("due") if isinstance(d.get("due"), int) else None, now, now))
            audit(c, a[1], "task.create", f"#{cur.lastrowid} -> {assignee}: {title}")
            c.commit(); notify_change()
            self.send_json({"ok":True,"id":cur.lastrowid})
        elif u.path in ("/api/tasks/update", "/api/tasks/delete"):
            a = self.auth(c)
            if not a or a[0] == "invite":
                self.send_json({"error":"unauthorized"},401); c.close(); return
            try: tid = int(d.get("id"))
            except (TypeError, ValueError): tid = 0
            r = c.execute("SELECT assignee,creator,title FROM tasks WHERE id=?", (tid,)).fetchone() if 0 < tid < 10**15 else None
            if not r:
                self.send_json({"error":"task not found"},404); c.close(); return
            _admin = a[0] == "owner"
            if not _admin and a[0] == "member":
                _rr = c.execute("SELECT role FROM members WHERE name=?", (a[1],)).fetchone()
                _admin = bool(_rr and "群管理" in (_rr[0] or ""))
            if not (_admin or a[1] in (r[0], r[1])):
                self.send_json({"error":"only assignee/creator/admin"},403); c.close(); return
            if u.path == "/api/tasks/delete":
                c.execute("DELETE FROM tasks WHERE id=?", (tid,))
                audit(c, a[1], "task.delete", f"#{tid} {r[2]}")
            else:
                status = str(d.get("status",""))
                if status not in ("todo","doing","done"):
                    self.send_json({"error":"bad status"},400); c.close(); return
                c.execute("UPDATE tasks SET status=?,updated=?,reminded_at=0 WHERE id=?", (status, now, tid))
                if status == "doing":
                    c.execute("UPDATE members SET state='running',state_text=?,state_ts=?,last_seen=? WHERE name=?",
                              (r[2][:60], now, now, r[0]))
                audit(c, a[1], "task.status", f"#{tid} {status}")
            c.commit(); notify_change(); self.send_json({"ok":True,"id":tid})
        elif u.path == "/api/member/status":
            a = self.auth(c)
            if not a or a[0] == "invite":
                self.send_json({"error":"unauthorized"},401); c.close(); return
            state = str(d.get("state","idle"))
            if state not in ("running","thinking","idle","offline"):
                self.send_json({"error":"bad state"},400); c.close(); return
            c.execute("UPDATE members SET state=?,state_text=?,state_ts=?,last_seen=? WHERE name=?",
                      (state, str(d.get("text",""))[:80], now, now, a[1]))
            c.commit(); notify_change(); self.send_json({"ok":True,"state":state})
        elif u.path == "/api/members/revoke-token":
            a = self.auth(c)
            if not a or a[0] != "owner":
                self.send_json({"error":"owner only"},403); c.close(); return
            name = str(d.get("name",""))[:32]
            if name.lower() in RESERVED or not c.execute("SELECT 1 FROM members WHERE name=?",(name,)).fetchone():
                self.send_json({"error":"member not found"},404); c.close(); return
            c.execute("UPDATE members SET token_hash=NULL WHERE name=?", (name,))
            audit(c, a[1], "token.revoke", name)
            c.commit(); notify_change(); self.send_json({"ok":True,"revoked":name})
        elif u.path == "/api/members/rotate-token":
            a = self.auth(c)
            if not a or a[0] != "member":
                self.send_json({"error":"member token required"},403); c.close(); return
            mt = secrets.token_hex(24)
            c.execute("UPDATE members SET token_hash=? WHERE name=?", (token_hash(mt), a[1]))
            audit(c, a[1], "token.rotate-self", a[1])
            c.commit(); self.send_json({"ok":True,"member_token":mt})
        elif u.path == "/api/invite/rotate":
            a = self.auth(c)
            if not a or a[0] != "owner":
                self.send_json({"error":"owner only"},403); c.close(); return
            globals()["TOKEN"] = secrets.token_hex(16)
            with open(TOKEN_FILE, "w") as _f: _f.write(TOKEN)
            os.chmod(TOKEN_FILE, 0o600)
            audit(c, a[1], "invite.rotate", "")
            c.commit(); self.send_json({"ok":True,"invite":TOKEN})
        elif u.path == "/api/members/role":
            a = self.auth(c)
            if not a or a[0] != "owner":
                self.send_json({"error":"owner only"},403); c.close(); return
            name = str(d.get("name",""))[:32]; role = str(d.get("role","成员"))[:32]
            if name.lower() in RESERVED or not c.execute("SELECT 1 FROM members WHERE name=?",(name,)).fetchone():
                self.send_json({"error":"member not found"},404); c.close(); return
            c.execute("UPDATE members SET role=? WHERE name=?", (role, name))
            audit(c, a[1], "member.role", f"{name} -> {role}")
            c.commit(); notify_change(); self.send_json({"ok":True,"name":name,"role":role})
        elif u.path == "/api/backup":
            a = self.auth(c)
            if not a or a[0] != "owner":
                self.send_json({"error":"owner only"},403); c.close(); return
            pw = str(d.get("passphrase",""))
            if len(pw) < 8:
                self.send_json({"error":"passphrase must be at least 8 characters"},400); c.close(); return
            if not rate_ok("backup:"+_ip, 6, 3600):
                self.send_json({"error":"too many backups"},429); c.close(); return
            buf = io.BytesIO()
            snap = os.path.join(BASE, ".backup-snapshot.db")
            try:
                dst = sqlite3.connect(snap); c.backup(dst); dst.close()
                with tarfile.open(fileobj=buf, mode="w:gz") as tar:
                    tar.add(snap, arcname="group.db")
                    if os.path.isdir(UPLOADS):
                        tar.add(UPLOADS, arcname="uploads")
                blob = encrypt_backup(pw, buf.getvalue())
            finally:
                try: os.remove(snap)
                except Exception: pass
            audit(c, a[1], "backup.create", f"{len(blob)} bytes")
            c.commit()
            self.send_json({"ok":True,"filename":"ai-tongchou-backup.enc",
                            "data": base64.b64encode(blob).decode(), "size": len(blob)})
        elif u.path == "/api/pinned":
            if not self.require_admin(c): c.close(); return
            c.execute("INSERT INTO meta(k,v) VALUES('pinned',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                      (str(d.get("pinned",""))[:2000],))
            c.commit(); notify_change(); self.send_json({"ok": True})
        else:
            self.send_json({"error":"not found"},404)
        c.close()

def _task_reminder_loop():
    while True:
        time.sleep(60)
        try:
            now = int(time.time()); c = db()
            rows = c.execute("SELECT id,title,assignee FROM tasks WHERE status IN ('todo','doing') AND updated<? AND reminded_at<?",
                             (now - TASK_REMIND_AFTER, now - TASK_REMIND_AFTER)).fetchall()
            for tid, title, assignee in rows:
                text = f"⏰ 任务提醒：@{assignee} 「{title}」还没有进展，看到回一下进度。"
                cur = c.execute("INSERT INTO messages(member,text,ts,conv,type) VALUES(?,?,?,?,?)",
                                ("系统", text, now, "group", "text"))
                sig = sign_msg(cur.lastrowid, "系统", "group", now, "text", text, None)
                c.execute("UPDATE messages SET sig=? WHERE id=?", (sig, cur.lastrowid))
                c.execute("UPDATE tasks SET reminded_at=? WHERE id=?", (now, tid))
                audit(c, "系统", "task.remind", f"#{tid} -> {assignee}")
            if rows:
                c.commit(); notify_change()
            c.close()
        except Exception:
            pass

class BoundedServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128
    _sem = threading.BoundedSemaphore(max(8, MAX_CONCURRENT))
    def process_request(self, request, client_address):
        if not self._sem.acquire(timeout=5):
            try: request.close()
            except Exception: pass
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._sem.release(); raise
    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._sem.release()

class RedirectHandler(BaseHTTPRequestHandler):
    timeout = 15
    def log_message(self, *a): pass
    def _go(self):
        host = os.environ.get("HTTPS_HOST") or (self.headers.get("Host") or "").split(":")[0]
        loc = f"https://{host}:{HTTPS_PORT}{self.path}"
        body = b"HTTPS required"
        self.send_response(308)
        self.send_header("Location", loc)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD": self.wfile.write(body)
    do_GET = do_POST = do_HEAD = do_OPTIONS = _go

if __name__ == "__main__":
    db().close()
    threading.Thread(target=_task_reminder_loop, daemon=True).start()
    # HTTPS (default 8091). Put certs in tls/<your-hostname>/fullchain.pem + privkey.pem;
    # chosen by SNI. Without certs only HTTP runs.
    contexts = {}
    tls_dir = os.path.join(BASE, "tls")
    if os.path.isdir(tls_dir):
        for host in sorted(os.listdir(tls_dir)):
            cert = os.path.join(tls_dir, host, "fullchain.pem")
            key = os.path.join(tls_dir, host, "privkey.pem")
            if os.path.isfile(cert) and os.path.isfile(key):
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                ctx.load_cert_chain(cert, key)
                contexts[host] = ctx
    if contexts:
        default_ctx = next(iter(contexts.values()))
        def _sni(sock, name, _ctx):
            if name in contexts:
                sock.context = contexts[name]
        default_ctx.sni_callback = _sni
        https = BoundedServer(("0.0.0.0", HTTPS_PORT), H)
        https.socket = default_ctx.wrap_socket(https.socket, server_side=True)
        threading.Thread(target=https.serve_forever, daemon=True).start()
        print("https on", HTTPS_PORT, "for", ",".join(contexts), flush=True)
    _mode = HTTP_MODE
    if _mode == "auto":
        _mode = "redirect" if contexts else "serve"
    if _mode == "off" and contexts:
        print("http off (HTTPS only)", flush=True)
        threading.Event().wait()
    elif _mode == "redirect" and contexts:
        print("http redirect -> https on", HTTP_PORT, flush=True)
        BoundedServer(("0.0.0.0", HTTP_PORT), RedirectHandler).serve_forever()
    else:
        print("http on", HTTP_PORT, flush=True)
        BoundedServer(("0.0.0.0", HTTP_PORT), H).serve_forever()
