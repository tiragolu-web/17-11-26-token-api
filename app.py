from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import random
import re
import threading
import time
import uuid
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import requests
import urllib3
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from flask import Flask, g, request
from werkzeug.exceptions import HTTPException

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ[name])
    except (KeyError, ValueError):
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ[name])
    except (KeyError, ValueError):
        return default


IS_SERVERLESS = bool(os.environ.get("VERCEL") or os.environ.get("AWS_LAMBDA_FUNCTION_NAME")
                     or os.environ.get("NOW_REGION"))
_STATE_DIR = "/tmp" if IS_SERVERLESS else os.environ.get("STATE_DIR", ".")


CLIENT_SECRET = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
APP_ID = 100067

# OAuth endpoints: v2 (HMAC-signed, proven OB56) + v1 (legacy fallback)
OAUTH_V2_URL = "https://100067.connect.garena.com/api/v2/oauth/guest/token:grant"
OAUTH_URL    = "https://100067.connect.garena.com/oauth/guest/token/grant"
OAUTH_V2_UA  = "Dalvik/2.1.0 (Linux; U; Android 11; Poco M2102J20SG Build/RP1A.200720.012)"

INSPECT_URL = "https://100067.connect.garena.com/oauth/token/inspect"
RESOLVER_URL = "https://version.ggwhitehawk.com/live/ver.php"
PLAY_APP_ID = "com.dts.freefireth"

UNITY_VERSION = "2018.4.12f1"
USER_AGENT = "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)"

REQUEST_TIMEOUT = _env_float("REQUEST_TIMEOUT", 20.0)
LOGIN_TIMEOUT = _env_float("LOGIN_TIMEOUT", 25.0)
UPSTREAM_RETRIES = _env_int("UPSTREAM_RETRIES", 2)
RETRY_BACKOFF = _env_float("RETRY_BACKOFF", 0.3)

LIVE_CONFIG_TTL = _env_int("LIVE_CONFIG_TTL", 1800)
LIVE_CONFIG_RETRY_ON_FAIL = _env_int("LIVE_CONFIG_RETRY_ON_FAIL", 300)
LIVE_CONFIG_TIMEOUT = _env_float("LIVE_CONFIG_TIMEOUT", 6.0 if IS_SERVERLESS else 15.0)
LIVE_CONFIG_FILE = os.environ.get("LIVE_CONFIG_FILE", os.path.join(_STATE_DIR, "live_config.json"))
LIVE_CONFIG_AUTO = os.environ.get("LIVE_CONFIG_AUTO", "1") not in ("0", "false", "no")
REFRESH_MIN_INTERVAL = _env_int("REFRESH_MIN_INTERVAL", 15)

EVENT_TZ_OFFSET_HOURS = _env_float("EVENT_TZ_OFFSET_HOURS", 5.5)

TOKEN_CACHE_TTL = _env_int("TOKEN_CACHE_TTL", 300)
TOKEN_CACHE_MAX = _env_int("TOKEN_CACHE_MAX", 5000)

# ============ OB56 CRYPTO ============
AES_KEY = b"4>!?DMF*4U+:T$.4"
AES_IV  = b"tru1*eN!tIC.b}j~"

PROTOBUF_OFFSETS = (0, 64, 128, 256)
PLATFORM_ORDER = (4, 3, 1, 5, 6, 8, 11, 13, 2, 7, 9)

REQUESTS_PER_SEC  = _env_float("REQUESTS_PER_SEC", 12.0)
RATE_MAX_RETRIES  = _env_int("RATE_MAX_RETRIES", 4)
RATE_BACKOFF_BASE = _env_float("RATE_BACKOFF_BASE", 1.0)
RATE_BACKOFF_CAP  = _env_float("RATE_BACKOFF_CAP", 30.0)
RACE_MAX_WORKERS  = _env_int("RACE_MAX_WORKERS", 4)
GRANT_RETRIES     = _env_int("GRANT_RETRIES", 3)
GRANT_BACKOFF     = _env_float("GRANT_BACKOFF", 0.5)
DEVICE_ID_MODE    = os.environ.get("DEVICE_ID_MODE", "random")
REGION_FALLBACKS  = tuple(r.strip().upper() for r in os.environ.get(
    "REGION_FALLBACKS", "IND,BD,BR,US,SG,NA,SAC,ID,TH,EU,ME,PK,VN,RU").split(",") if r.strip())
RATE_MIN  = _env_float("RATE_MIN", 2.0)
RATE_MAX  = _env_float("RATE_MAX", 30.0)
AIMD_UP   = _env_float("AIMD_UP", 0.5)
AIMD_DOWN = _env_float("AIMD_DOWN", 0.5)
POOL_SIZE = _env_int("POOL_SIZE", 64)
REGION_MEMORY_TTL  = _env_int("REGION_MEMORY_TTL", 5 * 3600)
REGION_MEMORY_FILE = os.environ.get("REGION_MEMORY_FILE", os.path.join(_STATE_DIR, "region_memory.json"))

# ============ OB56 FALLBACKS ============
FALLBACK_RELEASE_VERSION = "OB56"
FALLBACK_CLIENT_VERSION  = "1.135.2"
FALLBACK_SERVER_URL      = "https://loginbp.ppmainecoonghj.com"
OB56_CLIENT_VERSION_CODE = "2019121489"    # used in field 83 for all regions


logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)-7s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("jwt")


_MSDK_UA_POOL = (
    "GarenaMSDK/4.0.30", "GarenaMSDK/4.0.28", "GarenaMSDK/4.0.27",
    "GarenaMSDK/4.0.26", "GarenaMSDK/4.0.25", "GarenaMSDK/4.0.24",
    "GarenaMSDK/4.0.22", "GarenaMSDK/4.0.19P9",
    "GarenaMSDK/4.0.30 (Android 10; en)", "GarenaMSDK/4.0.28 (Android 11; en)",
    "GarenaMSDK/4.0.27 (Android 12; en)", "GarenaMSDK/4.0.26 (Android 9; en)",
    "GarenaMSDK/4.0.25 (Android 13; en)", "GarenaMSDK/4.0.30 (Android 14; en)",
    "GarenaMSDK/4.0.19P9 (Android 8.1.0; en)",
    "GarenaMSDK/4.0.28 (Android 10; Xiaomi M2006C3LI; en; 320; 720x1600)",
    "GarenaMSDK/4.0.26 (Android 11; samsung SM-A125F; en; 320; 720x1600)",
    "GarenaMSDK/4.0.30 (Android 12; Xiaomi 220333QNY; en; 480; 1080x2400)",
    "GarenaMSDK/4.0.27 (Android 13; samsung SM-A145F; en; 480; 1080x2400)",
    "GarenaMSDK/4.0.25 (Android 9; OPPO CPH1931; en; 320; 720x1600)",
    "GarenaMSDK/4.0.24 (Android 10; vivo 1904; en; 320; 720x1544)",
    "GarenaMSDK/4.0.22 (Android 8.0.0; HUAWEI ANE-LX1; en; 480; 1080x2280)",
    "GarenaMSDK/4.0.30 (Android 11; realme RMX2185; en; 320; 720x1600)",
    "GarenaMSDK/4.0.28 (Android 12; motorola moto g(60); en; 400; 1080x2400)",
)


def _pick_msdk_ua() -> str:
    return random.choice(_MSDK_UA_POOL)


_MOBILE_PREFIXES = (
    (49, 36), (49, 37), (49, 44), (49, 204), (106, 192), (106, 219),
    (117, 192), (117, 198), (122, 160), (122, 161), (122, 176),
    (157, 32), (157, 34), (157, 42), (171, 60), (171, 76),
    (182, 64), (182, 68), (182, 76),
)


def _generate_mobile_ip() -> str:
    a, b = random.choice(_MOBILE_PREFIXES)
    return f"{a}.{b}.{random.randint(1, 254)}.{random.randint(1, 254)}"


def _event_time() -> str:
    tz = timezone(timedelta(hours=EVENT_TZ_OFFSET_HOURS))
    return datetime.now(tz).strftime("%Y-%m-%d %H:%M:%S")


def _jitter_storage(baseline: int, identity: str, field_name: str, pct: float = 0.20) -> int:
    day = int(time.time() / 86400)
    h = hashlib.sha256(f"storage:{identity}:{field_name}:{day}".encode()).digest()
    rng = random.Random(int.from_bytes(h[:4], "big"))
    return rng.randint(max(1, int(baseline * (1 - pct))), int(baseline * (1 + pct)))


def _jitter_loading(baseline: int) -> int:
    return random.randint(int(baseline * 0.60), int(baseline * 1.40))


class ApiError(Exception):
    def __init__(self, code: str, message: str, http: int = 400, details=None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.http = http
        self.details = details


def _json(body: dict, status: int = 200):
    return app.response_class(
        json.dumps(body, indent=2, ensure_ascii=False),
        status=status,
        mimetype="application/json",
    )


def ok(payload: dict):
    return _json({"success": True, **payload})


def fail(code: str, message: str, http: int = 400, details=None):
    body = {"success": False, "error": {"code": code, "message": message}}
    if details:
        body["error"]["details"] = details
    return _json(body, http)


def _varint(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        out.append(b | 0x80 if v else b)
        if not v:
            return bytes(out)


def _fvarint(field: int, value: int) -> bytes:
    return _varint((field << 3) | 0) + _varint(value)


def _fbytes(field: int, value) -> bytes:
    b = value.encode("utf-8") if isinstance(value, str) else bytes(value)
    return _varint((field << 3) | 2) + _varint(len(b)) + b


def encode_protobuf(fields: dict) -> bytes:
    out = bytearray()
    for f in sorted(fields):
        v = fields[f]
        if isinstance(v, bool):
            out.extend(_fvarint(f, int(v)))
        elif isinstance(v, int):
            out.extend(_fvarint(f, v))
        elif isinstance(v, (str, bytes, bytearray)):
            if len(v) == 0:
                continue
            out.extend(_fbytes(f, v))
        else:
            out.extend(_fbytes(f, str(v)))
    return bytes(out)


def _rvarint(buf: bytes, pos: int):
    v = s = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        v |= (b & 0x7F) << s
        if not (b & 0x80):
            return v, pos
        s += 7
        if s > 63:
            raise ValueError("varint")
    raise ValueError("eof")


def decode_protobuf(data: bytes) -> dict:
    out = {}
    pos = 0
    while pos < len(data):
        try:
            key, pos = _rvarint(data, pos)
        except Exception:
            break
        field = key >> 3
        wire = key & 7
        if field == 0:
            break
        try:
            if wire == 0:
                v, pos = _rvarint(data, pos)
            elif wire == 1:
                v = data[pos:pos + 8].hex(); pos += 8
            elif wire == 2:
                ln, pos = _rvarint(data, pos)
                if pos + ln > len(data):
                    break
                raw = data[pos:pos + ln]; pos += ln
                try:
                    v = raw.decode("utf-8")
                except Exception:
                    v = raw.hex()
            elif wire == 5:
                v = data[pos:pos + 4].hex(); pos += 4
            else:
                break
        except Exception:
            break
        if field in out:
            out[field] = out[field] + [v] if isinstance(out[field], list) else [out[field], v]
        else:
            out[field] = v
    return out


_JWT_RE = re.compile(rb"eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+")


def is_jwt(value) -> bool:
    if isinstance(value, (bytes, bytearray)):
        try:
            value = value.decode("utf-8", "ignore")
        except Exception:
            return False
    if not isinstance(value, str):
        return False
    return value.count(".") == 2 and value.startswith("eyJ") and len(value) > 60


def find_jwt_in_bytes(content: bytes):
    m = _JWT_RE.search(content)
    return m.group(0).decode("utf-8", "ignore") if m else None


def _unwrap_jwt(value):
    if isinstance(value, list):
        value = value[0] if value else ""
    if isinstance(value, (bytes, bytearray)):
        value = value.decode("utf-8", "ignore")
    return value


def decode_jwt_payload(token: str) -> dict:
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return {}
        p = parts[1]
        p += "=" * (-len(p) % 4)
        return json.loads(base64.urlsafe_b64decode(p))
    except Exception:
        return {}


NICK_KEY = bytes.fromhex("3165353839386363623864666464393231663962646561383438")


def decode_nickname(value):
    if not isinstance(value, str) or not value:
        return None
    try:
        raw = base64.b64decode(value + "=" * (-len(value) % 4))
    except Exception:
        return None
    out = bytes(c ^ NICK_KEY[i % len(NICK_KEY)] for i, c in enumerate(raw))
    try:
        return out.decode("utf-8")
    except UnicodeDecodeError:
        try:
            return out[:len(NICK_KEY)].decode("utf-8") + "…"
        except UnicodeDecodeError:
            return None


def aes_encrypt(plain: bytes) -> bytes:
    return AES.new(AES_KEY, AES.MODE_CBC, AES_IV).encrypt(pad(plain, AES.block_size))


_session = requests.Session()
_adapter = requests.adapters.HTTPAdapter(pool_connections=POOL_SIZE, pool_maxsize=POOL_SIZE, max_retries=0)
_session.mount("https://", _adapter)
_session.mount("http://", _adapter)


class AdaptiveLimiter:
    def __init__(self, rate):
        self._lock = threading.Lock()
        self.rate = max(RATE_MIN, float(rate))
        self.cap = self.rate
        self.tokens = self.rate
        self.updated = time.monotonic()
        self.cooldown_until = 0.0

    def acquire(self):
        while True:
            with self._lock:
                now = time.monotonic()
                if now < self.cooldown_until:
                    sleep_for = self.cooldown_until - now
                else:
                    self.tokens = min(self.cap, self.tokens + (now - self.updated) * self.rate)
                    self.updated = now
                    if self.tokens >= 1:
                        self.tokens -= 1
                        return
                    sleep_for = (1 - self.tokens) / self.rate
            time.sleep(min(sleep_for, 2.0))

    def on_ok(self):
        with self._lock:
            self.rate = min(RATE_MAX, self.rate + AIMD_UP)
            self.cap = max(self.cap, self.rate)

    def on_429(self, retry_after):
        with self._lock:
            self.rate = max(RATE_MIN, self.rate * AIMD_DOWN)
            self.cooldown_until = max(self.cooldown_until,
                                      time.monotonic() + (retry_after or RATE_BACKOFF_BASE))


_limiters = {}
_lim_lock = threading.Lock()


def _host_of(url):
    return url.split("://", 1)[-1].split("/", 1)[0]


def _limiter_for(url):
    host = _host_of(url)
    with _lim_lock:
        lim = _limiters.get(host)
        if lim is None:
            lim = AdaptiveLimiter(REQUESTS_PER_SEC)
            _limiters[host] = lim
        return lim


def _retry_after_secs(resp):
    try:
        ra = resp.headers.get("Retry-After")
        if ra:
            return min(RATE_BACKOFF_CAP, float(ra))
    except (TypeError, ValueError):
        pass
    return None


def http_request(method: str, url: str, retries: int = RATE_MAX_RETRIES, **kwargs):
    kwargs.setdefault("timeout", REQUEST_TIMEOUT)
    kwargs.setdefault("verify", False)
    lim = _limiter_for(url)
    last = None
    for attempt in range(max(1, retries)):
        lim.acquire()
        try:
            r = _session.request(method, url, **kwargs)
        except requests.RequestException as e:
            last = e
            if attempt < retries - 1:
                time.sleep(RETRY_BACKOFF * (attempt + 1))
            continue
        if r.status_code == 429 or r.status_code >= 500:
            last = r
            ra = _retry_after_secs(r)
            delay = ra if ra is not None else min(RATE_BACKOFF_CAP, RATE_BACKOFF_BASE * (2 ** attempt))
            delay += random.uniform(0, delay * 0.3)
            if r.status_code == 429:
                lim.on_429(ra)
            if attempt < retries - 1:
                time.sleep(delay)
                continue
            return r
        lim.on_ok()
        return r
    if isinstance(last, Exception):
        raise last
    return last


class TTLCache:
    def __init__(self, max_size: int, ttl: float):
        self._max = max_size
        self._ttl = ttl
        self._data: OrderedDict = OrderedDict()
        self._lock = threading.Lock()

    def get(self, key):
        with self._lock:
            entry = self._data.get(key)
            if entry is None:
                return None
            ts, val = entry
            if time.monotonic() - ts > self._ttl:
                self._data.pop(key, None)
                return None
            self._data.move_to_end(key)
            return val

    def set(self, key, value):
        with self._lock:
            self._data[key] = (time.monotonic(), value)
            self._data.move_to_end(key)
            while len(self._data) > self._max:
                self._data.popitem(last=False)

    def __len__(self):
        return len(self._data)


class LiveConfig:
    def __init__(self):
        self.release_version = FALLBACK_RELEASE_VERSION
        self.client_version = FALLBACK_CLIENT_VERSION
        self.server_url = FALLBACK_SERVER_URL
        self.fetched_at = 0.0
        self.last_attempt_at = 0.0
        self.last_change_at = 0.0
        self.change_count = 0
        self.refresh_count = 0
        self.fail_count = 0
        self.source = "static"
        self._lock = threading.Lock()
        self._refresh_lock = threading.Lock()
        self._fetching = False
        self._load()

    def _load(self):
        try:
            with open(LIVE_CONFIG_FILE, "r", encoding="utf-8") as f:
                d = json.load(f)
        except (OSError, ValueError):
            return
        rv, cv, su = d.get("release_version"), d.get("client_version"), d.get("server_url")
        if rv and cv and su:
            self.release_version = rv
            self.client_version = cv
            self.server_url = su.rstrip("/")
            self.fetched_at = float(d.get("fetched_at") or 0.0)
            self.last_change_at = float(d.get("last_change_at") or 0.0)
            self.source = "cached"
            log.info("live-config loaded from disk rel=%s client=%s server=%s (age=%ss)",
                     rv, cv, su, int(time.time() - self.fetched_at) if self.fetched_at else "?")

    def _save(self):
        tmp = f"{LIVE_CONFIG_FILE}.tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({
                    "release_version": self.release_version,
                    "client_version": self.client_version,
                    "server_url": self.server_url,
                    "fetched_at": self.fetched_at,
                    "last_change_at": self.last_change_at,
                }, f)
            os.replace(tmp, LIVE_CONFIG_FILE)
        except OSError as e:
            log.debug("live-config save failed: %s", e)

    def snapshot(self) -> dict:
        with self._lock:
            now = time.time()
            if self.last_attempt_at > self.fetched_at and self.last_attempt_at > 0:
                next_in = max(0, int(self.last_attempt_at + LIVE_CONFIG_RETRY_ON_FAIL - now))
            elif self.fetched_at:
                next_in = max(0, int(self.fetched_at + LIVE_CONFIG_TTL - now))
            else:
                next_in = 0
            return {
                "release_version": self.release_version,
                "client_version": self.client_version,
                "server_url": self.server_url,
                "fetched_at": self.fetched_at,
                "last_attempt_at": self.last_attempt_at,
                "last_change_at": self.last_change_at,
                "next_refresh_in_sec": next_in,
                "source": self.source,
                "stats": {"refreshes": self.refresh_count, "changes": self.change_count,
                          "failures": self.fail_count},
            }

    def get(self) -> dict:
        with self._lock:
            fetched_at, last_attempt = self.fetched_at, self.last_attempt_at
        now = time.time()
        if fetched_at > 0 and (now - fetched_at) < LIVE_CONFIG_TTL:
            return self.snapshot()
        if last_attempt > fetched_at and (now - last_attempt) < LIVE_CONFIG_RETRY_ON_FAIL:
            return self.snapshot()
        if self._refresh_lock.acquire(blocking=False):
            try:
                self._refresh()
            finally:
                self._refresh_lock.release()
        return self.snapshot()

    def force_refresh(self) -> dict:
        with self._lock:
            before = self.fetched_at
        if not self._refresh_lock.acquire(timeout=LIVE_CONFIG_TIMEOUT + 5):
            return self.snapshot()
        try:
            if self.fetched_at <= before:
                self._refresh()
        finally:
            self._refresh_lock.release()
        return self.snapshot()

    def run_scheduler(self):
        self.force_refresh()
        while True:
            try:
                due = self.snapshot()["next_refresh_in_sec"]
                time.sleep(max(REFRESH_MIN_INTERVAL, min(due or REFRESH_MIN_INTERVAL, LIVE_CONFIG_TTL)))
                if self._refresh_lock.acquire(timeout=LIVE_CONFIG_TIMEOUT + 5):
                    try:
                        self._refresh()
                    finally:
                        self._refresh_lock.release()
            except Exception as e:
                log.debug("live-config scheduler tick error: %s", e)
                time.sleep(REFRESH_MIN_INTERVAL)

    def _refresh(self):
        self._fetching = True
        try:
            fresh = self._fetch()
            now = time.time()
            real_change = False
            prev = None
            with self._lock:
                self.refresh_count += 1
                if fresh:
                    prev = (self.release_version, self.client_version, self.server_url)
                    new = (fresh["release_version"], fresh["client_version"], fresh["server_url"])
                    fallback = (FALLBACK_RELEASE_VERSION, FALLBACK_CLIENT_VERSION, FALLBACK_SERVER_URL)
                    real_change = new != prev and prev != fallback
                    self.release_version, self.client_version, self.server_url = new
                    self.source = "live"
                    self.fetched_at = now
                    if real_change:
                        self.last_change_at = now
                        self.change_count += 1
                else:
                    self.fail_count += 1
                self.last_attempt_at = now
            if fresh:
                self._save()
                if real_change:
                    log.warning("live-config CHANGED rel=%s->%s client=%s->%s server=%s",
                                prev[0], fresh["release_version"], prev[1], fresh["client_version"],
                                fresh["server_url"])
                else:
                    log.info("live-config ok rel=%s client=%s server=%s",
                             fresh["release_version"], fresh["client_version"], fresh["server_url"])
            else:
                log.warning("live-config refresh failed; keeping %s values, retry in %ss",
                            self.source, LIVE_CONFIG_RETRY_ON_FAIL)
        finally:
            self._fetching = False

    def _fetch(self):
        try:
            params = {
                "version": self.client_version or FALLBACK_CLIENT_VERSION,
                "lang": "en", "device": "android", "channel": "android",
                "appstore": "googleplay", "region": "IND",
                "whitelist_version": "1.3.0", "whitelist_sp_version": "1.0.0",
                "device_name": "google G011A",
            }
            r = http_request("GET", RESOLVER_URL, params=params, timeout=LIVE_CONFIG_TIMEOUT)
            r.raise_for_status()
            data = r.json()
            server_url = (data.get("server_url") or "").rstrip("/")
            rel_ver = data.get("latest_release_version") or ""
            client_ver = (data.get("remote_version") or self._play_version()
                          or self.client_version or FALLBACK_CLIENT_VERSION)
            if not server_url or not rel_ver:
                log.warning("live-config: empty server_url or release_version")
                return None
            return {"release_version": rel_ver, "client_version": client_ver,
                    "server_url": server_url}
        except Exception as e:
            log.warning("live-config fetch failed: %s", e)
            return None

    def _play_version(self):
        try:
            from google_play_scraper import app as store_lookup
        except ImportError:
            return None
        try:
            return store_lookup(PLAY_APP_ID, lang="fr", country="fr")["version"]
        except Exception as e:
            log.warning("play store lookup failed: %s", e)
            return None


live_config = LiveConfig()


# ============ OAuth: v2 (OB56 proven) then v1 (fallback) ============

def _oauth_v2(uid: str, password: str):
    """v2 HMAC-signed JSON flow — proven 3/3 for OB56."""
    body = json.dumps({
        "uid": int(uid) if uid.isdigit() else uid,
        "password": password,
        "response_type": "token",
        "client_type": 2,
        "client_id": APP_ID,
        "client_secret": CLIENT_SECRET,
    }, separators=(",", ":"))
    sig = hmac.new(bytes.fromhex(CLIENT_SECRET), body.encode(), hashlib.sha256).hexdigest()
    headers = {
        "User-Agent": OAUTH_V2_UA,
        "Authorization": f"Signature {sig}",
        "Content-Type": "application/json; charset=utf-8",
        "Accept": "application/json",
    }
    r = http_request("POST", OAUTH_V2_URL, data=body, headers=headers)
    if r.status_code != 200:
        return None, None, f"v2 HTTP {r.status_code}: {r.content[:80].decode('latin1','replace').strip()}"
    try:
        d = r.json()
    except ValueError:
        return None, None, "v2 non-JSON"
    if d.get("code") != 0:
        return None, None, f"v2 code={d.get('code')}: {str(d)[:120]}"
    inner = d.get("data") or {}
    at, oid = inner.get("access_token"), inner.get("open_id")
    if at and oid:
        return at, oid, None
    return None, None, "v2 missing access_token/open_id"


def _oauth_v1(uid: str, password: str):
    """v1 flat-JSON form-encoded flow — legacy fallback."""
    payload = {
        "uid": uid,
        "password": password,
        "response_type": "token",
        "client_type": "2",
        "client_secret": CLIENT_SECRET,
        "client_id": str(APP_ID),
    }
    headers = {
        "User-Agent": _pick_msdk_ua(),
        "Accept": "application/json",
        "Accept-Encoding": "gzip",
        "Connection": "Keep-Alive",
    }
    r = http_request("POST", OAUTH_URL, data=payload, headers=headers)
    if r.status_code != 200:
        return None, None, f"v1 HTTP {r.status_code}: {r.content[:80].decode('latin1','replace').strip()}"
    try:
        d = r.json()
    except ValueError:
        return None, None, "v1 non-JSON"
    at, oid = d.get("access_token"), d.get("open_id")
    if at and oid:
        return at, oid, None
    err = {k: d.get(k) for k in ("error", "error_description", "error_code", "msg", "message", "status")
           if k in d} or d
    return None, None, f"v1 err: {err}"


def grant_access_token(uid: str, password: str):
    """Try v2 first (OB56 proven), then v1 (legacy fallback)."""
    last_err = None
    for attempt in range(GRANT_RETRIES):
        at, oid, err = _oauth_v2(uid, password)
        if at and oid:
            log.debug("grant: v2 ok")
            return at, oid
        last_err = err or "v2 unknown error"
        at, oid, err = _oauth_v1(uid, password)
        if at and oid:
            log.info("grant: v2 failed (%s), v1 ok", last_err[:60])
            return at, oid
        last_err = f"{last_err} | {err or 'v1 unknown error'}"
        if attempt < GRANT_RETRIES - 1:
            time.sleep(GRANT_BACKOFF * (attempt + 1))
    raise ApiError("oauth_failed",
                   f"token grant failed after {GRANT_RETRIES} tries: {last_err}", 502)


def inspect_access_token(access_token: str):
    r = http_request(
        "GET", f"{INSPECT_URL}?token={access_token}",
        headers={"User-Agent": _pick_msdk_ua(), "Accept": "application/json"},
    )
    if r.status_code != 200:
        raise ApiError("inspect_failed", f"inspect HTTP {r.status_code}", 502)
    try:
        data = r.json()
    except ValueError:
        raise ApiError("inspect_failed", "inspect returned non-JSON", 502)

    inner = data.get("data", {}) if isinstance(data.get("data"), dict) else {}

    open_id = (
        data.get("open_id") or inner.get("open_id")
        or inner.get("uid") or data.get("uid")
    )
    if not open_id:
        raise ApiError("inspect_failed", "no open_id in inspect response", 502)

    platform = (
        data.get("main_active_platform") or data.get("login_platform")
        or data.get("platform") or inner.get("main_active_platform")
        or inner.get("login_platform") or inner.get("platform") or 4
    )
    try:
        platform = int(platform)
    except (TypeError, ValueError):
        platform = 4

    region = (
        data.get("region") or inner.get("region")
        or data.get("country_code") or inner.get("country_code") or "SG"
    )
    return str(open_id), platform, str(region)


def gen_device_id(seed=None):
    if DEVICE_ID_MODE == "static":
        return "Google|00000000-0000-0000-0000-000000000000"
    if DEVICE_ID_MODE == "per_uid" and seed:
        h = hashlib.md5(("ffvault|" + str(seed)).encode()).hexdigest()
        u = f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"
        return "Google|" + u
    return "Google|" + str(uuid.uuid4())


# ============ OB56 MajorLogin payload ============

def _build_login_body(open_id: str, access_token: str, platform: int,
                      region: str, client_version: str) -> dict:
    """OB56 device profiles per region family. Only safe storage fields jitter;
    integrity-sensitive blobs stay at captured values."""
    region_norm = (region or "").strip().upper()
    is_india = region_norm in ("IN", "IND")
    client_ip = _generate_mobile_ip()
    seed = open_id or "seed"
    device_uuid = gen_device_id(open_id)

    if is_india:
        a_raw = hashlib.sha256(f"scoped-a:{seed}".encode()).digest()[:16]
        b_raw = hashlib.sha256(f"scoped-b:{seed}".encode()).digest()[:16]
        a = base64.urlsafe_b64encode(a_raw).decode().rstrip("=")
        b = base64.urlsafe_b64encode(b_raw).decode().rstrip("=")
        package_root  = f"/data/app/~~{a}==/com.garena.game.ffi-{b}=="
        library_token = hashlib.md5(f"lib-in:{seed}".encode()).hexdigest()
        ext_total, int_total = 108009, 5023
        ext_avail  = _jitter_storage(3859, seed, "ext_avail")
        disk_avail = _jitter_storage(3987, seed, "disk_avail")
        loading    = _jitter_loading(9570)
        return {
            3: _event_time(), 4: "free fire", 5: 1, 7: client_version,
            8: "Android OS 14 / API-34 (UP1A.231005.007/E156BXXS6AYD4)",
            9: "Handheld", 10: "airtel", 11: "CarrierDataNetwork",
            12: 2340, 13: 1080, 14: "295", 15: "ARM64 FP ASIMD AES | 2200 | 8",
            16: 5586, 17: "Mali-G57 MC2", 18: "OpenGL ES 3.2 v1.r38p1",
            19: device_uuid, 20: client_ip, 21: "en", 22: open_id,
            23: str(platform), 24: "Handheld", 25: "samsung SM-A155F", 26: "IND",
            29: access_token, 30: 1, 41: "airtel", 42: "4G",
            57: "7428b253defc164018c604a1ebbfebdf",
            60: ext_total, 61: ext_avail, 62: int_total, 64: disk_avail,
            65: ext_total, 66: disk_avail, 67: ext_total,
            70: 4, 73: 3, 74: f"{package_root}/lib/arm64", 76: 3,
            77: f"{library_token}|{package_root}/base.apk", 78: 3, 79: 2, 81: "64",
            83: OB56_CLIENT_VERSION_CODE,          # ← OB56 client_version_code
            85: 3, 86: "OpenGLES2", 87: 8191, 88: 4,
            90: "Coimbatore", 91: "TN", 92: loading, 93: "android",
            94: "KqsHT54jON6bxITmlrRyOrXWBqKqZ4BoqPzT/mhtriAfRt2dt7gC8pnAJfj11alcEUA5sD8BshSYQhxXT9RFmU6YzcI1FKK4MwxJcF4+kvelPD1H",
            95: 111207, 96: '{"cur_rate":null,"support_etc2":false}', 97: 1,
            99: str(platform), 100: str(platform), 104: 11921, 105: 1,
            106: "https://dl-tata.freefireind.in/live/ABHotUpdates/|https://core-tata.freefireind.in/live/ABHotUpdates/|dff941d41e6e3a9e76f05ed71fdc8d87",
            107: "1.6168622e0868ddbd",
        }

    lib_raw       = hashlib.sha256(f"lib:{seed}".encode()).digest()
    package_hash  = base64.urlsafe_b64encode(lib_raw).decode().rstrip("=")[:24]
    library_token = hashlib.md5(seed.encode()).hexdigest()
    ext_total, int_total = 23221, 2176
    ext_avail  = _jitter_storage(1987, seed, "ext_avail")
    disk_avail = _jitter_storage(2032, seed, "disk_avail")
    loading    = _jitter_loading(24034)
    return {
        3: _event_time(), 4: "free fire", 5: 1, 7: client_version,
        8: "Android OS 10 / API-29 (QP1A.190711.020/V12.0.26.0.QCDINXM)",
        9: "Handheld", 10: "airtel", 11: "CarrierDataNetwork",
        12: 1600, 13: 720, 14: "320", 15: "ARMv7 VFPv3 NEON | 2001 | 8",
        16: 1777, 17: "PowerVR Rogue GE8320", 18: "OpenGL ES 3.2 build 1.11@5425693",
        19: device_uuid, 20: client_ip, 21: "en", 22: open_id,
        23: str(platform), 24: "Handheld", 25: "Xiaomi M2006C3LI", 26: str(region),
        29: access_token, 30: 1, 41: "airtel", 42: "4G",
        57: "1ac4b80ecf0478a44203bf8fac6120f5",
        60: ext_total, 61: ext_avail, 62: int_total, 64: disk_avail,
        65: ext_total, 66: disk_avail, 67: ext_total,
        70: 4, 73: 1, 74: f"/data/app/com.dts.freefireth-{package_hash}==/lib/arm", 76: 1,
        77: f"{library_token}|/data/app/com.dts.freefireth-{package_hash}==/base.apk",
        78: 6, 79: 1, 81: "32",
        83: OB56_CLIENT_VERSION_CODE,          # ← OB56 client_version_code
        85: 3, 86: "OpenGLES2",
        87: 3071, 88: 4, 92: loading, 93: "3rd_party",
        94: "KqsHT4xvNVxxRhmdQQ9rafvYD62Jnl4/dYoAFXws+2YboihORXzLSKay5lHlCKz0QuuMJENIArU17V/nyXDqwv0nzeOIeuGMCaeDdXRtrSceFzUE",
        95: 111207, 96: '{"cur_rate":null,"support_etc2":false}', 97: 1,
        99: str(platform), 100: str(platform),
        102: bytes.fromhex("41524646575f580534"),
        104: 90768, 105: 1,
        106: "https://dl-bs.ggpolarbear.com/live/ABHotUpdates/|https://core-bs.ggpolarbear.com/live/ABHotUpdates/|ac2c27398b1d5d95a4b6b6e04fa94066",
        107: "1.7808b26c4b1c200c",
    }


def _parse_major_login_response(content: bytes) -> dict:
    for offset in PROTOBUF_OFFSETS:
        if offset >= len(content):
            continue
        fields = decode_protobuf(content[offset:])

        token_raw = fields.get(8)
        if token_raw is not None:
            token_str = _unwrap_jwt(token_raw)
            if is_jwt(token_str):
                region = fields.get(2)
                client_url = fields.get(10)
                account_id = fields.get(1)
                return {
                    "token": token_str,
                    "region": region if isinstance(region, str) and region else None,
                    "client_url": client_url if isinstance(client_url, str) and client_url else None,
                    "account_id": account_id if isinstance(account_id, int) else None,
                }

    jwt = find_jwt_in_bytes(content)
    if jwt:
        return {"token": jwt, "region": None, "client_url": None, "account_id": None}

    top = sorted(decode_protobuf(content[:512]).keys())
    raise ApiError(
        "login_failed",
        "no JWT in MajorLogin response",
        502,
        details={"top_level_fields": top, "sample": content[:64].hex()},
    )


def _major_login_attempt(open_id: str, access_token: str, platform: int,
                         region: str, live: dict) -> dict:
    server = live["server_url"].rstrip("/")
    host = server.split("://", 1)[-1].split("/", 1)[0]

    body = _build_login_body(open_id, access_token, platform, region, live["client_version"])
    encrypted = aes_encrypt(encode_protobuf(body))

    headers = {
        "Host": host,
        "User-Agent": USER_AGENT,
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "X-GA-SV": str(int(time.time())),
        "Authorization": "Bearer",
        "X-GA": "v1 1",
        "ReleaseVersion": live["release_version"],
        "Content-Type": "application/x-www-form-urlencoded",   # ← OB56 (was octet-stream)
        "X-Unity-Version": UNITY_VERSION,
        "Connection": "Keep-Alive",
        "Content-Length": str(len(encrypted)),
    }
    r = http_request(
        "POST", f"{server}/MajorLogin",
        headers=headers, data=encrypted,
        timeout=LOGIN_TIMEOUT, retries=1,
    )
    if r.status_code != 200:
        body = r.content[:80].decode("latin1", "replace").strip()
        raise ApiError("login_failed", f"HTTP {r.status_code}: {body}", 502)
    if len(r.content) < 8:
        raise ApiError("login_failed", "response too short", 502)
    return _parse_major_login_response(r.content)


VERSION_ERROR_MARKERS = (
    "VERSION_NOT_ALLOW", "USING_VERSION", "OUT_OF_DATE", "OUTOFDATE",
    "VERSION_INVALID", "INVALID_VERSION", "NEED_UPDATE", "FORCE_UPDATE",
)


def _looks_like_version_error(attempts: dict) -> bool:
    for msg in attempts.values():
        m = str(msg or "").upper()
        if any(marker in m for marker in VERSION_ERROR_MARKERS):
            return True
    return False


def major_login(open_id: str, access_token: str, platform: int, region: str,
                sweep: bool = True, _version_retry: bool = True) -> dict:
    live = live_config.get()
    attempts = {}

    if sweep:
        regions = []
        for r in [region] + list(REGION_FALLBACKS):
            r = (r or "").strip().upper()
            if r and r not in regions:
                regions.append(r)
    else:
        regions = [region]

    for reg in regions:
        try:
            result = _major_login_attempt(open_id, access_token, platform, reg, live)
            log.info("major_login ok platform=%s region=%s", platform, reg)
            return result
        except ApiError as e:
            attempts[f"{reg}/p{platform}"] = e.message
            if "INVALID_PLATFORM" in (e.message or ""):
                break
        except Exception as e:
            attempts[f"{reg}/p{platform}"] = type(e).__name__

    remaining = [p for p in PLATFORM_ORDER if p != platform]
    done = threading.Event()
    winner = [None]
    lock = threading.Lock()

    def worker(p: int):
        if done.is_set():
            return
        try:
            result = _major_login_attempt(open_id, access_token, p, region, live)
            with lock:
                attempts[p] = "ok"
                if winner[0] is None:
                    winner[0] = result
                    done.set()
        except ApiError as e:
            with lock:
                attempts[p] = e.message
        except Exception as e:
            with lock:
                attempts[p] = type(e).__name__

    with ThreadPoolExecutor(max_workers=max(1, min(len(remaining), RACE_MAX_WORKERS))) as pool:
        futures = [pool.submit(worker, p) for p in remaining]
        for f in futures:
            try:
                f.result(timeout=LOGIN_TIMEOUT + 5)
            except Exception:
                pass

    if winner[0]:
        log.info("major_login race ok tried=%d", len(attempts))
        return winner[0]

    if _version_retry and _looks_like_version_error(attempts):
        before_client = live.get("client_version")
        before_rel = live.get("release_version")
        fresh = live_config.force_refresh()
        if (fresh.get("client_version") != before_client
                or fresh.get("release_version") != before_rel):
            log.info("major_login: version rejected -> forced live-config refresh "
                     "(client %s->%s, rel %s->%s), retrying once",
                     before_client, fresh.get("client_version"),
                     before_rel, fresh.get("release_version"))
            return major_login(open_id, access_token, platform, region,
                               sweep=sweep, _version_retry=False)
        log.warning("major_login: version rejected but resolver has no newer build "
                    "(client=%s) — resolver not updated yet", before_client)

    raise ApiError(
        "platform_error",
        "MajorLogin rejected all platform types",
        502,
        details={"region": region, "attempts": attempts},
    )


def validate_uid(raw) -> str:
    if not raw or not raw.strip():
        raise ApiError("missing_uid", "uid is required", 400)
    raw = raw.strip()
    if not raw.isdigit():
        raise ApiError("invalid_uid", "uid must be numeric", 400)
    return raw


def validate_password(raw) -> str:
    if not raw:
        raise ApiError("missing_password", "password is required", 400)
    return raw


def validate_token(raw) -> str:
    if not raw or not raw.strip():
        raise ApiError("missing_token", "token is required", 400)
    raw = raw.strip()
    if len(raw) < 20:
        raise ApiError("invalid_token", "token looks malformed", 400)
    return raw


_token_cache = TTLCache(TOKEN_CACHE_MAX, TOKEN_CACHE_TTL)


class RegionMemory:
    def __init__(self, path, ttl):
        self.path, self.ttl = path, ttl
        self._lock = threading.Lock()
        self._data = {}
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                self._data = json.load(f)
        except (OSError, ValueError):
            self._data = {}

    def get(self, key):
        with self._lock:
            e = self._data.get(key)
            if not e:
                return None
            if time.time() - e.get("ts", 0) > self.ttl:
                self._data.pop(key, None)
                return None
            return e.get("region")

    def set(self, key, region):
        with self._lock:
            self._data[key] = {"region": region, "ts": time.time()}
            self._flush()

    def clear(self):
        with self._lock:
            self._data = {}
            self._flush()

    def _flush(self):
        try:
            with open(self.path, "w", encoding="utf-8") as f:
                json.dump(self._data, f)
        except OSError:
            pass


REGION_MEMORY = RegionMemory(REGION_MEMORY_FILE, REGION_MEMORY_TTL)
_inflight_lock = threading.Lock()
_inflight: dict[str, threading.Event] = {}


def _cached_or_fetch(cache_key: str, fetcher):
    cached = _token_cache.get(cache_key)
    if cached is not None:
        log.debug("cache hit %s…", cache_key[:16])
        return cached

    with _inflight_lock:
        event = _inflight.get(cache_key)
        if event is None:
            event = threading.Event()
            _inflight[cache_key] = event
            is_leader = True
        else:
            is_leader = False

    if is_leader:
        try:
            result = fetcher()
            _token_cache.set(cache_key, result)
            return result
        finally:
            with _inflight_lock:
                _inflight.pop(cache_key, None)
            event.set()

    event.wait(timeout=LOGIN_TIMEOUT + 10)
    cached = _token_cache.get(cache_key)
    if cached is not None:
        return cached
    return fetcher()


def fetch_jwt_for_guest(uid: str, password: str, region_override: str = None) -> dict:
    cache_key = f"guest:{uid}:{hashlib.sha256(password.encode()).hexdigest()[:16]}:{region_override or ''}"

    def _do():
        access_token, _ = grant_access_token(uid, password)
        open_id, platform, region = inspect_access_token(access_token)
        if region_override:
            ml = major_login(open_id, access_token, platform, region_override, sweep=False)
        else:
            start = REGION_MEMORY.get(open_id) or region
            ml = major_login(open_id, access_token, platform, start, sweep=True)
            if ml.get("region"):
                REGION_MEMORY.set(open_id, ml["region"])
        return {
            "jwt": ml["token"],
            "region": ml.get("region"),
            "client_url": ml.get("client_url"),
            "account_id": ml.get("account_id"),
            "access_token": access_token,
        }

    return _cached_or_fetch(cache_key, _do)


def fetch_jwt_for_token(access_token: str, region_override: str = None) -> dict:
    cache_key = f"token:{access_token[:32]}:{region_override or ''}"

    def _do():
        open_id, platform, region = inspect_access_token(access_token)
        if region_override:
            ml = major_login(open_id, access_token, platform, region_override, sweep=False)
        else:
            start = REGION_MEMORY.get(open_id) or region
            ml = major_login(open_id, access_token, platform, start, sweep=True)
            if ml.get("region"):
                REGION_MEMORY.set(open_id, ml["region"])
        return {
            "jwt": ml["token"],
            "region": ml.get("region"),
            "client_url": ml.get("client_url"),
            "account_id": ml.get("account_id"),
            "access_token": access_token,
        }

    return _cached_or_fetch(cache_key, _do)


def format_token_result(result: dict) -> dict:
    payload = decode_jwt_payload(result["jwt"])

    region = (
        payload.get("lock_region")
        or payload.get("noti_region")
        or result.get("region")
        or ""
    )

    account_id = result.get("account_id")
    if account_id is None:
        account_id = payload.get("account_id", "")
    account_id = str(account_id) if account_id != "" else ""

    nickname = None
    if isinstance(payload, dict) and isinstance(payload.get("nickname"), str):
        nickname = decode_nickname(payload["nickname"])
        if nickname:
            payload["nickname_raw"] = payload["nickname"]
            payload["nickname"] = nickname

    return {
        "region": region,
        "url": result.get("client_url") or "",
        "nickname": nickname,
        "token": result["jwt"],
        "token_access": result["access_token"],
        "account_id": account_id,
        "decoded": payload,
    }


app = Flask(__name__)
application = app  # WSGI entrypoint required by Vercel
app.url_map.strict_slashes = False
BOOT_TIME = time.time()


@app.before_request
def _init_request():
    g.rid = uuid.uuid4().hex[:12]
    g.t0 = time.time()


@app.after_request
def _finalize(resp):
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Access-Control-Allow-Methods"] = "GET, OPTIONS"
    resp.headers["Access-Control-Allow-Headers"] = "*"
    resp.headers["X-Request-ID"] = getattr(g, "rid", "")
    t0 = getattr(g, "t0", None)
    if t0:
        resp.headers["X-Response-Time"] = f"{int((time.time() - t0) * 1000)}ms"
    return resp


@app.route("/", methods=["GET"])
def home():
    live = live_config.get()
    return ok({
        "service": "Free Fire JWT Generator",
        "release_version": live["release_version"],
        "client_version": live["client_version"],
        "server_url": live["server_url"],
        "config_source": live["source"],
        "usage": {
            "guest": {
                "endpoint": "GET /api/public/token",
                "params": {"uid": "numeric", "password": "string"},
                "example": "/api/public/token?uid=8445523999&password=xxx",
            },
            "access_token": {
                "endpoint": "GET /api/public/token",
                "params": {"access_token": "Garena access token"},
                "example": "/api/public/token?access_token=xxx",
            },
        },
        "response_fields": {
            "region": "lock region from JWT payload",
            "url": "client URL from MajorLogin response",
            "token": "JWT string",
            "token_access": "Garena access token",
            "account_id": "account id from MajorLogin response",
        },
        "endpoints": {
            "/": "this guide",
            "/api/public/token": "unified: uid+password OR access_token",
            "/guest": "JWT via UID + password",
            "/access_token": "JWT via Garena access token",
            "/live-config": "current resolved versions (?force=1 to refresh)",
            "/health": "uptime + stats",
        },
    })


@app.route("/health", methods=["GET"])
def health():
    live = live_config.get()
    return ok({
        "uptime_sec": round(time.time() - BOOT_TIME, 1),
        "release_version": live["release_version"],
        "client_version": live["client_version"],
        "server_url": live["server_url"],
        "config_source": live["source"],
        "config_age_sec": round(time.time() - live["fetched_at"], 1) if live["fetched_at"] else 0,
        "token_cache_size": len(_token_cache),
    })


@app.route("/live-config", methods=["GET"])
def live_config_endpoint():
    if request.args.get("force") in ("1", "true", "yes"):
        return ok(live_config.force_refresh())
    return ok(live_config.get())


@app.route("/api/public/token", methods=["GET", "OPTIONS"])
def api_public_token():
    if request.method == "OPTIONS":
        return ("", 204)

    uid = request.args.get("uid")
    password = request.args.get("password")
    token = (
        request.args.get("access_token")
        or request.args.get("token")
        or request.args.get("at")
    )

    try:
        if uid and password:
            uid_v = validate_uid(uid)
            password_v = validate_password(password)
            log.info("[%s] guest uid=%s", g.rid, uid_v)
            result = fetch_jwt_for_guest(uid_v, password_v, request.args.get("region"))
            return ok(format_token_result(result))

        if token:
            token_v = validate_token(token)
            log.info("[%s] token %s…", g.rid, token_v[:20])
            result = fetch_jwt_for_token(token_v, request.args.get("region"))
            return ok(format_token_result(result))

        raise ApiError(
            "missing_input",
            "provide either (uid + password) or access_token",
            400,
            details={
                "guest": "/api/public/token?uid=<uid>&password=<password>",
                "token": "/api/public/token?access_token=<access_token>",
            },
        )
    except ApiError as e:
        log.info("[%s] error %s: %s", g.rid, e.code, e.message)
        return fail(e.code, e.message, e.http, e.details)
    except Exception:
        log.exception("[%s] unhandled", g.rid)
        return fail("internal_error", "internal server error", 500)


@app.route("/guest", methods=["GET", "OPTIONS"])
def guest():
    if request.method == "OPTIONS":
        return ("", 204)
    try:
        uid = validate_uid(request.args.get("uid"))
        password = validate_password(request.args.get("password"))
        log.info("[%s] guest uid=%s", g.rid, uid)
        result = fetch_jwt_for_guest(uid, password, request.args.get("region"))
        return ok(format_token_result(result))
    except ApiError as e:
        log.info("[%s] error %s: %s", g.rid, e.code, e.message)
        return fail(e.code, e.message, e.http, e.details)
    except Exception:
        log.exception("[%s] unhandled", g.rid)
        return fail("internal_error", "internal server error", 500)


@app.route("/access_token", methods=["GET", "OPTIONS"])
def access_token_route():
    if request.method == "OPTIONS":
        return ("", 204)
    raw = (
        request.args.get("token")
        or request.args.get("access_token")
        or request.args.get("at")
        or ""
    )
    try:
        token = validate_token(raw)
        log.info("[%s] token %s…", g.rid, token[:20])
        result = fetch_jwt_for_token(token, request.args.get("region"))
        return ok(format_token_result(result))
    except ApiError as e:
        log.info("[%s] error %s: %s", g.rid, e.code, e.message)
        return fail(e.code, e.message, e.http, e.details)
    except Exception:
        log.exception("[%s] unhandled", g.rid)
        return fail("internal_error", "internal server error", 500)


@app.route("/decode", methods=["GET", "OPTIONS"])
def decode_route():
    if request.method == "OPTIONS":
        return ("", 204)
    raw = request.args.get("jwt") or request.args.get("token") or ""
    if not raw:
        return fail("missing_token", "provide ?jwt=<token>", 400)
    payload = decode_jwt_payload(raw)
    if not payload:
        return fail("invalid_token", "could not decode JWT", 400)
    nickname = None
    if isinstance(payload.get("nickname"), str):
        nickname = decode_nickname(payload["nickname"])
        if nickname:
            payload["nickname_raw"] = payload["nickname"]
            payload["nickname"] = nickname
    return ok({
        "nickname": nickname,
        "account_id": payload.get("account_id"),
        "uid": payload.get("external_uid"),
        "region": payload.get("lock_region") or payload.get("noti_region"),
        "open_id": payload.get("external_id"),
        "expires_at": payload.get("exp"),
        "decoded": payload,
    })


@app.errorhandler(ApiError)
def _handle_api_error(e):
    return fail(e.code, e.message, e.http, e.details)


@app.errorhandler(HTTPException)
def _handle_http_error(e):
    code = (e.name or "http_error").lower().replace(" ", "_")
    return fail(code, e.description, e.code)


@app.errorhandler(Exception)
def _handle_uncaught(e):
    log.exception("uncaught")
    return fail("internal_error", "internal server error", 500)


def _warmup():
    hosts = ["100067.connect.garena.com", _host_of(FALLBACK_SERVER_URL)]
    try:
        hosts.append(_host_of(live_config.get()["server_url"]))
    except Exception:
        pass
    for host in dict.fromkeys(hosts):
        try:
            _session.head(f"https://{host}/", timeout=5, verify=False, allow_redirects=False)
        except Exception:
            pass


if not IS_SERVERLESS:
    threading.Thread(target=_warmup, daemon=True).start()
    if LIVE_CONFIG_AUTO:
        threading.Thread(target=live_config.run_scheduler, daemon=True).start()
    else:
        threading.Thread(target=live_config.get, daemon=True).start()


if __name__ == "__main__":
    log.info("Free Fire JWT Generator starting")
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000)),
        debug=False,
        use_reloader=False,
    )
