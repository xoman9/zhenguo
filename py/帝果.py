# -*- coding: utf-8 -*-
"""
全劇視界 -> TVBox Spider v2.5.18 (全頻道原生 catalog 實機診斷)

- Windows x64 / Linux / Android 都可匯入，不會在 Windows 嘗試載入 Android ARM64 .so。
- Android ARM64：可選用 APK 抽出的 libduanju_core.so 原生核心。
- 其他平台：使用從 APK 逆向出的紅果 Web 規則（純 Python，無 ctypes / 無第三方套件）。
"""
from __future__ import print_function

import os
import sys
import re
import json
import ssl
import base64
import zlib
import ctypes
import threading
import platform
import tempfile
import shutil
import hashlib
import time
from html import unescape
from html.parser import HTMLParser
try:
    from urllib.request import Request, urlopen
    from urllib.parse import urlencode, quote, urljoin, urlparse, parse_qs
    from urllib.error import HTTPError, URLError
except ImportError:  # pragma: no cover
    from urllib2 import Request, urlopen, HTTPError, URLError
    from urllib import urlencode, quote
    from urlparse import urljoin, urlparse, parse_qs

try:
    from base.spider import Spider as _BaseSpider
except Exception:
    class _BaseSpider(object):
        pass

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/150.0.0.0 Safari/537.36"
)
BASE = "https://hongguoduanju.com"


# APK 內原生核心的壓縮內嵌副本。
# OK影視有些 Python loader 只複製 .py，旁邊的 .so 會消失；
# 因此在需要時會把這份內嵌資料解到 app 可寫的暫存目錄後再 dlopen。
_NATIVE_SO_SIZE = 15560816
_NATIVE_SO_SHA256 = 'cdf2d3c3594c62954d74f954b6670023ef9a2bc7946a6fa01fa8288b0c92e30f'

# ARM64 libraries are distributed independently (not embedded into this script).
# OK影視's "load .so / restart" can expose libraries to the Android linker.
def _so_file_candidates(name):
    here=os.path.dirname(os.path.abspath(__file__))
    parent=os.path.dirname(here)
    dirs=[]
    for var in ('QJ_SO_DIR','QJ_NATIVE_DIR'):
        if os.environ.get(var): dirs.append(os.environ[var])
    # The JSON config resides in OKTV, but OK影視 runs the copied script from
    # /data/user/0/.../cache/py; relative paths therefore point to the cache.
    # Honor the actual folder the user has chosen for their ARM64 libraries.
    dirs.extend((
        '/storage/emulated/0/OKTV/native/arm64-v8a',
        '/sdcard/OKTV/native/arm64-v8a',
        '/storage/emulated/0/OKTV/native',
        os.path.join(parent,'native','arm64-v8a'),
        os.path.join(here,'native','arm64-v8a'),
        os.path.join(parent,'native'),
        here, parent, os.getcwd(),
        os.path.join(os.getcwd(),'native','arm64-v8a'),
        os.path.join(os.getcwd(),'py','native','arm64-v8a'),
    ))
    for x in list(sys.path):
        if x and os.path.isdir(x):
            dirs.append(x)
            dirs.append(os.path.join(x,'native','arm64-v8a'))
    for v in os.environ.get('LD_LIBRARY_PATH','').split(':'):
        if v: dirs.append(v)
    seen=set()
    for d in dirs:
        path=os.path.abspath(os.path.join(d,name))
        if path not in seen:
            seen.add(path)
            if os.path.isfile(path): yield path
    # An already loaded library may be outside the directory of cached Python files.
    try:
        with open('/proc/self/maps','r') as f:
            for line in f:
                parts=line.rstrip().split(None,5)
                if len(parts)<6:continue
                path=parts[5]
                if (path.endswith('/'+name) or path.endswith('!/'+name)) and path not in seen:
                    seen.add(path)
                    yield path
    except (OSError,IOError): pass
    # The app's classloader may have loaded the SO into the linker namespace.
    yield name


def _so_hash_matches(path,size,sha):
    try:
        if os.path.getsize(path)!=size: return False
        h=hashlib.sha256()
        with open(path,'rb') as f:
            for chunk in iter(lambda:f.read(1024*1024),b''):
                h.update(chunk)
        return h.hexdigest()==sha
    except (OSError,IOError):
        return False


def _so_private_copy(src,name,size,sha,folder=None):
    """Copy one validated APK SO from external storage to OK影視's private cache.

    Android typically cannot dlopen executable code directly from emulated shared
    storage. Never copy an unverified library into an executable location.
    """
    if not os.path.isabs(src) or not _so_hash_matches(src,size,sha):
        raise RuntimeError('SO 來源不存在或 SHA256 不符: '+str(src))
    root=folder or os.path.join(os.path.dirname(os.path.abspath(__file__)), 'quanju_native_so')
    os.makedirs(root,exist_ok=True)
    target=os.path.join(root,name)
    if _so_hash_matches(target,size,sha):
        return target
    temp=target+'.tmp'
    try:
        with open(src,'rb') as r, open(temp,'wb') as w:
            shutil.copyfileobj(r,w,1024*1024)
        if not _so_hash_matches(temp,size,sha):
            raise RuntimeError('複製後 SO SHA256 校驗失敗: '+str(name))
        # Read-only before dlopen also meets Android 14+ dynamic-code loading policy.
        os.chmod(temp,0o500)
        os.replace(temp,target)
        return target
    finally:
        try:
            if os.path.exists(temp): os.remove(temp)
        except OSError: pass


def _configured_so_status(name):
    base='/storage/emulated/0/OKTV/native/arm64-v8a'
    p=os.path.join(base,name)
    try:
        st=os.stat(p)
        return '指定路徑: %s; exists=YES; bytes=%d; readable=%s'%(p,st.st_size,os.access(p,os.R_OK))
    except Exception as e:
        return '指定路徑: %s; stat=%s: %s'%(p,e.__class__.__name__,str(e)[:160])


def _so_verified_path(name,size,sha):
    for p in _so_file_candidates(name):
        if not os.path.isabs(p) or not os.path.isfile(p):
            continue
        try:
            if not _so_hash_matches(p,size,sha):continue
            return p
        except (OSError,IOError):pass
    return None



def _pack(obj):
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    raw = zlib.compress(raw, 9)
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _unpack(s):
    s = str(s)
    s += "=" * ((4 - len(s) % 4) % 4)
    return json.loads(zlib.decompress(base64.urlsafe_b64decode(s.encode("ascii"))).decode("utf-8"))


def _clean_text(s):
    if s is None:
        return ""
    s = unescape(str(s))
    s = re.sub(r"(?is)<script\b.*?</script>", " ", s)
    s = re.sub(r"(?is)<style\b.*?</style>", " ", s)
    s = re.sub(r"(?is)<[^>]+>", " ", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s


def _first_url(obj):
    """遞迴找 JSON 中第一個 m3u8/mp4 URL。"""
    if isinstance(obj, str):
        s = obj.replace("\\/", "/").replace("\\u0026", "&")
        m = re.search(r"https?://[^\s\"'<>]+(?:\.m3u8|\.mp4)(?:[^\s\"'<>]*)", s, re.I)
        return unescape(m.group(0)) if m else ""
    if isinstance(obj, dict):
        preferred = (
            "playUrl", "play_url", "videoUrl", "video_url", "videoSrc", "video_src",
            "url", "src", "hls", "hlsUrl", "hls_url", "backup_url", "backupUrl"
        )
        for k in preferred:
            if k in obj:
                u = _first_url(obj.get(k))
                if u:
                    return u
        for v in obj.values():
            u = _first_url(v)
            if u:
                return u
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            u = _first_url(v)
            if u:
                return u
    return ""


def _http_get(url, referer=None, timeout=18, max_bytes=8 * 1024 * 1024):
    headers = {
        "User-Agent": UA,
        "Accept": "text/html,application/xhtml+xml,application/json,text/plain,*/*;q=0.8",
        "Accept-Language": "zh-TW,zh;q=0.9,zh-CN;q=0.8,en;q=0.5",
        "Connection": "close",
    }
    if referer:
        headers["Referer"] = referer
    req = Request(url, headers=headers)
    ctx = ssl.create_default_context()
    with urlopen(req, timeout=timeout, context=ctx) as r:
        data = r.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise RuntimeError("站源頁面過大")
        enc = "utf-8"
        ctype = r.headers.get("Content-Type", "") if getattr(r, "headers", None) else ""
        m = re.search(r"charset=([\w.-]+)", ctype, re.I)
        if m:
            enc = m.group(1)
        try:
            return data.decode(enc, "replace")
        except Exception:
            return data.decode("utf-8", "replace")


def _probe_native_media(url, headers=None, timeout=3):
    """Probe a native playback URL just enough to tell FongMi/Media3 its container.

    APK native playback often returns an extensionless 127.0.0.1 proxy URL. Media3 can
    throw `container malformed` if it guesses the wrong extractor.  FongMi's Result
    supports a `format` MIME hint, so identify HLS / MP4 / DASH / TS from headers +
    the first few KiB and return diagnostic metadata as well.
    """
    u = str(url or "")
    low = u.lower().split("?", 1)[0]
    if low.endswith(".m3u8"):
        return "application/x-mpegURL", {"by": "extension", "contentType": ""}
    if low.endswith(".mpd"):
        return "application/dash+xml", {"by": "extension", "contentType": ""}
    if low.endswith(".mp4") or low.endswith(".m4v") or low.endswith(".mov"):
        return "video/mp4", {"by": "extension", "contentType": ""}
    if low.endswith(".ts"):
        return "video/mp2t", {"by": "extension", "contentType": ""}

    h = {}
    for k, v in (headers or {}).items():
        if k is not None and v is not None:
            h[str(k)] = str(v)
    h.setdefault("User-Agent", UA)
    h.setdefault("Accept", "*/*")
    # Keep this tiny: playback resolve should not download the media itself.
    h["Range"] = "bytes=0-4095"
    req = Request(u, headers=h)
    ctx = ssl.create_default_context()
    info = {"by": "probe", "contentType": "", "status": "", "first": ""}
    try:
        with urlopen(req, timeout=timeout, context=ctx) as r:
            try:
                info["status"] = str(getattr(r, "status", "") or r.getcode())
            except Exception:
                pass
            ctype = ""
            try:
                ctype = (r.headers.get("Content-Type", "") or "").split(";", 1)[0].strip().lower()
            except Exception:
                pass
            info["contentType"] = ctype
            b = r.read(4096) or b""
        lead = b.lstrip()[:64]
        info["first"] = b[:16].hex()

        if "mpegurl" in ctype or lead.startswith(b"#EXTM3U"):
            return "application/x-mpegURL", info
        if "dash+xml" in ctype or (lead.startswith(b"<?xml") and b"<MPD" in b[:4096]) or lead.startswith(b"<MPD"):
            return "application/dash+xml", info
        if ctype in ("video/mp4", "application/mp4"):
            return "video/mp4", info
        # ISO BMFF may start with ftyp, styp or a fragment moof box.
        if len(b) >= 8 and b[4:8] in (b"ftyp", b"styp", b"moof"):
            return "video/mp4", info
        if ctype in ("video/mp2t", "video/mpegts"):
            return "video/mp2t", info
        if len(b) >= 377 and b[0] == 0x47 and b[188] == 0x47 and b[376] == 0x47:
            return "video/mp2t", info
        if ctype == "video/webm" or b.startswith(b"\x1a\x45\xdf\xa3"):
            return "video/webm", info
        # Some local native proxies answer octet-stream.  If they expose a playlist
        # only after redirects, the final bytes above still catch it; otherwise don't
        # force a wrong MIME type.
        return "", info
    except Exception as e:
        info["error"] = "%s: %s" % (e.__class__.__name__, e)
        return "", info


_HEX32_RE = re.compile(r"^[0-9a-fA-F]{32}$")


def _hex16(value):
    """Normalize a 16-byte key/KID to 32 lowercase hex chars."""
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        b = bytes(value)
        return b.hex() if len(b) == 16 else ""
    text = str(value).strip().replace("{", "").replace("}", "")
    compact = re.sub(r"[-:\s]", "", text)
    if _HEX32_RE.match(compact):
        return compact.lower()
    # Native plans may serialize KID as base64/base64url.
    try:
        t = text.replace("-", "+").replace("_", "/")
        t += "=" * ((4 - len(t) % 4) % 4)
        b = base64.b64decode(t)
        if len(b) == 16:
            return b.hex()
    except Exception:
        pass
    return ""


def _find_native_kid(data):
    """Look for a KID exposed by core.nativePlan before touching the media URL."""
    wanted = ("kid", "keyid", "key_id", "defaultkid", "default_kid", "cenc_key_id")
    seen = set()
    def walk(v, path=""):
        oid = id(v)
        if isinstance(v, (dict, list)):
            if oid in seen:
                return ("", "")
            seen.add(oid)
        if isinstance(v, dict):
            # Prefer explicit KID-looking fields.
            for k, val in v.items():
                lk = str(k).replace("-", "_").lower()
                if lk in wanted:
                    h = _hex16(val)
                    if h:
                        return h, (path + "." + str(k)).strip(".")
            for k, val in v.items():
                if isinstance(val, (dict, list)):
                    got = walk(val, (path + "." + str(k)).strip("."))
                    if got[0]:
                        return got
        elif isinstance(v, list):
            for i, val in enumerate(v[:16]):
                if isinstance(val, (dict, list)):
                    got = walk(val, "%s[%d]" % (path, i))
                    if got[0]:
                        return got
        return ("", "")
    return walk(data)


def _extract_mp4_kid(blob):
    """Extract default_KID from a CENC MP4 tenc/pssh box.

    FFmpeg's mov_read_tenc reads: fullbox(4), reserved(1), pattern(1),
    is_protected(1), iv_size(1), then the 16-byte default key id.
    """
    if not blob:
        return "", ""
    b = bytes(blob)
    # tenc is the most reliable because it is tied to the encrypted sample entry.
    pos = 0
    while True:
        i = b.find(b"tenc", pos)
        if i < 0:
            break
        # 4-byte size immediately precedes the type in ordinary boxes.
        if i >= 4:
            try:
                size = int.from_bytes(b[i-4:i], "big")
            except Exception:
                size = 0
            payload = i + 4
            end = (i - 4 + size) if size >= 8 else len(b)
            ks = payload + 8
            if ks + 16 <= min(end, len(b)):
                kid = b[ks:ks+16]
                if kid != b"\x00" * 16:
                    return kid.hex(), "mp4:tenc"
        pos = i + 4
    # Version-1 PSSH can carry an explicit KID list.
    pos = 0
    while True:
        i = b.find(b"pssh", pos)
        if i < 0:
            break
        payload = i + 4
        if payload + 24 <= len(b):
            version = b[payload]
            if version == 1:
                count_off = payload + 20
                if count_off + 4 <= len(b):
                    count = int.from_bytes(b[count_off:count_off+4], "big")
                    if 0 < count <= 64 and count_off + 4 + 16 <= len(b):
                        kid = b[count_off+4:count_off+20]
                        if kid != b"\x00" * 16:
                            return kid.hex(), "mp4:pssh"
        pos = i + 4
    return "", ""


def _scan_mp4_drm(blob):
    """Return lightweight CENC signalling diagnostics from the MP4 init area."""
    b = bytes(blob or b"")
    pssh = []
    pos = 0
    while True:
        i = b.find(b"pssh", pos)
        if i < 0:
            break
        try:
            start = i - 4
            size = int.from_bytes(b[start:i], "big") if start >= 0 else 0
            payload = i + 4
            if size >= 32 and payload + 20 <= len(b):
                ver = b[payload]
                system_id = b[payload+4:payload+20].hex()
                pssh.append("v%d:%s" % (ver, system_id))
        except Exception:
            pass
        pos = i + 4
    schemes = []
    pos = 0
    while True:
        i = b.find(b"schm", pos)
        if i < 0:
            break
        try:
            # box payload = fullbox(4) + scheme_type(4) + scheme_version(4)
            payload = i + 4
            if payload + 8 <= len(b):
                st = b[payload+4:payload+8].decode("ascii", "ignore")
                if st and st not in schemes:
                    schemes.append(st)
        except Exception:
            pass
        pos = i + 4
    return {
        "pssh": pssh,
        "schemes": schemes,
        "has_common_pssh": any(x.endswith("1077efecc0b24d02ace33c1e52e2fb4b") for x in pssh),
        "has_clearkey_pssh": any(x.endswith("e2719d58a985b3c9781ab030af78d30e") for x in pssh),
    }


def _probe_cenc_kid(url, headers=None, timeout=5, max_bytes=2*1024*1024):
    """Fetch only the MP4 initialization area and derive default_KID."""
    h = {}
    for k, v in (headers or {}).items():
        if k is not None and v is not None:
            h[str(k)] = str(v)
    h.setdefault("User-Agent", UA)
    h.setdefault("Accept", "*/*")
    h["Range"] = "bytes=0-%d" % (max_bytes - 1)
    req = Request(str(url), headers=h)
    ctx = ssl.create_default_context()
    try:
        with urlopen(req, timeout=timeout, context=ctx) as r:
            b = r.read(max_bytes) or b""
        kid, src = _extract_mp4_kid(b)
        drm_scan = _scan_mp4_drm(b)
        return kid, src, {"bytes": len(b), "first": b[:16].hex(), "error": "",
                          "pssh": drm_scan.get("pssh") or [],
                          "schemes": drm_scan.get("schemes") or [],
                          "commonPssh": bool(drm_scan.get("has_common_pssh")),
                          "clearKeyPssh": bool(drm_scan.get("has_clearkey_pssh"))}
    except Exception as e:
        return "", "", {"bytes": 0, "first": "", "error": "%s: %s" % (e.__class__.__name__, e), "pssh": [], "schemes": [], "commonPssh": False, "clearKeyPssh": False}


def _native_clear_key_info(data, url, headers):
    key_raw = data.get("decryptionKey") if isinstance(data, dict) else ""
    if not key_raw and isinstance(data, dict):
        key_raw = data.get("key") or ""
    key_hex = _hex16(key_raw)
    kid_hex, kid_source = _find_native_kid(data if isinstance(data, dict) else {})
    media_probe = {"bytes": 0, "first": "", "error": "", "pssh": [], "schemes": [], "commonPssh": False, "clearKeyPssh": False}
    if key_hex and not kid_hex and url:
        kid_hex, kid_source, media_probe = _probe_cenc_kid(url, headers)
    return {
        "key_hex": key_hex,
        "key_len": len(str(key_raw)) if key_raw else 0,
        "kid_hex": kid_hex,
        "kid_source": kid_source,
        "media_probe": media_probe,
        "ready": bool(key_hex and kid_hex),
    }


def _qj_probe_origin_media(url, headers=None, timeout=4):
    """Validate upstream HTTP media without fetching a complete video.

    Return (MIME, safe reason). The reason has NO URL, credentials or tokens.
    Some CDNs return a fragmented MP4 beginning with `moof`/`mdat`, or reject
    HTTP Range; either can falsely fail a strict 1024-byte ftyp-only probe.
    """
    try:
        parsed = urlparse(str(url or '').strip())
        if parsed.scheme not in ('https', 'http') or not _qj_public_media_host(parsed.hostname):
            return '', 'LOCAL_OR_INVALID'
    except (ValueError, TypeError):
        return '', 'LOCAL_OR_INVALID'
    h = {'User-Agent': UA, 'Accept': '*/*', 'Accept-Encoding': 'identity'}
    if isinstance(headers, dict):
        for k, v in headers.items():
            kl = str(k or '').strip().lower()
            if kl and v is not None and kl not in ('host','connection','content-length','range','accept-encoding'):
                h[str(k)] = str(v)
    context = ssl.create_default_context()
    prior = 'UNKNOWN'
    for use_range in (True, False):
        hdr = dict(h)
        if use_range:
            hdr['Range'] = 'bytes=0-4095'
        try:
            req = Request(str(url), headers=hdr)
            with urlopen(req, timeout=timeout, context=context) as response:
                end = urlparse(response.geturl())
                if end.scheme not in ('http','https') or not _qj_public_media_host(end.hostname):
                    return '', 'REDIRECT_LOCAL'
                code = int(getattr(response,'status',0) or response.getcode())
                if code not in (200,206):
                    prior = 'HTTP_%d' % code
                    continue
                raw_ctype = response.headers.get('Content-Type','') if getattr(response,'headers',None) else ''
                ctype = str(raw_ctype or '').split(';',1)[0].strip().lower()
                body = response.read(4096) or b''
            lead = body.lstrip().lstrip(b'\xef\xbb\xbf').lstrip()
            if lead.startswith(b'#EXTM3U'):
                return 'application/x-mpegURL', 'MEDIA_HLS'
            if (len(body) >= 8 and body[4:8] in (b'ftyp',b'styp',b'moof')):
                return 'video/mp4', 'MEDIA_MP4_HEADER'
            if (lead.startswith(b'<?xml') and b'<MPD' in body[:4096]) or lead.startswith(b'<MPD'):
                return 'application/dash+xml', 'MEDIA_DASH'
            if len(body) > 376 and body[0] == body[188] == body[376] == 0x47:
                return 'video/mp2t', 'MEDIA_TS'
            # A real CDN can return a fragmented segment without an ftyp header.
            # Trust an explicit media MIME only when the first bytes are not
            # obviously a webpage, error JSON, playlist placeholder or image.
            if ctype in ('video/mp4','application/mp4','audio/mp4', 'video/quicktime'):
                if body and not (lead.startswith((b'<',b'{',b'[',b'\x89PNG',b'GIF8'))):
                    return 'video/mp4', 'MEDIA_MP4_MIME'
            if 'mpegurl' in ctype:
                prior = 'HLS_CONTENT_MISMATCH'
            elif ctype in ('text/html','application/json','text/plain','application/problem+json') or lead.startswith((b'<!DOCTYPE',b'<html',b'{"')):
                return '', 'NOT_MEDIA_RESPONSE'
            elif not body:
                prior = 'EMPTY_BODY'
            else:
                prior = 'FORMAT_UNKNOWN'
            # Retry once without Range; certain sources ignore/transform Range.
            if not use_range:
                return '', prior
        except HTTPError as err:
            prior = 'HTTP_%d' % int(getattr(err,'code',0) or 0)
            if not use_range:
                return '', prior
            if int(getattr(err,'code',0) or 0) not in (400,403,405,406,416):
                return '', prior
        except Exception as err:
            name = err.__class__.__name__
            if name in ('TimeoutError','socket.timeout') or 'timed out' in str(err).lower():
                prior = 'TIMEOUT'
            elif isinstance(err, ssl.SSLError):
                prior = 'TLS_ERROR'
            elif isinstance(err, (URLError,OSError)):
                prior = 'NETWORK_ERROR'
            else:
                prior = 'PROBE_ERROR'
            # Retrying an actual network/TLS timeout rarely helps and can stall the UI.
            return '', prior
    return '', prior


def _qj_http_verify_media(url, headers, timeout=3):
    """Backward-compatible verified MIME helper for download-only code."""
    return _qj_probe_origin_media(url, headers, timeout)[0]


def _qj_media_candidate_summary(value, max_depth=8):
    """Privacy-safe shape of native resolve: no URLs, tokens, cookies, keys or IDs."""
    metrics = {'objects': 0, 'arrays': 0, 'remote_urls': 0,
               'local_urls': 0, 'media_hints': 0, 'drm': 0}
    seen = set()
    def walk(node, depth):
        if depth > max_depth or len(seen) > 80:
            return
        if isinstance(node, dict):
            if id(node) in seen:
                return
            seen.add(id(node))
            metrics['objects'] += 1
            for k, v in list(node.items())[:32]:
                key = str(k).lower()
                if any(x in key for x in ('decrypt', 'drm', 'license', 'clearkey', 'pssh')):
                    metrics['drm'] += 1
                if any(x in key for x in ('url', 'uri', 'stream', 'play', 'media', 'video', 'manifest', 'playlist', 'source')):
                    metrics['media_hints'] += 1
                walk(v, depth+1)
        elif isinstance(node, (list, tuple)):
            metrics['arrays'] += 1
            for v in node[:12]:
                walk(v, depth+1)
        elif isinstance(node, str) and len(node) < 8192:
            try:
                p = urlparse(node.strip())
                if p.scheme in ('http','https'):
                    if _qj_public_media_host(p.hostname or ''):
                        metrics['remote_urls'] += 1
                    else:
                        metrics['local_urls'] += 1
                elif p.scheme == 'file':
                    metrics['local_urls'] += 1
            except (TypeError, ValueError):
                pass
    walk(value, 0)
    return metrics


def _qj_public_media_host(host):
    """Avoid accepting a local-proxy URL as an origin."""
    host = str(host or '').lower().strip('[]')
    if not host or host in ('localhost', 'ip6-localhost') or host.endswith(('.localhost', '.local')):
        return False
    try:
        import ipaddress
        ip = ipaddress.ip_address(host)
        return ip.is_global
    except ValueError:
        return True


def _qj_quality_rank(meta):
    """Rank only explicit source quality, never guess from episode indexes.

    First number is vertical resolution, second is declared bitrate (bps).
    Unknown values rank (0, 0) and keep provider order.
    """
    if isinstance(meta, dict):
        quality_text = ' '.join(str(meta.get(k) or '') for k in
            ('quality','qualityName','definition','resolution','height',
             'size','label','clarity','videoQuality'))
        bitrate_text = ' '.join(str(meta.get(k) or '') for k in
            ('bandwidth','averageBandwidth','bitrate','videoBitrate'))
        w, h = meta.get('width'), meta.get('height')
        if isinstance(meta.get('resolution'),dict):
            o=meta['resolution'];w=w or o.get('width');h=h or o.get('height')
        if w and h:quality_text += ' %sx%s' % (w,h)
    else:
        quality_text=str(meta or '')
        bitrate_text=''
    text=quality_text.lower()
    heights=[int(x) for x in re.findall(r'\b(?:\d{3,5})[x×](\d{3,5})\b',text)]
    heights += [int(x) for x in re.findall(r'(?<!\d)(\d{3,4})\s*p\b',text)]
    # Human-labelled tiers; no unrelated IDs or sequence numbers.
    for token, height in (('8k',4320),('4k',2160),('2k',1440),
                          ('fhd',1080),('uhd',2160),('fullhd',1080)):
        if re.search(r'(?<![a-z0-9])'+token+r'(?![a-z0-9])',text):
            heights.append(height)
    # Numeric quality values only when stored under an explicit quality key.
    if isinstance(meta,dict):
        for k in ('height','quality','resolution'):
            v=meta.get(k)
            if isinstance(v,(int,float,str)) and str(v).strip().isdigit() and int(v) in (360,480,540,576,720,1080,1440,2160,4320):
                heights.append(int(v))
    bitrate=0
    m=re.search(r'(\d{4,10})',bitrate_text)
    if m:
        bitrate=int(m.group(1))
    return (max(heights) if heights else 0, bitrate)


def _qj_hls_highest_variant(playlist, base_url):
    """Return ranked video variants from EXT-X-STREAM-INF only.

    Do not mistake audio-only EXT-X-MEDIA or encryption key segments for videos.
    """
    if not isinstance(playlist,str) or not playlist.lstrip('\ufeff \r\n').startswith('#EXTM3U'):
        return []
    variants=[];pending=None
    for line in playlist.splitlines():
        line=line.strip()
        if line.startswith('#EXT-X-STREAM-INF:'):
            info=line.split(':',1)[1]
            m=re.search(r'RESOLUTION\s*=\s*(\d+)x(\d+)',info,re.I)
            height=int(m.group(2)) if m else 0
            b=re.search(r'(?:AVERAGE-BANDWIDTH|BANDWIDTH)\s*=\s*(\d+)',info,re.I)
            bw=int(b.group(1)) if b else 0
            pending=(height,bw)
        elif line and not line.startswith('#'):
            if pending is not None:
                resolved=urljoin(base_url,line)
                pp=urlparse(resolved)
                if pp.scheme in ('http','https') and pp.hostname:
                    variants.append((pending,resolved))
            pending=None
    return sorted(variants,key=lambda it:(it[0][0],it[0][1]),reverse=True)


def _qj_select_best_hls(url, headers, timeout=2):
    """Download-only highest HLS variant; always preserve valid original on errors.

    A master playlist gives an objective resolution / bitrate comparison.
    Media playlists, MP4 and offline proxies pass through unchanged.
    """
    if not isinstance(url,str):return url
    parsed=urlparse(url)
    if parsed.scheme not in ('http','https') or not parsed.path.lower().endswith('.m3u8'):
        return url
    h={'User-Agent':UA,'Accept':'application/vnd.apple.mpegurl,*/*'}
    if isinstance(headers,dict):
        h.update({str(k):str(v) for k,v in headers.items() if k and v is not None})
    try:
        with urlopen(Request(url,headers=h),timeout=timeout) as resp:
            body=resp.read(65537)
        if len(body)>65536:return url
        variants=_qj_hls_highest_variant(body.decode('utf8','replace'),url)
        # Keep only HTTP(S) variants. Do not select DRM fragments or audio renditions.
        return variants[0][1] if variants else url
    except Exception:
        return url


def _qj_verified_native_remote(data, headers, diagnostic=None):
    """Download-only, bounded media discovery across native/provider shapes.

    Do not treat presence of an HTTP URL as success. URLs MUST pass the media
    response check; redirect-to-private, HTML, auth failures and local proxies
    remain rejected. Nested JSON strings and provider fields with unknown names
    are considered only when standard media fields do not produce a result.
    """
    hints = ('url', 'uri', 'source', 'stream', 'media', 'video', 'play',
             'file', 'manifest', 'playlist', 'hls', 'dash', 'mp4', 'link',
             'download', 'quality', 'variant', 'src', 'cdn', 'resource')
    rejects = ('image', 'cover', 'poster', 'thumb', 'avatar', 'banner', 'logo',
               'author', 'website', 'homepage', 'share', 'icon', 'subtitle',
               'license', 'adurl', 'advert', 'analytics', 'tracker',
               'credential', 'authorization', 'secret', 'token')
    # (priority, URL, inherited headers). Never store URLs in diagnostics.
    candidates, seen_urls, visited = [], set(), set()
    def offer(raw, hdr, priority, rank=(0,0)):
        if not isinstance(raw, str): return
        t = raw.strip().replace('\\/', '/')
        # Some providers return a JSON-encoded field (not an object).
        if t.startswith(('{', '[')) and len(t) <= 32768:
            try:
                nested = json.loads(t)
                if isinstance(nested, (dict, list)):
                    walk(nested, hdr, 0, priority <= 1, rank)
                    return
            except (ValueError, TypeError):
                pass
        # Plain URL or one URL in a provider JSON-like string.
        values = [t] if t.lower().startswith(('https://', 'http://')) else []
        if not values and len(t) <= 8192 and 'http' in t:
            values = re.findall(r'https?://[^\s"\x27<>\\]+', t, re.I)[:8]
        for u in values:
            u = u.strip().rstrip('},]')
            if len(u) > 4096 or u in seen_urls: continue
            try:
                p = urlparse(u)
                if p.scheme not in ('http', 'https') or not _qj_public_media_host(p.hostname):
                    continue
            except (ValueError, TypeError):
                continue
            seen_urls.add(u)
            # A media URL may explicitly include 2160p/1080p when the
            # containing provider record has no separate quality field.
            url_rank = _qj_quality_rank(u)
            candidates.append((priority, u, dict(hdr) if isinstance(hdr, dict) else {},
                               max(rank, url_rank)))
    def walk(node, hdr, depth=0, trusted=False, rank=(0,0)):
        if depth > 9 or len(visited) > 180 or len(candidates) > 48: return
        if isinstance(node, dict):
            if id(node) in visited: return
            visited.add(id(node))
            local = dict(hdr) if isinstance(hdr, dict) else {}
            here_rank=_qj_quality_rank(node)
            if here_rank==(0,0):here_rank=rank
            for name in ('headers', 'header', 'httpHeaders', 'requestHeaders'):
                h = node.get(name)
                if isinstance(h, dict):
                    for k,v in h.items():
                        if isinstance(k,str) and isinstance(v,(str,int)):
                            local[k]=str(v)
            for k, v in list(node.items())[:100]:
                key=str(k).lower().replace('_','').replace('-','')
                if key in ('headers','header','httpheaders','requestheaders'):
                    continue  # Auth headers are context, never candidate media URLs.
                if any(x in key for x in rejects): continue
                media=any(x in key for x in hints)
                if isinstance(v, (dict, list, tuple)):
                    walk(v, local, depth+1, trusted or media, here_rank)
                elif isinstance(v,str):
                    # Unknown provider field name is a lower-priority candidate,
                    # not silently ignored as it was in V3.
                    offer(v,local,0 if media else 1 if trusted else 2, here_rank)
        elif isinstance(node, (list, tuple)):
            for v in node[:32]: walk(v,hdr,depth+1,trusted,rank)
        elif isinstance(node,str):
            offer(node,hdr,0 if trusted else 2,rank)
    walk(data, headers)
    # Highest objectively labelled resolution, then bitrate, then provider priority.
    candidates.sort(key=lambda it:(-it[3][0],-it[3][1],it[0]))
    if diagnostic is not None:
        diagnostic.update({'candidates':len(candidates),'tried':0,'failures':[],
                           'visited_objects':len(visited)})
    for _,u,h,_quality in candidates[:16]:
        fmt,reason=_qj_probe_origin_media(u,h,timeout=3)
        if diagnostic is not None:
            diagnostic['tried'] += 1
            if not fmt: diagnostic['failures'].append(reason)
        if fmt:
            if diagnostic is not None:diagnostic['success']=reason
            if fmt=='application/x-mpegURL':
                u=_qj_select_best_hls(u,h)
            return u,fmt,h
    return '', '', {}


def _qj_proxy_hls_origin(transport, headers, diagnostic=None):
    """Look for *complete upstream HLS playlists* in a local proxy master.

    A remote .ts, .m4s, .mp4 map fragment or license URL is NOT a movie URL.
    Never hand local 127.0.0.1 links to 1DM+; this scan is download-only.
    """
    result = diagnostic if diagnostic is not None else {}
    result.update({'proxy_checked':0, 'master_candidates':0, 'proxy_reason':'NOT_HLS_PROXY'})
    try:
        p=urlparse(str(transport or ''))
        if p.scheme != 'http' or p.hostname not in ('127.0.0.1','localhost','::1'):
            return '', '', {}
        if not p.path.lower().endswith('.m3u8'):
            return '', '', {}
        h={str(k):str(v) for k,v in (headers or {}).items() if k and v is not None}
        h.setdefault('User-Agent',UA)
        h['Accept']='application/vnd.apple.mpegurl,*/*'
        with urlopen(Request(str(transport),headers=h),timeout=3) as resp:
            raw=resp.read(131073)
        result['proxy_checked']=1
        if len(raw)>131072:
            result['proxy_reason']='MASTER_TOO_LARGE'
            return '', '', {}
        text=raw.decode('utf-8','replace').lstrip('\ufeff')
        if not text.lstrip().startswith('#EXTM3U'):
            result['proxy_reason']='NOT_HLS_CONTENT'
            return '', '', {}
        ranked=_qj_hls_highest_variant(text,str(transport))
        candidates=[u for _,u in ranked]
        result['master_candidates']=len(candidates)
        # Only verifiable remote variants; never pass audio-only or local segments.
        for u in candidates[:16]:
            pp=urlparse(u)
            if pp.scheme not in ('http','https') or not _qj_public_media_host(pp.hostname):
                continue
            fmt,reason=_qj_probe_origin_media(u,headers,timeout=3)
            if fmt=='application/x-mpegURL':
                result['proxy_reason']='UPSTREAM_HLS_VERIFIED'
                return _qj_select_best_hls(u,headers),fmt,headers if isinstance(headers,dict) else {}
            result['proxy_reason']=reason
        if not candidates:result['proxy_reason']='NO_HLS_MASTER_VARIANTS'
        elif result['proxy_reason']=='NOT_HLS_PROXY':result['proxy_reason']='ONLY_LOCAL_VARIANTS'
    except Exception as e:
        typ=e.__class__.__name__
        result['proxy_reason']='PROXY_'+('TIMEOUT' if 'timeout' in typ.lower() else 'UNAVAILABLE')
    return '', '', {}


class _LinkCollector(HTMLParser):
    def __init__(self):
        HTMLParser.__init__(self)
        self.stack = []
        self.items = []
        self._cur = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag.lower() == "a":
            href = attrs.get("href", "") or ""
            if "/detail" in href and "series_id=" in href:
                self._cur = {
                    "href": href,
                    "title": attrs.get("title", "") or "",
                    "text": [],
                    "img": "",
                    "alt": "",
                }
                self.stack.append("a")
                return
        if self._cur is not None:
            self.stack.append(tag.lower())
            if tag.lower() == "img":
                self._cur["img"] = attrs.get("data-src") or attrs.get("src") or self._cur.get("img", "")
                self._cur["alt"] = attrs.get("alt") or self._cur.get("alt", "")

    def handle_endtag(self, tag):
        if self._cur is None:
            return
        tag = tag.lower()
        if tag == "a":
            self.items.append(self._cur)
            self._cur = None
            self.stack = []
        elif self.stack:
            try:
                self.stack.pop()
            except Exception:
                pass

    def handle_data(self, data):
        if self._cur is not None:
            self._cur["text"].append(data)


def _series_id_from_href(href):
    try:
        q = parse_qs(urlparse(urljoin(BASE, href)).query)
        sid = (q.get("series_id") or [""])[0]
        if sid:
            return str(sid)
    except Exception:
        pass
    m = re.search(r"series_id=(\d+)", href or "")
    return m.group(1) if m else ""


def _parse_cards(html):
    parser = _LinkCollector()
    try:
        parser.feed(html)
    except Exception:
        pass
    out = []
    seen = set()
    for x in parser.items:
        sid = _series_id_from_href(x.get("href", ""))
        if not sid or sid in seen:
            continue
        seen.add(sid)
        title = _clean_text(x.get("title") or x.get("alt") or "".join(x.get("text") or []))
        title = re.sub(r"^全\s*\d+\s*集\s*", "", title)
        # anchor 文字常把題材標籤也包進來；若太長，優先取圖片 alt/title。
        if not title:
            title = "短劇 " + sid
        pic = x.get("img") or ""
        if pic.startswith("//"):
            pic = "https:" + pic
        elif pic.startswith("/"):
            pic = urljoin(BASE, pic)
        out.append({"id": sid, "title": title, "pic": pic})

    # 網站改版時的 fallback：抓所有 detail?series_id= 連結。
    if not out:
        pat = re.compile(
            r"(?is)<a\b[^>]*href=[\"']([^\"']*?/detail\?[^\"']*?series_id=(\d+)[^\"']*)[\"'][^>]*>(.*?)</a>"
        )
        for href, sid, body in pat.findall(html):
            if sid in seen:
                continue
            seen.add(sid)
            title = _clean_text(body)
            title = re.sub(r"^全\s*\d+\s*集\s*", "", title)
            imgm = re.search(r"(?is)<img\b[^>]*(?:data-src|src)=[\"']([^\"']+)", body)
            pic = imgm.group(1) if imgm else ""
            if pic.startswith("//"):
                pic = "https:" + pic
            elif pic.startswith("/"):
                pic = urljoin(BASE, pic)
            out.append({"id": sid, "title": title or ("短劇 " + sid), "pic": pic})
    return out


def _meta_content(html, key, prop=True):
    attr = "property" if prop else "name"
    pats = [
        r"(?is)<meta\b[^>]*%s=[\"']%s[\"'][^>]*content=[\"']([^\"']*)[\"'][^>]*>" % (attr, re.escape(key)),
        r"(?is)<meta\b[^>]*content=[\"']([^\"']*)[\"'][^>]*%s=[\"']%s[\"'][^>]*>" % (attr, re.escape(key)),
    ]
    for p in pats:
        m = re.search(p, html)
        if m:
            return unescape(m.group(1)).strip()
    return ""


def _extract_json_script(html, script_id):
    m = re.search(
        r"(?is)<script\b[^>]*id=[\"']%s[\"'][^>]*>(.*?)</script>" % re.escape(script_id), html
    )
    if not m:
        return None
    s = unescape(m.group(1)).strip()
    try:
        return json.loads(s)
    except Exception:
        # 某些版本前後夾了 JS 賦值。
        a = s.find("{")
        b = s.rfind("}")
        if 0 <= a < b:
            try:
                return json.loads(s[a:b + 1])
            except Exception:
                return None
    return None


def _json_string_field(html, key):
    """從頁面內嵌 JSON / _ROUTER_DATA 中取字串欄位。"""
    m = re.search(r'"%s"\s*:\s*"([^"\\]*(?:\\.[^"\\]*)*)"' % re.escape(key), html or '', re.I)
    if not m:
        return ""
    raw = m.group(1)
    try:
        # 用 JSON 解碼處理 \\/、\\u0026 等 escape。
        return json.loads('"' + raw.replace('"', '\\"') + '"')
    except Exception:
        return unescape(raw.replace('\\u002F', '/').replace('\\/', '/').replace('\\u0026', '&'))


def _router_episode_info(html, sid):
    """解析紅果播放頁 SSR 的 _ROUTER_DATA。

    目前官網會在 player 頁內嵌 seriesDetail.vid_list、
    accessible_episode_cnt 與 video_player_info.main_url。
    這裡不執行 JS，只從 HTML 中讀公開 SSR 資料。
    """
    html = html or ''
    m = re.search(r'"vid_list"\s*:\s*\[([^\]]*)\]', html, re.I | re.S)
    vids = []
    if m:
        # JSON array 內容目前是字串 vid；保留數字型 ID。
        for v in re.findall(r'"?(\d{8,})"?', m.group(1)):
            if v not in vids:
                vids.append(v)

    acc = 0
    macc = re.search(r'"accessible_episode_cnt"\s*:\s*(\d+)', html, re.I)
    if macc:
        try:
            acc = int(macc.group(1))
        except Exception:
            acc = 0

    series_name = _json_string_field(html, 'series_name')
    cover = _json_string_field(html, 'series_cover') or _json_string_field(html, 'cover_url')

    eps = []
    for i, vid in enumerate(vids):
        page = (BASE + '/player/' + str(sid)) if i == 0 else (BASE + '/player/' + str(sid) + '/' + str(vid))
        eps.append({
            'page': page,
            'eid': str(vid),
            'num': i + 1,
            'accessible': (acc <= 0 or (i + 1) <= acc),
        })
    return {
        'episodes': eps,
        'accessible': acc,
        'series_name': series_name,
        'cover': cover,
    }


def _normalize_media_url(raw):
    u = unescape(str(raw or ''))
    u = u.replace('\\u002F', '/').replace('\\/', '/').replace('\\u0026', '&')
    # 官網有時附帶 Range query；播放器要完整串流時移除它。
    u = re.sub(r'([?&])Range=[^&]*', r'\1', u, flags=re.I)
    u = re.sub(r'[?&]$', '', u)
    if u.startswith('//'):
        u = 'https:' + u
    return u


def _detail_info(html, sid):
    title = ""
    m = re.search(r"(?is)<h1\b[^>]*>(.*?)</h1>", html)
    if m:
        title = _clean_text(m.group(1))
    if not title:
        title = _meta_content(html, "og:title", True)
        title = re.sub(r"[_\-|].*$", "", title).strip()

    pic = _meta_content(html, "og:image", True)
    desc = _meta_content(html, "description", False)
    if not desc:
        # 網站正文格式：簡介：xxxx
        m = re.search(r"(?is)簡介[:：]\s*(.*?)(?:<|播放正片|下載)", html)
        if m:
            desc = _clean_text(m.group(1))

    # 直接從分集 anchor 取得播放頁。
    episodes = []
    seen = set()
    for href, tail in re.findall(
        r"(?is)href=[\"']([^\"']*/player/%s(?:/([0-9]+))?[^\"']*)[\"']" % re.escape(str(sid)), html
    ):
        full = urljoin(BASE, href)
        key = full.split("#", 1)[0]
        if key in seen:
            continue
        seen.add(key)
        episodes.append({"page": key, "eid": tail or ""})

    # APK 裡有 videoInitialData 的解析規則。網站若把完整分集放在此 JSON，補齊所有 episode id。
    data = _extract_json_script(html, "videoInitialData")
    found = []

    def walk(x):
        if isinstance(x, dict):
            eid = None
            for k in ("chapter_id", "chapterId", "episode_id", "episodeId", "video_id", "videoId", "id"):
                v = x.get(k)
                if isinstance(v, (str, int)) and re.match(r"^[0-9]{8,}$", str(v)):
                    eid = str(v)
                    break
            num = None
            for k in ("chapterNum", "episodeNum", "currentEpisode", "episode", "index", "seq"):
                v = x.get(k)
                if isinstance(v, (str, int)) and str(v).isdigit():
                    num = int(v)
                    break
            if eid and eid != str(sid):
                found.append((num, eid))
            for v in x.values():
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)

    if data is not None:
        walk(data)

    # 也掃 HTML 中可能的 chapter_id / videoId 欄位。
    for key in ("chapter_id", "chapterId", "episode_id", "episodeId", "video_id", "videoId"):
        for eid in re.findall(r"[\"']?%s[\"']?\s*[:=]\s*[\"']?([0-9]{8,})" % key, html):
            if eid != str(sid):
                found.append((None, eid))

    existing_eids = set(e.get("eid") for e in episodes if e.get("eid"))
    # 排序：有集數的先依集數，沒有的維持發現順序。
    if found:
        with_num = [(n, e) for n, e in found if n is not None]
        without_num = [(n, e) for n, e in found if n is None]
        with_num.sort(key=lambda z: z[0])
        ordered = with_num + without_num
        for n, eid in ordered:
            if eid in existing_eids:
                continue
            existing_eids.add(eid)
            episodes.append({"page": "%s/player/%s/%s" % (BASE, sid, eid), "eid": eid, "num": n})

    # 確保第 1 集入口存在。
    first_page = "%s/player/%s" % (BASE, sid)
    if not episodes or all(e.get("page") != first_page for e in episodes):
        episodes.insert(0, {"page": first_page, "eid": "", "num": 1})

    # 去重並編號。
    final = []
    seen_pages = set()
    for i, e in enumerate(episodes):
        p = e.get("page")
        if not p or p in seen_pages:
            continue
        seen_pages.add(p)
        num = e.get("num")
        if not isinstance(num, int) or num <= 0:
            num = len(final) + 1
        final.append({"page": p, "eid": e.get("eid", ""), "num": num})

    return {
        "title": title or ("短劇 " + str(sid)),
        "pic": pic,
        "desc": desc,
        "episodes": final,
    }


def _extract_media_from_html(html):
    # 官網 player 頁的 SSR _ROUTER_DATA 目前直接帶 main_url。
    pats = [
        r'(?is)"main_url"\s*:\s*"([^"]+)"',
        r'(?is)"backup_url"\s*:\s*"([^"]+)"',
        r'(?is)"contentUrl"\s*:\s*"([^"]+)"',
        r"(?is)data-play-src=[\"']([^\"']+)[\"']",
        r"(?is)data-hls=[\"']([^\"']+)[\"']",
        r"(?i)(https?://[^\s\"'<>]+\.(?:m3u8|mp4)[^\s\"'<>]*)",
        r"(?is)[\"']?(?:videoSrc|videoUrl|playUrl|src|url)[\"']?\s*[:=]\s*[\"']([^\"']+\.(?:m3u8|mp4)[^\"']*)[\"']",
    ]
    for p in pats:
        m = re.search(p, html or '')
        if m:
            u = _normalize_media_url(m.group(1))
            if re.match(r'^https?://', u, re.I):
                return u
    data = _extract_json_script(html, "videoInitialData")
    if data is not None:
        return _normalize_media_url(_first_url(data))
    m = re.search(r"(?s)player_aaaa\s*=\s*(\{.*?\})\s*</script>", html or '')
    if m:
        try:
            u = _first_url(json.loads(m.group(1)))
            if u:
                return _normalize_media_url(u)
        except Exception:
            pass
    return ""

def _fallback_play_api(series_id, episode_id):
    """APK 內可見的紅果備援播放接口。嘗試常見 ID 參數組合。"""
    if not series_id:
        return ""
    base = "https://djapi.999888456.xyz/api/hongguo/play?"
    attempts = []
    if episode_id:
        attempts.extend([
            {"series_id": series_id, "episode_id": episode_id},
            {"series_id": series_id, "video_id": episode_id},
            {"series_id": series_id, "chapter_id": episode_id},
            {"playlet_id": series_id, "chapter_id": episode_id},
            {"book_id": series_id, "chapter_id": episode_id},
        ])
    attempts.extend([
        {"series_id": series_id},
        {"playlet_id": series_id},
    ])
    for q in attempts:
        try:
            text = _http_get(base + urlencode(q), referer=BASE + "/", timeout=10, max_bytes=1024 * 1024)
            try:
                obj = json.loads(text)
                u = _first_url(obj)
            except Exception:
                u = _extract_media_from_html(text)
            if u:
                return u
        except Exception:
            continue
    return ""



# Online SO transport: verified, lazy, offline-cache-friendly (v2.5.18 GitLab).
_QJ_GITLAB_RAW = "https://raw.githubusercontent.com/xoman9/zhenguo/main/"
_QJ_REMOTE_LIBS = {'libavcodec.so': {'size': 11749360, 'sha256': '979ee763830e7c9258012070287721cb69e54a4baca742c1ecdcc194bfbd65fe'}, 'libavdevice.so': {'size': 55440, 'sha256': '8b437cdf64f75e7028f4dd58da9a24aed9216f4f23581cf5ee6daa99077c0a6f'}, 'libavfilter.so': {'size': 3158088, 'sha256': '5c4478e725d9c7aa66f9d2d96787eb1050135907a1b6ad7f5dc9c50ed3f3783f'}, 'libavformat.so': {'size': 2186576, 'sha256': 'f4edb19fe8ccab6479564d2937931d27c17abe06f0a759b38d2eada1ad26f954'}, 'libavutil.so': {'size': 554968, 'sha256': 'dab25386eec7b7f79adf14bfaf504b97a7464ef3f6092000c8d20b002aa1c650'}, 'libc++_shared.so': {'size': 1304848, 'sha256': '35e56d209d7f28a79bf1e263cbf1e4bafc5038448dea0a954cba0423a28f0f6b'}, 'libduanju_core.so': {'size': 15560816, 'sha256': 'cdf2d3c3594c62954d74f954b6670023ef9a2bc7946a6fa01fa8288b0c92e30f'}, 'libffmpegkit.so': {'size': 463848, 'sha256': '05215cfb15a88ef25b84c5defa6523f7d8c13fcc54e461401556d0fe199634d5'}, 'libswresample.so': {'size': 72424, 'sha256': '160c0f7ab6eba27b01489085c5eac9354d496f41ef53162858aea2326f7f0558'}, 'libswscale.so': {'size': 536080, 'sha256': 'ebece4556b6434312ad898e15677b09509051459d30f573ebc283f424a60ed43'}}
_QJ_SO_DOWNLOAD_LOCK = threading.RLock()

def _qj_remote_so(name):
    """Get signed-off SHA256-matched SO from app-private cache, never execute raw bytes."""
    info=_QJ_REMOTE_LIBS.get(name)
    if not info:
        raise RuntimeError('SO is not in the pinned hash manifest: '+name)
    if not _NativeCore.available_platform():
        raise RuntimeError('GitLab SO requires Android ARM64')
    size=info['size']; sha=info['sha256']
    # The Python engine uses an app-private, writable cache directory.
    root=os.path.join(os.path.dirname(os.path.abspath(__file__)),'quanju_native_so')
    with _QJ_SO_DOWNLOAD_LOCK:
        os.makedirs(root,exist_ok=True)
        target=os.path.join(root,name)
        if _so_hash_matches(target,size,sha):
            return target
        # Never load a stale or mismatched binary, even in offline mode.
        if os.path.isfile(target):
            try: os.remove(target)
            except OSError: pass
        url=('https://gitlab.com/xoman9/oktv/-/raw/main/'+'native/arm64-v8a/'+name) if name == 'libduanju_core.so' else (_QJ_GITLAB_RAW+'native/arm64-v8a/'+name)
        tmp=target+'.download'
        try:
            req=Request(url,headers={'User-Agent':'OKTV-Quanju/2.5.18'})
            with urlopen(req,timeout=30) as response, open(tmp,'wb') as stream:
                final=response.geturl()
                # Redirects to GitLab-managed object storage are common.
                # HTTPS and the pinned content SHA-256 are both mandatory.
                if urlparse(final).scheme.lower() != 'https':
                    raise RuntimeError('Unsafe non-HTTPS SO download redirect')
                h=hashlib.sha256(); written=0
                while True:
                    chunk=response.read(1024*1024)
                    if not chunk: break
                    written+=len(chunk)
                    if written>size: raise RuntimeError('Remote SO larger than pinned size: '+name)
                    h.update(chunk);stream.write(chunk)
                if written!=size or h.hexdigest()!=sha:
                    raise RuntimeError('SO downloaded content does not match pinned SHA256: '+name)
            os.chmod(tmp,0o500)
            os.replace(tmp,target)
            return target
        finally:
            try:
                if os.path.exists(tmp): os.remove(tmp)
            except OSError: pass



# Shared process-level native gate for rapid station switching.
import builtins as _qj_gate_builtins
import threading as _qj_gate_threading
if not hasattr(_qj_gate_builtins, '_zhenguo_0248_native_gate'):
    _qj_gate_builtins._zhenguo_0248_native_gate = _qj_gate_threading.RLock()
_QJ_CROSS_NATIVE_GATE = _qj_gate_builtins._zhenguo_0248_native_gate

class _NativeCore(object):
    def __init__(self):
        self._lib = None
        self._lock = threading.RLock()
        self._loaded_path = ""
        self._load_attempts = []
        self._initialized = False
        self._init_directory = ""
        self._init_result = None
        self._init_error = ""
        # nativeBeginPlayback 會拒絕 sequence <= playbackSequence，並直接回傳
        # context.Canceled。TVBox 每次 resolve 必須給嚴格遞增的 sequence。
        self._playback_sequence = 0

    @staticmethod
    def platform_info():
        machine = (platform.machine() or "").strip().lower()
        plat = (platform.platform() or "").strip().lower()
        is_arm64 = (
            machine in ("aarch64", "arm64", "arm64-v8a")
            or "aarch64" in machine
            or "arm64" in machine
            or "armv8" in machine
        )
        is_android = bool(
            os.environ.get("ANDROID_ROOT")
            or os.environ.get("ANDROID_DATA")
            or os.path.exists("/system/bin/getprop")
            or os.path.exists("/system/build.prop")
            or "android" in plat
        )
        return {"machine": machine, "platform": plat, "is_android": is_android, "is_arm64": is_arm64}

    @staticmethod
    def available_platform():
        info = _NativeCore.platform_info()
        return bool(info.get("is_android") and info.get("is_arm64"))

    def _external_candidates(self):
        return list(_so_file_candidates('libduanju_core.so'))

    def _decode_embedded_so(self):
        raise RuntimeError('此版本不內嵌 SO；請先使用 OK影視載入 ARM64 SO 並重啟，或放置 native/arm64-v8a')

    def _extract_embedded_so(self):
        raise RuntimeError('此版本不會解壓 SO；缺少 libduanju_core.so，請先由 OK影視載入 SO 並重啟')

    def _bind(self, p):
        lib = ctypes.CDLL(p)
        lib.DuanjuRequest.argtypes = [ctypes.c_char_p]
        lib.DuanjuRequest.restype = ctypes.c_void_p
        lib.DuanjuFree.argtypes = [ctypes.c_void_p]
        lib.DuanjuFree.restype = None
        self._lib = lib
        self._loaded_path = p
        return lib

    def _load(self):
        if self._lib is not None:
            return self._lib
        if not self.available_platform():
            raise RuntimeError('此平台不是 Android ARM64，已停用原生 SO')
        self._load_attempts=[]
        last=None
        for p in self._external_candidates():
            try:
                # Verify the shipped binary if it is a regular file. When loaded
                # through Android's linker namespace, the loader resolves the name.
                if os.path.isfile(p):
                    if not _so_hash_matches(p,_NATIVE_SO_SIZE,_NATIVE_SO_SHA256):
                        self._load_attempts.append('SKIP size/SHA256 '+p);continue
                    # Shared storage is usually non-executable; stage a verified
                    # copy under OK影視's private cache before trying Android dlopen.
                    if p.startswith(('/storage/','/sdcard/')):
                        try:
                            staged=_so_private_copy(p,'libduanju_core.so',_NATIVE_SO_SIZE,_NATIVE_SO_SHA256)
                            self._load_attempts.append('TRY PRIVATE '+staged)
                            return self._bind(staged)
                        except Exception as staged_error:
                            self._load_attempts.append('PRIVATE FAIL %s'%staged_error)
                self._load_attempts.append('TRY '+p)
                return self._bind(p)
            except Exception as e:
                last=e
                self._load_attempts.append('FAIL %s => %s: %s'%(p,e.__class__.__name__,e))
        # Online package fallback: download the exact pinned core from GitLab
        # into OK影視's private cache, verify size + SHA256, then dlopen it.
        try:
            remote=_qj_remote_so('libduanju_core.so')
            self._load_attempts.append('TRY GITLAB '+remote)
            return self._bind(remote)
        except Exception as remote_error:
            self._load_attempts.append('GITLAB FAIL %s: %s'%(remote_error.__class__.__name__,remote_error))
        details=' | '.join(self._load_attempts[-6:])
        raise RuntimeError('找不到或無法呼叫 libduanju_core.so；本機與 GitLab 線上下載均失敗。%s %s'%(last or '',details))

    def _request_raw(self, payload):
        lib = self._load()
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        with _QJ_CROSS_NATIVE_GATE, self._lock:
            ptr = lib.DuanjuRequest(raw)
            if not ptr:
                raise RuntimeError("DuanjuRequest 回傳 NULL")
            try:
                text = ctypes.string_at(ptr).decode("utf-8", "replace")
            finally:
                lib.DuanjuFree(ptr)
        obj = json.loads(text)
        if isinstance(obj, dict) and "ok" in obj:
            if not obj.get("ok"):
                raise RuntimeError(str(obj.get("error") or "原生接口失敗"))
            return obj.get("data")
        return obj

    def _runtime_directory(self):
        # 逆向 nativeDispatch/newNativeEngine 確認 initialize 必須帶 directory，
        # 且 directory 必須是非空的絕對路徑（第一個字元必須為 '/'）。
        self._load()
        bases = []
        for d in [os.path.dirname(self._loaded_path or ""), os.path.dirname(os.path.abspath(__file__)), os.environ.get("TMPDIR"), os.environ.get("HOME")]: 
            if d:
                d = os.path.abspath(d)
                if d not in bases:
                    bases.append(d)
        errors = []
        for base in bases:
            try:
                target = os.path.abspath(os.path.join(base, "quanju_core_v240"))
                if not target.startswith(os.sep):
                    continue
                if not os.path.isdir(target):
                    os.makedirs(target)
                probe = os.path.join(target, ".write_test")
                with open(probe, "wb") as f:
                    f.write(b"ok")
                try:
                    os.remove(probe)
                except Exception:
                    pass
                return target
            except Exception as e:
                errors.append("%s => %s: %s" % (base, e.__class__.__name__, e))
        raise RuntimeError("找不到可寫的原生核心資料目錄: " + " | ".join(errors))

    def _ensure_initialized(self):
        if self._initialized:
            return self._init_result
        with self._lock:
            if self._initialized:
                return self._init_result
            directory = self._runtime_directory()
            self._init_directory = directory
            try:
                result = self._request_raw({"action": "initialize", "directory": directory})
                self._init_result = result
                self._init_error = ""
                self._initialized = True
                return result
            except Exception as e:
                self._init_error = "%s: %s" % (e.__class__.__name__, e)
                raise RuntimeError("APK 原生核心 initialize 失敗: %s" % e)

    def next_sequence(self):
        # libduanju_core.so keeps playbackSequence globally inside the process,
        # while every split channel Python owns a separate _NativeCore instance.
        # A per-file +1 counter can therefore fall behind another channel and the
        # core rejects it with context.Canceled. Use wall-clock nanoseconds so a
        # newly loaded/switching channel is also globally newer, while preserving
        # strict monotonicity inside this instance.
        with self._lock:
            ns_fn=getattr(time,'time_ns',None)
            candidate=int(ns_fn()) if callable(ns_fn) else int(time.time()*1000000000)
            if candidate <= self._playback_sequence:
                candidate=self._playback_sequence+1
            self._playback_sequence=candidate
            return candidate

    def request(self, payload):
        action = str((payload or {}).get("action") or "").strip().lower() if isinstance(payload, dict) else ""
        if action == "initialize":
            return self._request_raw(payload)
        self._ensure_initialized()
        return self._request_raw(payload)


_native = _NativeCore()

# FFmpegKit + FFmpeg shared libraries extracted from the user's original 全劇視界 APK.
# They are embedded because OK影視's Python cache copies the .py but not sibling .so files.
_FFMPEG_EMBEDDED = {'libc++_shared.so': (1304848, '35e56d209d7f28a79bf1e263cbf1e4bafc5038448dea0a954cba0423a28f0f6b', None), 'libavutil.so': (554968, 'dab25386eec7b7f79adf14bfaf504b97a7464ef3f6092000c8d20b002aa1c650', None), 'libswresample.so': (72424, '160c0f7ab6eba27b01489085c5eac9354d496f41ef53162858aea2326f7f0558', None), 'libavcodec.so': (11749360, '979ee763830e7c9258012070287721cb69e54a4baca742c1ecdcc194bfbd65fe', None), 'libavformat.so': (2186576, 'f4edb19fe8ccab6479564d2937931d27c17abe06f0a759b38d2eada1ad26f954', None), 'libswscale.so': (536080, 'ebece4556b6434312ad898e15677b09509051459d30f573ebc283f424a60ed43', None), 'libavfilter.so': (3158088, '5c4478e725d9c7aa66f9d2d96787eb1050135907a1b6ad7f5dc9c50ed3f3783f', None), 'libavdevice.so': (55440, '8b437cdf64f75e7028f4dd58da9a24aed9216f4f23581cf5ee6daa99077c0a6f', None), 'libffmpegkit.so': (463848, '05215cfb15a88ef25b84c5defa6523f7d8c13fcc54e461401556d0fe199634d5', None)}


# START QJ_FFMPEGKIT_ISOLATION_V2
# Isolate FFmpegKit from the FFmpeg SONAMEs bundled in the host OK video APK.
# The source SOs must already have passed the original pinned size/SHA-256 checks.
_QJ_FF_ISO_NAMES = {
    'libavutil.so': 'libqjutil.so',
    'libswresample.so': 'libqjresample.so',
    'libavcodec.so': 'libqjcodec.so',
    'libavformat.so': 'libqjformat.so',
    'libswscale.so': 'libqjscale.so',
    'libavfilter.so': 'libqjfilter.so',
    'libavdevice.so': 'libqjdevice.so',
    'libffmpegkit.so': 'libqjmpegkit.so',
}
assert all(len(k) == len(v) for k, v in _QJ_FF_ISO_NAMES.items())


def _qj_patch_arm64_dynstr(binary):
    """Rename FFmpeg SONAME/DT_NEEDED entries in ELF64 .dynstr, preserving size.

    Never patch text/code or arbitrary read-only strings. In particular, the JNI
    symbols and FFmpeg entrypoint are left unchanged. Fail on unfamiliar ELF.
    """
    import struct
    b = bytearray(binary)
    if len(b) < 64 or b[:4] != b'\x7fELF' or b[4] != 2 or b[5] != 1:
        raise RuntimeError('FFmpeg SO is not little-endian ELF64')
    if struct.unpack_from('<H', b, 18)[0] != 183:
        raise RuntimeError('FFmpeg SO is not AArch64')
    shoff = struct.unpack_from('<Q', b, 40)[0]
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', b, 58)
    if not shoff or shentsize < 64 or not shnum or shstrndx >= shnum:
        raise RuntimeError('ELF section-header table unavailable')
    if shoff + shentsize * shnum > len(b):
        raise RuntimeError('ELF section-header table out of bounds')

    def section(i):
        pos = shoff + i * shentsize
        return (struct.unpack_from('<I', b, pos)[0],
                struct.unpack_from('<I', b, pos + 4)[0],
                struct.unpack_from('<Q', b, pos + 24)[0],
                struct.unpack_from('<Q', b, pos + 32)[0])

    _, _, namesoff, nameslen = section(shstrndx)
    if namesoff + nameslen > len(b):
        raise RuntimeError('ELF section-name data outside file')
    names = bytes(b[namesoff:namesoff + nameslen])
    dynoff = dynlen = None
    for i in range(shnum):
        nameoff, shtype, off, size = section(i)
        if nameoff >= len(names):
            continue
        end = names.find(b'\x00', nameoff)
        if end < 0:
            continue
        if names[nameoff:end] == b'.dynstr' and shtype == 3:
            dynoff, dynlen = off, size
            break
    if dynoff is None or dynoff + dynlen > len(b):
        raise RuntimeError('ELF .dynstr not found')
    area = bytes(b[dynoff:dynoff + dynlen])
    changes = 0
    for old, new in _QJ_FF_ISO_NAMES.items():
        src, dst = old.encode('ascii') + b'\x00', new.encode('ascii') + b'\x00'
        n = area.count(src)
        if n:
            area = area.replace(src, dst)
            changes += n
    if not changes:
        raise RuntimeError('FFmpeg SO .dynstr has no known SO references')
    b[dynoff:dynoff + dynlen] = area
    return bytes(b), changes


def _qj_isolate_ffmpeg_paths(paths, order, root, attempts):
    """Build a pinned, private, uniquely named FFmpegKit dependency chain."""
    iso_dir = os.path.join(root, 'isolated_qj_v2')
    os.makedirs(iso_dir, exist_ok=True)
    result = dict(paths)
    for name in order:
        if name not in _QJ_FF_ISO_NAMES:
            continue  # libc++_shared.so remains the system/shared C++ runtime
        original = paths[name]
        if not os.path.isabs(original) or not os.path.isfile(original):
            raise RuntimeError('缺少已驗證的原生 SO: ' + name)
        expected_size, expected_sha, _ = _FFMPEG_EMBEDDED[name]
        if not _so_hash_matches(original, expected_size, expected_sha):
            raise RuntimeError('FFmpegKit 來源校驗失敗: ' + name)
        with open(original, 'rb') as f:
            data = f.read()
        altered, changes = _qj_patch_arm64_dynstr(data)
        target = os.path.join(iso_dir, _QJ_FF_ISO_NAMES[name])
        altered_sha = hashlib.sha256(altered).hexdigest()
        if not _so_hash_matches(target, len(altered), altered_sha):
            temp = target + '.tmp'
            try:
                with open(temp, 'wb') as f:
                    f.write(altered)
                # Android 14+ expects dynamic-code files to be read-only before load.
                os.chmod(temp, 0o500)
                os.replace(temp, target)
            finally:
                try:
                    if os.path.exists(temp):
                        os.unlink(temp)
                except OSError:
                    pass
        attempts.append('ISOLATE %s -> %s, refs=%d' %
                        (name, _QJ_FF_ISO_NAMES[name], changes))
        result[name] = target
    return result
# END QJ_FFMPEGKIT_ISOLATION_V2


class _FFmpegDecryptor(object):
    """Use the original APK's FFmpegKit to decrypt CENC MP4 into a clear cached MP4."""
    LOAD_ORDER = (
        "libc++_shared.so",
        "libavutil.so",
        "libswresample.so",
        "libavcodec.so",
        "libavformat.so",
        "libswscale.so",
        "libavfilter.so",
        "libavdevice.so",
        "libffmpegkit.so",
    )

    def __init__(self):
        self._lock = threading.RLock()
        self._loaded = False
        self._error = ""
        self._dir = ""
        self._handles = []
        self._lib = None
        self._execute = None
        self._attempts = []

    def _base_dir(self):
        # Prefer the same private cache namespace that already works for libduanju_core.so.
        candidates = []
        for d in [
            os.path.dirname(_native._loaded_path or ""),
            _native._init_directory,
            os.path.dirname(os.path.abspath(__file__)),
            os.environ.get("TMPDIR"),
            os.environ.get("HOME"),
        ]:
            if d:
                d = os.path.abspath(d)
                if d not in candidates:
                    candidates.append(d)
        errors=[]
        for base in candidates:
            try:
                root=os.path.join(base,"quanju_ffmpeg_v240")
                if not os.path.isdir(root):
                    os.makedirs(root)
                probe=os.path.join(root,".write_test")
                with open(probe,"wb") as f: f.write(b"ok")
                try: os.remove(probe)
                except Exception: pass
                return root
            except Exception as e:
                errors.append("%s => %s: %s"%(base,e.__class__.__name__,e))
        raise RuntimeError("找不到可寫 FFmpeg 目錄: "+" | ".join(errors))

    @staticmethod
    def _decode_entry(name):
        raise RuntimeError('此版本不內嵌 FFmpeg：缺少 '+str(name))

    def _extract(self, root, name):
        size,sha,_=_FFMPEG_EMBEDDED[name]
        p=_so_verified_path(name,size,sha)
        if p:
            if p.startswith(('/storage/','/sdcard/')):
                return _so_private_copy(p,name,size,sha,folder=root)
            return p
        # Download only the needed, pinned library; cache for offline playback.
        try:
            return _qj_remote_so(name)
        except Exception as e:
            self._attempts.append('GITLAB SO FAIL %s: %s'%(name,str(e)[:160]))
            raise RuntimeError('FFmpegKit 必要相依庫無法取得或校驗失敗：%s (%s)' % (name, e))

    def load(self):
        if self._loaded:
            return True
        with self._lock:
            if self._loaded:
                return True
            if not _NativeCore.available_platform():
                raise RuntimeError("FFmpeg 解密橋接只支援 Android ARM64")
            self._attempts=[]
            try:
                root=self._base_dir()
                self._dir=root
                paths={}
                for name in self.LOAD_ORDER:
                    p=self._extract(root,name)
                    paths[name]=p
                    self._attempts.append("EXTRACT OK "+p)
                # All original binaries are individually SHA256-verified first.
                # Patch only their .dynstr dependency names and stage them under
                # unique SONAMEs to avoid the host APK's other FFmpeg versions.
                paths=_qj_isolate_ffmpeg_paths(paths,self.LOAD_ORDER,root,self._attempts)
                mode=getattr(ctypes,"RTLD_GLOBAL",0)
                handles=[]
                for name in self.LOAD_ORDER:
                    p=paths[name]
                    try:
                        h=ctypes.CDLL(p, mode=mode)
                    except TypeError:
                        h=ctypes.CDLL(p)
                    handles.append(h)
                    self._attempts.append("DLOPEN OK "+name)
                lib=handles[-1]
                fn=lib.ffmpeg_execute
                fn.argtypes=[ctypes.c_int, ctypes.POINTER(ctypes.c_char_p)]
                fn.restype=ctypes.c_int
                self._handles=handles
                self._lib=lib
                self._execute=fn
                self._loaded=True
                self._error=""
                return True
            except Exception as e:
                self._error="%s: %s"%(e.__class__.__name__,e)
                self._attempts.append("ERROR "+self._error)
                raise RuntimeError("FFmpegKit 獨立依賴庫載入失敗：%s；詳細：%s"%(e, " | ".join(self._attempts[-4:])))

    def status(self):
        try:
            self.load()
            ok=True
        except Exception:
            ok=False
        return {
            "ok":ok,
            "loaded":self._loaded,
            "error":self._error,
            "directory":self._dir,
            "attempts":list(self._attempts),
            "externalFiles":list(self.LOAD_ORDER),
        }

    def _cache_dir(self):
        self.load()
        d=os.path.join(self._dir,"clear_mp4")
        if not os.path.isdir(d): os.makedirs(d)
        return d

    @staticmethod
    def _stable_id(p, data, url):
        d=(p or {}).get("d") or {}
        c=(p or {}).get("c") or {}
        vals=[
            str(d.get("source") or ""),
            str(d.get("sourceId") or d.get("id") or ""),
            str(c.get("sourceId") or c.get("id") or c.get("videoId") or c.get("chapterId") or ""),
            str((p or {}).get("i") or 0),
        ]
        # Do not hash transient URL query tokens unless there is no stable chapter identity.
        if not vals[1] and not vals[2]: vals.append(str(url or ""))
        return hashlib.sha256("|".join(vals).encode("utf-8","replace")).hexdigest()[:32]

    @staticmethod
    def _header_arg(headers):
        if not isinstance(headers,dict): return ""
        lines=[]
        for k,v in headers.items():
            if not k or v is None: continue
            kl=str(k).strip().lower()
            # FFmpeg handles User-Agent separately and must choose its own Range requests.
            if kl in ("user-agent","range","content-length","host","connection"):
                continue
            lines.append("%s: %s"%(str(k).strip(),str(v).strip()))
        return ("\r\n".join(lines)+"\r\n") if lines else ""

    def _cleanup(self, keep=""):
        # Short dramas can fill small TV boxes quickly. Keep cache under ~768 MiB,
        # trimming oldest completed files toward ~512 MiB.
        try:
            d=self._cache_dir()
            items=[]; total=0
            for n in os.listdir(d):
                p=os.path.join(d,n)
                if p==keep or not os.path.isfile(p) or not n.endswith('.mp4'): continue
                st=os.stat(p); total+=st.st_size; items.append((st.st_mtime,st.st_size,p))
            try:
                if keep and os.path.isfile(keep): total+=os.path.getsize(keep)
            except Exception: pass
            if total <= 768*1024*1024: return
            items.sort()
            target=512*1024*1024
            for _,sz,p in items:
                if total<=target: break
                try: os.remove(p); total-=sz
                except Exception: pass
        except Exception:
            pass

    def decrypt_to_mp4(self, url, key_hex, headers, p, data):
        key_hex=_hex16(key_hex)
        if not key_hex:
            raise RuntimeError("原生 resolve 未提供有效 32-hex decryptionKey")
        self.load()
        cache=self._cache_dir()
        sid=self._stable_id(p,data,url)
        final=os.path.join(cache,"qj_%s.mp4"%sid)
        if os.path.isfile(final):
            try:
                if os.path.getsize(final)>256*1024:
                    try: os.utime(final,None)
                    except Exception: pass
                    return final, True, 0
            except Exception: pass
        tmp=final+".tmp.mp4"
        try:
            if os.path.exists(tmp): os.remove(tmp)
        except Exception: pass

        args=["ffmpeg","-hide_banner","-loglevel","error","-nostdin","-y",
              "-decryption_key",key_hex]
        ua=""
        if isinstance(headers,dict):
            ua=str(headers.get("User-Agent") or headers.get("user-agent") or "")
        if ua:
            args += ["-user_agent", ua]
        hs=self._header_arg(headers)
        if hs:
            args += ["-headers", hs]
        args += ["-i",str(url),"-map","0:v?","-map","0:a?","-sn","-dn","-c","copy","-f","mp4",tmp]

        encoded=[str(x).encode("utf-8") for x in args]
        argv=(ctypes.c_char_p*len(encoded))(*encoded)
        with self._lock:
            rc=int(self._execute(len(encoded),argv))
        if rc!=0:
            try:
                if os.path.exists(tmp): os.remove(tmp)
            except Exception: pass
            raise RuntimeError("FFmpeg CENC 解密失敗 rc=%d"%rc)
        if not os.path.isfile(tmp) or os.path.getsize(tmp)<64*1024:
            sz=os.path.getsize(tmp) if os.path.isfile(tmp) else 0
            try:
                if os.path.exists(tmp): os.remove(tmp)
            except Exception: pass
            raise RuntimeError("FFmpeg 輸出異常 size=%d"%sz)
        try:
            os.replace(tmp,final)
        except Exception:
            try:
                if os.path.exists(final): os.remove(final)
            except Exception: pass
            os.rename(tmp,final)
        self._cleanup(final)
        return final, False, rc


_ffmpeg = _FFmpegDecryptor()


# Embedded APP metadata: category names/IDs and per-title category lookup ONLY.
# Video titles, descriptions, images, episode information and playback links are intentionally excluded.
_OFFLINE_B85 = (
    'c-oxZTaP5iou>J(BCv03uy!_c-8HZm+ZO}u)!ZxwgFLD^+b#CAq}iQqG(d{tN#arBQKU#pJWC{-l++T*BE|1AsL0H^+WiRYkx`i$5&Ts~Q4O?E%ry6OxBu%FX3yj9@h|rs?EUcQdk_5c'
    '{YO8z@4NqU-@!jT@T0@ye}3TmKfLd||Hr@FcmLsi-@Wg?8~1&G?;nrme=Qz)|MtW0-}kRK?);|hO=%n+A06(egM$(4aj%Cx#eB8J|M$j|Z`{85latq9TRi>7;_+7(Z@+iztJl`|uz!>f'
    '%6{$#N9AD3>F794<1k(A;eWpN{=D_+@1MB!<u4b{y}Wqjsk1+RzP^KlaL|sAj(a|6;cyyp<P>{cKZKvZ`ki?f%VT)w52x?Ee)7^gXCHsEeHKT3^DM&g`Yzu1^>=PR_T1vLhi-lLi^Y>)'
    'Y;Ro4*2Zgp|9`&x;Q#yCGvB%W(eo$If4+F)y~S%An;)c5a@{!mvVXMxx1WFXJ14I_c=F;Ww}11K#dANs?_dA(jr$INaCk2TT04x>pMALa_)n+5|I6(MpSWtU*3q{<`{?Aw#}*&GwD|mm'
    's|Mw&!O2T+p1%3e>6?E%d+)9DgE-#%{`Y?Lz`Y#D?T5cweD>q3-{1M~%io_q|Jvf?H`fk!_1{<9Kltd`Z$4Vve)Zp%zdw2W<+-qHhr0Uj%ik}adHd|GN7jyS_1{;2|AVj3{`AwezrXtL'
    '%io_p`{d%|UtRtF&VMgE;qQ;`u@6d1cR#@xL)t#PTQ^_1^_Pt{rLOJa=}&ImeCzD}2TvY;WW7xfYu)s#pP#(^&ed=0Slhwbr@y`Z()%Y5eQ@&N`ccOIA4)5C@9L7Lxxw0gZa?<a>GN-_'
    'A3~kh4)YH;Pj7Dgw)C|+J$Uo%t%t6DJC(Ju<Lsd)=WAv0!lQFFS6%(1y?gBIwDvbn-}q?0>MnNh{qN1Y_z(a6{==gOzU2k<AOF+;a{G-x-1_|4^S$8$n*Y%06OUc}YW-Bce*N_3M;jZi'
    'b@9B_$;bbGeuV$H_rN`#;#!$co__!Asb|l(|Ni|yy2tI~H+x9u^!&dszWS8sH2>=Cy+`kMPK%$ufAZz;)}ptz;mt44p7`SYaR2H4dpz2<UeL$C+W4z&tabF(^{{?5Y+uyt9}*`&{_yn0'
    '=hl9g?><<JaQA_1l)GQ!>lfe2Lq9uxe63&mde=Sjr&~8)Jnx_X`~LI1-cvo(=-ZLF_1S|P4aPSbeDUN)gXx=lcw)W5^o`UlUVU|=LHy>Qc>erU{>R?859ao#<@({h``Y5E7gl?|*Ae)K'
    'e}D9kN8j!1L)X)nGn4IRYkhV4+8ejN_+tAiSv6Zbq}3<<oO(2i>pA@DxzjIxGdDf`^2KkoTRZ#z{XhPvv$sAwdwlJ4><33b{NWsl@22(Z@ZE<NUq5;4%Xd$oeH1OrHwM&ao?86*W3*h4'
    '=kuT6e(=q+PaZyb;T5!OYkmCK7iV9+e|q!l#b;lk<$7oT?&be&?wO6t^RnGqZ!eyGdhzk^7H|J@?sK%9wm+J-KVkOw4*t*Y{qqAq`u^c}^Lk+3{Pp71kJzkSb3v~+TTkZaf1E#k-E4E{'
    'xNEcZk>cr}EIz;KX6sdX?RU36d(q9-N^<(pzc0RAJB1(KzYNyZ@B8BI4;GI;vejU1(2s>J*3K&jwpcr*=^HKn`RL$*fBeUz`C!+_i1Uf98l{a!rw`Ai`_KP+<Gvq0@K5(2d~>OCw}r-y'
    'yR08>a9Vx?GyNNPT|nHx-28HCzB%8%u{pcGu{oDspGsd%l`rR<tC`;XkNKSD1Gx3s&C4I&`MA4rH9@}h#qU=?nOmMb_}<Cm&)$CF>t*{l|9Ja_*XFs};<ZPYJAdWb`6K9jpHJPo`PlM^'
    'E~e0zbMe)1arq}U=8N-xe*M+r-Q|%iUVLpi;LZPd|I_8{=(Wd}|Ni(-i!VO9{KuWqY5vboo>>m1PkgZa_m^LsJ^0At)z=qa{d{=<Pkem(<Zl<xK797d)64&S`RS9F-&p?R^*^0{@Wq`='
    'Wd6?&f3y6HkG?(cdHJ9J_SAgJ%fo*B)75d#XR&y4*>da1m%Vh}w{!UxpMAFc&(+Lz{>Lw$J$vby^T>R-tj70#^v!Z?Z+p?<Tm8Ihc6l&&wtD!Hlb^h?{ul2|e815@mkW`r4!kJPWgf0-'
    '_s(N;pPc>VxsyL`6z<O4>!QKsKd!py;ve%sd-CE-i;o|f|Mxsp%TB(t?zlXc%bs7&k#1bArsiSh?BTDL|5%Od7kgN4`@x5&&;NeaKXaik_jY--i>Du5JoEcI1LTd10rkekg5mtH+<xon'
    'lV3f2_Q~>OFE_jl>aDLoo)7i%z%Dy^wc*t{p8w}%7%nTd`iqy%?(F30_g95j{gpYHC%<}Uc~rlAZ2nwYrE8AU<<+q~jL(04@~dUHtorS0hfn<C>?fZsi}l&^yiWe`!s0JKJNf9XTc1C%'
    'ex06t`o_uUFP?n#?yAohk9@egz!x9<a`E2HIV~rDJn#HZo?E>7)z!`~+Rx*_d}^1GxC;Njzr6V1>#Jem{MhDgPrrQmyicAwo1?x=*9Rw0Jhe)~;^v>1|M>c)lLvph8lp~Kc=B?GcRqY>'
    'Tr4W*mQUV1J&(;*5x1`B^De#fadhM26Zqm>ZhiUY9Lwb~|McHZzgqsq)A#19<CD{y&zwEG-2d6X{rdF1moIzx^4xEI^^3C~|NiuMub=$%!ByH<BmLDt^zolgUV3Jg&(jy4Jnycz=Ahnw'
    'Z27~}hyHT=mw)-@5PJIFbF1i{{^jk(!^@UuPyKv3L;Uo|t7~@ErON~O^39VczCL^JiQA9<eD$AmVlR_F$8w%9F8}(YKfnFT`9Sx~lc&%Bc`obfT3&qm!s5#Z7mxn_^tTUP=JUK3U(6Ty'
    ')mHEP;r4HyJNxyW5o2R?{p{nDKmO(Pi$CA`;)(N;{qFSq!0xOn&eOZPqEDWE{q)0SI8T20()`;w{HtSIRrB)HRtJAIlC1vovS*(D+2Y-YFT-{@&YZsb(&9J2SdCh@K7V)lkMp8jrtb9S'
    'uNJR;a{IxD?{wg5{`tW#S6RLDfpRetUVfn5nbv)M^X!Y?U5=S|_PGXJmj8U<VtI5m0$ujO)lhW#iF$c{mjmH>;?{@TtKs2t?7X-#E>G)nAiO&Ei?R7~XuP~!E(f;DkB-Y+UtRPUfxY?='
    'z6j&i$IjpW-JOVEq~tQq`F~x%crP!~d5?EOvRYNHU;7uqJ9+r0CqMorVsL&CS7$Px+dR}<4&WD;+npik;^$lA{H@PkJ9+W*%g>an(Q@;uS)I^jAXgXlJcO=dynQWP2L8MfR|mWz3m3<5'
    '=So~BM;8$2@PQwlr{<{_=Fw#SON(DD%Xs_db0;q@KT#H6eR}rZqpP{$>XY^KXV0Ez@yXK{e!Dup)8}t4o_%t;NYN+a$!DLPJpRmOgFCCj<;UBLi?1L4@Bi??_tuknH81$ZyJvs-{LWJI'
    'e8xBD;c^lg$Kv<r$N9z0vrivg9q{QZU)_G>d<1{>tL0xgpP`=r>L+uXJ8RpEG50)}zg;~3=;^2D;d=L#vlpH?eQ!C8-v02*(-&Sl`SYI_Pn>_e{qgO2C||{PHJLbh`Zs4kJ-@L2^7QKH'
    'PJaK&?N?v8{L`2J_}jm`{Cr>T_>B)%%~#!dd2XwoxKCK_zSTc&%&We0F|pQW@BZcQ|Mu^`bJ?Twzc2T>{P|PAnLl<{|Grbei_QP*dCe~y&zJh0;++5Es?#s}?5aGMA9+u`dGgv5Cm)_q'
    'Y@U5;@!MB7K6hSyb@A-uw_o|qdF7Vt*E=idjhWcI_<#5G=5vdWf4K_wt(%YD$<8OwEPnfk#k-H4C;Z{XTc4blYyQZ1`f@*Wtj?Y||ImEm^RtgXx|}gy252>XnkUS+U;5*DtzJL-%cqx{'
    'pFQ}{;&(q@eDv)3$Jvu-kAJ@Yxi+tRZh!Xc%Szq1&Lh{^;u^S{|M`Di{qzb~tpT4kLUYmg%Z1#*KkWVB2mfXNfBcu_x^Hte_b*E=bUclAxUNOwaooGRQM$2IDY>-coQ}%g(R7%nakzib'
    '4%+qG>>nH*?9~nZRHv|Oo8vO#<~DnM$FY_DqrI_lY}3K6^C?rFHqU1&W!JHdgLJrYZ24%{`Q(G+!@l2hJuW%ta2WRw;=zt>T0JOfeVc=@f3#zpaXcM|y}c>#_2YvY=AXno?dXGW)Tg}-'
    'J+`!K*Kd<@uA54&9;6+|HuqQC+vvBcAMV&@f3K#tu}wOdcJ^C49Gm^Nx2q3YI;e3Y2Zu55_&a-Z4{YWj?CscQ>U%NF#}j*tN4*`!I>o*t2h#{ghjp*)r{n$kO6noSqg}b4TAyl5`5+yQ'
    'auiFLe^B%8ZBpLYrtQ~V+l)}^=HEFk_i$`wbDOZgbDME^xOr@$-@`UXo7<#z58E7XZd1xVY_q?yO+7r=z0FbD{5w<sEB?-o>vS*Wespv^hr5)6w0~5mqa1gf&p|xit8r78_k7p;1Xh=J'
    '?fH1~(mpueu}SF%Wpk5!aP21Zfz4y+=7H^v>;KB}T+Y7v85gD<2bK>HkGAfXIM{VA^RTpeF6DUFxg5l@c`j4gdHUsG>-2YSvKP1Rd}v3zHrd~6o12XNU7bAQ#s^3|I-Yi({=rtp_QK8s'
    'JDj!-Y-cA=eXGaX?gJ}Z2R5}`r{9j^=II~p?Ydst@zzJ-LEDwFFl}Wl?Yt`6{<OKt{>~)NbCu0aTHE<o($=-Vzq6EkeXEqc?>eyMRA_U!h`Z|2d)<oV&P}G2wuXzHm)L&Vy2Qryf90U`'
    'I2~?GHpcnn>6%U2(P7`1ryhnKr+-lQV?WyXEBkfF>DMr(y^UGwQ4ZJK;B~pt{?<ly_eOm>*xV@9d-+RS8|A}$*yyNjZdBsE{H5)VNPkU7jC<H9hpmn{_-i)W`)j&9|25~dzhk4R9p-u5'
    '$@}}`XdIT~IR7h0-sE@De7X0H<_Fg_KR7sU`{`gg4Gz<OpXcp|*EFBoPxWxjqsQL7FgofnrK7ty-wOxFX}(ydIPD)EOo#Jww~umd^ANY1$LpFO?WfJ=eec@l{a~y4wFh$)$7b_(bZzr;'
    'ytVghk9~hCo6XC$9l3wFx7Gak?q!+_v!CbX>zucv=^z~L&6n-LwaxRi+5B+ty5@)bM;pzjaBaj6_omH=9Z%QpJ;trQr|X&@w5?-5KD@5^+;>~e%XL>%I@sH|n)Z(OuRYazymhMe+U9ZV'
    ';yW7GG#{hR3)Z8!-={b)%a7(U<mkHQId86t#x)n;ROjhH==-hDbNtcfYbA#1@Y=nHX>;#=|Jq}pCo&ty9uKb_md4)JuvD&XzE`)Jw`==-9#l8Ww13^jcX+sUX|E=}yd`6`!Cu|kpzYY8'
    'Ze89jU%$cpe_I=b>o?d-Tj#J^AYQY<*xwp)cKwCJt<kvbIEVe1w>H?(OZ#PegB^7^*gol+c5KkLy0zA8HkikUGR4hL+gh&QAm_Td!8xwEZi9HVwL#ypLFii><m)$>J85f!c<l!BhtdA#'
    '<#TYfV}t#^wZXyl8|-~!gS2CVzBOL#@9)^4maPr)jt%nGA?+RS*dV2?4R)OLbiCEAdws_S+r6}RefY+_z}g&y%i)d<O5WPwc*h1cZEjHGjt$1%)&_OQ2K!-agX?<fpdF{}#a{7)Dy!w>'
    '!C?s-3%$J*@7_FxI*rW*>p{J4@AH&(bMHA{xAzve_kMWo!5pWp=6lyRKiDFG2jkjf?|WOv9<JMaIox7$ccccJ&t;lF!8glvaM$Kb6kEd<iruM9YMC|_!!(7RaG}&qxUd7qERQVY%_9qA'
    'Cs>}RjT_sf<Aa^sj6QAtoz!=4liOCW?T|)$G54{xhMV?x{++T{x6bEY!2jMRkl)|k2d$>9zjJsGvLJ5Cf)RIZGcR>FKP}=eNhtwzu%i$5^1L(|oAo(7{`T@?FYZ3JzA1Bh+mX?EnsYdn'
    '<Gft-@9&o-+B_WP9)#AWI2+-w*=GM9w&|PO#Q0ZibMWoAxd#b0)h(%)_P_l$xqN#`nRf{8CC-^w%bPeS{1xKtUWDVp<~B$D+i!E6{)%l5zr76Iot<yW(73;|ulM)cW?vuX-P_c?&20{L'
    'Z?m_*watG2D@5(?>`Vt++1abRx7kaZ+e~{qw;6MRHnthlu5Ee<n|+=0-nSn|$HBM%%sRN2@nGxk9M*f-X6v)$X#d-9bG+-=<_TRZoBekD*PPGsx4&s2ww*aR9C7p5cFp*f+k|N|JICYO'
    '--K~=cn{~(w{8%*hnqdZRv#SQ%S|QQpY;dVy|!TWbkD!sH^TW;ed{5gyt*A@<Kdng%eIkiv)b0iwux;!+eWsX*fywbW83pvwZ74|vmegY(l^=;9&he!%YMj>Z7bVWwk>SSx{b`XtlLOz'
    '%eoEbA+v77{mZ&_)-AbigKb&2&blSmt+Q^4b?c~GDv7n|g>6}jp4pbQ=!tDviyqk)wW#C#zKpG>{^p-n{<QF?SwB6WOMUaFK|ejendqB89sFtMPk9!BXAyW7foE}UpuYK2o?Fnl^=aZy'
    '2Y=f6)5f1x{<QF?nLow3%^ivBZElM*P9^e+ZJm1v+yk%U*0hH)aSyz@Tjd@G_rPnu74D&P4;;Z;<{ldNz_Fwy?xAuI9AR4I9t!usai<0DA#)G@L}#K#;vV>UQC&@DGBA_X)nq0EGg(>9'
    '&P)bova*_;nGDQiWi>l98JNk+YIbHaFq38C9+=6%Ocv&$Gn0XtEF57vGZ~o4!V#u3lYyBm%w$(4^TbRRX0iwFftf7KWSh7LX0kAoZEz3FWML*-=N_2J!c4ZtJ$T*1Ot#8BFq4^?Y=wJZ'
    'CNneHGWWntW@fS_?tz)i%w%IG2Q!(O$;M0$W->FAm6;sOWM(ESGdY;a#5`1HaxjyLd8o|fU?vmuP?^cWOeW@`GLwUuOw2=NCI>T_n1{+t4rVer56om|CX@5POm=26af~X=WM?K5$Ed<g'
    'c4Ts12JkEjGufHR$Z8g5vNMyB)hx_pXC|Y2l9}wxWbiRClRdI0d36_NvIp*gS9f718#5Vw49sL>CL@m_Gn0*(j2vMyGub#!MvgF<nQYD^ukOrDHfNI8MP??OGs$Z+Gn37kWHmE0**H!H'
    'SCg4+94CXT$xK#eGPs(|WMw7;N0`J+R%S9V4~dzq%w%955;Iwu$-prxF_V><3`|sFCTr#h!)hjGvL^0<)lAG}^*HHjGLzNgB**H+OqPjza2}Y+GPnm;GcuE<a}TU$WF`wgy9dXI$V`^X'
    'J#c)8%%t4Ryay&KGLwaw986SXCJQq;n5f817G`oVQIVM}%;aFAA~Ttp$?judCNneHc?^M>%*<qGH3Ku5ok@<9ftk$CB(JQ%OlD`2S5{yqGc(zFWd&w3Gn1WHR$wMGGue4v1ZFZblbzQ^'
    'U?yd``tY?Gm`S;>J~&RciJ45yWcD7I$;3>OqO^&bOw1(dVw;%B#7vSEw~3id%w+XhFq4UyB)4x9Gnt%8?}3?2&ZMi!Oh%8BfqP&kBge_cYSQE6$V}2kHF}&JnMvBHMvs#tGf5lO=y7sn'
    'CTXJ@Jx-3yByCiq$H~!|%-jPr8JS7Cq(+aEBQr^t)aY??U?!^*#Y_ffvN8|!I5{wrm3g4Y$$^=qjcW8bIWUv7QH>ra2al5+Vd!yE^B$N7dYl|Q(lQV9I5{xYbV-dKCkLjwI1kPwQ(c?~'
    'Wim}nHC<Ap$4L`YO_$W@ani(8(<L=}oHQ}jbV-dKCr$qJXQJqF(!@;CB{h1SG%=HONsS&SP0S=sP@~656EjH@)aY^2#7t%<ikTeDBu!AG$4P^kqzP*DIB9rB%0$uQq~RGU^FWW21~W;Q'
    ')aY^2U?%C38a+-L%p_e>qsK{unWRf<^f+lSlXOXq9w!ZEGC5JqWM?Mnk{Ufu>dYivQlrO7otdOdYV<hCCWtPn(c`4fOwv9ydYsgmN!o`-kCQqxN&C>~aZ+a{X&)LrPO=H25o`1~$tH+K'
    'tkL77#!S+HG<uxWm`NItMvs#kGf6Ag=y6hGCh1TbJx*%OBppi2o=-ASbSRA;Cp9LD4yDoKq{c+ip)`7&)R-tbltzz}DicLR+URjoWuj<d8a+;`OcX6lqsK{=iK2yR^f;+HQOqPgPLjvz'
    'gQmFA<0N{VK~vo5aS}bwpb2X7IDOFhG#Z;k-!kZYT5|dV_rUbg*d+RvLFdzGY*I1HWcp}q5`D{{^Jz3TiOy%x`7|1vMBg&#d>V~SqVpMaK8?mE(YFj5n?_@k=zIo^O{1|%v?XIW56omX'
    '9d{m_Nv4{vqtV!;>^v}0G&YIOr<>u?*d*GL;n^#VO`@?GURl!EBwC|k#!q9D=v#)_6^%`z^BHE_G&ae$#B7_!CfV4SMAFzKTBAYtRcUMzZONefsx&r<#%9n%RvMc`Ycy!jDveD_u4d&P'
    'm`NI&L8Dt~Y!a=}pwX=~HYvH9iF<G+d0jN;ftjRl8O?cMCh2?zZAqoENwg({wxrV7BpRDRTT*Fk60OnTNLy)a5`D{{EvYm%iOy%x0ahBDL|ZcGTPlrBicVDE9+*j5qd^y1X>1aG%cxEi'
    'GZ{S6GEp=(iN0mf30E4MMCUVTY$}aSqU#v+EtSS5(bx?7mTF@|Yc%LvDveE|EgAIlmBuE~*bEw*N@El0ItGnRrLl?hEu%P5&Lpo*8k<UE6KP8ZjZLMoi8MBY#-`HPMEaINV^e8tB5lc_'
    'v8gmRk;Z1w*i;&uNY^oFY$}aSq;DBCHnlmEOm%i1m`U1_k)4OYJuubuEtSS5(zguymP%t2hu0U(1C31_USBW|G&YgWXVBPG8k<PhF=%WmjZLI)88kMP#wHH0^*Bb+*hIRHL1R;CY$AQj'
    'ps}gdndG%eV^e8tB3;LzZ>cmku{#e;6pc-!^BMFlmBuF0mJIrqN@EjgYzBQxrLl>$C4;`D(%3{An?c`FX>1~G$)Ink#hGNHq7%hT(sc~_mP%t2oAba-(%3{gpF!VJX>1~G$)InkG&Yg<'
    '?+p5uN@El0d<K0>rLl>$C4;`D(%3{An?c`Fvopz5)3;O_n@C$S=vyj{O{B3I^evUfCej)W`j$##6KzZATPlrBq_OGrEtSS5(i(O8mP%t2`P56NZ>cmkk;bOe!c;za6KRb)Elj1yiS#&~'
    '7N#a=GH?&fBt1?nt|l`{j}wcl$xPDYM7pF-k5lP!B3)9a$Eox<kshbh<5YT_NRQL$aVkAdq`&BVKA_U$M4F&Z6I7!!$?Jk9sM6!a>{>9B^f-|wsM7>hdYnjq(P@GzJx-(v>NG)>9w*ua'
    'nf%k^M4F&(@=uQwX@a`RKRr&Q$LS{j^f-|or<?rK<3w7RZt@?TNnTkd|MWO9xthvkp~s1|QJp@k(Bs79Y6k9snWRhVv=4<IC(<Q#+J{1q6KOy??L(o*iF8Sw_My<@M7pF-`%vg{A}vg('
    'J1F!xkrt*mC(4;*s_702Jx-*@X=J2@9w*Y{G}6UFj}z%}8a+;-$BFb8jh}jj9w*WSweEgkCTW5iKQ9VBPNc_a9IMN4CIgRwS2sOQqycHeiDD*cf;!h1g&rr;1a+?U3O!Dw3F=&L7J8gW'
    '3)8vgE%Z2%7N&FEUFdNlElekWDD*gy7N%#{f|;bx>e>CEOa@w*PHtc9acE(B@mT~OgFmyl2YQ@93)6WYNTJ6G^jV#bwb0`PI+RYwTIg{CO;D#}E%Z2n2Bg!m7J8gOm(=N43q4Mt0qMN6'
    's5EDiiK3+~^f-YosngOHdYmwvC}xr#C(tEzTG~R76X<a|Ep4I43G_IfmbTF21bUqA83;X2pvUR7w1plg(BpJk+ESfKrka+v(Bp*eYBH1bIDsCg)6$meO!B(mU4MlhC(z?`-g#K)aRNO~'
    'r(-SjIDsCg)3FwMoY4KL$7<5!1bUoK$6Dxd0zFQrV=eSJfgY#RkQREJK!4Gb^T15f1a%tHLXQ(@f;tUpp~nd{L7j%Q(BlM}piV<t=y3u)PNyL)^f-YYr}M7hLXQ*ZaXKAqp~nf$wcuwK'
    'Jx*wz(=wCUnPjTzSPMN)pvUQStc4yY(BpJE)<TaH=y5t7YoW&pb|`eLg&rr+1a&&rLXQ({g6LQaJx;L4p&>2wIKdu=hP2S*1bdv|o@6HNFM@lLnY6zM?n!3SE{SHaL}!xpfL^cA;{=+Z'
    'Mz2@saRMz&qt`3+IDr<X(d!j@oIoSi==BOcPM||+^m>IJCluF$iHgo7X%f9&p~ngIIBjyGm`Qq^Mz2@saRNO~qm?W4IDsCg(aIHioRH1Lm?(OjK#$Yt)CxUL$fk?T13gZl$7ytGg&rr+'
    '<23rLLXQ*ZaawmZok?C7bV-FCC(z?Gx};2x6X<aoT~emU3A8YcE-BOF1X`Fzmz3#oLNaX*+ygU73)AS5GCfY9g=ut2nI0$5h&8&TOpg<2VH#ahrpF1iFpVxL)8hm?6uP8Lj}z|VP?#us'
    'oIsz|=#nx$POw8EWzF<B!48F#HPhn+`z%t{Opg=nP)J!bJx;L4A!W_OndFs4%9`nM0xe7<WzF<BfflBbvSxam5L``Wk{%}nSCg5f#|bn+jg&Rh;{+QqQr0Yw6Pv3^%9`nM0xe7<WzF<B'
    'fexjSk!E`w+NefGn!7XUesH3Kdb0T#m<M^BI8Cl5^B|8CCwiPlpOxit;zT3XNLjNyPMqko8m(NG$B7eNQX{9$@;Gs#OKRk_Sso`&G(nA=Hp}D0i58}j(`I>`IMHXd<Z3FD6Kzx@UCh;)'
    '<h4o4nkzF&m()o1a%Cpzk{bDBuFNDoP9xdNm6@bNX{3v}GLyrp<|j^NCWlk)V_+tStI2D#GL!UKjl?@wXVR(Wl~tI@?nJRC3o}WdRoxGTnWWFEo=+BLk`|^;?gwU)KC4bX24<2ztMOix'
    'T$o9kphixc3o}U*)X2<pVJ2zBT68s;NxGy)W}Y)MNte{f%yV`od2N!J=gdqtk8->&GBZh+)Oc4<&delDP$M(XnVF;sYGmd)Gn2G1jdwTY%uLdVHQr&BGc!qt(t`8gOfnB7|2a96yf#Vx'
    'b7CfGqZ-M7PRt~2R3rJ%iJ7DcYP@GJCuXvGoMfUBGfAIS=?-#YCh3wY-9b*wBwbRaJIKkI%-jPrnV3nMpi1(eBQr@8R7w7GbS4A$z(hr6k|wC~PShNkNjkMk@}DC!Nsm)W{&Qp|>2WH_'
    'e~!!~eOBe2$vHBU^jVeeAV+4B7N!m-%9&&y=nislCV6f0zTzC1N!qB&`>S(cCh2i1{Y4JUByCiszsP}^q>ZY)$2-g8#7de}d8c{~%p_e>r9;VqnWRgqb|}G_^jR>IftjRJt8^%7VkYU5'
    'DjiCim`R$TN{5mrW-@t=GjR{hBwbRaLrD`eNtaaVP}0P4l1{DCp`?kKq)V!FC~0CQ>5?j+B1sc7NtaY<Vba7*(gamnm^7G4TDeLKlLj+Mk5lPT(qJZO#3~(18q6epR;5EpgPEkys&pu6'
    'Fq3pil@28hW|A(c(xIfmOwt5ZI+Qe+Nsso`iDD*c<tiOY>dYjKSfxWrotdPCsdOl*Gn2G1l@29!W|Bs%(xD`JoQX!P@=o>CnMoS4N(+-ZGf5*>X<<@lCh2i1ElldnBt1^$o$84mXQI!l'
    '^f-wgXH2dpGf9s#XkjWnPO`_LQ>*kii5_Rrp;UUDM2|CQf+{^uqQ@CDVwD~z(c=udq)LyI=y3);PNm05^f-ear;_|9dYnNURe8UCqQ@C@D3$IY(c=udq)Ho==y3*JQl(2u^f-eKrP4km'
    'dYnOrQltBUnWRf9o>$Z33>vXQ4wL9{1}#jPd<@JaElio*lguQISfRg2^f-eKrI3lG;!HA8(R*MfX+SEOd7{S|v{5y>ADBtoDB8(Hk27dMD(z&V#~HR!w6uvHXV^y3H79zU(LBPqCz;9a'
    '5r$)Rb|yL6(=8@?oI#&e>9Z0&&S*{)uT6TK(VQsOf*xlykCX06X0rLpVxs7A1}#jb2}<-hgEp!L*TR`(qG*B=J<gzosdTJ~9%s;JRl1}^k2C0TDqT{d#~JiEl`bjK;|v<HN|%)AafU4n'
    'O;Do88FWd7CMeP447#L36O`z2M)ha6dy<)~{_J*7GLzMx-MlvGaRxn3p+ia0nGD<mdy*b!(83ftlthm+=(7qPN}|UZ^f-kMCDG#y+NeT@lIU>;Jx-xRN%S~_9;eWuBzl}d8&!rA#Z1z|'
    '6gredk27dt3LQ$K#~HLyg$^YJXOgL=LrL^FBYS<pOw!{Fx}-vflIU>;Eli<9N%S~_HmcB}Bzl}dk5lYW=y3);PO(Fw#~JiEg$5+j;|yAuLIV=%aRx0+p#h2XID;;!(11jGoI#IMXh0%8'
    '&Y;IBG$4^4XVBvm`in@9Gw5*&{Y9k58OeDF+ygU7k5j4>#Z1!U6dI5?oJn3;G$4^4XVAhF8jwhjGw4tX4M?QN8FWd71|-ts44R-q0}|<R1}#jX0g3cDBRUVvBt6ccLn+0_z)aHP6greh'
    'k2C0!3LQ$M#~Jh&g$^ZlXOh<i9ZICf8T2@X4kgm#40@bGhZ5;=1}#jXLy7b_gBGUHp+tI|K_ixFKq5WPpvTGCJ;_Yc<K*G9U?%BtGH2$I9;egeWUi7TJx-^`DdZ2aIg?B^8AznZ>GU{-'
    'G%3>Kbb6c;eHMj#;FXoVhs-^2jLPnZ#657Fq|b`<IGrx3IMwtxoerhYM#bt(G7oepu{x8yHa*(Y<8->D?9VKEoKA<5>C_@UPNzf3bZU_vr`un6l%vP#!(+93l9{B9D)gI?9;e&m+@&X-'
    'NhZoYNsrTQqi821Jx-^EDYTQ39;eg76xzv1kJD*k3ZDsz^f=u<i*_>7<8*nP8fk30j7^PnGhJ?`Mp~FIhf*VbOP4LFk!GdKi_}Pm(&aB|q%G;PMm5rl^u|7;0qKo>M%U5hI%=fV=(0OC'
    '(qHuE{$<^o`<HcV%o*)NudD?<L$9nwa^09Sx`SR>H(G*TSvUHCURgJi|6W-)GX7p!H`4rGSvPX~Zf-Bf+KaqtFLI&1$Zz%{``e4Gaxb#gy~xD(5_!Cl#~XRPk;fZ(yphKncx1A2y#yX_'
    ';PD0?Z{YC;9<O{>&vH~f%RBYVJ18POPA^{L@H2}Zr_%&w-pvx}aXL*<=A9&w9;eg7WIDA-kJD*kGM!qa$LX|DnfK&GdYoRo=H(oQ9;X+tdAT~E$LTadc{ouVqi8@fomvdeBv&XjVv!!F'
    '(|~09tVoa3>5?*iR;0)2bV->$E7Ie1+J{V^73pz0Jx-?2iu5?09w*ahMS7f0pOw4wz)aF#WcsW~kJIUrGJRH{$LVxQnLaDf<MiZyNZbQ6NduDUvjRO%r;W<IcQMf8blRv)BNpg!Ivq-;'
    '5exJ<oem|_hy{9_PM?)&!~#7|r-jKhVu2o~)52sLu|SX0>9aDQ2@3Q$ofan3sReqRP79Oi)B-(Dk4_XbNsrU%P%@obpvUR-IGIi@(BpKvq)ew4=y7^9mt!XBaXLLtrc(>_IGrvj)2Rh|'
    'oF2>unMrz_P7{>r)IxVAd2P~01$vxL3zKQ10zFQrg~_y0fgY#d#lkQT^f;Y9E7L{=dYo<xQ=A88(iWyT56q-p68&bN$7z%Mfg=n(PO}N3eF*e8jV375fCPISnxIU75$JImO;9Fn4)i!}'
    'GPh?Q=y96u16gsP$7wV{IlG#XdtfG$tI2o$(FA2$m_U!y>`+LX13gZoOUk6pp*oXH6z|v%^f=8Phj;7;dYopD!#nl^Jx&|0CdUVQoHkrdW|AJK(c@%3e-Y?$8ZAubGa!K;r_sV>TG~*Y'
    'NnTlenkLZWG+LNU*Bt0^8ZAublM8_!r_sV>K93XVaT=e6$$a)9(Bm{d3zPX&QJ~#vG-8=gPXs!j)?H0zk|wC}siMq#4+8yA<MTL)R4vdNH9n6MN%jI=Qsc8QkyI_vFf~4xl-!f_PL0pP'
    'B<F!Ps_~hil-&=^B%h{9{@kRwYJ8d|`MRLbYJ93F`Rb<SYJ3(Z(b@;Pug2$4lIKx0VvWxPB@(SbPuBP}O)@>8J!^axCVAaWr`GsPP$HiUG;NJf(`4S=6zJa?pQg#dwO}UsG))e!1vAN~'
    'X>xEan91sKlAk#Add(JwPgezcoMsEdr>jDACOHG)oB9GhPP0Sd^I3r&r_rG#KA#onaT*Os;`3R79;eZOBs#S~kJD(Q5}jJ0$7wV{iB2uh<Fw*WUS={nlaYI1Ch2inb~TwOdYncJljzg}'
    'Jx-&AN&fVw$7ysZiB2uh<1{*yM5h+$aT*;;qEid>IE@A*@ov~akJD&C60KaI$7%FgX*f~LWO6kz%9UwyCV5@R>y?Qfr_tjiS-CRN<1~7lBr8`YdYnd&lVs(}M32+xP?DTlndosE9ZHf@'
    'D-%6VqX|lKYGtCwX~{D&=Yg4|g-P9ca3*<O$f=cy9;eZOq{c+i<1~7l)R-uGoEAMJWuoYDTJ(&xaS#435@xb7QS>;C9w#*>iXNxYfTYGm(c?7Qht!-0W|Af-Rp)`3B>7L3d7#H>^f;+9'
    '5A-;V{vuW8fgY#P9i+-JiXNxY<D|+&`TKF`aZ+WX=y6(bHJK=SoJI?iD#s{#oJMz$Dl<usQ)xg_VJ7KuDh)^~%p^TdrF}?+nWV?5G(o8_lk_;1?jRLrk{+kh9i+lc(&JQmoK%=edYnoN'
    'lL|9Qk5eae7$%Ayr_z9=%tX=S)M1k2L^+eZE;92#k5g$tQf40Laq2MHV;<;n>M+@3HR*9G4M@ryVd!xx4M<9?COuB2eMpJbq{pdrC@FD#sLmv>i{v~olQbYHIS<Sv4M<AN13gZq0ZEDD'
    '13gadt|k*jk5lO{QevX$aVqUYN*rP6acVcOW+v%zs{KV|Ch2i1{Y8q*Bt1^0$4QZyq{pdt2hoXQCh1U8WHsq=svSyTE$DHo?L%NK=y9s;LtriFajHE|U@hozs{KXa_&|?S?QsIDNsm+c'
    'MzRz*KG5S-8<4>9fgY#YfCMLsnY70V93SX$DjiCkm`Qq^N{13BCW;=X(xJqOiK54;bSQCRqUdod{Y9LZD0-YqhY}~|fgY#QKE#Q6pvS4zrr3F4Ch1V(;0QyHQ|T|_U>@jkYO$?m9_Vo@'
    '4M-g92YQ@J0}@SH>2WFzNHim*$EkElad3>H$EkEE(W?V`oJw~Pqx*rGq=ktdX`?gARGTKz<5XIh=#@J?PNjv3Ub)lb)a*oYjH1V>bSQCfjH1V>*@@x^LyuGGP@=iLzaNJVC7Rm@XOdTU'
    '=lDR6Q)wTf$v-_#rG1Dd|MWPO9w(CgkI9+jl|}MD=y56yNF@0m^f)znlndMgGf9^eN&W{tPE8&k2KT^B(qBZ9|3Qya>2V^-|DeaIv=34D!<0dfQ|VA5-NBfgNhXT!V9?`K+J{JYFz9h='
    'bRL*VdYnoV6zL8IJx-+oiF5~p9;eddM7o1Pk5l;!NTfR$^f;9kCej^@;Y{+%qB|J$I5oHyP82gq3lr%M20cy<t|k*jk5hxI$x)6Tr_!NBa{ED#Q|Xc-x&5HWskAVW+<tUtlH(+~{h-Gw'
    'G$4`Oe$eAodYo9Chsa~_Y|wcK+=FL>%mY16p+kuz|AQW<(4oZ4MA73EI+RHAKj?7^ZB!)rAM`kd_92q|4|<$Jj}tQ!)tpJMl9(uZoI;Ni=?(@xPNBz%*@<E%X<;Jm!=T40v@ntOVbJ3g'
    'I+RHJFz9g#9ZIBq81y)W4kgk)40@bGmlSCq20c!pLy5ExgC3{Q<3!qrL61{tKqBqKpvNh+Fp>6Q(Bl*ukVyM5=y3{NQlxzt^f-kEB+@<%dYnQN6los@Jx-y=iIJJ4$0>dWg#KdC;}klS'
    '7@0|WoZ_cQXg~%%PHCn|OjL0uO_Q7`W|ICQ(xD7`oI;lr=}-nePNBbubSQ%!r_cmNI+Q_=Q)q%B9m=4`Db2Ou7)6g$Xkj7^$jHv5QXRZfqsJ+9D8cJ)dYnQ761uC&Owt4ea=Af|Q|K=O'
    'soJ2&DYP(wbaBw*6k3=-`!MKn3T;%FI7ZRq6g!mQV_+ufPy&tEpvNgRL1AJh>2V4jN|;<tW|9si(5Vf2oI(>6=+p*1PN72ybZUbhrxYiOBMd!GDNYoxEP9+m`w#~6K#x;sVFI1npvNin'
    'S%FS%(BqWs5r%o7$0;;HVK@)YWZ)inb<^V%8jwIMH|TK+4M?CF9P~IPd$eaB=y6K+Sj{}p;}p82Kz}jlaSAO=puZUMI6c@@$k_B?Cm}b}gYAPXOb_-9@-02kD0G>X9_S9b97+$g1YNeI'
    '2l{|6FVX|KeU}00frP$KtQ%Q;pIA3i_dc<1^s#+n-KuNBx{;ap!Mc%-_rbc6gZII@k$CsPx{+=7!Mc%R_rbc6SNFlXkxci&y3vC7!Mf3R_rbc6ZTHT)kz)7Gx{+7+&bpCI_s+VJLHEwO'
    'kv8|vx{)jQ&bpBx_s+VJ75C1%@s5w)SvL~o-dH!X;@(&{QsLfMH}c=!ST~a1-dHy>-QHL?(%arxH*(tEST_>c-dH!X*WOq+Qr2EsH}ce8SvQi?URgIX(q36N($HR6H*(KjSvL~SURgJ?'
    '%wAbHQp;XhH}c6|SvQi%URXCW$6i=B(#2j_H*&;YST_>GURXEYC)Nw=MvmAE>qcVO3+qNU*bD1M3fK$lM&8#m>qfHIGwVi%*E8!zTGun{#yjqMX5Gl}x)@%YCLeEBTaT&Ya&7YGrU+b{'
    'xDM!IZEcWfby2l8xHj$LXKj$Jbdj<)NOHQESerbiihi}pV^m_@Jgz6!&7Uoab@OLda^2ikb(=^#di3?i>_lI0%#LVMn@9nBWZlU7dSu<4hv@5#Ig6|tSzC{+8!2m#tQ!ejkE|P6TNj;a'
    '6IpQ=hiMZDTo0@pSz8aR8<|)StQ+Z953HNVoxr+z+zG53=~oY|+i)#>y{Q&$V%<o;+QhoiNwkS|qeE#E>qh$3Cf1Fdt4*vMIaixlH*&5vv2NsCZDQS;`<HbiyJ~}VBfDyYbtAiKgLR`l'
    'YlC$o=W2s>Bj;*^btC6$gLNb4YJ+tn=W2s>Bj;*^b)&OvopmD<Yn^o?6KkDyBNJ<#bt4mNopmD<Yn^o?6KkDyBNJ<#bt4mNopmD<Yn^o?6KjoiBNJ<lbt4mNjdddvYmIdy6KjoiBNJ<l'
    'bt4mNjddgEYK?Ux=W300%dQ3MM$XkL>qgGiD(gnh)hg>o&ebaGM$XkL>qgGiD(gme)vDJ4tVQ)Yz<tKLC7&DXMi$fx>qZvT3hPD|)C%iHzS9cpM!wUE*Kh2z!n%>~w8FZP@3g|Yk?*v^'
    'x<%K5btB(tnRO%IX_<8+-)Wh3Bj0J6btB(tnRO%IY33#5JI%a=e5aY0knc3}67ro!UNUhl-N;KOuBF>ucnRxv7hb};k(Uhes778gxIS*=C4=kZMqV<wK5pbCV{-pSwsrrSbFqJ;IT!mk'
    'vTo!sjl5)VE#1gV2G`P!ykv0A+sI1>*Sw9qWO&U>UNXGqB`+D>{mZ&}eN0|5ygnu`8D6)Lmkh6^$xDXU(&Qz>YiaV5;rR}E$sj9k<R!!NYVwldc{O=S=k->}O9sd4N?y{L-#WQ&iEUjs'
    '@7Hw;Y|FYe_XF!jR#C}I23bWVFBxPNmAqt-RaEklK~_<RuQ%41ykwA7RPvHRR#C}I2KhrJFB#+ymAqt-KUDIPLH<z5OGb4qSU2*AN?tO^A1ZmtAb+UjC4>B-l9vqfhe}>D$R8?s$sm8I'
    '-Qy(d);&(Te?3mRe_1zjf=XU8$O$TW$si}F<Rycgppt<Ma)L^>GRO%k8OR_fsLh{+tOXg!$nIa(m_D|Wmke@(N(M5>2`bsjpf9XsAcG#VlC2E#he}>D=t3(Q$e@p{WGjPQqmqFPa*ay1'
    'GRQS*asRq*tTFv@B?B2`AeC%okbzY4l0gPi$v_4fNF`etWFVCcWRQVWvXwywQj7c7bz>gLKq?u?AOoq{b5GWd3}ldjRI-&p22#mO1{p{t0~ur>m272@Yg96jL9S8BRtC97B?IY`Yr!=G'
    'xke=e>AXjvlC5;!BT&geI(bPYTj}H_l?<elmsGNqPF@npKstFzC0pr}>&E?(fmHI6K3og03t0>Dl1>Ivqt}J31$jy5{REX9rjxBy@{&$oQpsUDc}XQN>D{$pjmb+Yc}efC1?xrz5?y05'
    'km&4?fmAY^?)5x5O!s=8e5ZRoPY%<)o+sbwUeA-mbg$>hce>Z}<}hB*lkaq{=ZiTE*YkyZr*l1D$YDCy^M!n;li?L|n9j9-A>Zj-`xkPU&b5Cb-|1ZY7c!g9wSOUp>D6^(9=P@|WHy~^'
    '|3VJax%MyQJDqF)LT1ys_Ag{MoooL>4%4~zFXTI&jI@y1bTZOH4%5jL3i(baQz+yxolK#S?{u=_LT1y+9|}24Cx0m9JDvQYklA$dheBr4$sY=tP0y|yYeD`{$YDCUeIeiJWEF+Xrn!H~'
    'Y#QeTh0LZ6A46eVpPTB|{24%I(>#`t*)(T|%%(XzWH!y&A+xDm2NW`!>dyc&o7&yBvMu|8%%=J?fXt?PtR{!49;?ZBs>f<_nCh{be5ZQ+C9|nyL8bUQW+usOdiH)f_K^)1vXxFYSjd8U'
    'a-VUWBpWPbHa)q2Ii`{g7BZVoHdx4PI@w?$hv{U4CA$`^8(B~%8!Titoouj>*>tkOLJrf(28-DW*<c|H>STk(Y=vyFm<5py7V{ml!D41ZHdxGT$Oel!4B22Y-ys_;W-DZa#mt6muz1}~'
    'HdwswrgJZ5E98j9yo4OFnD3Ay7BZVgj#$W68aZMivuWgrg>0pfBNnoiMvhp>R+{GzWI>G_v5<i@a>POg(#R1DIZPu*EMygp_kon)`6TN`w$jKPGx<Xst{ZDX=2*x}8ku7u-)X#WC6jA3'
    'a>Psy)5sAs`9tFzF_V`x&OP(w^+jb{W|C|$lT|db!AxG#$Obc+O(Pr3WEG8UFq4-wvcXJd)5r$%@Y;!4Cj)6@gPCllkqu_@oklj8$toJzU?wkV&9z|N$on!`MI-Oa<Ry)~FO!!v^1e*I'
    ')40~l<Qk2<FO#h_^1e*A(zw>k<Qk2<FL$reT?^KY>%wgQz;$6Z1L3+blfyJJyi5+$xQ5K;8f19cyo3xdo7s@zWpfQOyll2YhL`WcR@e{Z8jVaWSF<bj!(BKG`+*#$agCnIKpNNRnGB?H'
    'jh@M28rSHVT%&P~p2<rZ*XWrXrg4p)$v_&{=$Q<pagCnIVH(%ynOviBjh>5Z!Mc&HG_KJznN8ywJ(GbnuF*3YNaGqklfyKw(KC5T;~G7amo%=?b9O(lZe%NsYxGP8(zr&?WFU=e^h{>c'
    'xJJ+94~=W|OkUEsM$hCWEx2y1G1usstfFy^p2<rZ*XWtdrg4p)$u%0+=$X8va*dwJY%162IhwDtZe$>pYxGPGQ@KXZ<S>=%?o0+!x$e$nAeHOxOb%1I?#|>ImFw<IUQ&l^!Mb_fO$JiA'
    '?#^T&mFw<I22#21&SW-~jw+LvRJyNBUQ)fDCoid9&y$x_ujk22YIiN{huFVlAk}MhGLY&uIvGgi8a<I~RIbqz`A+2;J&{#ZuF(@&Mdcbjk=azP(Gyuk<r+PaRaCCg6ZuZ%8a<KkRIbqz'
    'xkjbCP2?K2xo*rE*Yj!EL$Yq<8kOt$H0)zpH?pA0HF_e~s9d8ba*bNuzjn9m-)<MmoDDlx9xvHS<vKQztyHdK6WK~FJ~#FQ*RhGbr1D;gL|#&PKS3fdsl1;ck(X57Pmst<D%ahKyrgp7'
    'oybcn*WHP{q;lPz$V)2M-Kn{MSvRtk%5`@lTd7=kCvuI-b$22!sa$s_-v^RhH)e<H?&SMGxb9BmC6(*$<a<%L?oPfBglp;Kdr`QSPQGV^Yw6_sR-$Xc{^eRa`Cb&Rr4t!Q<yt!VUKFmS'
    'Q*ocM7GxEbYw6^BT)37_<PVi==|pBzxt303HkE7XM6OY}mQLgvHMnlfLvY=g2d<?P`9tMeI+3kZuB8*%O5s{Mk*yT2r4!jo;aWP8ft1O0i)`z<CAMYV$Uq9$-6^@xST{0|!gY5dH!56r'
    'C-RcQb$22!DO`6a@{+=JcOow-Tz4n(lEQU&A}=Y!bz_aW?oMPNh3oD_22!~0PSO3#x{+%XuDcWYPN7FnWEG{mZtOEU_e8!^xSmgB6@}~hL{?F_o=@aE#p`+Uo#OR8xkmANo?N4NJx{(<'
    'yq+i5C|=K#YZR~N$#;s^^W-pv>-k9jP`I9tWGjX1`AD`>xSo%b&n>VmYs~e0B(o`8&qp$w!u5P4hbi>)ksPLQ?H|cY3fKOTyrfjujd>s^h{Juxx()Xk>qZ7r=<*{ONTJJ*WFUnuKaznI'
    'a*arCROs>}`9mQCiDWB<3?!1R6f%(5eY~t2Sw$fOiDWi~3?!1-6f%%Vu2IN9BDqE(1Bv82g$yK;RTMIiNLEqEKqC20Ap?oz4}}aQl7SR5kVw8$$Uq|bP9Xz{<QjzxB$AgDGLT4SQ^-JK'
    '_3^T9<QjzxB$C6F<hrrOWFV0Yr10K@NCr~KOCmW;Auow!6@|PclC2c-l1R2v$V(y_NFgtYWFRHFZmb1)Ni6PP)~&dISvT^MLS7QdOA2{OBrhrCC6T-&ah(;(OA^;_k-Q`|pIcyCA8+I_'
    'aKGdwiTojwmt>E><R#gkn`RZ{QPHd-xPM(^*NtNdc~ms32!0<3ueacS;Pplx70D_xc~m5;$mCIxd?z~(<U5%>Dw03s$?vPkZ0q+`_!w9>vWo2YxJ36a>lWR=tQ%QH_O(e?k;$VXSw$v~'
    'iewd;JSvh^WRGWL71`q?Sw$YMTVPw(jjSS*M@6!VOdb`<Dl&OgB&*2eQIV`7lSf6eicB6A$P_YpR3KBxem@KuNG6X8<OG>KDopO*$hOQRc~l@L$oz~A<RzIrDv+0CejW$%hfE$7$RBcZ'
    '-B=6qs6e)o$)f^UMJA65WEGh_Dv(uV@~A*ok;$V1Sw$v~3S<?zx^Ap7c~l^)$mCIhtRj;~1+t1v9u>$GGI>-WQ^@2|p}WsmH}aB99u>$-GI>-WC&=Vcft(;0*Nr(Vt{Zbk9u>$5GI>;J'
    'o-4C%WGk7BDUcInGNwRIkja7q*-9p33S=vp>?)8G<m^6Ujk9aP8k1dx>NO6p3-Xejd~U28xlyRD8*5BXkdx1ibt5+l<RzIrDv&8;@|{4Ykjae#*-9pl3S<hIEGQJ$jWs4)$z(Qx{2@p8'
    '8S6&I6v!Vk*;OEi$>ckM{2@p8FY87g704el`A*0_Ue?0=fjlahKalSPGMh|p6vzoOc~szfK9f}hGLTFL639R@xkexZ$z&D5>v=MeklbgiF&RiE0}13BiL4?dvn$quTqBVw1m0JX$SMN4'
    'Mj`_V<Qj=gA&_e%vWh^ik;p&-??p+&{Y&OZt`W#J5}86Et4L%Ofvh48pPM<YkC)jYCkVlP=321Ny3dU{BPR&t4~hICkl7@z=L4BdGAAIbNahb@70K&)GMi*hKxUJ~AM!Mrue*O;H)e-?'
    'CuxnICo+(vwSS(-K$6zoc_ITz&Hca{ixcE&^0@`JWgfKl&lA~7(z-iOWGhMQ`8<)AByoZ~k(Z>(ejo!$l{F><NtHDw14)&AMsAcU^Dx|J%mW!nD(qi!f>hYQ-N(!9kb$JaJdlB;;{IiR'
    'i|fYx7UqHL*i_iR&Hc-|aV?z+^U!>5>|d_^Q)b<`Hcgp%;2J$;){SfQlvy{fyHjS}xb9Awb>o^hW!8;r-jrFl>i%WjxJFNzb>mt(CD)Dpn_M?$C$Vl^AE(5+aebT;>&CTdN~{~#^C_`z'
    'TuZ0Ky4mF?*3BM0xo*ruWZis^KxEx~k3e+Yn1{%^aV?!9Yr(a2imWl$$0@QFzV{%q#@YSLT5!#qB5TYwdJ3)^^AK1!uBB68-ME%cfpz0rItA9k>*K&0dwm>O3$M`wYwY!LU@g2p4y-ZP'
    'rg383xSo#_>&A6=oLD!myW_;Vaors!){Se^II(VAcgKl!<61gStQ*(Tabn$~`<Hd&+CL7~jqC0>TsP)nux?yS$HBUBEgc8z#<g@DtQ*(7aj<S&^Txrtacvq0>lR!K){X1=DE^QK*WIzR'
    'Zd`Xq@sfGJtcCbP9$fQAag98<Mvvkpb6aMI{9#P)v&6Q{gLp|ET%$*^iafYRkBxQXS~`lC<iWLcY^)pC$B_(VaD5!fRtDF{kz8YNeH_V42G{<P9A<F68OcD#a4lFjuF)eI$lzK!R@azy'
    'BdZu(&qp$wK~50KO9t;#h~zMX_Y*{Njluf~B6-Q6%a7zRqq`QY8}BEG<RydmG{oW>vu@-igZC3eGLXUh2_o6bAOnfyC4=`rL^6;;1`^3u2DwHgFB#-8k-TJ(RmAMNvBu;jgRCNwmke^4'
    'NM16?VIq0SAlHcGC4(F$l9vo}jYwWH$YFxVYI2Rpwca4th|&F^>;$rvL9P+VO9q)uaG#N_1lNtMA~+9ZE5Y-q;u^Dmi)+m5jSM7`M-8%yc$ZqR#$-%`Y$cLi4YHN!8k2!U@~A<!63Mv+'
    '8Av3L8sr+0oNJK7M6#=qeGRd0<S>z(YmimM=vw%iXD!G}BDv8Z1Bv8ZgA62+8x8WENX|9LHDYj|v2J8RgKQ;|F%9zvva4aX65PMc4jI!hTOqp|W-DYt!@PuyX_%LgT@CV*KyEb1O9FY+'
    'Agc(I`ysL|^FX!|$gT!iMIbjC<S>CeYLKl2a-%`E63C+l`9mNJ8e}VhjA@Xq1hT6^wi3vK2H8p=W9sB3VYqJ04p~qqs|aLFoopqLU3IdRKyK70*DbOw>qc(WC(m~#wq@POf;xFgAY<y}'
    '4}pBAldXjATCm3CQJrihkneP|l|XLPhx?ax8=l*Dwq^g4F?BMKKo-==VM24=*uUgEoeU(98+CG+Kn~N%Dgs$h@2)XxK@JnhjXJqTAPef`Fo7(nlT`%rolag7$c;LgO(5Ut&Hcc-k%0s<'
    'o8DYw){VR*kTG@gl0d%G$u$DGQ72moWI>$_B#;GlGLTT*zpNX%Q76|3<U5^gC6F<7vXww))6FW#f;!nsAY<xeD}gMilWT<RK4br8_XD$&-M`EOIYBqq;M%|6g{?4WW-DAvck>c*f^J^I'
    'wR9&h30(X4V#ee?V=cJ$@8l(c>+Vio61bl4<RyXY?oM73xSsFi8i8D{la~ap(K|Uz;M%{FRRpflJK0L$+P{;n1oFvFt`WHQ@8mFnYxGVA61ev7<S>Cup_73GuF*RgNZ{JPlfwiug-%`)'
    'xJK{fC4p=Ip4`8zo7hU7xc2X2D|O=9zl*KZiEH#OUQ#D=f-YWCCvt)=UQ#En=eu}Gow!Et(S61mi>=g&oS=)X)QRi)9^JpJvDiwTxbE(OwIF}!fwl13KQKFF3O%rHUe5>C&FlH#{$(u!'
    '>t_BCm<Mu#HnAVNYrz_u69m?npKonq-T3*|Cgy>kv29{4xZZ3NYutPctXuOjux{P8V4sn#w23t)t7yYDuH3I{%zhZ`U$TleST{18Hkb!8n>Jhv_StZanaRQaZ9WFpn2xn|)`D!M4c4Oi'
    '+?XA5jn-KUa*ftm3v!Lt*}r5Jtus5-ea2dlRkY4pkgc@N>{R!IYr*_>)`ASAHP(Vmp*7ZmyrebejJ%{Z_5)c(YpgL@MQf}v*-C4yF_}VZtZ{MwvTkG`t+8%o6|J&=$tqfPjaiH88Z(oX'
    'wctGst+E!pr=eBmfxM(u_Ze$ZS!1%5R#{`-r_hRP;r?YF$YEMx-N<)ZVcp19T4CLI|3fRRoA^%mN33v3_2?kFQ$6qr?o^L^VldUih!9NmC?aB1J(vpCRF9=%AJs#XkV^H)6nR>_$OK8M'
    '#{{vL>S0MJqk3cv>?}{_RalQnViVOvl8{IB2r80NJs=6tRF6ku7}dj3V6|9S5tqtAV+deWk8yz|2;8fBfFscmZK)iHM&w>qt&!O@u_+HgB^a84RRQTbG^whYCD0tO3d7c+DOD{jfo7pq'
    '(6|mwnrmjYH2<ra)fzl4R%`G8c&vl{%EF3Y)y%?9JXRJ~M5-oVTdG!KVa1JVW?_YbYVxsaBup%<U{p;mEKkdYRS8H(hbT}@%zz+JCCeS1)nW#OGb-uq5Y4EBvqLbWk|huEi5h*Z$^Z%K'
    '5dEoy!$UBok_``Wj7ls!gsLj3><~$*1kOWnqy`_W3QN>Gghnb!?+~r41ieFGq>{%Dagj<SJcJf&@Bpt85Zn#{pBnsWsCNw!nGU`pb@Hd7-ugsvJPNDD5c0jClRvrj8mGyhhI)GuLGa*9'
    'K_?$8`;~>|D?v$X2j9w1U_AKpQ1aKocX19+$&>-o*TFZE5-bmXF~RU@sRTs2gRkKv(H(qiD8cLCi#5qz2j4GB>^k^*Q4;0Bw`vlO4!&HJEO+qTqC~lauj=eRR`x3k%a@Rnw+_C8lqh-d'
    'HJxM`gKz01%NTs|CRxVddpDbpRV8R%M5(jLG6r8LDwYxX4yvM+eB`URim*rI+rWyjN8}5rim*rIJFrUSY4PF~_K3;V3Tn!{ie*H;3#W)>M80mLh-E}RnOMX!A|KW&Vi}RoMi#M*$VWMg'
    'SVrViwM8r=^5K;tmJ#{<OcBe7eEh3u(NB?GL_Mgni=ap3-AP5zBl3o$q9uRi{YFK6B=R<!B0fUVT(sh+f-IsV6ud=ngj%SGjS%M+t@eq@i^vE;UJ)1}$17Uu6O9#N5#GK~L`Ar8D}o}!'
    'UxC}zl3&n@Y7T!LGOFpRwHEH(UtwL;l3!4(d)B;9-8JVg{6;mqzn)xotN9C?QO)kJylHCbFW*E<e|79oOMfA)TKen5)RJEgq-y#rW2;*Fi(u5!U*Dsa{^BRJ^w+7Xn*KrxRnuSDplbTd'
    '2UJaeRf3MwUs9lI`YQ@lO~065)%2?bRZV|MgR1GT-cdFELR}r_U0yM&{`5;()snB!QZ@b3Ql`$Y?NjFc0!6j-t9;bbFI7@YzY0q&{Sq}L#ILbHOFyKpYWfj%-9>$uhk?=3uLRPa?|zY!'
    'zw?T(VZaoy`A&A6Qud90f&tn0`H7rl-?}Gql6~i%U_kZ_jDi8#_xOpNWZ!PteXPC{ng`$;`PtOZb+D;#twYn6d^aMS@+O;!O?m%NVN>1;Q`wYv*r-~~Hwi~JWoIQe<*h@R$EvtgmVgh-'
    'RF;6x;8d2tw>}3pRlioA79YT=EG!4i%EI!|m&(HOiJHpO;_z0T0al9{;3G1Hh2@hsg@xq<J%xqkGcSeJ;-fT$)#4L6#nn<_MLFhVs<2wT&rMZWQI5H(3M<MnH&wO7F6O4Hmf*$QRMir_'
    'n478uTA0sGRRZygxv5GZfH99F>etL_@u{5bYAJ-7)#CFonbqQBHi;$RlRk+h-~%qnJ)nL~j0+#fNjxn+eUX>}K46oW0Y2lCm;pYD6WLjO5+^YOoM$CwfYZn5V^szstHpU%WVJZcj7%11'
    'nvsR&JS(!WoM}cDmNU)3W92g+fraHvGqSLpX+{>753>XomP_ow!t#-mz{2v0li+G81A*1z^Cp4S(i$#JECHXo2`m90HVG_&mfC4zziI`YCibhA`e|YarE=2behq5sevN9%WC<apiTx^S'
    'mnQaWVPTmpF`+bA0>QvESOS@kG+Y98)?f(5h0<WP1e?-ewWJ=?V6}wB68S(C7fZv1Rk8*Pn^`RuR`4{D4^(lNM3_>gpA%t9)qOCj`&d;i@`0LI0v1-FIdvCSB_JQDiT%pLCiW`}E3KD^'
    '5~{FAB1)*j9*Hoeie)6ilq!~yNFAyGMIv>m0u-sau&NfRLlsO(qz+YpB9S^&0g6OKQ-u-|sY4Y^Nu&-{*dviTRAG-qno~s`QuS%E1k8Z2M<SxBLJ6t(SXEd8iYn}p2q>zsM<SxBq7I3G'
    'qKY~s0*Wd^k_;$BND=`>5p_re6h$l}5m1zg)yizDYLR6WVUI+XQG`7bSw<0{NZH4#YLR6Wp@c-1Q3O*GSw<1dNMspB)FF{&l))0Pu;MN$`B>Fiqz*;YA(4<2ahF6wQiKu`0Ywo^Ndy$7'
    'vj<pM5t0;rtcnW(MG;C!1QbPtB$4J6@qt7@QA9`*0YwoZNdy!{*ds+BtExpnQN%J50Yz!7mJ6$D5l|EXibOzB1Sk>#MG>G#1QbPpA`ws&ahF6uQ5t)Ig%!(4WEn*)Bavkk0t&K>B0v$z'
    'GKvUEBFiYG4rCcc)FE=wUqnbEu}2Ygh{PU6)FBdk6j6srK2U^cA_++mpok<SMSvob4-_GqNIp;sOTfYwmVkv7N{HkGMKC22rW9e1NSIQDJtFx)$?Pl^R@5O9rWEmkNSIOtQzH355lo4M'
    'DJ8Q6EUXAg>^@e-g?ylh4@AP0B0>@gQ;G;lBp)b=oyEcmdql#NB9;-!2Z~rmBp)bZ8Idrhh-E~=lp>Z9n@>w6AWA609+BLoh&n`amm-!Ci4sa=XE6hUDUsZz2vEf8V^zPB4-^rSNbXWZ'
    '9U{3)5h01>14Yy!5~dUpl1P|Rgc2h8KoQG`<O4-8B@(8Tz<y<6MMxs~KoRzcgegTRArht(VUK7&AnXyz2ePO`BuvR-8L_yqiVF!zp4hLEO%)fij4YH8$uhFAM<mP0!X7cZUsc%bepO+~'
    'GP1BoB+JNyoy8J}Iz+OJEJ6~=GP0;cOg>iiD_KSscZp;fS%f5#Wn{68n0#8Q7O_Vb%ZS7tSu7(Gdt|YUNbHe2JBt|*%ZS7tSu7)RC7;DIBC$sn%ZS7tS%4xEd*sf}Vqrx{BC$sn_K3tD'
    'S=b|zWn=-0NS2WsJB!s4A&CSOSu7(GP-GF3NI;PVC}MEGs<6TRs=^Y{WC05DiA+2|K9PkoBKbrXONk^jS=57gA`5zuPGlhm!ig;6F!?x9Q=*A1h(I!t1zbpRvTz5vL>BEJmdGL)q!L*G'
    'WB54HpJWnQ_<~3xi(U}lWWfspi7a+8Tus!7I3kN&kVa&I3&MyjZb252#UjXUvQR|#8KFPPEV7^pkwq5WAhF1T8w3_v6oR}W3l|VqWI+(piY!_|SdoQ5$SSe`1W`p6)gXSz!VjbmSxABK'
    'A&XNqA1A6w^pJ%fNFK6y1}RPU%SPFfZ(C(cy#kAM=SxXhcfOO<XT+CWswH1D>bmoNO5CSjfX2G>eW<KEUopzM2fl2CE&0M5w&bgv*phEBK+D7@?p-7GJZr>fRVMy*J$W72lFxm!rFuTG'
    'rS8nFY{^IK*pg2yvL(OVlr8yq09*386Sd^CB!w+`=O$Z9`?BtQ<b!qRvl*;AZ<6pC@oq7;<XwPl$y+wnlJ`>ZjCd;r>&`nVSa-q)AE(w*tUGxE>&{yvSa+`bSxs^WR+ET?)g(&bagrps'
    'npzvPnuG(arr?B6NRwYS)Eu1+wKQWxjdN_M7fi6BW*}<FH9i~aN@K&yC$;#n8=pK$d`SY|&X)Niww(Bqhs5vw;7ivs->;SvzqKRr`#BO{ossw*A*uLy*$;dvM&fs4Bz^-$;;TAR_H%nY'
    '3w~op;>#Ekzx^Tc`z})QG5FlrXZ-$%#BYj7{LW9ltuCkJ2O!xGd>TF_A1`}{Pw6K<ke~SId*UkrQuITNJPST2pQ4YKeHMJY>>WN5p7^MI3Vv#n=f<bf6QBQ1eAGMg`Rf#X7JNpNlju14'
    'F;zZf$tiQ>Gu(0VG4PR4PTC`%jE<a)M?S<HIeCqoP)AQ+`5blRQ^0ZfaaW!jpH7Z^5IOomVm>n*`FL>jlfZuH*AMOb`CLC=+kF=7Ge02fXJP%|Z}X9{ANb^M<g_O?A1`}{^M}Y64MjeW'
    '8aaQ6)lYD<&#I4%y;FP)><7+aBIg>Bvz5phNaPG8a%K}b1Bu1w#<SqehVO38eD`XOoR>t-OCskbk@J$s8A!}NUiJg$4}95dj-10p&Q>C4D}04(j+~c7&P!tQG4PBzFNx95%CjFhTZx>3'
    'M9x4WXEu@Zk{Erw>@&_EV({^@&p4}y!7m+PpK-PlJ%8YAg)a)ufwPs!*-GHNBye65I4=p4kAd$#nEdtzzR`fQmB9H!;A|yKeys$LfpeH(05^PO><7+l0%ss$_;}enoIeE4Rsv@$fwPLx'
    'eZ1^5zqX_Mc-d#1YXr_U0_Qv7F7Mdj@p8Ts{5}o8I^!-c|KRcZ-4}k*2j?2Wuf*`1IyeIf)yK;|<GdtPA20ii^M_FUW)b#T@sY82I4=pDmjuoq0%t3Mvz5TvO5kiIa0U`M0}0v3%YMi{'
    'GQZ@7=f+t@;2b7!4ih+A37mlh&OicZ6@fFG5Pb|jH}+2SYh~CEoWlgpRsv@$e8>I#Q=T#BC48TK<_q!XJ+L1*0|}gg1kWEhFA1FQ1kWlshY5W4ed0sj)8v;7@x?oQ_Iu)E-V>ibpC%s}'
    '-!sIgw<kWRJz4efnd*s;Pfyf}6CaA6hTmZ1BjXuU&+$th=AZh=*gF(jd~a^zmro?VI5+VfxrwjCO?;hg;+ty|UniUR?%c!|+9tfa_Fr$@cf9xg@BQe3`@Z`x_qF&p|MmVK{Xc*Iz>nr;'
    'w;%p$@!5}8w`-;m{^q~k|NZa%aQ^?TUzL>Z{;Ruh)$(0`HOk$76??e*uln77l~TLwuVUq|9{8sRVxQs|fAhop_rCw%?%$ic=f1ONpIm(Ws~g{0wYu@0TVMSC<l#qdeCPD(Pj20O>&AB$'
    'Z@;&A=MT3&yE*^p%|G6L;kDb3J+*l4(TfIW?>~6ne6{(>OYbZ``)uCmoj;sB_}<Cm&)$CF>-l#NK6>_>kIwHEocp|uHqRO7GwbPZe(?8u-~ao)`_~TR?9<=ge(C*_hdwxY@cntqUp{;G'
    '(lhfR-1_Rnt3x_@{N>YkUcYF2b;ye^zc_pFk;SX8FTVQu#b2FU-8sU=+fUuP`PkKo&bwGVdGk)Uq*!uNw=CZO^w#IkE?#^5YKJE;KYjA@8&`*OvBSAzPM?3{{8q!Vmbi;OT{Pe9x3gEC'
    'J$dM7S36mJ^31I-zBqm2gZWoqf3<jb?)I~Xo?N{4#cG4q+t0E0Is1z*KHBcTi*vs0xhFn8ee$=9XCFR$<>~pq{_Ux`>#mMr{SVFCJpSogW#@gp_}b!$_cj7?+41Lp{MMK6o<95NszcMf'
    'IG-;Dbm-~xuPr`)bJeQVva?NWeM)Y%5y#82-Z|BaliG~pdYaejaA%NRs>S)!a85&3Ha9DG^5JimUGnJL^Vwe&Yb*H|eRusuw04Qie|jE0bB|M;KPh<_7x6!N{ZFSKd~y2pPZpowT#k6('
    '`_bi)7w1tREQhLA=TEA9=Nov>Ti&|)%B{b=xq4#YyiKXKPRmzFmdmkXRr<9yZK`qUt<Gn7mlxJ~TsB&@Sf{#rW8OupRRp(Mjh@>1iePmv^Ywc2t9LHCYqM=DQ(M{W^<#6}u_V6dpW<7?'
    '(c2%KJn__K+o{gSaQ+E8r+T%=i|hBQ)m(|?BJliE=OUA9zfCobJ7x;Mty7wh{_4oje)8POA796j_jx8dT5hX;`_<1+UVdlex3Sda09CH*)w$JZbI-3G>qSyFTBW(zrJsL}F5Y=;&cj{%'
    'b8b6lVp_e1bVuLM{WP!b)5?8Z9OF0oWNwv4Y^z(>HY=n(&V4&pZw=N3xY;((A1ilm-McvV2XCIe_0VRkGI!C+SYM9iAH8+<@K?7VduFrY9Q3$)W5;zT)8;kP>g_hylqI)PTH3fIzHzdn'
    '&zD~qtEW0Nf~>WjQW|~fdY5HceEhqU7hhU@{K)*jYoBOqZRcW_)te6Qboj%Moc!bs?sqAv;tEo({`%%`=LF7U@%b$%=R?Rv7{1Xn%eJk@cD^*f94sz|<2#>ItMF}Y)ni>PS$7}na@M!H'
    '<zsi-<%>5~uO8kC-3K3@KL7izw)2Pg3a;$9JkHyexO!Q(`fL8(9UZfH=Iyh$E(e&aPvyCKi<^Jm*s9eQ`|2L)9hcnPcK(P+D>1X<Vw%!C#Kh%}?>@vY+r-jWcaMEzR&w{MEib;b`sNsK'
    'wb6PkN&KA`VSnQYmXA5iDLY?MTz=SXU&hn&k*Zc!-(<Xg-WzSExkXxi?Cr|O^1Clmxbw`gKO(2)*M2N1O+=zE&K5^Hue#=suk#UN@${pMXMR5?VKu2<o2hPX(ZjS__HK>?+WRQ;C+T@s'
    'E)sTim2D?$Zk?77MvqnN+iyL6IWK<X!+Bz|)pq`rXj8n06xOu-*40+>J@oY4b{^=)IZ8SC@rS1`K6hQ)d4kYZZ>L-z<+j??UPhSi;R={P8N>W(w!%2)RbE!%$EPnmx!tPHLkq5{?a9I1'
    'cA9s$0`qrIYh7Z;x{@ZVe&77<JV~gnU;RB@H8r>S!daoBi&mTS{;k%_hdIM47f+pi_2JfU>pY{H8j}3~Q}!-P(=A7t=DjfPL7WdgYqOs8l~j+aMm=h4GlbeGL(qVrISEl5sz3;JQBY6?'
    'LPENkz5jpfF4`ZDmEXT2JTf!NbhMrRty~!^mWLl+f8TNUPp+AZ{E<8Gi`dHV)wArI|MrJp|M2He&pnC3ibT0Xo8awrYxNwa-aMPls@E#Jr_^ZHb@jr_UuB<KcDFF%BdsvrN~}99aM7IX'
    'yA_l-BxMe`#mmT*fB5rn{`+?pTk*pK>HTh1#8!@hoYKL&T9Q2a3-SE!T^0YC#1n^LR{Qf${^aZL|J^Ts`P<9;Ab$~CACzeGUyL+yw(VYgV<`vEk_5olfx3Tx*S$G6M(-sQ`b<=`vC1w<'
    'z}Um9_)e`P;Hft+c=?U}6@woI&%56?Hf2zoeT1KnN`}78i*+e&$Xkp(Fw%$BCe*Hl@OujW<PM8`yCysz$>#l2S>Z7|c>gw8mw))l=b!xPY72#YoT^T@Pn#^nE!vtsmFNmIpu4Yuo&;as'
    '%ddX?=b!%MyX#-&Yex5-pBG#4r=x*+U|ZxFyKu4#o2%ZBd6H)ll-M*0G<`dH7v<REMCQ9c{lTAo`n}&6(fi)kyCwl_*?1b0gkv327>(U=;(Yp(Z-4W5zrH)exN^LvCElHPVw-sE?&#M^'
    'VC+h@Im)MB``vH;?|<gR`RD(*{6%q+@9BR3@js3z>E}NZ=Qvvx$;_%YSUzIXx%f2M)(b?o<W!sACRwTP+8}(Fe~E3BtV-A6eZ(u)N#2)~Uqp_(om6UWbxP*vIP=MO$usIH9Ar9TTd4gs'
    ';{#tswA@$g<7|KSYwUg1=4Ct7b`m32c1|5sH_zU)%3f*y=pC;Tor<d;@z<Lj(}^X+fH1$iuGqrmH=42L4&~F#3`RGe`O}~M`PY9utxlJ8UP89<YnCT5eDN+ukiU|=rN?^U`{mb5q&fic'
    'AI0h?nUmxm@)nME@~40Jy{~`v>!1GffBfplzowN<Nm~|MR=}nIfjyL+uf9me(B4NZavNfoCA@KOp9r><6D*V?+ZIw8Wae-0Au#PRIQu@%tmz%Jv84W$ms@Y)<QsC6c-fb9a_3FXmwKs{'
    'zFq6&lgkp81at3qtL){exG``2;gf#!A3lBOm)A%^Z9~X|gX5!bFl9g11MpYm?W1M?v?65IFjt1zs@dar8;O2elt?^p&c=`XF;|w?fik<spRY5~OhpU`%@t)$^|s}$%<{jLv8UFadM|7w'
    '=gC9oZjQC=cgyvX{63#I(G;Ibyq!lS@cFkjiE;)J(VR={?!NWHA@ZW4iB)&*%GtK})Fk^<Fw{P8*DH87L%kQ@*PW(T5`g#kqH;Q{>Lr5qx?(c!yqBRY_VS9sT@aUNt&U;U`~|bvth#(!'
    'dX6vhdbN^BVnD85S|u^`_n3LqdnPMD^mV9EeY{y3M=e(361w`x4=ekG8B}p&yzGtd65AlFI)q&IXNubR{AeCMw+S#br%g3gKaJImfua4Uy$;a$>H{{<hKbTtZZ(HBvl1KGQ2nay&ToQN'
    'jlTKzzfRUQ%g<}o#$D@~nSB5ZnwnOP?$NoisUsp7&+xJS_K8MuHccYp_c^_+e-Aad<ZOlAzAN(H$>uKQo~@47)bk38euFrNI#`aTE`eEz;ABTgl$6~6KuvZ06_bzeE4#y1mO7-jbrd<%'
    'dP{T<-)8`7Tja{czdx@7n8A{2bEY*Vd-Dh19nsyoNBJxHiqiVoH}pud^P>5cgPb>s`KWrU7JtMK&z>iLRb>H3#deAY?R|)Ct7VK*KHV`(|6u%8Z(}&`>!1I@r(gb?C)e)s&}%q&I;8X='
    'gsCp~eqYI7IdP!cP5Jb9-~IZJ|MlrPiLGSV)%k<Fk-*N0Th8fem2kK2goASS>k0YB17j=kX-U<b4`05){04^jiu{mU1AP7z$*}>LeY5}6Hs`CR^ZH)pA!>gi97MXZsl9}0gDLt=oFumL'
    'viq{FZjCF&J_arBK4Y~hWq=;Ptll<$8Q&HLwEJ~sP;KQwmj1q@IIi1VDD7x<LTo;!a%juk+>7&9ZBiR--*c3^_J=Op9#cBK&kNvuW;;ZUpTzsaCXIgM(-;*iiE{?`<NWTg*UGHoM+~QL'
    'j-1KHBde_(ZMQx2@|nxF9aXhA{y}YBADQT~%a<yZ+7?pc{I*(m*`}iY>~(!WZAt1*vTU{Oj|$veDK<Wadyrf)Zlg9nt;LO@vx8NtoJH9H7H6wiOB>u-Z#@yTzmiDTqqUR_v$l}l){w?^'
    'C4vk2RrVlJzekGVMHauw1o*2Yn>yr^6-#uohJL}@XDVq{X>qp}JKNmKg^+mXCp3K<YP0eR%EQq2YmQ*CsuI43_&zEX+YtN(+<&{P#a7~-eo{3T>r$db(&hf#9@V#ve~}EgN~YWPJ6pnL'
    'NlVL=u{}HM)w=m1ef6*&J&-LtN&lcF=Py_NW)b8}^I=GGu0>!zt^A*QbcmEn4QKP<H!nW6a+C3uBQJ6)rZH_Xw<)&QE3Wr^FTsu0vVxwz`TM_FtZT1>_;z0sTCAJ%L(j~>C^iqP7Fo^Y'
    'UWF2+cIOA3?(4SF!?xZ4TI(-K5)!l%XRFoV65Fdo9-G#k+m$lc-<rrl<QevZAT$wki#JWXm(4g-N*+Ouz1W|&OVuXIE}F_PPoE;z@~;cl@Omd>3tsWn?i3qYrZ(mcKEC}~nxxi}h>b$!'
    '%T^P%^1w?OGmjGxU~dbCx4tS^>9<pK^Y2q)y&{$Guxr5XtbHzH#`(>GqqgOmcQhfmep=I*MnAX`97OH#_at)QaI{CU?ase^?qXAdNoH0X3DOlWJ;S<Ipo7{<$X4$m{j1+XVd@1)Z`hPH'
    '=3Ni22gEt1v$c`)Y<R&p;jP-%I+O@r13iXqYJ(BtX{q<JDq6&U8m?o-9Y!0buE5uE#nuO}$iX_%sVOfDta`;v;r`kFZW5a4wAnM@$*?N1#>1!A;#EqUpWeQOu7A;a-r;%aU9SotxE=XP'
    '8hk^adFP*dPh0TB=1SQ)%`TsxO={zt3%01TwoJ!&%c-dF&NpQ#y>7ag@1DN(Vv}2L?qv68=kvwsw*R!HQr+3AP~pf2aU8axT(T}NP69bsa&XR{Tv5W#8ruN?Wn8zpOP^p1ksUVu;#ztK'
    'hg0h&iG=#P&EArG>k`71w_rJJt8Z;Ydk+t@LWtBV5KLGI<!aSxdlf@r11D9Sn(5CY1F_c0h~28JjfCVRf=V&>FKx-~HG7o!x|Z<1FebJMz>NO_2HKn{bfH@E^~5Xnq$5TC^*&@QLedI<'
    'cEuKI4gMrD=sDFeV5o0Tv|fCvL#_Ksn+F@YV7<W*w|lj-{rgFJthS8Zhm$u@j^`?;UOjqaD23*h+CfQHZDpObNb~O9R@>$$Akg!iK&&Hic0aodQl;chpbBaoFVXn7<$AT2fTbK?yR?u_'
    '?^^uWlY;$jJsQK{W!DByICs}WI*Gu%EBs5dlJV}FPwNm3yq|cBjYJ@M@P%ydh4*2In5{(#n|XMB99>WMcPFg(L7v35+n(kUVg*|M_WNG$c3L?3@(SPi>#zRx`%kVZ8!Qj*i)j~Ft2XWM'
    'XYl!9U0Tg;i3Jv$NX<6Awh`a5M3rm%3oGUu{XUxDQ}MQSZKtl^!+=11ku_iwCm6|#eJHlY4G;g$A7k5H-q>#5K~Dg4k7qZH&taAN>9-eGbG$b`pJxwZT_y2$=~nC?``$+LYAcacd{Lj^'
    '+kJO6y*OX6>7|WPh{dO^bDrZ{WuMN~nPq}gt(s3|u*>Y$uX)f#yk+12(O3Wc`=9>)S2Q-+u826UG}SmB=frlWHc)WoAnL$Y0uR%8pKSCM8oU%sJ@Gex{p-K__G-&OW<EGoJv^5ZqqvhD'
    '1oLk^t8V~M@o}_d=SJRUuQR)vFG(x=%i$HT`35Ll|2EgbXSw~fE78PTh_BjKxzb5HQEhAKqdqg2_5bo8e(@LI{pQcj34u6GjW^KEdY|2gllB8wasXgA&Hc@FQIxp<CiAJBfG3eGwkZ$J'
    '`1j8~iYpJby~rW4@vYbJ?9Lbv86b@*qcLq0Y$XgTW7z8LZl~Wgw9@CXKFO56`te`QwncpPXfHqi74n|tp%1<B0dj?2MrHf`or!byp~j<~S`Z^B<!HAQ31!;7nf>A!Gj=ty@v+`w`}wDT'
    'xQ%#pP&@a0c-<h;);i+0*vPAzMwRdawrp24`!skcpT>1!lXG)lpm8(J#JZB?n=hjQv5`1z*Y(-0N|YF8u>Aby-^u2Bal*=~bV`^na!pU_N|yb^YcO7reLRU%m~nKjKJx^Hah>X4oz8Lv'
    '@0;61=bLqaU}22e%`_mkA|cns2i?G1&#Ot;N=)9<*&D^sTFGZ`2?GNC*%>2GK(_ibUsYXiy&YvOk|V$%Qp{+<?%8+O>LsVHd+9~Y&UNc0X+QhR6-YR2d)*AeUt~C&^SRTXJz%yF+njO<'
    'L*e3CO~_N0aIyO5T|u?U5?6Q22V!>{*Q<leZjQA!zh2UDIa<8C1DBq82l*`(yw(lKuz61M?Tm`r)!D2hS4^$cll{w`mI;#Z+{1F+t4sEFUvb^K?Y`}=TL;7BBMW^|?U0p_|Elin%CcYM'
    'oQqy{!R<YZhq%T&->;jv>r1EmoeyR$de28OAGI%8<!UMd>z&fhj%T|;j=TX3yLTy`+m4aD{Yc1S-B8~0Cq9)a=Tg$9nr|bI%*<EOj?6U(@|%CX#zbP{FK)lb!0uN+|66fLtCd`9g8aYm'
    '7gX|$C!cMY06u<_4ZusXj7r;I9DH~Xle`!Y#kMhnGqQq5ZT+Wz_UYGt{>=}5?H9lLJF~6CzP-f*IG4mun$!)((I3dS{@v%F{MI+W{g=DbG$a=s5ch-YN_0!K;x;4~#%~e{OQL!L;!bcM'
    'xNt=_zxq4B_@f{0RtqbMUA%koRC9sEp!buLM{J|M_^+=gZ^h{6zxO(7od=D{SO5CE-~7sd9b;ZkzCF1zyw3A#1otSX=}~6R6`MGmxa;4}7#_VYq&4M5uEO<tc;u|_zdMz|zWc0V$9F!)'
    'pH8kPc~FaIwprqbn`e0LyVSOq=FZkAm#a$kzW$}wJ$d`<tZx=u35|0|@3C283uO7CT)2G1p58`m8*ud_P$IT9gqrf1E#m=$$M$JVnHe5`oMa0D!`_-XkMi<#6srK*Go3syv6ZA`(;K$9'
    '2{4weUtQ}t0$fLcu$ACv3}rv-&SI0&#Z<jeU5rm9$i0m%etg?H8h~vk7dq=BV4W{%`RCXQv6AD^pMb=%h3Bug7qvyP>C_2MkZZYB2avuUeRnMqKKGMOV20+f58}5sgO}Jwi5*|Y1LTzX'
    'Q5}Bso0tX)JXCXL4w}lv)^%6(+0Vmf)-M!D;{2d18qw0{Z~eEgfBGxid+5LwVkt{Cz*4OYTS*MYn2`?ONR%OqX0De8Nc~+LAhwb^4!PyGYo*`a4k*{IduZ2K|C?vZJ;30Q-=jd)7JOWJ'
    'aXMi`TgIZ!Y>cPZtF^g<n7t^8(NI{K*VTF@{Y}^S=o_duwwX$1{K!kqr*(+#zN^g9j`c32eMNkHT3j%d>+O}Gzibo8+n_M8YJF%XJ@;9BZvf!&5<4(j$(ItF@l*0?h27vzPO<;}y<FAj'
    '+mkmo^2>@HU)#NH5{1_K8cS5gd&!HjK~Yaua3H#&C-ki9P(g3ki=W-BfqvS?(_Q*X=2>Gao2tD+?urdP$&+!k>$_t-$pNao%!Cgoy@g>rbQ51Q+^TK!exOV4zE5`3KmYBgfBf0!fBC1c'
    '{$;8M!xPFP_=89eSTLk8C*Dnmam&4m^}@CUxRQrBxT39|dl<1zvPEu{_2->Ku`NVYC;i{n8^izZU}P6GD7B|oW9rzn0An)O`%nM!_22%<BiH-<$A9qkU;OUPHoI7B$o?8_x<6qP_hpb2'
    'iK4vm+~(B4Ho2=NGoP@ZfA*ig{`POJwh}XGME{1w0^1^wARVlg+DfcZ4o(`qhkjl6)8GH;ryu|Rr~mv{bL=^6<a+t+yBQ|!w(e`tdU-&A@@`~%^&HqX*)6xc`%9i|hJi9DS?_AFePI)Q'
    'L#yV*S#Bcrl{!s-mpJm$kDdb6`*u}U_nuX4S_|nQZl=}lf*T|WZ|XkTJLHUp3hKN2^e9$2JInFJwsB-^V*=hL^oO+K^>oNjtWt12hJ$#WqXL42U}J;N-~0Dp|MqWAwvu;;8b@t>f68XK'
    't7#k@txNMTGn5x6W7eVNa1FoD!@=g6V2eObe?JR^Eo2(;jyri;?`IT8&gXJMhLi&wuBDue{$`}JJ%vF#>0;hbreNhDJi#hp>v8AX?$!9TyS(ju={?aNJwQSY+mzBlr#b7yZ;2<}W4*)P'
    'd^wm8%gRSB=}9}eUqm(1pm?0mgOvtWZ5yOUZHM=mE2Vnf5PgUzzilL{n)N+@hpEn|GN`7lABf^1LTeg_ytqb{_}jS?Y^B=DvEu#vj`y&wqmT1;WooPqm+(Fx8n$_;oj>W0Up8Yp;|bnR'
    'ZMv)O0E2-oslAKO)|m@!2W0Ijjx`kG^*z>4pCIHe^?igouA7n%Cn)G~<us7I&q$Xqt2`$B?$Oz5qok8B{4@8)L$h@;>vLmG&RrU+_fFFOxj@*_Vm*1I<UUDT<C$$2-;z!uH}1i^eu5{L'
    '4cSYEr~1UUhuGtt()o*&jOm(5unSd-53f$i1lyRLyuswQ_Ki$(mdUBV!CBcSCbk4QCuAgQTXPHP;3>#vmNeB(vnDnx5J#QE)wO<;6=5sCKl$x!rGDxz^uarikg_b0r0o8EWuMYM!IN)C'
    '*H!V6iKJ{?aThZuiQ8p~Qhr{sRvU?{b!R+Q#^B;9Q@Bva1p6DREHD+mrn4QNWDC16s6n2eLG+n3A<lbp7i>EXUH88ChU;=I)c&F#tTu80o=k$u$ycFYttUPthf*1?i|=Qd6-?NwGt=--'
    't}6%8P=$Y&1?zPm`q|I=Icfzp_`$3lwv3pDe0HZ@(tDSmSDD83B)&iBN~^8J_?xQn&Q?zLG^%c&zxA_UeD7z=r-i0ieKo~~6?shXN57SN*&W6H^4@BFOu)YGW2!A&CFSfMs=xRWOto^{'
    'VJR)V@D*y)2MOe>{eo2;b<`(k4fmq?{L5z#zeGzXbqC4r91WurpCe~R)_ME)GdB`oQ#W?;BrhoFZS_7dy>Fs|f=fx^He+pYlh}CY2L<1=C&G1*0CF$tLVBIncBo&wj$E%Lg9q6E-T?eF'
    ')|a~hD?inKckfaeRK*iv{o|U}Z;flV7`K^e8RJ=DL(IOjh3;-(j^0F*Vhi^|Iq^kmo9YRw2wUa<>u0vGE#`c*AH}v_^~LE~+8QVK;QLT~ox6yizV`>8zV++!OFw`APt6X_E&Ic}?w7vs'
    '!Cg~qjR&;7V+YpmgTWz<YRvkiB_!*I_Zvfa@WH%&(%KT*$BgWQ;=&1S=&&t=lKl<-5L^7%twa2DXGxsi?<mYY`fluia75LtwsJi7_Ut#KJ?OVnIeaQ1(jdt@SX(L-C-cqNcAbbidcKG}'
    'xAA8D@OxkX;3pDrefr0r>@pp(^@>eCyRJ{IjS9{)Do(W$-*uFgs%;<I^zZ#~q^%PDL6rpCF0oR2j-*zb^yn<lm54nv27dtoqOb3<nb?x*^?J11nd<R3RO<Sv3!|FzrVEH|Zha6OzxPB@'
    ')fDQpZ>2!%{rlcOw(>^g{zdX_y%N)l<)C_wtw#*=?EVQkV?Xkw5pFbpc3wqU!V;V%A71o7FWYjlM!em>$;FV<t87e3dEz*)cTq%QQuaO(@?v!)+7OqQj{Hyxh>RYPi>fUY9cL?vN>6lm'
    'X|qQy$JTJLF1f{ccE|7@xHBI^SumgUuGJQ8ntpf>y}PrRyre9t$x-hT+X$5A?0z#ua{ZuAg>9;-yr2xn1~ns%WS*a-T%`}rm8UUz?%E7`;t}NYR{Ys&a6@rZpZ}25p3HlN-14UX^Sl)%'
    'o~Dopy939>2%`L=wjGdM78(!cF2><^50LA6ck!#fSqiROFZH~qoV8d<N;gz(zWINC=NJF}Hy@+h)^V$Cz0-9)e~qwB@oN0e&1@4?R3BXgP4x=&npKA{^l?RnPl?rc{`%8Te>7PI63<dj'
    '$}?)4x@-5a@o9TrX;YBu*&cvoO+LGJ_Px!^Rx<E~U1}`00ZP$+P_V6(aAFH5#W}HsL*xXks@DzIFxoqZ&vj+>TRmv_b6xo655~BLZAmR3-fx6Y@8m6E9r`G{Ju53z+IY#8lX6w902^IA'
    'DM3MJ7gIe7Girlyqt|>;a;}ZJoH1fL+itv%*h;*31m>tP)y~ANCQR1rd0!4l&2od8rTKa=N+Gt0V_#HcZ|<|XfCSqKQ$Duv#@2Xbi{N>!`zAjvb9qa8IlGdCf+@Z#3i55x4p^#MGrTXh'
    '2&4@ykhd!-se`)?<hS?fX}^|q;!!kWo|O7t*%p)rf;$MtW#b2zFO~8)&7%f7E{rF?c|y>F*D{jr-};Tu|L;G^GL9qh>%afKuYdZ>U;pZV{rorIn*T%ve3Q+McQ-1*gzL^5_SVG;soEG%'
    'n4U5;PjZk3e}LL(u`~&0HbSc#TU>e#`G^G!>*g-jl*d77*zVNof$*J=wI`D~<GS7*Rn4&NaYzTgtH=!7*4)`jG&wV!Kftdv*|=R^9V@VBgPNvmoO(NPgklRBep-UC$)-~I2<aq$0CcE)'
    'E+!}4>_-5K!AfWCZD9eb#U1S$M5d4nJi*Gqk?ULB^fc|t4%^~h((>!Kx7b5J`u2?Wc<m-!w`<U|$1#t7&VyUlUQyC=)KpIDZ=E4pB)ML3REbsTAX@9eo<=45AvOHYYjxRKKKi37Ro5}B'
    'k!!v?I>ffs8cR4?e=0M6i2E*;Yg5$_FBFj;I$Bx0OGqWW=&N;!m3(q9u^?hoyS$<Ye99SRtXTR$Ouk7IyF{MlsvlUCK}TgUjcolbizn8S@5OfFOT{)4A)eGx(Qyn&ubeP7Vl7enCB(eS'
    '0<G4Cw715Gz}m}NCAKh57!2ra)0C3ofc*#C8sWly|4gxk<=!2Hc48~9DPmpk19eFgB$y82gvUZ`<uS->(ogOoX2h7?L9mQ1BlOd(<WnUA5}T+K=SO!e4-6`cqq``nTsY_h+dNCI8gEGl'
    'QF-n1(P}XgHs)rYV6fFjp6rRttJ+2encjN<bjTb7!fodP_|(^SXC|6Hh0LJ%cJvz&TPfA0_c(5~tq4;;XY@vk%y~#nPTpLJNh7`SlQ)elzYb=q52WS3zk+RxP>H-hVX&qC>-_WiUF2mT'
    'XecjPhKr6}gu$J($S&IVJ2i?2<)G()t)!t_8SRa&#Gu8U$Osjb1LIZTTj$SBB^K-GL6_a4fe+z8yJA^#t(;Ff!^8Gs7Ws&q?A?~i1pG!C-gHw6d~DqXf3#u>?dsK^te6B&A-7mwoiuX7'
    '7fGP1K?s<L1zQ-2qh;nYv8_B)M+GIvlRXV#)(4x<%g9}AX^6)6g>DG+I=_EYmf6_K<|>w>eY*}~%iPBcOcgf8`60;q)^}FQJbqW|wWqyUItc|goP2AU09!Cl!M(~aifS&)y}DPYMkR16'
    'KA!AQs7LZq9~|2luPL9IY1?R0U@LB=-eQ5}Q%&m*?~v->D}GvR3VcNV)!6~N)x<FKYLCm!yP#Q|K_=>_P?qJRD`mP!)xEqk#%I$`>TI)13c7)%84s{~t4mZZ$P+&a6cDuE^S&E4k=D*p'
    'v{Wm4IwzPLwUsS+n*)7{|H8IGFY_{Ls;EQd(O!FZ{#A*DLOZE+4cio&f3l|=d`Pan^fOfUa^IlhHcz^Fd3G%vJw2`1?L-YXz7yL?_hBuks||T#*v-=LX+&D3Kj)hqSLi<Fmv3!Tpnx~t'
    'akrP51izo8+sFW`mQsJYI~x7G=-wkl^?HRVg7<SkV^ywcu&3uYNS0Q2RfOGhN{r^#=e(<G1JpgdpE|_0F&-b!_8!bL?XEMj{l!S9yLRLc#5DPE<_~)Mz@$IjJ8;q;$;ayT#Jko5l#pIm'
    'wnvZeB}&y6*~tTrBW#(S?&(z~AO~jlVQ}B>F$;(oJLC<%)Pk2!`TIQ=_xMy|__}|q`Lw6%cBmfxG}kfx@kYt*vTd!LL{sPy=Ak9E)WL0DLtTvu<4F}jY$348@A1|ECSt+-WG}UnCD!oe'
    'm6t~`y_MkJPnBTX=n$2iG&QtX>B0B%wrhiR1ocu4OUu?*c4Q~w3CEDw#tKK{KAQ6`DDFPLQu4uyYWL7Qc^cn(rh&XWK?o1qm`gtqJ;hoc+n6q1IyvU44BO^TJO*`nFQHC2$OndPzp0t7'
    'pE8eel7*q%lD+Q-?Ns=V0<$(R_&|!Px5SXn);+_Z-};l?fC_6b2aM2S%LLGcB-AJN^$)){<FFWDC*~a0>NhnXq%2w;OxSDH!R9CswlijN&HR1(gWp;{O=yC)gE#@lnPNK1qQo{rh}#cp'
    '4eF4)KjF~8R+&~$>T+~m5G6a%GASrH#FpI)zAmvz5!scypuDZ{4XeQly|mQLxq#YxI>To(1Do(I`DDj|I+4)TZ_hya)b|>^dk?u8wyot?odFN~c1-m^-2htxzEY2V1(Zm>-J{{B0?vqu'
    'fO<&j=q?Hz&@H@(?Zw9BOVIlbkPO=>>)FG}b4=nn5b8VeL5X%iK7k|_5F(}2aK{nY^H8ihrInXVVF35I!<bHfPsYEwa=-;8w$V4Jqs)ZX_KC{!yQ{7|#{(P8a#8l_9zr>&!h2|i!vm~x'
    'uP@lR$ul14qA$0%{^R`r+aG=XlYg45853_#ec5L9OX|orm5-^7<!?JY&L@=&dDL0Kb^Ft)bO}yNYx_?r*30|)1(vs6qYA-QJy8-DTgi{Qi|*u1N8B;oarIBGnD`0)evd2rl33{weMu*p'
    '&P6pId&%kO7d4%=I_XM6P7~a?*SEHy$wEo(#7oJmLaC*m*@|B+^~n1XjX(G~-aRdOte^tiZDxP7SD;1Bx!x!H?b8bI>4bWefj}YA^8MX^VGBQf9qd7G5GG<PKU`8VXO!b+s~lvN;sM5~'
    '(4}FH@FZUg$VDV~!c|m2+tGmGSAF%<Ka;hz5sBCYV)&CT&9Ke4Q+oN7e9njWyj9rt7Vf9rs|+kqX>g&Q{bmJrm6Mug$OyXCvF>joSIQz4eAz)HD7IPEt6#BziWT&nwQb%v`|W@{B+=Se'
    'Gvw1GE9&wQsw0Tsr`2=fKO{|vUCx{R86ls_n^3jR@KmJ%E7{#C*PBwp?pio>KcQ)M*P<>HLpPJxi&dq1cvoGpc`n85)_N}{>M+{U*s6}^iQgA5icHPO86Fx>rbZJQjr@8tS&FUJbdS7V'
    'gC6Bk(|>neghB887cbtc?$EJ_NB7%3z=+U~Y?G`*_DA>IWusHOIZ=aEYnWa7hw9-5m!(!s+(7+^5^NkVHnQjLApGZ54z;B}`!edls$RU!Z=WcfBGEFBJhAPJ_2!pnEwyM;>%Lh>>wUFy'
    '9o@<7A+{c-$n*+htyT~yxFbvx))h{O7gcVtf!+EDsYUq)?u(QDW>lb3%lSQ%Ken>vhp+s|NX&kVF!V@vbikU0En>;;&V6Y;Nu(0yh6>L6-%ejG9sZscqRZ;@o=0R@wRFdb+xJJW<RA5D'
    '@*O>&%<m8<D=%4nvv<WR4z|>%oX}WBXk9E*#^>++m(Txdey1#9I~a^m+vMC4q6Vs>0Os@1mJ)3}=&oX`70?&;6l@?iIGP{8n!&}GUS{-MvtMW6m+W=KY-ZX(uPMK$_LF^%<mweiyum}O'
    'ZS8|o<e>rm41tC%2XTGnIly5qzUU)n&~D;v-RXeDqrDQn#EVB$>ev=ZlG2fnMeVik_R7W<W(#*mM&HoEb{|k1edx$Os>09sI-r3ox!rTITW!twy%dUy!kokea=)>~ozBVDHdEjWXV)cG'
    'E=TteRmOT+IlE$FRplwWcu)t$HpChZ7%$WoByT$Ct|ov<2<{!6X9+ffHU^*H)lRX6RiYfNmP8&k&LhHC2C}_lkUk-tU0H1X&<U7$n>K7E*L|eh1ijYzW;USfn%UJm8>KmESl50{l02_*'
    '4XZJq^U_MCH{M#weOUz8vlaKyD;{{FVcTLjeUdG;Bj(l1x_W=M_mo30y`K;pcPt@qn^njqLfJ*A<1Tvd2N962aXZoyxb8T_7o30Bou*VjdSkoTW?U)t3A4C+FC=~+`X^ui#!o(P`Gv1<'
    'EUz_2E~|brk9Ms|K2g)VY>WQhryMxLst>N+E349anzadgt=@6}64ajLT)Mjbq5kxKe@ha1GSjGcSWB(#pf91<%^|+zxW24%I$UXnpUMFnh~BA7-N&PhO09DYFR2=?@2|JBZ5RKKUsQW~'
    'HG4W%vJS+~^Qe8?*N9dg-?)EETE3>E9`VNZ?n7~JvKPHp@$sH7@4hkioQ77%t7n@$G`cTTwy}v2K%MkCVM%B)-Kq{R<0~{0a<2WTkCEg?LmD~6+kGf*D~gA6CvRewI6mgx$!=E_@}Zck'
    'd$nHd(`NO}W*f2SC6yN$C=!zp(8U*cN3{v9?-52Yr71z($w`MT0&*|%4hdR)klZ7@R}(3;B}2G-%I7Di*aq2Px9sqFga=Sbvd$0={F~TPR2^F9lRB$?vZ{X)=IQn4-bf$JmHnMq%g;-9'
    'Rl*l*LCyZ^=f1VAuu?RAzHfL|)wZYJPBJ?jXmmB5#2aEu$Go|X9?fPYuugXchFwI=u(1pGx9r6lblJ2mxAw9QAXccomGE4%VAx0oRd+-W<J0bPHS_O=T?$+HC63N^Y*X!%I@wbNwZh0|'
    'sVRhmd`xV+#47!y-wB0fh=UX24Y^dI318Znx>_r-_K6n>G+n>wK9(%YsPIB#Drw2xcRqi+neK$qvzdCCVOfAMEC5J9+5Lq{I4Haho*tsL5QLo6HR#%jgXt&r^P*g_!JXjj;AjOH>W;1('
    '6^U?ihGJW4%kgE#sT_zB#QC>Y^h3+b$YxwCHUBc>#0rtK`+Yr+2#57O*L@z5$|LfUfSf%|Nyb|n+U)P<S|p8i66_aew9xFi2}VH<^nA4YKoGZGl(V(%NLKIXTZ()k`}1V_2mZGf2a5ht'
    '-T0`j8ed)@r$l4!z?X|H3VW`c-9?o^Aiq#rRU3Jg+pDT`k)XUka>Lss#{N57_b$X2oazPijL)T3qZ)Fzl3SN^K7|u}c6B~5q`xJJ<5QHu>PZ(#Y_-7O&b~G3pvKvCYkF`no0F4I9dL-F'
    'Zv|0xVPc<5)KvuRT~Du2jP#4@#VPy_8-uL`93dUuUq*GlAJCv-OQk-aoWByo$i5mo-_GnaXzO5_I=Mrjs}iH1?B`12167Ni`!HyZ3i(-x^=R*Sak^n}8a=w$oAvQZM3}bOpYh`r#ilUo'
    'pU+Pav4Z|%Os_p=o6MXIR<ZiDn=RPhC%~86#Qok%oP6^`yZjkfKUT??!J_dzFQ#-XX=cbLEG=pcNmzN=gM<h}-ket6E29_2d+C*&ROiK(n#Bn*p4tK<NH20sv1t;sh9iF#AqvR4CtvId'
    '@nXIWZs<2!*9Ed0$ruN|>DoWGnu+iuCHs7E_9J@L=@IXJBb*ns%WpWN549ot4lpwqny&{~Uu;XLC(Q0*o8{kmXqEopySgjoZdSjW7|QoCz1IgFwmrD~UJDtfM4zvI)MK{~ob!GSkYl-P'
    '`@Xsh$-|=S@n{Vy9O&g0lK==g2Q>5`KEW2panFmNN2xS+YPr`3KlZ4Zo?wg++Rk=(Wgp6<q4RQwAp(`}N@8!W4F^WHD&$YB<u?|c&iJ^4SJpjVar;}pGO&6v9v~6KmagtbgU#mg>>fOJ'
    'J?Q?3t@7bSgRS4Zn;9~2pV~pMSZqn;-K)vt3KvKj*tLyEMGv-&N!AZU&Pw+wRuRp+ln$6b#MWbeg2oiv3bf23M(rGJ)gggFV*DIWSrG#dKKqvy_lneAp18eUJUg(@W0vE2-dSPSEf=rF'
    'stmW;zXf`fme0IeE=X!>6hAr<+jBX0r_{}s2h5&Pl9V$B>Q2sz%m~SSs_)fWiCgz$YW0J2$NKc#qr1AoC%?WUhFMS0ZNs+CnA;a#M8)cQJ@VKb)MK{f4JoYJ!Z82jR4+sE_M~GbwjNrs'
    'qj-lw=GMz5F0=c;P(ckN(!Al57Mtj(b)9{8jBZ3KZ}=3kW!@khWj>6Xwb6lE{PFI(5`ef%tKRszq6+33m5q1kdCv#ietFgB-LVSbm64dE=O{mzQM^qyW2d&TM)v0L${>gb`trKs16Q!w'
    '@p$^=Q#gC`B$IAwR0O{HFMs~|2Y<NT?eqXYrpaF;duq{1?2=w`a*35331jB`f$iE^q2Si@>wYL!MFQCR+I!P`=%pQcq%x3K?#(q-B&r?d#7Or{91GiAZpez16ZT3uix4Z(XSdtoB=*j2'
    'l&K6O47SWsY3{06(<k58C6-QQhs(1oSVKV!vA<qH!j3d}13oI;)}J=tGquhWFAjZ83}w$|pop6sZ<PPjrvM2r4%4^sUUw1cuVmDfHfOOM+mVspll$+02-^)6v3y$S86EAoPBi6jOi3>y'
    '(oWy8l#_a7b5QK~OB4Hbq)4<vz;M7=jhL^5se{A8qA^<P9dznRZMbCzdCOt+0TvUWcRT3+D{iw4eDw243FtK$OMcxsL0H_k+S;3I1y|)@yIXzw?f>xk|C?7wUL#*0XrgCzC9#q;VeqDW'
    'R5wfqLaZd08QAi-dm+n95L)wZeuE?d&Tr;>tlw(TlDiVy(YH&4i?G*0f4@PZkcaN(bN}0P2s{m}{O^BX7U}iQVF<PlrSysa@|kr+>iCxbzOj}Va?isdp8}|#X3AdOryP9`28S2>v3EI>'
    'vpc({I6uWP@8<V5)+iDUH0LAEu-*-t&eldR@xxEpCs`P784Lxtz5e<4eq*+h)IAP#@AKG!I;#T=eN^vg2seZW67Dr}T25aHORh@FqpJP<%1!xwZjt@-ia=|sNZb2S9*Q-53gzVqD^^~7'
    'W<9}8b4Bu`a(1si#hgxh-VFrO#XWjpOWctBu0p<918VbGW518xxBdPK4C?;GE+6phnoZ;EM~`EBP3mu@9@TfnT9&m$i+-?vQZoBiC5GPDe7X;jv+4x-)g?$n4(fylkE2{t2F?C$pNd96'
    'f){p&3^8?_E??Pwn|Myfv;6$?pM3K#KU!=hHtYQ)qwb7|mTB_wY0Lp{9WC3s;S}0i_u!APwU7`Z8g{~4(-Sf`7rXbu`?>bhd+zXePw%t!<-JhKyYM`-r!wz8)DWtWc{D-O5v~$Py_?dq'
    'zFKy3M+p7|$<^i9@1<<GCu~Fw@pkVm<O5IKE9Bq#h__vAVR#?$%#{f}o7CzOBKcTO<j%NmmryUgt~d1NaDco1f_-WTBXxH)0f=q&GyBc+v#5hL7yll%bNgL|Kt}EQ?f1%Nb-hmf+)q}s'
    'I`Fy@fuxN-xw&#h5dm1`fzJZSK(*&&ZW+R|#N_Y+`VtsIK@+T<+=HBKHP;i27MM;d+|_m{%zHpXm$KYR1){nbVgz_{au2CQNeBJW{U#utk8J17J){c3$%!zf!Y5Kl-YU45o|xD|U+tqm'
    'd2SLvx~+=y&Nlg!{EfkJgN?unk#uj_<cw#=7H+F@z(R&Ul*2h}w4scr#kN6an_jWHR(RL}TK89eNUR`>9+MeQPXc9?M?a|S{DipNfLK!KCo@@9{tx54C%iXe+f_=vpV(%J*lRPY2D6QK'
    'wO;%8brrlaImtxiL7a@OJnL8wCPIP21h{_N(RCAp0rBMB^uV4W3Od;9lFG{SjEYx!$^lZ9$ShP}-gCNE7z<>>xp4BU8l<YVwlmwtoY)4jW!_D-Z7Jrn>%zj~5BgBBg39J{Q-AMi<j7ms'
    '=f3)j=fF&L83?Wi68s6;5WZ2T8Y6e4)tcpEB{^7o%~C+Gh;iz4Fwu@J?_fWWFXe3!*Vt~=+ozE*wlu55$r%-xN{TffpgXW-h^Zdbw3v5}Y?-!0hpk9XtZRhd@92)JzP<J6E}9(dS@-RI'
    '-e9r;Mc^*|lV^1uu~MFoe2}%&FaXoFyk~;0$}ZK9v~sWw9J~GGmxJ7l;iS^b+bS{R(NwnDQeJpEz4U+mPrvlP|GR(tZ~o2y@$Y`=fBrvziR3hQII&7Z<THnMAF`5<6<Q<-i<ekU4t4d2'
    '-}-e~gz<4q8GSKOzTime^4F4~E6gqviwvayhX>Wame8kDFwCjm!F|_vJBhg(xghMHA<Y+WDuxPyY3^`ORdeTH(j&wP8M*cQ2|n&z&P4Pci7ow?mwa4YoC(=#BeIw5E-b%W{z*eAkgj%&'
    'H=6nJv1_P2FjJTqPjUA?hb{|jNku~YD35gre?H0^`nxH7CIk!u%t7nLU3ZzfNJJKB9*ff-2CH=DcT2!}tKwfD%LWCM>QIsmG2F@0xi}48iHiZ$6t}K9zgHfLyg-q2udf$()GRevuj1d$'
    'Uq_m(F$9(MadBN#xFuqb9HtWe3}w;##}fK7tC49j-nDfftEQ@dA;JLaZl}=o*TI8Qq!WzVU0C*-Ct{c7MEg?WT=!9J|M+W?amrVzUx)I2uZ1dm7`<7aA37*s_FC)kHSjzDke3*ijohKG'
    'W*khh!adEmMnkeBm}LMQ3;@afiOJ)TgRe6E4Mw%C&zp~t&JFndSk{kWCN0ph6nzs}^9Pn#H?od!XQ-ZJee8Bf;H#ULH|YB7`=T;!m~~COB3eFZh8|C>O3cE%MhJdXd!~IZ*}SiE2VNXO'
    '93Z*-$Eg5Ra!eDtIOD?fuVoj(62XU~EO7hXP2Sp4P$x<9^TrSRID5t`7&C7Oy{Xn#uNaB_GjsF+v2$F0cSI8)`5Gn3=tDg2{=_7<cOa=%ie@n8&Uem6E>z*rgx|bGm4;)fq%WZ_KTJ{q'
    'kUO%lF!Sp^zi(s-ljMAmpPo>pZDGB5SB-~6%F~KlJ+d4SRYHNzWL$GM=FpEtO%h(RSCLt2>no_QKOA&?nAfc+-z=L|eiBoKuC8nD0MS$(Geyv{uC9lYC}5U~F7IeK-X18CMwe4ejxi{Z'
    '+Op5(c2Q{Z2xrKh`1K^xl4N4#YLB;A<l*+J{Eds8LUELWre%?R8VcDDa;<%HYe6L+J$b9^<}8tC373Zo{6(`B9X)#S9eM_ulgKL}Hou-?Y3s{(GjW0HrKb$xbjWHwL*Yt7nm&x_ocX)O'
    'aWQixKgti^G98k#8>^~ii_@*6o_^csa>zv4p-AX(p02-}DM_chmA^NxM;=xyiA@gIQ7P;3E&-No#13*Ljp?zEN`YRS%szl##x2%$pUdkn`?MpD5{6>t;+c>>MvA?nmAv@#l!;b|Xexm7'
    'Wmy^_V&+wWQDh9v-5-g*q1{CtvCoemHn{!uB|@rI_LIB|EnIN+FYmYPRL=13(TMf>!*0L3H4RK;6H{Ftgi_NZk+)l-Jd$LO8ppi@qUTukiVj!e1>fe6JIB7PiMS5f5n3`EIimUyb#AHH'
    '&_dh}+^k+(w5_kv9y4rQUgDcg?2u5rkgX^$vV>&a_!e1hWfDj{R$Z3qHIUf0q8gu&@KeU7`)-jajp~~mQz+|<#NmEea7@G&Dg~ux!dQv2IIN=L1G*2(t;w+|Zi{4$cf{Gh_PhaI)y-U4'
    'g98awJm>%llx4i3w_B6<FA@M0#E37Mis>avA#n7g8I%StdJe$B7t2e+fMapSBRfV9o4!DK^wj6jqA7T25UY$;dq~l#XOcb4G0>DkA<VgfINB!r1hgTOaLsr{-qG6enZQMt2TDseFpMh8'
    'hcahaW5vRYNf_-B4f2cg@SPj>uqB9NuB*fL(5=$RN!nJ-yVxOtovq5)w7GNfeBvCD=(|q;Yesy8@A!IIa2i&_Y2FU1p!15%7kS=Ox4we1Ajk;HF()UE&Br>JL<h|%!!T<|MMgtClU|PG'
    'F1jqg`a8e)qaQw!9!c`#fC96TF5b~OcAyg`QMONclsD#&kz8x=&8X+MZ>S_vu%Jn_Ibw(Tud`%C=wuXcT`m{rh)as{ZYE_yV~1=jMQxl`d*|}dG+y&zBp&l$;~oNn^Qw@y<|Tk^85#oH'
    'F=*uGMJ3(}2qeg9(rv6LZbe>H`E5wnwIxPI-(Js0Hpazr@+ZIZ=@0+%W4FNJj(3rBK7E0>Ufx0Zr=wzx+R!qb?>sSMAgQ_h^%X*Ef$iht3^WzjQwNUscJUF2%C-AwOqfMY=)_4pN~S!z'
    'f|KiEww!xLaeI)yPRk;jOoAOcG${@3)9KEgj@%YNZN3Gw9Xvuwpu>}%2fIgtt}Y?tCAK$h2M@GBTvtLT$h;+R1na9Ldtng0O`&AMeaQ2`Ka9@*be2eNkN<#@N_@M?-W%LAR2?a9bo1R*'
    '1JN07dYfV0EuN47b_d{rLx=6YYMMGgxqz(m`otvBtV(T5XVi@#c*=q0cZpN#@F`u(GCeU}7Qp++JZE!jC|VN3B6gqb1Et6&?;sh3cn_1sMj)ejHF*`i{g_?CF+|zGn<G}-2AtYZwTn+2'
    'Pwf6kWEbJJWWm}sAu|27!V#dIOq5&N8ga?NFJ~;_7|*V)ZwYlK$!|Rs#}NcC={b4mwb7F|;XC9aND#0g^O{Mj%O#tmUE-|UgOA6dq9I3uak-6%pO;g-ge*bmJFm!WAv$z<IIjD5<1(`x'
    '?h?()R<&zB#$6<uqK;&iMVy8tT#=wJjRSg$JY)-2`1_RR&ztwVX_Ge+vqW2lB8w$6h#Eyyvs>sVh~EUh+DG<2`xe4js*m`sWWpLWk;S)28i=Stv{4TV6XJakG4|#K9<$ptp2>CN8r^ql'
    'k)*$*p=&+{7e|M1o?NWPY!AuE3&f@=VZ0^N8_Eu(=1B-M7)a)treZzy9C;An-!Cp<E<CXvou_dE+pX9LIrC%aWAeyBIUEu-!cq60BTY&6P^Iwz`rDe-aKOqVgE&#Pk_iS0W&pKhg$~8E'
    '21O9vkT2q{Z3YeIsxiu1VX)5Y@vd@|q-63fafB9=^PoJ3n6hLx=y<JV3FHqGZ2Gi_TCzW^=nQe!AlEo-P9hQjXf#J?F{KXh=*zp3Bw!3S4<*Ix(7kZ|UQEO#Ax&g%tmqtbGtr)ku@MQA'
    'F`0BNlT5<o@*yxgHwLuk2sxQN_svda)j$`?i#VhQr)sQtq^zoKExNm2$Cru;QY&l;=S}2+cBhLf^ugG-O*A>Hm^W&W(D2>=%l{?@kDpy(la`m57J%u8$ngZpCyyEgi(8_1$~+QA(wq>#'
    'IR+CSL`~y#*JYRAro|?+Xen#>ovC^j6G>`5LWOF~@S9u1VapLrX<!VHEyWt-fk5dHa60Q!39m_Myc?1wi#u1sv`FqB_2c=JQ^9ILvxMo<R`yjVQH~SzD%A5lFbX^od9&EVo?L85I4;W~'
    'n=z8qh|_j9l5Et16PW23Y^_!jYmhtD!=@9BQ<PMQOcc#+aRbg&Jjomq87|*ro*1XLID2Aq;$(Y_$)~t2d9K;$**|_>q=v0WVI5WSdF{A=Hm$?)xAnx3d@?Xs>tdi>XP&w&ie&imLUfAC'
    'rsi5G5fJ7wNt<jmnh2>V(^2(WQh3SM3gvNq3Cj(r`1m-gs%q4cFY{nfUUPDF@oOyI=D88XC+)v^`@>{8#VO<Vvg<ZqbPzaEE0S|^luhFQ`tg?zgci@+J5v+!sPYlJkU#spK2kY39dHvG'
    '2$IX%yQad8iV}dlwe0{ibU^(K*nS)N`J4;}+&M{$L;$7?EeE)S(7fEVPEudiTeh+%3YOT3;=bFy2%Kh6+IMHSvIkGg{GcBp*Hkf;v%lb%1NU%=THL~Wyh{(AG}#TEkvWd#&%7s0E>{Qa'
    'zKI)KA5nLBK5c2R@*H`OVBB$eyHgU%(jAtj-2pCZLT*H_XFb5P@|{vZd~lM@uds4NHTnj9xR2=o=er{*xUAXcoRdw?eMM&P({La6SKl*<1Jtu=m-~a8<Rj}r(2vxJh|gSHdlrP)m3ptq'
    '*XXfAHb$1;Y?jNN=bAfXdwt_L<h#LqRKP_h%$2N%=D4zUQJ*joS!IjKy2=mCHdypDS?S*K?kAHBvMiB8Ed|$PE}j(X0qj=0lE$NJyeCdWXCbTo-Bcqz7m+;H?Q%s$MKC0(er2kO&_8BF'
    '0*-1A=CF^AOx_~Fd#bAEx>=UQ@vor4=(>6RC9(i;O|{!!fy<QLM}j~GMdgqTehqWwrKRuzE})M1ea<u~6?H1?TIVvZhvvJ4Voqzl-5k-5W-Mu><c)d~eE3sptg>1ND_)u2^t~DXEDtNe'
    '#TC}NfShPbotbf7qx&`AHSUZKc>z2bObv?Sl(=!`rQA(;@|Io836p?3jQDxphI%&ef`yChb6QYRSlE~3t|g8xwsP0?2m!|8LS8@CioE2K9F3cU!gr)P71NLhOk+vLfPWVPdwDy}Nsy7c'
    'CP|Du^mcz74G<70j-2wwS<26CRQ4jQ-rbb^8~u8DX5vvU?TV!=M_o=fnLP7u&k%<BV1x@iwXg<}L75U!N8rD9F(y5tMuFQ6HTEU(Rvy4acP{JMIr&mO@x_xCodz(WOwd-P9P1Ls2A`Jq'
    'IwU#O=zSAv71Ib+S1W#{IRK7!muBX)2(r+)7&^W8lAw4B;Q3h#U@05aOkgC084g<Z&E{!DcL=q#Y0%(HtrLzS-uwqj?0$9<gTcbhSyU~)D=BbGwlB#?ESqLU0Q?~bsJpr__lSdv7r5R|'
    '@!nPxw2A{VjnSWA&Q3kQBr}C8Xw*Wck0l#u6mjICU41iCQJ`T5WMKTT$zc)2IUVMbrK$E5piV<$jqe$K(%YRoIq>E7wey#*sQT`-63wR?=n`G8-yE;_B>M<Bf@H9!#>=38V&MqN$Gqr$'
    'x1i<evU703U&4OVvM><G8y@(5shiYU_CP0;>ggJtnO6<+0P<!wO|^^49?iH^@#Ln5ql4j@W&x!VTjWW)`@z3x_07iQI-yJuNqoB=Z&fR;%%(g*HOmvD^Df7uleqteIRDrV@)kKo6FS@C'
    'p<V#Zl?qi3_2fClBp^{4B5K^mY07EbB#WU<8oDj4DLyeHDwfIkY!>C|2*A}ZYif`TKp?cWtb{GqoCFkLC{fdc@&=;8J0=TO;F%bkX>lHfh=xQedlQhz<K`18Z}lQ_Ti!9CHfVs8?rb{x'
    'K*=j@{oV5hde%u+=oUs><S86s+Wqlkr_NP7-Dq-%A?U4J@gBC*f&lnc950LQqi7J=P_OR~uGJ|uMNb}Jjzo}oQ>_HSD8G*kwwQ~{H}iUufCAaeJKT#zJ1r>9MKZse_7j)@If$Bx8$8u9'
    'jzP&tIJ8U#DSNpp8H}u-1yNDHQs@YsziRKC=CY)igtpyOD?!sGh$J%!gK1>~?SQ)j^ajH(_6^kpON9V}^9EvBwDZIPovX92fjloce_>#K9MIEQB5@F-76Ikkb*IuaMkI~qRlAt_P1(*D'
    'Sa5@cziSy5hmF&KuO~HIihw{0v;lyGZX3YlN15dI!z15MBE_{;Wv7!Y(-cxiRgd`{`s*9F2R5?8+b!<Xn*#C>G;e67KlDrHN5b7P2}bA7Lhj^_6d)1tPj<He<QI=zQF3$1p8lH9lSn=y'
    '+`B(dsx*{AhxbhzRTd4V_Q=e_;INx2sS5s<T@(UiR;zbVrd+b#tmi_qFK~v~y=(gGihYS9L}=n3`c+?^Uju+R`ouZ2oZSwI=+{F_J6Ncu=S`EfvKy;vE$t$%3WIiHN7<?vwD|PnVCjjr'
    'y(DQ&qRlFK+$fq&VXUl5RbIgU09h=re?~4@39GXUrkLTVh3drH2B|cl3We61yYPI=DJbV3vc;si(Hu2|fOM`h;b`*4aZ!`+n)=e(UmdoK%9>HUdVD*k!22gZ393$u6{gq#XvJ%Lx|^CF'
    'Q8%oEg(_xPYg;Y@G?3g>+-i%)?UCtwrRin1*R)Z6R=WR8`K%QChH8N}3=+v=iloG7fNeUsT4zh+vTB-jFi<d%X>;jIIjZH5VuGY>azV-W$#~MP%c{EHjlazuMv}Ght^LBlPL?yg7$hQ('
    'g!n)QS2ua6cHUs-lO4aw1tpzRnLj*)-N-2@&yU878?+GN9EEGz8M)Yo0?q*pvreL0%<KSZbw;Xcu|4_3jzI%WB6$-#5NR^wFRsspXhJGr<C0KG<V2QX{u=aBR19SY4N-PKj2K+DX}!ST'
    '_ky9~C%_w_d}xmvTsh&S`0^4AP?16d;aZ|+If~QwRnxYb*V57h6g#)gA@MJqg)MB(F-|d#aL!U^Q0;_kz?3TT<jF#?00TxwoPfvnYVvR5o=nk1GL*1-Cb9xaVZoR<fa~i{bv!Z$Qc8|u'
    'TV|!I+><INrEv;QB`Envo&zrBN8!xWQ6*t30N6J5Ee9DCneO1-vT-WaVR=@Zlez421A>1!YY^ZtZVy;C7(^z8tVfmuN<wGShL0Ji+gaiUDu(l>r1qdfyHz8Z9HD7m!PT|7jjHdjY+?E9'
    '{wVn0e%FX%qlOi<_U&Pi7%<@Vrh{h2PUJUpwxXA|iN_MN>Hs9b)+XE3!nG8pr>bif-=PCi3I)~?Rpa%PLpxF}l_<a&=g>&80o~V4RbB3!xSVHAwW+MV2o7K*`8=c&JB(zZ6<L7X*k*%Q'
    'A+!vjo(RLff#7i~4M~*2?M#dOIU_UVn#q*S2h539T*dP=6Wn)%762SPnoDyrw231nYopL(1}MZibOg{Di@A7LX4IP;GLa#w*2@kHOn_R-AWPdcfI+RGkxd;gtr)5S*Tr>p^vi4tEL%uj'
    'F*>>iq2ZPMUbbt=sFhnxO`yfub+mG1$a8g@SPsZJ??PN-U~wGsegcRGE@XbU#4CWG0%=FxH2fjQ;pj({F_jHQQk-f+NS;!XeM<=ToC4-ALbnC}LF!Hj{ebJvm30rcON-wZU}woQ!Ds=M'
    'Xff?7BA{NiyYuLp&F?pOpbn`}7%=6f(b0fE6Cy}ZWiT~*lz>eY|6#K=odn|5uaPoVw{1{4y_9K&hM-M>iJ&2vcaPZ)TWtkT&-7|o6RMG&qtht<;Vw5f6*f`zR4{e~ycf3R;0Aeqx@Jq4'
    'noQRqHv+SE*?KqDR3dO*WqXKIA0P~1rshH`-tS-2bW#i1tl2&odcP!eoL2)FzgCNBm4X<Sbt=1{jV!%!s94;c68OeZ-zaJIFml#KIqbk1!Rcpr95r?tdU95d1YrqQ;h9a0I$iLz852NY'
    'MrBmCPIKF=i_Qhq$<YGqV7h?o50<VCeq3h=s~juj_u2FeVKdaFrEF@u1A1|e%MME0{575BreJ>>>?XdDB`uM}Cv7o9WVwl&F!HK4U*uysEG4GojBobN(Wp+;HNpVKPc@kwqfSZ6fpqm2'
    'mLJB1Qv$2`fS*pyZ)IboPnx{n%%%{<yXe0_<K|__%un(n11huw0hPfNh_nbSi=9*y&j4sJ>a>%|RRJ>*rjuEvYzhEC+bHS`<l<TvA-8rARd=e@$^JEj(j*@Z^02k9L01~M0T@(^36Py4'
    '9-o4;@_c8L0c4c0<%ct0<Lty9itt^<!IHB929s-YQjZS2^^J@vGx5scyW1dV<N&7V%1da6h4tg$6+E-4u}iQTIB2Q+K5$OAwmoG9hLq*|eH{v#lhaqP0^em-iEncjibIoUN<tcJFUji;'
    '>$H+7y{t3_j3756)<zm`G9O8;8C#cEh`h*@O+Xpa&k?68ubMf<<)15?FVoQBf?(Ypb^-t<3n~f5X2e>yksK0od$B&8$AZIPbX=Z_cAVGuTdRizT-s4;8*Cf|Ahis|;}v(q`Cq}GfdaA2'
    '5>(0LoTy1MoNPxpB-xZ-Ops5(%tR1Oq-(#F;zsgj5JHQlOn#GCnVH%E93I#m@#<Ys;ug$$I;zC9$yOH%mEv9$)ZA?2f+5T7m3pI@23-KP!VI!p0I<k9dq$8C+XhGFh}!PN6S7HqA`y;^'
    '{T6e?0@!a1fpQ(20sy9k-AvEmx+X7UB3Ds0fM?dZ*2t1T{jOsm7M25sTOs?%4-QU@d(@+)eQ~?Fwg<<`JmxHkWDF>fJHrhDn+L<ZaCwOnX?E;YgBqRryV|+aR%9N2@Bz6ra0$y_6UgSM'
    'E5B|<^`#nARnYru%cUv7LV?RO`v+IR)GYF>Cz)uyrpM-0qi4!U0QK->=GLnovYr3bYB3R#49Y<i=;b^*aMMwvu>8h=b-I$(Z-3|0uYB+Jy8+FKjqkP&Mv}`+yj&SVg!Lp!;5_6Ig_b{i'
    'x4cBM{qz8(2Y&_eOKH-<&=P^KT>_<3tVoR*XuGW6CU#KxS%Qq6No9Lj$YavI1ogEyNgD*Z1?~m3GVLL$@N%RMD+o3dQb9qWU<rvhed(4_gK<L|53XEOu{S0W#%Y|Y&VUuk1{g09bfMC$'
    'V46Mr%**>j=frxZu^nX9nZ;<PQtjzpq0vbR;(CeZ>2Gc=lWg`){QyLThgp{w#r(Br*p(`o&d=LPMcr$KL2FWnmGlBIA}19MoeO<BFH6=&8MSUXjtp{0!KVzpq{k7vEQ{h8RcoRchs|7z'
    'Bd(_nJ*sHSZb9Fpde}TtD(3Y^!CD<}FRib44zG*~K+^{pq!)91t^jU)UfH~Y3QKYdy>q_yeLm^v6v=^<m}~0x6fcCDnb=PiNiACeYPOloC>fMnC1sK~wJO9d8b%O>J`lP&rsvlU$$Uuw'
    'GJ%`9ID77=86g`siJEyb{bqTrBnF_)WX~Dk1W8+kKOOvjx#_AsB4vnb^;q!}VfTmIPKs6Q9BQ$dxqG?;jcWZPX`7B|WML?E%Z_eo1ycj#lCxW~8<^Nf#5k{cMKh*c*_TCSv=lnhOw2QM'
    'bJ*#!6k;33t?gV7_;yD~$|X$CS39Frr6k%9wo<2LBs2m2_Q25@6p|u|{mM-t^rK2h7OSs%8J=~C80C*h(<u-caFPl@^S;P#YNHrFJ6`A|C?djWV1v4($Op71!MAVV(0D%DaKLb?g?vCM'
    ';sK0orh0>prphLa)XK8qt|6H9V_E910^lj70glk<Y)*9>WT&3c2<{(e2qeZ)Nu?gHlJcym#I9oE%k_&U=3eW^I|FDdh0x4a8WpdtENsjrtsN32Gy)2Pb8cxDUJ*-|s>EkyWm94PBq%(x'
    'Z19Z|dW_>PLF&@BEHZRAs6%AayOrN9VV{Jgu-h3*19{lA!DY8Mr48$5xKG_P^XWZ}N$@%OB8n+s$9&G~b5rMyfC6kN)%Q*OG}urWT-b1_sq<rAtie%OmrkHk<Fje#h=mO_OF1s+QYf}-'
    'IgJAo#f7(lRqHEK&jX@^O%1jN+q9zM1ERE&XAM%J>3MsyLQUdv712&(`=;dQe1jR088t>ZEHz?qw)m@n5=Z#eH?=l!Kv6D>!ubII+n$!Zsi?aZQ#{p{D^s-8KE0j3Pb2GtRpkPN&ka&>'
    'A@pYpQJ5_%G5iPSOG|mHhat0y{3Y}rS0`}J<fBd<iSO<kGKR647~BK1y6KnWJ8|CZ#ZBi(1<yM5lUS<77{=m9okF>0Om3ESvQAc1UWXXA00=^Tf>*ab68TVBv*4liSGqiL$T7!GZ-w;D'
    'WkU)Geh;?+6v^`Tx!9E6PL5nRXx?VBG{#Tl%JBADvNXl1&@R&sjp-W$o{&cdTwL9k;ja^))u4Icmv>thaw_MRqYecwxUa_a>EL?+Z0F5x@l~0L;nl1L4%fQI9z{FuAsJ|v3rT7Fv~{(q'
    'Z$b_MzZQ<o5JBMb<e@=rBhPI7?kPXQtHi-}ST3Bvohy-2Q&Un=CPvq|i#%36by3~CxQ0fMYk+Z*t$H1HQ<fpQGOZcL@2`&cmy4s1EN5HNi7(B_*T2?tP%&?S2=g3{Qe?=gxbA5%M7L5B'
    '0nl*}k3^_D{hHa)F4m;8=Lh=v{(dXt7KC74!pR&Bj~l{akgckw`pSkzdx5dx2vOZ=s7-fH;}&pXp-AIaek+%?kq&D|b72ifDYrsJhG51=+4uItYFG511XWHO^7bTRq(pAPQ|>qEhoa@6'
    'kSwm)a+s!W)Hfh?ws`gEM%Z?n!I_4+)UPRLs2p~-LaEgg+VK%gp9zJP7O1#Ew$x0so{~@3dcD62m~#gLJ{1QR!MiczW>_X9+U#A|&rJR^n}(>UyeD}Bm(j@yoH1xtiwl8!BXP|5xIyAd'
    '%2PGD2^g(&Pxx?}-Qx0TJ3CVbR7^^ux14?4jF~oG5N)p3OOAL7iWu8vZr9U&H7H;?SD7eez}`7i*9}Uv(5QMBTWTNq1vzC`63A}$n#8eQ+e%dHZD&=r&6u7K-p(tBL<<jBP1`!J2NlzE'
    '^Z^nTXM@{rq#kesDQD3Jv!e6$5*jgBSnW6%WF`_jOK?=$KtN27L|<__bSn3{p<*IJmxl$@OR<Dy@YaL?qhL<maOdexZ=?-?%GXSo{uwp?E}>u?rS|D#AQ?@YKjrFQ%q~}cc&4QUDlMD('
    'fqF&Rgbo5pGZ9ImT%hiv0$G}~?%qM0(-`d!&CvSEV^Y``q)iw8NyXnj@T`eOw!FPel&vJrUh9XXFXE3chN_!KR>oi;Wy+sB!q|zBkSvmEwa7`GKjaENil->3f`s?!QX0AQOUs|qdH|LM'
    'DBT<u6bO`WEM2_X)9<d@2P5PmS2oB@6bu}t`oxfYwzCoNmC#QHWMqfg<YT4HW(jK9qJYOK)r#Bfb4aGdgU}v|n<PD{N~A(Sx{XsacyUS`{puObAIqw8eOQM!{+x)5{p!KIgxz0*gh7;('
    '7-jq2L0d<;2RlH>l2P#aV4zz*Mms_hIz6dOW|2u0WADR1))kBc;05%dczkk*H6L^60YQ5SwMR0u`AU%Cpn4`&Y}@()RE`OfD4HDAc4t9Pfdfv>UwSDEG7UIAIAl&8Q_$komxq#>MMxF_'
    'p|h|M*^z2nT&hBm3b2>Q;w-~>6qPx}eYS%mKm}<e1~M3LM$rL{Mb;&J_^0`xg{TeUvGxI>yocdw#M+EiyKWLErOr{_l?=JK0iNn9?v=7J8ss>Ua)cKIH1E}DnEVrsH0FpTb85k`sY4tT'
    'G?wLcxM@W_+*i|fyJvzwq+<S>!Aiz$%7dI^uC2nB07{uDso2(T9Yw?jGjC207c#}0fme+_L%h&7Q|E|<fmeWO#L-xqG6W=Rl(n0Lv={3e0XUFhJjSc0JI}HOvr|pK3%@xfFASYA76R|6'
    '89EhrNu|zH&30FdWO^h8if9_QE?p4I>Ee#;Sr#-g2eGcX*1@SJfpEIAlSx!SJHtw2uOvM?NQ;B14W4*Qu&2`z0obX(5{Rkt0Uvs$>!#vQ-HfdAvCFEyx&iF*abZ?niE6W@;9)|LL0{g+'
    '4X|8tWo_h#R4o@=(l2gs*)|`%3F2V|E))-xtJ;1y(+34GfVX5Y#675U;6Q7%<!%J084D$?8p-N>aWt|j6|G)3Bg)#|l<-3m-8v{Xmd-Hyr0N`CO!iFRhsm<hxxUag(-Y%|brl!R-H!4p'
    '00|XtzT2?S%EypC$cZ4~Mcol}@bW29)Ws4ouer(}d)fh)X3o4@aGFIKU)yHLm?;2??efFg=!h?q+c-r1C=7P5r3lARcF}2IZ^#@a3J)BjjQKvwhxa_1MiNM)0vUU8tK%X9pr6IFxiE-d'
    'B1ZI_2<vF1QcqqyGT~UD!8%;(HR<==FP%b1%@GI|q%CXt5RD1cl#4EVvnT|uDo}WUee9+{c*ky3UN2bklJSZfPXRr7fHUUO2AC`wl>obvH$@q|4s{)giAObgcK3zG2Oy#P$c(1^0#$AD'
    '7p;$^ITV&f1;z*PEV^qDaPo@sIYAfWT@P^Oo#`1)Q-Gmx;10f)xjzYnNeQ^2YqE(GRj4thzu~_cqaTznC7Ql)VG}C^)taEhepg_%1e8oEQbebMVKy>|OgY+Vn^tF8S15qH1XNiaySX^h'
    '7a-p`ii<a-EE&!sWtwT#5(9JR19hgth{p9$&jG`va3PZ@<4`C~Ff4D|mvRDW6)@<uzwP%h0+irA#5wk~PC$WhRH?!b{Nohs5_D9KgP`5A9ePsM749x?sWt%kH|XA(H5$?03~2$v3%Vjd'
    'rYlYL0Ywx&BAe-M^5$pd|8rNTYL1y;_VuiuZ+Ah~FGY6d(E`700PgR;g<`a1sUC1BDpjjrqn493r-iM)t)2;(D>WT{!SJazq@w;A+BNS!-5OLkk;sKQ!*JMBAj-Qf&kT0{T1~{2AaYa@'
    'Fc@jps0YLt&6GYmt7Y{}z;h)^4R8e2>`XP;DJvkYu5z_)@7|$kQK;kV+aSZaXGV@Ct-OHfcEq&;Fp_j2!io2Pt$cK+8Iew{wTm|C4ws{>mk`)+4`{@a^uT@x3drpy{UG9zcO;ANEq8(D'
    '3HK6JV}~jMg*<2HDCllFg-CBEk<tE;69@3-qm?#~6I~Qu@*-LY7UT^$SHSpfb4({CDF}n`!(2S*FpfAk8ij)saRz_;3TCzsBCxz8=_J=ieXC?UQV)?3b%Lf<Yl~B+_aP1nVpY@S8@&@)'
    'aVRlnTcY5kU<ypm3yb~?4YH?}bynIg>KF*BFh}GahEn%TQE8Ej`D}rAIuc4E8$T#|7xE^wYgMM=!4`dAmI!pT6)g<8&Be*G<vk+=D3;nxhbRN_tap|~TmKprV*=^C-dfAb8%4RP5V=|B'
    'hwh&0wX}W>#ZP$^<9HNKkfP|e9Oe_Kb%_LmPd1;-gt^L81jsC{7mpe-Rh9Is#R}|HGH`Ki68w#UntR+eprte)Ke#}q&`4dgzdYawC~x|CC|)yTAP)vz={3$q0E&-w@b22klXrvqQ}u&X'
    'A#C-mnzqO@?ONt2Yxxsk5`>6s$FO=gP7*qR@D|g%S^Kgow?;?{G<NiiCRqbFbWdnqwr1I)wJprVkJ3cg5+ofyI1XxkoCy={l-Cm!G+(&*cJ9FqZ8mw-RIckqdw#3B4Chf58G4EPEc!ci'
    'tg{M(Y-q4ELkNnZ)PQ!U#zsm+nLgQOSS2gMx1b7P(=I}AhOm|H-sG~Q%pZ7S{pteDE|=K}`X*#3hP6f)6^EaDzQF$T3(WK=%~g3(^Cp*V_+ko(xYcO?n%N1}s%aM{?OuWemCbnrh-hTt'
    'OA(Iw@uvLen}Hftnt-Y@p`2hj>y+z;87GBESf1HJyr~188wM3Fu2k`qZbql=Mxs4fY8hoz7R^hR^A~^d-EaQ<k{TV%>J++guR5J#QgyE3zyXAdMt4EHXz>-wfvfGjlqiCp<7Ef2WX~`t'
    '1x^7Bm#vPHfwL(=h+3Tua&dULJ7~UKR}oE$1T@Rge7K5AQ*f5GB`lAW-EP84o+naSXdhg&EB9;~JfG|qW%wTjttqtg3RDCt7_Wl+)FM&!Ax1+&zSNti*bU?*X=8!_GR`0cu&fGSg5Dg0'
    '<h+~0fE5GpGpgZt87)wyNi}kCMTVP7@gR(tQy>mzSr`xVB+6d|p{7OEujk&Xf9QkV7quX9rAq4Hquk=v<%=tfI7)OdT<1LzAkd>|>XdHYR7aJ8Jg8U)>PEH{M-~z&{wP$)xNZ16lrlf&'
    'T~P_9e3UQ};)f=BfrbISmhu7TT@qf%AyuC=4`GG*Oh`;=N`j%40>cieuu|wB2JzSKJVH_xv{AQ1wMq&fz|sUi8Z0wTnIGn1S0@QsfdXD>G0I?9wq$~`=7jlO2VCkVkfwP`bx~(ntVExp'
    'ZHcBKpEF0LPPJBEK;&d>--h|@rXJuzFwPl*tY>Q@k=QWbAUy`=Ue14KL1(0-UWZ~ck%$@SrRV|3M@c>HXe#3X^jE%6jn2ygOprETqNQy)J?IXjL)Sl$AM={Sc||9%Tr;=xs%6eHA}@EP'
    'K2zbA*Tj1mPbgxT0wyH9<fFP@Hv=MM4x~)LD80$#wQs|rr1L_iiU2Ny(G#a+q|571Nu=r+A<re5&al^nn%Ov9pc#bnsFgEEL~>>N$_>v|Rc;O>cL}C{A%S>Rm=Cl*!Bi25vne)bopf9s'
    'w)Sn5EC{iHv?>=y=DRv=NTpj@Lt&6jsHX4(tePC5oN|;B_4U<ZQ@B-j$_Sa@=-bS(E*#m&#n4v{VJ)su)nqkku9y*tYtR4^eGt;#<Te1pm=FUoV5y80nh8{(sp>>G9E&v5BR~ZmI5I^<'
    '00<OUZ~=BoTH}_as!;VJzM9~$T{Z4>TxrAhtMmMn>Yx*|nl4<IBb<rhVp&@Fm|X@n&xW&yN}lI6%Uj+%U6#@2zu+`e5s`B&!LbB+UD@2Zj)v1%-|0o6i4IGV{P?=jO+p-tbT;c~$%bKB'
    'B2DT>3^DjEZ8SigMnAlC3t5Z04-kYHU7scOY4VwDLV6IJAqU8aJWs7&LD9sN0$oNYK~c2q{)s8X$X#dX6vTUNCH1NxL#rfDV}@W%Rbg$)r_gIM`1ruuF2@`rJ}_?jWaS6+W2eFlwL1$z'
    'R`ypk#pQ2vv+S?B9VkHfi?4Ud2$Qmp!&ubTiF{<m107>t-ir@x?tav!h;X?9TlT#|XbPX96oZ$!Ixo;|QHd{p^(`7<GlRwOShN0|a8QrJautoIkLlvUg3Msu7%rU)BWNn<nB_y2VTy89'
    'VO##pk&aeddZqh`j86F=)teEkm6{3FdOvtA7X$&AD?-KM44{=h9iAS&Ni^BrinV3c5`8DyT_fq4&QK0+R))d7aRT2CNzN#)4D(#u3{cTQ%y7pMr#iE!9>E8&?)gDCw4ke?19D`Q{xNxR'
    'dx<pJ%ZeA0)th8ZR0uk0Ve^vTT+(}JPBkdGN-9exNB<EHBxq%vnRI~;6Ao|{rLb)EgPv&+*5|Y(erC`(sQRFNd6ipD_PIpScK(tL${-_{ia{1MR~G42R~-utDQ!T!atwejfHuQ2$BCb#'
    '!o_?-w74vQ>=i0(O2TEMa-~Nj&}N`0R$dooCO{t$4q1Y89S?*)qA`Z;cY01p<T5e8o5p8Mggg(Kfs*Voqpc={u8YMMsW1rzG?LJPg<JHT0(~guI?5~FRJ*OJLNWYyGeu7tqBPKG)z?*&'
    '7&0u1o-|MU7|fh;^vt?4kOGy5uWKvIDS^1xmh4#b8F~bRsCI7KV|L*l>8VeH7Lw8Qb*z(pPDzuVXN)EYMTSk>AtTyQrNv?!VGxKDYk?$K2j)j?E_c<q`M3ct(L`4v$1sx2DZ=G&Wul|^'
    'oF80aw~vcH5_zBqR@7!zEh&W{x@gH(&>7h(u(!f08|yY+LMA@J$G3Sy`D==J&?D$EGl2sMN|3N;>eITO0PTz9B(1CV(k9Z=w7OFv?9RUaiZEsZNlDyH5UOx<5NWh_%}^+}7U>2tT55;4'
    '`D@}dru6(K59Dm@DngrFvTR=oEmZMIwAiY%!`l)iDs6SW%9ishNY@rdF{Luy%*sM<!bpC*dXvkYQ$uE2)s<Mv_G8!tnW?I~HD~BTp`pcs3jj5MXletCYYQ6kG?@?*hugxYB*A%*AR?|d'
    '7#mS03InNM=%88Q8X{YQ2H<jro>7BuK2zXVx6Cf^k25h=DbEMH6$$lV@y-{<cjjlSiW8&h{GfK7K2ErK*{w|#Hw*<C85q^G5ABr2pEK-2JfuwD_AHUJHF6ll3tzk(l0|2|U=r@#h}4pZ'
    'kW^&m69>fZc35a9!)b(EAH#){>}UlcL%mUAjA}>ac|o9!8U6Sbw+PG=+DAI77cca^kp$?7kqC#ETDe)SS$H%6ltm=16-lZA@)D7(rM#kC$?gc#YKBuQ*qQ@GJyo^jRpVjJy*oj!YRr-~'
    'Ia7(H6RXVej9*$@6PtmciC67XbGl<L;Ej-D#vw&%fJ@Zfz+EF_pQ1g9l+i|BPB>muG$%0leFkBnKN_8)`w3i_9ts@OFhqtGu>ppzD#F!6sAK6gNY$W>&P;V!fn3=t9n_U`mz49uA{2PR'
    'C>C`~1UyK73lF?r)J&G{&J~qnO=j2~zeemW`;^({wXR2(sc6NXa%;=mzXp3p9Bb8BDaA6hgnZaWL&PgBr9(xi4OW>s(#&)g5#~l|r|wQc9lkB;LKZJ=oTf7)92LQ^>5v@LkOg8}MkcpV'
    'VPyDVBx_RNIHe8Df;OGkrkt~*WB}Dfg)KD8u>rv_C01WAsvJYKLsd}~!iF;69Ra6<2`ZG#`JQab0wNJ*&UA$|v#aN6!NwzDc5ikX8%!aCzu>($5+BM)8@aQ`gv|_L#Sf!=1jDM0cqnH2'
    '!K`Q>$MB?hV+k5A^3(}lhpUIrO)>VCS1s!ng5|fkY<sD->tr$W5U#r2G#3qGPSC66cvq-X)&Y3HG#E2e$ut5HET<Vcq_fvYLj6>7f)*aN%rD3ql}*yOCwu_pCPWk}6)H<k*)AIxsj>oi'
    'G~DZm8>XZl5QA6ZRgNlK+O7&d(e&KNS6@Q~NKT{&S>04A(LzdNZPEn_n1)z&030Y7!=TA+%j!|NOWepor?R@D?`VJ{Ffdkao=WcUK{8)xla4E!LP5v(>-?OS1ux8Ot|PVbZHq!nz_iju'
    'UUpBmBx~o16o9b)nmM@NIaAy;6ac|ox+zn$v8ZYT(0ez0+H?vz9qNY;t6XWrjIL!L4W+plOuH~pS$9ee<YMc)5SE!^M`>%28<~&g4bOlI+-5qr09MFM_q)8|*=JG|{f}C%ow^(ps@2rH'
    'DyvyqCi%e><-ySw)6pA$4ILE-7(2wut;M3?9T(yjMk;GgY+MHZY;HEfZww(L;fKL#jNhG{%1sSa@g(}Kl+qQd1)7SMQd-Hmm~BC4%$(h*{wZsLs!G@yb|w`(>;&0cEh^x0bk)m{AX!g-'
    '&wZip6T$~~@^WiR1mzet?W+VIBraNeu8`d(xBY7+(R@q}u9M)*X#)qiRFvl@CYt~*lmL67;fX-0u_()Ur+eM(+3gtOF3Njqg(5k|(0d|j*ysy@l9bnjdSI|@bWx>wn40?#id>RRkV;Mg'
    'I^D8t>gX>HF(SVdw-B)kSSzP%IRDlcW6Ikx2M#UB5a*nM{S599J*fDo31JnJoSkYmj&aP%D>9eIn71T^enj>Qx>iX$AjGeOHE0g}L9|BYJ?$5L=)J^CR#8#WAc`39_#5tyce<&T6O_}%'
    '95sr?<{&BV5=NQZq;hn2B2evZ+pI#}IUoyGudSU-aR0z#X*XVQrH@<FSc=&)xT@QwW;_iJGeqKaviC7kIMWNNP99Pdy$=-E9hMg;@=&(V!$+(EnTjT%#LQ@2wE94#krLx_$nD_9UKyE{'
    'c*l~haKAx)67sqmw#mp$QC6~wkyU*4&)@&_`#=8bCx7(C2|&9>MhU*h5{N0+1bqb$y;(4CIn<`m3v!-Welc|+SLSgk<jxQhSo~mam2I<2?=y4<Xf@~JH|i<y@zac@OH?e3g9lT!$@Gv%'
    'nIq+(z3=`pQ8gbKv|;6>!x7|e6E+5)<*4D_$KcU4I;2Mi{v72u%W|cMd{l|Q-VB4`=yxQYrr%7lF?7g@150rzhAo0@5XMaTZMoW6k$?y_E`X!hZwMVA*9z#;N$e8*R-V*x8ZqN<cS`_%'
    'f^%fv%u=U&n)8UhQn)BqI*~dt-AFC7@06K51VdCd+*UIVl6;jD*icEK0Twis3|r*~2-y^AxgnEaOkIaaXo6W)WWah+%MwJSSJ(d|zqkTQ9afX5GOq-tz@X8xC6=~)k(8-XHcC{|TQvSj'
    '(F(E$seL>+(WVL6L2g{3M!d4od&Q+fwu?ea3)j@*f&(uUJYjXXR&A=dF!9vJxW@(TU*c?LiYUm)W)21it`RcqBvF|NSI0}ChoY;vedjH`kJ3R@#DFBnx#;=s%Ywol!Ufu6DCW-fQLtC~'
    'L)qn4fE!?^I4Y(WbY{|3hExHLjx<wv&PI6W7&Kbh7FLiyfKAIiTE%ma0@{daRTu!>Rv8i~nY^if^R6h34^<Jgkdlq`33@@ncpxjL5$3f;&(W8Mg4!y0t!R*-jJc~M``~>{tPpT`%`(3A'
    'vtNAgXSWjtMgwBM@SsNel8fv3uxcmgi+XhtrReaw0IaGPyX#cofY+$1$ai;rQzl@z9-x?H6J-OZgvZzcVSO-^F3A_2Y?yQV7(QNbgW7h~XA`2^N*n-H1G3q?xpU=$=vpD&fW^_Rp-@J6'
    '=?Cm+>TEJXf;cLaRefdiRS86GAl666$9i?DeBnXGxf~fll6YGH{&m}&02m{Y0DL(+C@1YnRQKX_T+KwoI@1Ux3zE63wv3#i6{xj`tRuSZ69df*N7(41-x=YUEzTMMQ84eOhR-i1cL95Q'
    '?UtJh$zvuoql<B&HKsDV(^1ui#KF}jpQrF(9Rp}OkS6Q!F=aA`&b|NO*tmz&pn@UrOLXyVo{%-=L!=zkuyOj@E=D{RE$)FTzB_&DP)NIhp7ZOSlYzi?Pv|Q_eJB=9ty`r*)MeP{@V1;K'
    'G{PX}cFSyX2h9)N9p$>_Oiz~Kyr@jwC<5gb;9j6RQMHT@EulM9n-fKqz!iOLn4^;p&{BGN@c2$xE^U0O=mh;Rt8xZ<rR$u1Yqm_FQazAGF;dpHcn@?sRE4ovC<?v<K$3)pZo^Fq8aV^p'
    'c}N`0z9rG`iKrA^6APA}2y`xVmYc#Yy<RyBx>k>}ov@*33fhFj&cN%4vMWRIjghHp6>qbWZc}d9l$^C99W}#?aYy$;g_CMr+9<54xH@7$yaboR+5}nF<^lUTZdq`~iv%JHQ1eddw`)lk'
    '{DB>~g3+M^hXG!&NnWV5lRAd5)1=Wkd3m|rPEMEh0^+Qk6xRUD^w$CW3uTp5)9&IBq5|G)J)6lv9cX~PU80x`BR-SO%sR;v@#&J4u$|3JKPz11=X05$f$fJh631vJ=otIc@(vh1+u>6X'
    '4Pa*Xs5#Az&(2^p;_fZwXgw3XW{5ILGn}PeQ$grThw*{P`r>lQNB}Iur6q@k2`F{Sz93aVZ*ha&i>P$6Axa(z<NdoKx~tlM$o0{xo+0Xz*EBRn+k>!WignSHmE%`VifdYPLI<g410gyS'
    'k)u_8KTC#BRK2P=>Hy0WeQks^p!;&LOqWqRWWXLC!%`Faj$*P`X~*a`=_cbk(0C$2Y{k`;iAJHf6tui0FOy);vCkmPwonvc4HrnhnqW{JHj`d-Fa1VP6I`&I6lhjmo$Tr2n)ZSHX%|t='
    '>^!JGP#}cKs{}jSO90HU=0izv4#1fc(Ey#zXbYHf%7|NmuR;>PV%@!CLLAX5KgM6CkV<cjG`@yQlX~f@CLk5!1>z1wgL+{uly#EJ8@*g~lM>a}c(t=;InJU|)(KF@*vPZ0G&KAWPEen)'
    '^uQp!nH+$#)+(4Y!YXe<g<upfw~DhWg@spv<_AOfET>E5SHdc0P5XA13SyM1q}6$Oi6Y$~DkEdBZVL4kx)g?Xyx)r)0+RtHv{5ipIE5@ZD_(7-OSL}r08IHJvc5+i=-n_<I8+q#me-t|'
    '$I~;aJ9XBgRcHP@S<yHY1eG<m*m{vXCOG(H*<mJYD>8|Zf8uX=3u0agUz^4RN|^|0bTy8Ps*6G=pmhnB27@*pJ$l|GGod1$G7{$kG<krgCX|d42xe^rj-+Q{;Ncw%U3rnrBshQyxiroA'
    'cyT68x8{}A2r}Gs2|v%3c*YGi<m=ghhng~XqZ$p~Y()1HioB}?7(^HSG5R|rxoQ4GrduyO^wix{^3e{*R<Vzy<ErKGX1IqCBbbtH9P+Hxq^`E@9lf9x=QKzaa<-5w8m7(bS=p^PBCnwA'
    '6fj*^Z*=)?G^yki9Jz@-Y9!31VaxQs`C$WjC<nMaP~Xj20&5@;8k&$7YvG(CL+gR0BmUeR7PMoFQedO4;x;PcL1)Mql^AZ%qJzA`8?Pa;CCZi5AC?Kc%!VnF{Fq;!=!$vExeR?BY8Sz8'
    '@R~Y-CaDX8l4YaQiC_(bb$%=2L6t_eARu0_8I@{f!bA_e$Z|zNh3+|nqE19u8cL{S$Z=cVc*UgC=Zrezal7e_B36(5nBwW$PV|-cr!#3~mArMRfPzU=jWk1xOuGs0u>fsT+qG?V%Sk3_'
    '_}Jthk(N7EK(Ta;lrEWT&%l-+l<QLvOduLTgw_l0H6_?+S7_K&LJ2Dte6VMyGLVI%pmMLyfrM7&5($SdlKiQn3%MoKT~3LvHWvr2611CL*YUP%tPhDmZGJif?+adaZd9DQ8keh@2@!<R'
    '2l3cE9fOpg0~6ZX3P(Xj0_g$>W*!vWQ^!Wp+|V!#!An#6%M>dzxmp@6#3ctt#uH2!lRs7f9UORt;U+<?u)HOpRnQnKOpq1JaKYSM>3ZX~Jun;>4JDwDR=*I~KfOVat`Gh_qs>m+);HT0'
    'fo>Q{xHfbEMkV;3V5@uw8a1_FQ~L`)1_FL`!Kj!ti~dtFNDqA2Zz4^vVznLkpcNj`fUGJ_Q@UVRi$=MM$tFfB;!fQ|!PLs?Y#LcjF|bkD2Z1))Ix@m!h?_O_0LJw&(<<RHqwAKNL*=Mp'
    '$nGUv+Q&=lF{wt5)5^l8BP&jcnZQO@WTT`@X24+t{@+`j&PsJZLk)11TkoX-*h(R7C;T7iebceg>>AXWH%ff;1+x-tRi3SZMvOoX0`rSve+r7IN76@vXx^yUH2POe1gr3Yt7axxdu$mP'
    '5PdF-eTZy91!ab6({sADVN5+0tCa16G6IdNgvEReB1zAbOM1YTXEYjZX3#nW|8e!_%wfx`UGy~cCinNutXC+D<5laqhjU2aF*r;4!VT&3nY6>H<Rhd&{SyDUeK!?_TvV3Kmys&YwC5a?'
    'isDNTHncUIqo=`S><|a|>ZgD9`6qw61a%1n-|(Df{Fd}LvYUgx$Z0DGML`O_=9afIJ6hK9moohl8cB4mtp|YP2EBk+XQI*39&u*cL<N!qU2@p;+-|Not9X%rh*B>)gm8+eM93hMo|!HQ'
    '%;3jq5@<Mc@kCq_kXA<3);3k3JkT^=>m%!TGc18`ty&W{GUAGS1T0HtX9G%&H;c*_TxvA)tpzahgb@$gvbi>ifOpZd?gc@f8akR^6gaTBwP56h<g=u%ox;kx9q=nfHxe1CsbuTf?!l|p'
    'd|~kxXaur~$}<s?9oD9119cwAw4LBRU+uMfc`-ehj|)w}^q>!2R!#dd9_faGeYl5&C~P5YRtW;?+A6<LWpt_>lGwIv3iWr?Vb+T>Z7N+V;VTV@_6UWSzvi@z+RD0$&2w$Cp^OAQ`9=0N'
    'c~&Mm;4%OaGe#RG?*`H>P-`M6HhDB-PpUf&mhkGN&rn>+Te9kGG`A+{mtd}JBPH53HCY67(75Pn=&~3Z2^6E{tO`*@bC-H>N2#f(;99vV05bsw*d`=6+k;ztmUd=b41{5M;67)%STb+`'
    'Et&eN>0@hyPRrfC>_pe1#^_xI((}e?67s+!r}cUpK|nntCk}|%vT1`Q0OcU<Hx!s2&eaMao*KNjnK0-;)w^nsWtn5XLVG@H!P;hJTDpW#jo8de6M|19EQ7J>V(7jzivi0>OxPEwc}%y6'
    'IaAp&E;EZ}vDJE(P+%Ct2HUbJg$u8|EL+%>LwPV<lTEWnb_@=omH~@}9hydN7jFw$tsR<XqKZtN5_||7*OL)60612htwrm65F@Or)?+2x@TuU05%SrLv+#0Iae-^Q*d811f#E?tRjk{S'
    'LlXQWol6^zGPt9?_2_o;r78%Or~@)cV@5IuGbq?flD1~T6Z%MOByp>0w3??V9aUGah*eci+fM(}Ss_WVjSYp+kZ6X7aLU45jKiWt7%pzDS!_=BDf3|bh-*^y?psu^k?o59wDB#>A1H2%'
    'uQ%}~s4N=M^!{MHH$l7#8^I;Pnzmru`{FJ$C**@_ZEoNJsz~Tm){FIE?lmz@MnDOfMKXGD5`|TD$3Xqvp8bvyC{Ae;#5X1PhwlU&i&eB&d^7n+LX<ukQlSbTJTrPeZY~bo3=F<vAF3_c'
    'Qgwko3&MxI-Z^S(l9kAptKYQ8oQ}|jrhJozsY#tC0OG97gx<v2DmBINPgQtZ%F+$vAN-oLZ{cG&;5ZYSw>%XYzy%Z2*P#0J-GKB<L;y+0w%3n|hZI(hXk4*x38;X8j213;%L>MzyWD;s'
    'cRr(<Xy3Vki`+>30H)IE2E<RJ0X+c~qgjj$Z?kn#q;C>wCBkk-xKwrt&~H>*{(r{aW!bjos_%Rk+SSPWrFxF2jvr%PU5$!z%hjo<2pNowuo0G#R8R;jj4gw)aah>li-h21zMI~n@;7p>'
    'eP-quA7@2?Aau^zd#yP$$Mt`~7)6u5#@zzok7Sus;&^j`mm1WsL#STw_wW^@^)u+894Lx05H@8WvI~p_{w@wYN4@sj|Lu!k{`fqy6+WwI;MnFwjLUGdt6*`u=A#2JX8SQN-2q-&rlW#_'
    'k;QAam?Pv*thlN)3K~#?nRR8u?-VL)uJI7Mfg)ikO~F4L<s>;(b4KTA2J~lUgQGKP!OAl5{kvE0>f`Q;jSjiYkmr-pOcQeu*;(xwg)#j|CXTqR+=pbcA!zsU2@Y=8X6Ym_<bdXp!Fdt-'
    'BXm_3w6Upn6IDO@c%Ka#5}<@Sjf+~-c2WYKE~v?5A?m6@JsANHbOMki!43GYqxu#PEt|8|UYH|Lw8>LZ#SODbX|yNiOc~|K3mwsuX<sp{ZloBd;UscvM|;s~l<7%p`k7<E=R}mz#in%^'
    'fXIxamc-J}>1Pgpn7wCs$#57qjln7AZeHv>l&3ALETrTrI|W@g3Wq^<D~O;~Eu+b4Viqu3*Jh&mxoQ%{z3$}EPjE<_Cqpn_EUnQ2$BxG!Sb#E0guet6TICh00};&WFK5_I+YAjqG?@Wd'
    't4$$lvK*==Nzqt|iMt^)5U-UVWJbz)VS603b~0$$mSqM|Ri!T#5JMNC?z&zq2E{lx9V4!;fPOMj$HTbN!9)#ls3cm%<Z`N7ZDVw^5g|R;iUx={(GFM9t8ZCnL_D}rMoKsV>BoXjZjn7b'
    'B#L4Q#wF^`kB!-88aEQs2%Tb5q>VtR6FeTRB)nWLEALSu6n?yqN`!<w3d9%CxgL7UBrd}VY%hyrjX{h_#&LRLHKFz+IwR>(wcayJ>rs8-&#bTDVGP|wiz@`pw_#10SQ7*=Z3ZG8dlaTD'
    'FGCCk)E9^{n?j@EWlz8nk1s2(%@ztFZDI>b+WRzrd}CaU1!$Li*FrxDqr65P6O*B$>qK&~h&Ng<-(qrD5RXDhxF3>~YY-^CNM+s;u1LFWt`L!F&md&#9*fCssxqu|Js5%mNSQdPV5dyr'
    '2Jfs`g@C{+h8!j@W+EtGHYlsGBfz!>zPlgr?UmPus4LDB0Mk>mq{KjYVn<YzttRk{aYd>lfK9=>HL}t?f^r%qm|nWmyLl(eEnZw!IZZsVDmsDDVBQkAg6I%NxQQlnM2w}V?sXl}1kB5e'
    '@mkA&Tx<;B>B4+Y%2-n7(w*p=Uo5L-HY_$h=qPk=m<=<r8g&;U-|gtBm(xDaF&Ze@Kq`6aBN2@jEhQCUsNH0WfZ{?kmXQ$mM`Ui!Dh$Wd9!HGTG!Au!n5KBIA($VVAuZJ;ZHx$!EE=~%'
    '1r*i|8p?``h(lo%RvIx%AviD*X~>IbF>ughEflR9=olXiw{YpPpr{i5)XdDG!sorv5fJ;_Uuce^5dj$DkagBiErcm4UriA-&S2{=zph1~3G<MIWOnhr7oE*G$S5#YYF5MXqVSayZFxMz'
    'q0Vx*%rBv5xONPG*Z$54eFGkN)5<i!dC{KCK!WE%K0g*Apo_HwcIF1|1*fny<(GXdma02g1pxV4?p9Vqj9HnPb+vEvV*LakCt8Z~UgWA{nNeR^L&|9xPlY*0nXZ+~E0Jxcpf_=@sXBNt'
    'iEB8>TUNz_xoM-ZrOZ%1K#?pDWrbOyVcE;og5;h32k&GJnpspHk|<Z|;8B|FSOW`F{aCu#q$O;Cf>t0NXPlW3G=|qCLM!9&jj@rg)gl_Of<=C+Yu6~DepTjAIYz?+0GtG<A17`-R+<A`'
    'nnc!hZ$FAhq2IAxO~(t}JTKYp;9^(|hg5OO3UKS8SS#*_V~a^4%;ZV8>LXwu|BelJuF5rPTqCLbB4csQd11hSL1O^+rl{xGcL^4+uzlV$uoD@VhOCb}l+`t6c3hv(UqB|6ERZ9B`<}b`'
    'N*HU=I36VG1(C-ELqEsAT+&szhiTAI4cd#MV?+^TDHobE{P?0^v*m^<y)M@z5qcmR;n>!lA=F*wW#Zl9kA`<$T32z~7Vns*#(7T4G;uEoE!hW|-wZlbBX%U@0vN<!L}}ZIDK%v-0|TSc'
    'M+2dV&QhwH#3W|DIE76;`>6NIz$<DmsNbk<ydbnD5%)#^UfU1p1rx^gC8)^6N;*sE!jPsH)s0GlSw(t7H_9?XrGSmN&+6eXi1ElCzs6(Qw|q1ln*qE4Z7C-L_ZNTrpT7RdPd{w2Llpbz'
    '>JML-4dm(YU!?o%-lnF~N_$ZZ)*w%TBFb?6P{!K|E7%Npjkd$aY?~sGYuF8?14Xfj*GY=ZBAM2VsTT^2Ba3s=y)I^HcE=q-jm;n07ux6;Lhz_2KQtUa-W!`K52Hr#A5Gm;5D?=)jG)|%'
    '#&6b}{A!pEZNH~%2`U;3Sc1-}*LolmS$O<CMCbLP5EsJ{zR+vaBCON&4(BOq0rkUWN9)D2UbL$83x!UE$nq#~v^kUzL_j0r*cX%40*q=DO`$ZAb;}on$-~TeJk$^jcNHEeRszhw6)bm#'
    'PSLm;HAd5mP%sqWQer-S_uu>b<Hw)tswURe(UP8~QwQD#TCD3?AO%mNs^qJiRXB^e<jP^6usu`IzCg>{A-$z0=AgT4rnA!pqv*3`(ezVzL*${revcC7qubmm9F$b!s$f2?PGTsTE}W5='
    'Zcap+6^CUmQap?VmpLAVZo@g^gB`l;LFsBn4FL|jev8xzlHH8lqh|DYu(2J?UTcPSO%h@$wsgf%BtsCCnQ)fgM?F+n5&#Vei`os`vkCN*k9XJ*E;H|OKce$ze}wHYB`iQmNiQ13dE_LZ'
    'eCkQ^TGHb1__;JlBF^-~2=J3h7cNYDlr@p2scTEUSF^!Iax57Ec-5Xw;fX9#{N6B0m-2(*Bg6g!jeLGARFM!ci1?GqwEVFH7|Z;S)qK`-5z$Cv7l;y+@>cQ!h$EqR@4B8>M-CFh6$*r8'
    '4x7YC2TV`bo_7qB!3v3Sjpm2&Uwfv;hiTL~v``DO84}@HL);R;9TQ)&Ni{gq3^Zs((dFHtW074Js~y-KwG_Qp!Y;RhWiW8k%u-^7W6f;2b=9gmLA%i2yv8EuevsD<)tDid#r`C2dFa)c'
    'C>psyfbq<2^lF5Whs?RyjD!Q6x}cnTl1m&5z#26MgZ@nc5I~0(%_RibMX?!Qo^XqzPZPCzph7Pj^R-^2L+~=xc*$Cy8y}`ES?0pAL^XnQY^2HINNVJwK{4Q~yr|E=lx-FZ)2X#P4&qBu'
    'e_33Qa)n-4NHb1PCPjb=8Ij-)0M@62ias+y>QRbOEgAyr!gwdga9{L5nRPg-R<bk8mT5%>KaCsb1huUSC?Ewge;gISiZwO4UAWmH^<?gSMW&cu+VHCp898LL4i@tkQN>0lGCd7y_bMq;'
    '01Oml7MBQ{4`@U_bX9}HwkMSY<_?CQSLEvojDoUG$uEe4Qi2ZvmqDfH4!$Xq+M~e^@gg%a;#n0%QLPP4AZMeDEu40%lTVINkjRka9f%-4A}kRrCSP5HAR?4nH%;%=)RXdBWI0JU#!z&!'
    'Aet9>cel5qDT&-BnuKnW`B%vcHYZLdmq5I=#(^*#n86>Q)rD##bbV|%1)Zs7udsxx=m9ZcR0J)k&EUH!o{q7{;s6@OIfaE+sLK4Pfqh1TSyUjE1VRBmB@X87Hfr3#x~MMEz|(h3MT`a0'
    '+QjpnJO@A|sUHsF70W2(ca=%!cqAj@q`*G=poXvf4p3(eU@BFtQfCly7?@d{+4}Bbf`T$Oo=6?1V=r-5-IXvbns?|R>`da3B=C~M{G3~+#CVtlK`Ig9skW;PPYe`*L63itQ#d4SQ)qyN'
    'm7@<b)qP+>U$eFtpNLq9(9w#Dk_4+%AE-I&Suu^I!`J1*{Akr~fi6REK_^Hn?y)OE<&~mKDWEt;Xw1;XgJd@t16DQXCd}tm5!-}EIFfJkf-u|p*IC#n@NKX$Z<<Sl=(MEKc0ANo!bnCJ'
    'U>mxj);~GWe6WW5d$MFkz=k_y?G0eKknx~MK!MN#(C8e~`wE3p5v&88l0MafoQBgg-Gcbev_s(oFnvl{q)>4w*VkX-aAF3AiliYg3n&{(OdGG(DU#HP8{*jp*~)oEb8@H{I1oxlSF-S!'
    'C_IGUfV^4M97(_;8P*D&MbQ0J$zn$*sD9m~`X&P=V3a|RHKnr`4fWSXWy3`jN=;ydc@8GebD$}N%({~?kA`eubkRn%<*FtnzT_m};^tLFzh-?bB5nk%3hAkI1ne`Wl>&O47!;BYRqYkv'
    '1Bix+2SmoCL=ZtXfiH$}pS1*n7nx$1zCIs==q21Ec{{2SWFC(-^pAh?shpeNozX)))LR$%1tG<Wzd1Sv+J?_d^DZ_f2S4I`L#wE>j=G2AmbxMXvH;F9gbx!dw;ts2w!OR%B*+w_Mf?y)'
    'qgqk)R8(O$4lu(DzH+mVT*E!1To*)kHYxGP$tr=x$b2E}B4b!7i!7}uzjj6ZKu(*giqqhBo00j{P^|(ka$JK&MhJW!epPJ9v<;uw$|Qiu$th1N(H{hgS3xE?_0(FC$^mPp@gHsnhSM`R'
    'xw<2O7}sB%Q^6l0tym0tw%FFtv-L?lUH&zNGZKV!;M0m=VHyT@^My|CLsw#<2_fQD=sEgJ_HnreRd%5uQj=HjdlqB}86*Cp^`Ws|n487=>aQ13IRu+LI+-ks!p^W96-8o)1z>B!WY*)5'
    'K=z4+!hr-?zqbsg*}9-)s3ohMNDxE)_ERBY`D20TAh7CW=&J%Yn%q(*er)efhY2U=spiAJrdH*6BY4XsT9;)P@}meAWmpE}dFl)-|9U*hEFflBziB_n051bffFxejyHbFd&dIJi_QR8T'
    '`Qaex0SA&JXLMMex#-4paX;#Y(3j|^6bumiF@j!^{=!^B4TF5DYGlxwymQta6UDoQ9_j}s1NmS$EM=?*1Xhc9x(4;Wr%YHEy_%@4O~oA(vWk-eeG}AWUNBBKs%v~a*Hk=*j}L=@w4(Lj'
    'M|sbv5>$qtlL1Zq0Hh+*)TB_6%vuU4Q~YUEK_+br*aORn1ht(aZdJq%B~n7az>173<l8*R8#Nq~p?HHI^Y0}Ciz5dIF1*y^H%BY_U$RXpZFe6fDnQa@=jo41bNkm!k`Ni{RUL<kLcu1a'
    ';Dn^B9yr}NVX|~dYGN`GPhBKmUsSyF<}ge<t4Pq(u5nVnrz$HV13176h_a!})<K!@0v*m+n~y{qzC|ej`U7wfujGqC10Y-v1;FrL^BwD%(fEU-)l%ORnK-`HxM_#K;o4aU4=^C8S?5Z0'
    'O>;E=An+X^V6SUrfb6hgK-?RyHzHmN4mMRC9R$?`9jAVfgwN4|2^hoD03)R-zaH^DrxWZVcA&gtD5(hPnRSr5q4XTMt0E+(4IIY1h+w6}Nh$9tfwIbQAQKCK&#Jlp1)`5AQXJ~W=dpx9'
    'FdNh{I3+QvTfznQVj7pHR_+qGByeD#D$@`B)CvT@%GM+4L^Z{>#0B6b`n<mH@h-W443w%m4ppYqP$mL=6s68U_bPim)^M6@2Q`cMfRA8P-&@+bR0NBaf+}OXc!vu{o$>u%?J<i*8=+&F'
    'H=$fhqgfef7MMIptVW%v5TgjALaudAB^Mnq`Qc>H;9qo;^Y3Pn%32ZKIjw*`g@E9jf><<?B#d*U!XUH<^~b0=1N#|&=`c25xpt^=bod_m7?^I%YaZ5=5;{aem;M`BSf)H8j_MUlFdRC)'
    ';_9xoJVZV$!>OoMsqIhQHynRJR_h8|<k83^sTHMudR$=O5GaiMrvEi_50L`EiEPiIp~H&sGO{%a6M3izh5HZ0)A@z6OJT2vmQgkYr$N?>+D|<Y1&c5%9^9<losY-teywt0FMC-+)j2s>'
    'UJ2@=o@-Wkw^eJ-p<0FdfK-e7zZTO-v84=$jL@cchY$w~Pk-#?Pyc#WJ*;3yEcaRU-&6G!e2fSQs>6ipxJ=+geq5E%-BlTXVZV^N9$F@Z3xf1}RYj&c6(b6G=2lA9sircjasV<Wd~W^T'
    'PPRmI7`%JUGoV5mCIHHLEi6w$UsGTlNR@j@7_HYp=0{D`g6DBqr&M6q3l3@dn71sG;89f6NasS=*7sx~?h0tX0BN2B@-=v%R4FwAYi^alr2v<|KzcV`NhDyAZt~p3E`N*-AAn$58YK%y'
    's$slLaH=nm=`y@S%|#U2SV|NnUo6`@DVF<WBy8qxejZX-Rl5dRLqns9wTTZ0Qfkp4!{`nwKmQYzF)J&_7Eut5<=Aj-Rc@zR;-|mN-Oj~9q$f&zeI$_fFP54tQn-IOaYuF55H~_NZ6v`%'
    'D*KdbB10sR8iK0g)Kg<fO|2N{sFboYI=2wX0^@-mwZoFQaY$=(XziVUcfwu}SUop68%dJA;rJiWN>h(wIjNbN1yiepyt(QPnh5E!dwW@BpI?ceiV!R=%gaFEbOmW&8`sZ$fPR*k>ahUM'
    'VhmGzR0X&sIcOdtk+4q=#z7JP14v{wd%f8UBTfraH0UL=s3KC=Fh+M?^+e-#AwEV9r2N=3QIS1PlA;QEgk3vTZYYiuBMluD*XesxUWf6GtE|9}Li7*6_{H}={upT_f!`eU`T398Tk&id'
    'YDT|@T$VIW)HJ$Sq;=KRfIY|g1w~wyzonGp-!gkRZpnFS5ky;oO_i_HLU?&4jGki@-xwE@@)r=clPJSwH$|V%M=`T_E`kOHBe$y~ir^d4Lt^HgqZ%Z2tRg0QO+k_of)Wp4VCo0laCxCg'
    'YRQo(7*WT#2QGm^h;;JHg>?PhTz_JZmtxU^dGJh_&Q)#uBwku*(Yg;^h7*1z35PsVWut+hR<%-yl7C@^D*>U|a0zOtA9_;DNoDbk)(on+y=+(tVf-*#45C`6M1Ygny)c~g@jy$jJrP(v'
    'Fbn9fI2DocvT-6I_7baFTPD(To!XJv=?OT^P?jy$!2($VHrr0-Zv^M23NirT35otTr3klw4IILYr8|D4O`UTmn-;KXvJlp0*M7>cB+MZ<on8iqQrBQT<aEFWqcKO|BSh$Dj)4vo&=EcI'
    '(cGW@HH_R`A*lx9ZrZ^ylYqw1f(W!@l^Z!592N$~2i0>OLjhCdg6Ddy=GVgn`9wsBQPXMKypdHZJS=1n_PGNP#EM@wk_+9adg$e3S|j*6H4$ZF$W)QwRJwMCl-jt8^z#ntL*bi8E~<=P'
    'PY&3_CTx?Mm`|!#A~rgRwz+tymoNWXNE!&jLU~rhI|y&iPh#@Rtl~VR=A{OfY~Vcd4rl;p0sK@piwce?MlKFLT_^sJdl8&Pwv`nx5c#H}B5WeuaDr61dfXaBtF1H5nThIrT9D@!;!i~2'
    'M9uD@QDWPW#bO|C7GoqSCi`F(;~^2UzHcDf3{(6|*I;?(o)I+dB$FPMVhh&GbO*FeNzJe;sUMIib;4Z6tec(+Yd7QOoAmy>wyFQ05)vm$SUpNqq)F$gtH3p$+BAG<69cy=Xa^A?p^eC-'
    'x2uoF5E>0n#%pRX7+^Vo*aJ(|t1kWnj6Y$|q^SbB4yh|xML-FmmVKo`{RiJVU?Lc&3fH<$VTPR?fWJI*=<?A5xdg7Ed+h~R=uNIrb|pqMU68@KtC*tk@zqFV{_&_wWSXmc!I7j;PR3rL'
    't0osB7Pn9A393S<9LpGBr2fNb^Zdz~IgDlwrTQ{mIF>gCS_nmG3{H|NOlU4?=927HlbZDec5hG>ay)|OQkY=v=lxV3h@qR!9%au5qww5WWN93DrsD|}<^Lsc|Axl)#}8kXSJ9Xm7YXK`'
    'Q^t!3O)-XMEq{>L&yr7~e}VP}qwMGvw#FkoK0aFb5Yk_FbE!r#@DkbDpfDy)QV}A?#`tYUCWew29jn>_Sz&0JkyD(y653{*0cZe4_^JPSj*9T{f(Q!4YRqzR*=24{yf0A+T?#^FIup9r'
    ')M7C&=psADdf?C=J-^U8;Yiq;<b0^zo<Y6juujxM{@m}r3j9}L6epM!AArQwrnA6Kp$MipX=Xu&G$GA{Qa<B}MZv{~dZ^qihLgfvfkF;@ekZn&B#8=LJg=h~sNmd#&O-tzemEm6#UK@K'
    '9=UX6qi%$IzPCJCvO!b8JXF`j2ss>zO3N2>priv1dJyE)&H@$&S^%60w;v{2WQ?OR!$4eg|6=GGqd=TQcC{->c-+HiQVGW)sr@&m45EzzQbnP_5+1yOmPPPVDZW8AAS^Nj?}v5KSsR(*'
    '7w{Pb+MTiC8s7{=LUjx!_cnEUzLGM=&n`tlj>fgaZXQwDIKi*$44Ws4oREL1hOBcYsp^SOy>w;Z2f94*0nkF3jGh%G5@h&=DU_R|p!Ijti&2^jO*H9LL&zDYob$e04^rWA6oA0KEEm^8'
    '6!$RMNRF(K)HD`3NLZHWo+-DPW7dNT0`rB~lqD>PVS#GVu5G7<-H_*b!E|s+gOdR<t%)EH`~fgO2TjIXSWZxc$2~eA8sx;y6*r8&Q{SnXs&EQ~SFC$MNa+N95$bn(w2$a9X9{`L($zJ{'
    'I18aV0I^?h71@GT6hx^R)g5E|JU#)@^BCrwe>XPPBkqXFUnoWoj7TN?FEmD5+eacrNOOJe29s7*oZ7+&9R#I2COXX#K~%;PT>*EPPC*=N0*9)bGLO(&M(~KDbA5PGoofdq!^cO){<G<d'
    'i*X8$5Qik1Ztj_gk}uei=c;zG2$}dg4HwlGIipgILR1zn-lWG8D8OXK&94RbGU^?X5=t?yN=|)pF`<DON*(X^%^t52nk6!u?ijb8r!^v>-(?d`3A1n4=3#;f$aKQ(hl%ErQ7jtPhqdVW'
    'IEYCt=^%;h{ho=YbSM}UJbtwyYiDR!L?!bj_k50P4xNzEMWP9Ec!!>^zZ7Ixlyp!(n@I<*g?Iyw_lbi~+<!M9FE~u}vd1QOIS!Okz@fUhqp45MD)hi>HEpRn7qNJwP%UR=5H19AA};&+'
    'o$+%RCqRk;m7xHM;4|>I1bye#tcO7ov~DpiZC-_Yk`3_BigZ9wuz*=<R_47VNu8iE>2^f`qFRy_>^3DZYn)>$x#ltIz$pum^bJjPTv%xH{~nv3r6?jt^R(NG6}wdTjEaFYjhE@FTII|c'
    '7u7KX2(O`aOku@DbL3iuokNO9{(B69js6>+aKkIEzRY0PvsU;*U1;TcZJ32T;#m*Ik`3oFJ~O*w_i~b6XV~K12Y5)<CVR+D;tb|RVpF$k;;KCo6#w>^1TTvLkpRGi7ckj=4W{FZK<ddi'
    'YSxos0Y)10AoELQ*NlTL8cbb=GRlRc@Zd1oWL>K!WFx-=8pso&yJeyZ3yYefFv*$Ax37Ndcfb10|L-G7asjINreq6q;BiWiDA-J1`r0arOzo%>F$hqTf2ase^q!M5R@70(Pzhzwq~%1&'
    'V-ZANhW9fqRhO<NxcN6Cia&-@EovJ+P8of-Sxur61WdzI2<EK1xmg^b+945A6-A&oh^Ab{u7<TZ9ty;(d4oMlTu6v7z!nZwfeQH0og^uv$ExQ{Ma;_zYp`6L8FJZiiS7Envp`Z0B4PU!'
    'dQKU*vj1jfDUYwH?2mozsA@pukCJd#Iyt&I=+kh}LesH@-CmGNck0Bh(SbgdQkl6*-v|Xqg$<!N_yg2`zM;_Z9Fq&YJ?5bJ{KH8>ApV7%+SLvkkpQWksY{O0z{y;UNd=gtgkOr=dCtU^'
    'jLS~P;@bcm1KDK;lts8sBhcs|(LDZ8J>O=U;<h^ONIlxr^^b|Ej7%nhR1ZwM`~YyG&28^n8e7o=p{i3%37UIMc16gjDajrdL7=6vunx!2a(U(`*kcCEp_#$s9M>=`MhuzQcI-pXH+0JF'
    'h?w$g=CR%qDV^Enpi8b+^Mb9x%z<(-HDwi1M^VJ?{=*V|xh0~BGj1vSy{XW)E`nhEAu9}uWUrY31wc$2K~b3Vx-gOKNpLJ#qu)e3fqH1h&b_&3R}lo-1Hf-Dz@a)NWDKILHI>gyfabu^'
    '04+o%4&J1o%NTrps5>m7hrXYAkjVb+6wYxyIp>w7C$<K9%nU&Ultq83N3GW&iFp6C$=)0614}hpgD9>Gn(F{)h>e5np>&lCh7!?m7U5X~wGxaZq-9=SFQ>RR$~+dppo&{QRPmNwY!QML'
    '%T&@yQ)3A#?D6^OT@KjK>0eW_%S@JfE$R)IV8qeC#ezWX{lzJrMsGyra%?o0F*7w2(-M(TOy&=d(sUer!R396Jrwgp263wYrUC_sB_wWbYz7Hxd>;S<-sq?bViXi5s7D^C-ZPg;EI}Ix'
    'w-|zAS@J}^INe|gH;aRFCyBGg=q;poDGJsn<~HI0>R%YqHMVdRn^d8Pht*nn$dnnTForPdi!lf7TtBvsz3z!h;7)?P?ckpFkUM@g{yN+hr=($I#EJ(sRlLhV@gy^P8Ti}^t!97UiTy01'
    'mKY2KuaCoM&ZqZo51NG~EKBHZn44;d+2m+W@6Us!v4NcfutRW-dX+QYH|sU#->w|qf~W7DL>7|GILnl{8_^zfCSc^b8)i+Dd+vlv48&d!=aVSgQyO_yT1>1YTE`<iOuyFUk5S=))|O<J'
    'whvSgjb%axWZx%sf#(idtlFg4-9H*-M`Qg&y_Izj+(53f{6mvRQ9x2hF_y?7pv(P@u@HbpLYJ>W{j(qw755aBRkTp$VLCSPgja6P1P*`)5xTRc3m53Zp$WJ)OzO+JRRmFtO$9;<3j3Z3'
    '0o+|YKJ_w2W+o1aA&5IWGp390FkZ9J$dpc4LwZOYhnx)ZRJ}GjE?K<6XK+eHflUcWPN>jzQeVz5l!A-=&y1{;-B1N!eP{eE&OUKROEdut;Y45f23|2GM#X{Cn}?0m)M8*V9iaowZSr2-'
    'OXGn#Fc29%ZVj~9UbN-C(~tzgd9Y>{4diHM{~~l|ceHEgX{^ld8J1=c0O~jh1SL)%x1tvN^BS;B87-NCmPqiY;7?<Hq|AS(Xw~R}i<1wyZ#)FXNwgo|Y~nnY*}ce-b5C&(Q!jL!0g_Y`'
    'V4zbIvT13?^dM9H?Csk0_Q6zG1ofiM{sl)uc0~SQ6Q6?z2s8qA5*2q%=m#Ixkm`!1mSS0p!Uy)^6`_O22!)LB@YnNdl`}%eIKQO+@NvgZyx0RCO79^Rz&7Hh)(j$48b5HF>*A03JL?p|'
    'VyTU$90b5#4t&1GJ7AK75LbLXR54@w>gT`t^$&k~o@`Q><*N5R0`=gyg4H_M@2g=n>{u9!BYrtWy`38X;VbcW)T0%Z!GKi6M?O-m4{S(L;8p)RPxZBtjlBVim`xj43}79pnb7`-C~4N^'
    'C_kA+HNlq|=60k|B19<NqZE}?X9SU&0FZ!Pc8%p0>>uR?nx9JGjXoORWW;L_b4Y4d#b^WgKm)|q^$HF=1hk`)rr+CojhWC1?uqiJs;MeSEg+kuH4UN32#RH3psz2s1OaY0%(zOgo>dRe'
    '7z!Q<o&s~4yuR-yk~zo?6cs{_yFw+4e$B4aaIgjg=)0Ga%7S`ee-2JOF$Gs}EnMJ$apUE1NQrKdRaAF?M6{x&$y6Q*p|boTK(SG^WDM8w%bR43^@Sp(G~4@J6rBRANeEB4iyvae=b7yI'
    'Q=I>RMLA>lFlhx9(=&LUY95U6)kN;f##=3m+2$gQmGhxAdftLJxWGv)gmIfv&|ldGXVEz{sCmS5eDt8GXTALgKSq^|hjvrC9PGI&#^ca)UK-9znx+&U`7mPLs&e5BTu7)o8W5+}p5Sw)'
    'Z^^N1Iv=L-Pohi@P<xpBy=@~K<@0y>l-n!8?ySPB8JAPcg-r%JrWmOmMs`by5Jdn@io3(@b<t@clc2eYhMU)uj~b=cWbyGD04j8k)WL|fDhQ2C7cr+m^1tuZi}=uY@eO6_UDQsMJdBo!'
    '520qQtby!2sEyL2E+{AVZ}OqiA+orRYy-rek*xY*@UYY$JQD<gguSqHHJV&95kf|w-l<s?Yg*uafQO=5?;}l5`bKc&bq$tJj{dSJ@(H+l`{N)AXH<5vGZ5cli5MWUDjHScp%`>xxQuEo'
    'Li4~{q8?C^r3)8u0G!Dwv7vTsQAD+wCiQs~SG*+*HHY&~c$v|!D0Bv|D6w;16fP+Xe;tlIkmo%EgZRUzXr$5)z}2FS!N3=|G;Yx<)kM)B%_4evute9B8aXM9(olKTqy#F)!2Z7+{p3=$'
    'G3^{LJF_8BYJ<=nqKMmjal1FHCdq%}CSfn`G*VP16umP`k7`6uk12kyY0jf`Z1F<BM{XhMjSX66;}kQ}JqT`RjYb)lGMB(QqdJ>aG`%I#RIgcxKSJE4=E0Xni+*@Ct43MmM2$?Uo?rg;'
    'H{bikM{fg?k_Mqv1vKk2>tS6xGGTPPP}+f8fFRdi&cZ8D9I7?lG$|`J1tbO5;6wp0IK|wXJTQ?tueB@3RdLP*>*fUVtRk{>gn|un)hpVskfp@6CW~vKWetwRB3g-uW7zV;J%mPZs(3jm'
    ';4qT49@N8!An*Fak$*%qUsSUd9J7O$1|r|%!MtCZRpBIIzbW@bFAvc;27udu$ZN260c8?A6U?TdV)RQ0Jko2HuKH-ukQGl>v60lirQ=uQe~IizQ<}Q09k79&_QG-Jn9dzKc_25#)fiSx'
    'U<t)oGdgbskAjLJ%a0?bE>jmq`w3-d(L&h-)QL=)LYl2>o!4JO`xy#jds8&6fP#tww!G}Qmzt>oF`=X*)95M}_0tT(9WCbOwR9!j1^epunkN6rzx?VCfA+zCM-wlxXAj3R>FkkPgd;vq'
    's(8+7cpjfT6#0*&tNZEsC*qH>)Mmmt;Bzs&P^x<<KLqZ+13;)M4>n|8);8=Y<##W*Vj*MT7zBnbtA8z^Wl^Z<ha=#|0!NV-B<c7L3iKo+W&xY=3-t7Xh6=N0+$*v|l1+3j$b5FENiE6a'
    'bR1-&d<f&Mrv>mXAX=b-^QoO)=zQkbaRKR2@w|w9dzCzPXmYMU9J;d;7JBoFW7-6POE$ndW7m!b$qcRs(8l=Ln(s)s#y!n_67)SsCW2;@^&~6pZBbpM7AwrUd98Y5gF#yn2i=-9Ap$f6'
    ')euguYzg;v4O)vAUi`SBI^0VK?Ev{zR~1upjzr{jVXxb^S2D?UrOT|_ss1}-=2u~vRw{f&mc}CpAymBVlS(zDe;$31#z&Vm<NFeNP>r{EBC^QBZUE+={$ttD5jM#-6IXmHsl-GDlWV@<'
    '#4VhoViuhx5Z|dDjK!6pUNBfhjp>z%Hh4WW2@Jo|kp&k>1)Uts8qAE`&VHYkdEnc|D~nzemSu1`igfh&XZe2q;aJCYyit5{2abGu<_Pi>WF~qjT2Cw^LB;l;Vbs2{A$1A@k7OG5>Ea<T'
    'M}1FuvyY*0`vQ`H21LkdcV{?e(J+5&I3^}*-I9^C$9;AL8J`rIt24<dq7pZO3Ckz1>^*=bfWq4WIL88SzPC7E$#%}i6=9DI4n1gieS;+J1%4Y;tC(cr5k!?Y9yGDjQyV#;%J-T(%)Nt_'
    '%>~X<5znrm&)Uc@v{hm1ZtvNEDLRzJ0GUP6+cN|+^d|yadanlE0N@!Mhzf*q<G}w9mGBV*sBoG_B}1S=Ha8r0q6=RFOf(ZH)>IQ5@a6CR`4_+X$yeX|gRg%4|GolH6nku(!-}So&LNxw'
    'LeDm<YjrK&4Ypi>#*3oZp)NOK5LVA#&x-;G8>E&<4$k0XQ?QAEPislzO~7n|rs?IF#INIGU@%PMgSEyR4{nrBQ0&}mg}BuKFh%&v>18OkEM{l{*jl4XQ2b6F!f$;fS<3K(#eRkWRX~vq'
    'hHR7-hVCa}Q&kYeu`0HR=xbyzY!a_QJoFEs{2Vk|jk6ItRK$V-VH1UAo5P7N<A=}`IWXa`LYAkMbxm{NJu+%YT!up_VvVd+KaQ#^96l&ZsuX%3+hB2PQP5>4j6|M1ht_MZXa`VEjdWPw'
    'trJ~5X+~>>e6Hq-0#U=!gT=>DIW3B$=;y$g1is|d>|)X)BCsidGFoy}xK!*d0y|K(aRPKD$!t6sz3dh>wID#7+I9UAn6hK}BMwteuO<-Pbr_2Hsq?rXMr49t(f^})+8f5n1qX!dvLW;q'
    'MXO16)>sECwFWf1c<0bvCI(=A-=s<~Q@8>t$`!3<WFr=Eax8jI2Hcd%MtivlpL3zZ(ITP<4sufYRtZGTaTDPI8P+r;BLv(r{nEym%+}E}N9lDIR*U{TXpJUi`b+X;b%^7VW)T%~+80-l'
    'e@r#;QJpqstA})Qhik5=cPJ|p-e-VJ%KTHY;D8=wFXVep)~;^}_IH#C;~M#w81f<_S<zuEz}Z}ChLuTYEetBN8fL?IS2)aJ7=UQM@^Ms01ssBC9{Z?N`!l3z_LBf&g6V!8oe=SWXE{T5'
    '-1DhJ7x?tyx4!%_mUw<vmCaSHr#^lt1@Ey^S6)d8!6c!y)~?NSfha=nak5TV_BSZOuoVGJqg|e2U}Ob+p_9#(u{f<H4%W=`=7M6?22CO)lRrsWtlt|Sqz3x39ER%JAr23i*k3UJ)dFsu'
    'bYXp^YAB0FyvQ5hN^n@}U-M@$4A?HUqAaA))t3<q;w{Rk$)O_S@E+)OTCpznw>gQ-G-|O<o2iPlc0v;ww<qODgnBkU4lG_?%*k~m6<89Y@sSP$<Jp=g1eODUN?xm#^|2)A5qR$ixLy5l'
    '{#6En6kk>ji`7z+%_{X-b1$ClCkM-M14I^(;mpAqIlCbt1v9=cmmz33LKc5WStZHz#c(r|=?l)E;l*t}*&V^U!W$c=`?0S&8~X%NpJ(p^tyC!&wMpU+sNB4|=|BAXXaDMCpAp2`7bbq%'
    'AB&TYQxc93(V13DwaS3QFjEqvb?jvmu18^asHOh_B{a%$SGC71N^(V}RrT0cEoMsWE>UF`g1_QUbZEyiGzMXy-H;JmuWc$CXKjtgw`TDxv@;cWS%T*z$STAWj2jA}6nPTb0WBuQTBM14'
    'b+5*8n5zrv*^d>&+1w6yC+0FDpyEvXdPX|Vy(U(x9pN}AAPi18q1A726q1Ph(ft)eF&UH)LRnqAG`1%0SdsRmAKa+*i?Q^iFk&!Ov}YJ?AI?2&C|%mGfn<Zi1`#x}x?@SuVnITHQ{3i0'
    '(-;#Y;eP4*qp`hU@!AcuWX4?hxQ+^H+(DIx5p3gofdn`z<?|aO(+Ggj`-6|RCCQFhGH~9Qe9>mfql57B<yt?8SDzk>7era~qWPo@$w%vuvfKrHT53?XUrCf^p~9zQD!giYQ}(0|j?f+c'
    'u*>&G&;ho4^+z6CPwGg(geOTVS>Mo+0V|2hjbl@EL5Y|mB@W7sIyzAE@xQgaM$T)+n8r84c@wLLy4x@UMUUf$d-Qj8L>7r!a+MIywXHV;>Ct}RC)`!&;iF}I(kMOhp<HyfVk$|vU@W^h'
    'Q>&38hz1%iu$5ltNC025Qtg-q=*YvaX2fbR1iGF?*`J{ZO+<OIc-Fv#wd2Sq$$BHR3WroC`uH2Zu?x#ZAO>KxRTYlV+ql-_2-8CZ?edI4Tw+xg4@1zU;9|T7xQVYl3y-DD7H~A4d|V`_'
    'PNJ-A#CfC~j^b-I$0CZlXuK8WK-EO-m_eGr2!dgZi9Q}ytO%q8%f1>THCdS#9eJ?y^rG3A51ibo@W9*+r%?uhAy%#Q-b4VKMV?E_9eTRBV@6cu6Y97{GdltU=GQw`USt7BErxz)J39O='
    'Kchh<o!x=@K6~TIy9D4{BX&n_|6|@H8!5;5a~c+%O~F99cW|HSCGNQtJ+kAcdq9M{$GtW{Xin@okm&Y%%$%K164@AUMO+UA$3uP|Nx|<m5nSyksO^_M#(D+O1rTs#IfgEq`7GE)Ug%3L'
    'W_5?g!<5ee!E*1iLAL;96Ogc<lBjDdOY(&w-(P^$^^b#SwIR-+k#0TClBrZ!zHvuBP3|%d5n`^X{j0d4;>(4U^F-O5-3)oAp^CZgp|`rZ>T(HZ@Ce$^I{;&=2>8`QrgFE4WO;z%850oQ'
    ')UdKCAe6GzCkGif!;i3<8Uz=Elwz(V?ZI3b9!Oz@%SJYSILnDDl2f`K6ZaaQ1TK@(ZcgiE7EQvC$n?q8Z*wyzbW+2Q!n9Yb83pKyGSwU+EEXG7MX-p0(kZoBG;j*4q;Ri;63duvw3y77'
    'dMM7UVH@cJB;lG^P3gBTBw@H`<Ie0bf*{Oie5yFt6TkdtKR8+Ql86%)(MXJz-MbT^O6F{+1SoTm*}Jp^^Nkg=Q&Bz1AR4$$$*N#<6hFO+wOLp2W~wrTmBseq(D+*h9{@W^^J0sj{pY10'
    '0?zKxtI`buO#hyzSEIIaZ3MT5z(_cJL)X(HOd*&|*(c?vi2ZV`QxERwHkTJVHDN^Q>lg|zxUT@v7N))%Rf4k}$1yBpb==G$A%Sfq!w{TKm6)w~8QP{P06gLNAMabVVvv)`PWNnBNU;iI'
    'i+VT~FTE-yO-7`kx7oX#U4yF_jxx9DLAR>&ighA4l6QN?K%^ErDn=E}_+EnW$Db1xa%on(h`7l3ZV1Y$x~huP63;exU8`mh*q3p)pLR^^>t?3~a9q&(>KsD__qZ0wX)+=wDB01QRPjFB'
    'j~aqA38oM<!{$_QU;~kn%0!o;sU(i)Xcq0IL+xUX9aXmJ68`iZ5)ZkK#w{w}Romk_!E9387<DvLqC%Gn>uxf2Pc=F^vv4XfBs>TNtLk}|EgV3<a4@&dF`by7M1CLsm@;aX6fcSwh$^dz'
    'aS_+sQSoKg&dLkDh#;eAc%`NWvOzGu$STSNGwUJ#2uPy^03;Mrv*wmUnu+YLl?`lRUE%<S_`}awB}&+O1P*T`%FKKY+p^Iyt1RrQF!jY|!m6@mQZ6eM_U+2ciBWhG=rPL6*{YMXl(Fuh'
    'AgbO3L1y<+RxKSHh3cp*(78IqVwa#Mp1{b(!c42ykRFrj$d8|8(_)V6!QWwx32j9uF^Ht8O<wC9*Pcv6qjY2$ZxfW!{GLEL<FLu5c(5MVCd@SuDT%FwV9lXv{xhhVYBV+#J_$_r(3QJ&'
    'poc{&Zt^nn?uG8e!Ho^S@KN@%DRl8ILBXgw9hX=FWAe&uRF`aM`w2@23W9Pi=)&Q1hzEm7o14u~PmSN3F>nqt*7e3X2jVs1w03Q3Ah}?)=m;NcnY`JWpy>nvX^N(9dj|}~QQ#vu=o%cS'
    'a+dpej_WrTP&7s38n1LU9cXfYCqgN=tRD*vHjkV=WoXLDjTIPd4N%HSb*kcjEB2DDSo=ZYYM`PUwGlHX)eB25%>!j^Ogi@zY)90q0VmTKRQO*)cZ+BXLR20le6~%xzX!!zt0+=Ta^&*I'
    'Bg_XcaE=eg$Ek^iK-iKHfg58web!J1hRjy1h>LyeEJ{9f57(XxwtFFe9=hbqL(RYz*chjmUHKaIz<PRKyE}5l`HM+2IetG_^={09!RVkQ^J$a4U4Nj*>_>rr?R?cy4^Xyn7+cV>WjrWI'
    'X6UM;L!v%fr1W*LBgm3!UCdgOpu?uzd3(5@1cCg@&r3@~)s0aqUFWX-f9%&_;Bbs5#Q!|kVC3k<vMk|asmd`7s3Rf$CBeClOo>|ro%E8LUGCWUNFGDBD5Xi!Q;|YdL5MgQo6Bqg$TVwk'
    '=49P4G(>Jqm`5K_xn;2sWI`p&s*=^98L15x<d6rAHW+rj)czClp{_xd4tm_;`kLpQKN{K~)Ul#WtgnGs5-@QMFWS_(w3lp<#1<PMaJ6>1Qrg2pR`38>ETE`Z#Zam$f6FA!wHR!s*%_?e'
    'mN<?!5!#tVn5_iPnNCQgNv(}ZmNl-YP}J2q2YED05y0I%YfGVtD?pX){%D-kQe#eoGW2Y4=jw-hl)2b>fGJf!+<77QG7JJ)qI*;n%RthL6^<T?0)5VS)gS;E^t88tpcR_^L@q4XpS1#0'
    'TOfpoHrd)4cxutn<Awv`ul8$kwBLXLC%AEiMZi+6G)ANKc>xSR2C^)02#i!jPS>F#aWPsV+|*NU**fQd7@2%j<wy!BT2!vYH&O5QIOhefdqPk$nUg3C2WbHe)B*ESxW!_u6jVe;QvqQm'
    '*L>EX1nK3x&_3N^hWz`#_sy^V<Hyd!F{?$?FwJ4hzFwEchi%cpRXK;fAi_xw^p9&!-*1udz%O~k#BRV~M0Ft}#5Jc#>lLh=Q+IODQ*|o)Jv?T089R{@X!BDa1h0b!6VvL)HxEt?;KQ^-'
    '1XI=zAxl;Kj~mEr@Q~nK+>WKJsi^qX1Btd|11fZc$Ebl1FPF6)L)B$ul2pqyT3?d|16j175hqa2yC6I{jzMHXRNEqSPr*~rAUCsr7Qb*Vq25bK797WUWZ3Q%GRcdbOF_OrAC6`llmiSu'
    'WHP3*Mk9$JbLSTKiCI{4DDokAxrnooj^`sufCj^<B^G01i9IGZY&_VY*6Tq8qu5Y)#o3s>J(4a&+(TF8v_WGZ5W&MEC8uT<UF5U7^w&Mi<FJf!Ah3xsy%!f89oNJXgz4X5EU*>_BZvo~'
    '(9_|le~tDvO7xhHMtu#iQVxRZd~Ge)!vxf$qrqDb72I`Blz|n4<TuyrWKP(o!h4>Bz2E+CU;Of;;u1PERx&;5R70Am04<pC&)vYeUV{<Qg?xk#zwUt};dC4~SiBl}$W}cFxSvgt0sKLZ'
    'Z3G>3_NNlghQJd+g9?IILn^84EBre+HcqElC#*y?6WS}6ESMykXM#HJIdKQy_zsDVIjaZjt$IOtxrK=erYCxkJDv-Y2xuRpbiG#|JXG*nnXazs8oA0!0q(IYy6Hi21Ya#MokbU-;>n3V'
    'CtExN{|2yG+5@0k#szM8nWK{1l;ApmMo`bCOT^Z@6fZ7opnm{XcYVLbSjW?@9+>C_dna5pSp4;v-R*^F7a>cC2)cV0oGRSoEbc(+i;XwkL189ml@?%<WRete&`6Joa4F(I(~U-xZ77OP'
    'py0EbQjM}W06K~iKlEu4n`87EMn;-ilUqcV-U4z(>cto`!`uZoD2iBH_wFza^q8$s3LCq95;VL8T$7Con;~-(+3=z)5roE3fw^Gr(Y1qooiCDp^I-q4RS&aN`e^X`2G$Y*4*me0J8x{D'
    '5L+I(2p10*wn9`!xhOUG`eAXihP{Sq035t#te7ZakrqQvLL+mf@u2A+_rJ}_{k~8Yp*bhM<4({0S>uq1>#;34V-BU_!dMS)lVbyQh9nBNSomCU2)+8(@Yn<)wz3D$ux0UklAl4T5Hz+3'
    'axfHO1P;3X_AFEZtYbkkTc1<-LXIi(&}7PAHR_R-Ze!68-drUdX3bcV$|7Brqk$_b_8%Ys)e0ZS0$L}J7pxEZUl#}RXWWzOKhPwfBmzjpsEi>-HM97d6PSu%KLqA-A`eeD&9mb|xU^<*'
    '0Jadeh3F~t0&il$8G^M}PS}o=@be+W`eS4IDZ(^jaVK4&G^z(9Fl!Pc6_kRH4gZo05!xN60iLikaH<qGWLZ4SG)Ny#2Z~Mg6MXk<$S4&fX6K?C;r1e4RCYwR5i*U6>a#gQ5Hn^A3<}_~'
    'GqT1WuxJ!}=`vN}|Is+~64CZW@Hxd+bs?R}rD#!wq`bX_cPyJ^aXD}bbb&0guwA@J9O)M-=0gRf>@j^<pBnbLPVBuWGGN_HGS@&g-ih3eg*@~imQfO(a#G*_&)@v{ch;g5osN->p=q|B'
    'th^Gv7)Bn#PFuY^={S=*rqeBg(3uJ;M%`?qFaVhy<v8c{z?z}4gVTmfXxg!^6LNy)Q)CzC&7Bc?ab^{QoMjLkA*<WsEF4cHLa|#ZMWr1MBa#&3KKT|*-UI|G(NFgKRgzt{BQw0f%Zr>g'
    'y%EN*Syb(thWU_IF!5<|jscf{Em)euSomc@vepq0BUmG1e_)_hg^!lSY;OuXEkh-GKFqH17(1HnlRHYEHdz%VvKQ2Sh1nxHH?h&i<VH59<3_NwHU=EXQ7{&T!JKznWh!a5aHDL4Y?FfZ'
    '!;3%xTW@L{=7rP%`WYIHk9s`PkTJmI(Cf|1EK-2!Qi}AXQ)QF-hjRKbWnLa?6KWS_>0$b|wogU;*e56SFswOU0}%qDnYBa;gwu$vLzOna7i(|R@ovcB*wbyOsRn+*1sNr}ZN<+O6FWOp'
    'jEq8`5{4xisFI|C4}g=Aofj>Hw(VW#<}{!V-@G?c0-}Y8ufgXxMlZ~Jo%pH-r}xcb_c~HIyV2>5w0>;?FVYJ`NwW@WV2$R*b*HLzbnap-!D2^Avk;bnk`h^v<S^<&fOZI8xkD>&8?~_*'
    'g|iRAIhYIOQTOm*Q_z#w(L80A=t*R)GzZ6JA(BwF>HbF^s(`BVF~C?yZ4tR!JPhywsaDy=FJ>>JSHiMj#QqB(`a>pUX%ng!3t&cR7B>>}9#k6w$W8-(9N6p<AheK=Af@mi!0oEc>E}Av'
    '@lJ{is1w<krIAAMUFA0$@B_N1B(tzr3Oys;85)62@W=&+Y_w(^e}_lllxAO0Q%LB*UT$b0>QYz0VhQ|zIyOq@4uGqV90z6m>l!SnWR%|6zMy$A$3AOV8@D707asvsw<DtkwkJale~3<~'
    ';V7eMdd5`uYSfF$z{sv0K}xqrdw7)4RRyP(nq~)bv!p-|)j-)m(UIp3qEwGRWXB(ch2y6H;kxt1OGcJ6gdVlTPot>;Rvo6syFTZwqc=OUw~^&0EefR_nlioQLsMlu5LR)~8w&`0OPgSq'
    'y8*k-f-6KgB_$K>3Cg4j2JcYfTIeFP8%E{R!gPzUG9xWvZ3GRW1*~4c*jY$5LUCv!=<srdSiTr~I4Mg44MmTAJj(HDGAA`nhQl-(e2<Qhe&2`&fVW^tn4CssL~udKmsEJ!MV0tbOc$`D'
    '^HXbo`QGAU4`5Sd{xtH5<B+?IyYxyJSOL>0#OIrmyE<qUUiN5xZt=Eq4KEtPmJC8Qp-W0&de(f%vMvj!QTQ?f5pyYH=gXd0j2D;$7)UlR%v=!P(|Bn`Cr}d5uL%;?TQJs4M-^Z;s=;gl'
    'Q%DL6FVl#%F~S=pOJT*N#KOVJ2k+^yZCaZeEMvsSx1oHk|8)R#CHjPu`LG~tWlSehJNeisZC?y|A@&QcPyEmV>B_RbqZ?x-mi1}LY)vrgJ)Cw{)&=3xdxj53m#uy`N)u=|8OK3Lbb+^u'
    'x|z{s(`CMPBV9q8inuwu$#-*#91NP1V-{uFrq`2z=Rps&Xar4BgvSy(Bl4+Ok?>z2k;4x-WVV-UfFBj{s}u`YLEjJQiQ9dU;Lk)Dbmq8zqNCK*GtaV8PJrkQgaABFM%{&Fo(4q&nsTDI'
    '1>Q}OaOR4Tkq(=94Nju3Mr^iEk8@o+pfru*8;Uq8XbSVNqe%tWX6Ml2AswkoAT}N1XiF0d7S3TVPNLkcs@Y=&+$>R?GnN4CQ~;Vq2%%~)JNo)jHPMoYT&1c!K-Z&fI_k+D4B1A+d%M^W'
    '#i}qov-r<dmOpb9uIC~Gb$75b0iV>JSUsOSs|@$Dbze>#9Hok^6uoFk>KZfNM1`aZq)yeF<0@b<7D3eR8!-xu%=Z^1P_0hD%m+aol&gKx00?TIC^qH*w3_C^R@O6~UER#2XRs`U4hPY;'
    'i`rQ-2g|{U=?14BDKvxn*+elLQEY=(I_d;a>&%Xv0_36J##@EY+K#F9G8p$F*oA{yGvFVLgq?U+gQV0$BjHElyPaPeZrjA)V=CRLs*fJ!Jo}B1U8~r@yu^gpe_equVsn`F&V7{l^ktE>'
    'P-nfomKl}8tt0d949pxvLRm|>mu%IBL_%L30|pFgG<|~UCKD7q+;#Y^DE)Vt-Il6~6ydzWeoA5@S@j4a((%?R!rReABDHDCYZT+sY-jWb;CDwo<b<&5Cmvyv-p&YWv6Mps6=7e^3*j4='
    'naax)D_b!ZfWJ^kW)Z8ofP!)a5CfmjLJ|W5Mklr$NJGV_8!t<0k*pt!h)#@*1L)l9D$6)T;#e|Dth~edBoRYP5uws-jwmqPbaGd!0s{gqWA?&!M(cp!_a|Q**{)p7F#%_IeE7M^T%rT;'
    't_-{*NRZT{)s9w%VA^MNJKt}KZURXc4@iaXtTGbf_KA+;_Pgbe6RO^D`4p^e9Nvz)kr+5O1%ezO4SFLCsn?oxX_pfYX_9gvr|kGG?0&qoBHpBiO47nSjxC8()3U@00sVCb?i$TY&ozDT'
    '`^&>+S*nXKL=rHRMp(*W5@ReVa|*Q{F};ecy$X^b>iVN2E{>l}`+C*?nyxef$U96F7wmV%10+I;!`dsE;1L=-%D?pTonMkQO65V4iKx(5RmnhXM`A5}n1(G6Cre=nWOwwY$B2|c<ceqp'
    ')yL7R#L2R=M5yED__`YSIs9kP$t3A{jjoLj2&u?wkd+jYo1`R{VH~WaG=IGCBpD8Q(OTIHHNqpZ#2k#M(UwWd+fkAr%34)-3(EvYv&!++f1HybP-*kr+{7+9O~5;zJ<e#L^^`V=0v<dQ'
    'nu4&?q4AK%1ri&HdDqv2MR5fRyNcI~x^L3~Ht<?!&#)a!>f>+_Y?J<Iba~jlBO|frl_)|6R1*SM(?5JXtOi`OGXpZlks>TC?t_}2HvbrYi!d^p^~V*ZhYD6iNru2BV0({}QB~htwEIWY'
    '9;w5l7pIdooE_1VeeIA>G0yR)Q;4n`^JUOsxK}$8SJROKk+H~r3EZI`Ad8D!6{|WUufTF18OQT~4nw0gD~ZkmGWNBVtOm%)ATh14OiJ~?mLHC2Fa}&ozrw?Jtwl^?gN11JVv-T4gyxEQ'
    'S#P(wTo;GW1Iu;3p~Q9pkrTl}utGn$ec%ek=yn`VDbmXD+V%2@`BfGVUL{8)(rR;yGlJxy-GBbqTq5yIbFUe%y1?wG5R;t%xphQDS0BWT$<OXqiGoCsU=-`AsTZ2^R367oq6W1lMU$LU'
    '-o#K+tyzegq+1a^*ZTxfQXYS)<E~h&=zv%fTK3la1`LUHNC?L;bA{$}9Drg#T&Sj;NtuRY&QSaVM;T!w^MHbyM<CyVFh4-i9E_(H#gH8UNzlQAFXn`L?~dK`Ds_gaPh^E7r%9jlARd^w'
    'k|`1E1G-z~7}sDO2dPP=3(~q;^LKOByU6}*gEc}2>}`jtu(84I;_L(8p&1(ik?rAyV!hQ{Rtz-ou}=7c*;hk(1JVrxvX|)3y7|JMg3&gf$w8s11u5+q;2<7hj3Y(!Jfd~b6?BG4qwopw'
    'Yp@3AkhHLB&Fzp2Sf@BrR07=X2cKyxN}2Cg)QqYUOcz-=^xsgC4^6N1WM__pCW%37xHUi9Hh^$?At(rM$dnC1w4yj<D70kE${}3otvL&E*k$af4&>i5o)SgkDeUEy#4MQnEPjS!R$J9$'
    'AsCM=L%Yzl)GAAN51VV02wkbq&0Io*0u#$AG9+KjBUmUEN-<zB=;I(H+YT?+rG3K9odba`SdCgvkYxtPupeeCDl#!D5WMI_DxCWxMzc_{f$fyzng8HS5)-lZfbmI=npy|_GO+kV*Ep&>'
    'Myrm}Dd=0JPa}*4v`EJ9a9U!P9W5Ju`k&*Dt?`_pp1kjR5X?uP@auo`{f}o(F6tsjI=id&U!w`eqjl{i?Y{&~*%Pp~b_Yak`PYCks~C%hqCtJ~uPM0-@)~;X!zbtGgXA<OrTpXA=iYo;'
    ')WrYo40iT#tXiM?ZD-q0+(4jEV~rCuG))Qvf_)99jsd7Q5pUuUCu4F#)I)mZ6|B!&ZLn2AxcoFkTEWS6*-~;04}_-LECcYMubP4z3u8Zt1M|27V2+inT|neKM<MO?()9NpEg0-f>4@bh'
    'ELWhh?nebAA;qFPX-uyH5%C$azWO4t9!7Em&Y;x7CIqt}ql$u^WP%_6<O5I>Cw>aA@t30Jc{$WXZ?nlj2vD8sq#?xN5XI6ySp~2R7+Ink%OTP680A!DFK38-1ms;%S!{>q{!%Yhfmb4s'
    'A}%jlPY0Vf@KNp%16-SHROdn$P;NHB9X`$EPa<flO>E5J5Uor8z<#WYDJNV))@j91P=%`-ar_zK<sed=vu_gvmGP$$t#Z{iAb&WziH!M=fxZGVi}*YoFRw_qsH4I6O+i9~iimTQ&Ley2'
    'UabRTu)@Ls?JwJIbrjjQfd;at@L44NnYb%}1)HnRtlh_B@w_HToU26csvi{2MU`4ss1PAogIY2s_~I4dJ}()xB@?tP51e!}``?8DhH!&`dQD)7oAwWYugYOKu7#oSr(&#S0I1@))saFJ'
    '>u{%LEeRPi8LAcoTHbI^r3^$*As9Hp0MBup_Gm2oBOe`AOkh~fAYn3oB)G(olj>+9_#|YAB##*qY)p?B#(1#})p~vm6+~;R9~$Oo>gp)51lfhcV%I}@nFzx@!(&=e86zu?QPcz)QA^$t'
    'HJ^ZBrf3cAe@t%}v2X6~!18SkPhp=;iSC;+Srz7tz(2AqZcOTGLpN@mG(%_z90JB&Kz$7Q39_;<9Y$oE+?I8&S7~?Pt%V~xtht237~3xC44Rp0&|hROQJf0*n9o84NMPDj)zRqo$K?Vg'
    'TzoQTOc{5ce27*r1d>r9k0jY)6d!hDTRcZ$kf9}6ZkKK&YLTMR%}Py=+38QiWVId^%nGGM4+z51bwi%112C*ntk$~;af|{B_Xo}DY{SH+tFSHd;gCpLKN{Olp*bS%rhd5OZ?RaUQ#DR1'
    'vTM*d1!k$fSf^)zY?*^`1yQm`f*k9=>58!cONcF`gDR9or_(!)J?0aD<(tL28?Op=$d`A_>4(oOh`bc?>&}^_1u2+;hJk+;F)MMFJo5JvurpraaHY6ynjls%aq^<Q=4&#bU!t{L$SF-t'
    '4Wc-#d2xt3oM+aD3g?y4bnk}-;rhPu`G(jB+rK*92QpksLR&xj-vtFASXmLSty!lU(PcnF0!W=6^Hwo-6|GNiNK!_;z8(HAtr}Y1qWb`Q-T7=hHTmAN>nev{-WgZ|T^Fn@od2o5zFhw#'
    'N<<!pb)18{6Yd*clN+}?F^-w6mF1z4pLwlyip=Ow#-@xa8Q<z?ox~u8OE?fQ>q#skj)DbaFi3ZjzNIe!|6m-{QKmVuVJ}l%ecS&5G8AdV7wBW57<go(rqq$w$}$r|MBH_zE_{^_#opB!'
    'sECo@pcY`QcPK-za~vYFpy9hAwvW~iw!1L?lQGU@Rv^ypP?-#J1d<XXfFu!dGtRNl{g5em;oZ;QI|K92g7-TxYiq8crKaV=L0T(r#3J}4FAgIuS=w$Q{0i<uQJ~-eWl<SrA*(JZ6Cf0E'
    '(Cg(H?tcs=ji1e6K4}o5Ak{{|O=7zjEDa>_^n!68)$evFOC*ej@a)!G)5-t}l|#{K*?|jHoKPLaj{~E)Ru*hR1j=Ut;-nrEpPyC?J^VRR9ADitJyScNd0I04eQQ(gW9in$wMW2=GV-vk'
    'UrPtdHId@O99u(_D<Xl6zl$*};gDg=!iEU4j)u9gLmz=5$)VNvyFjo+%g^AAN^eh9(~;p-$pEYw{77_IoHo;tu0`PTDB`PGDf~w<pk_imC1qDAUlGz+pQsJ>yBnk}8h7M8d@x6;!g@!E'
    'Ko?xn&e6D|Bot3WBC<<GF&2D4)x9-ZtTb8(_8pq>=Oqg!T?G8Z@UH9Z3aOD15jUu|ed;FWVHJk(%lY~I!-Z89!A-Nv)R^xq09$cRX+f9f*w$9$$xtX&patYyGXOr^GLquc3x|z*3_`2d'
    '>67U$FDrfMS)T`?G;vwzqLocZv^uqUL|?QE%QXtDKK_#*v-Ned00DcX8rUwH4<i*gm3{TE<@fUSm_duA0BZpi08snD7Y5So!Jb;DIRMX5+VAd_WS4)<i@|%v=fgj8Et)!%Sz+}aCD;1L'
    'QV5E`+ksTu$dOTW(#K6dgqzoZFF*)c%pWF)>n%f3Ph^&Ab4vC(BJ7GVB{9FN@!a^Atw`}Qs`Q}CTnd{E90m1x4LIO9qos>}x>IgCQ~incII{TG4Hw;J?0^m47e3uAGCAtOSnEmMGa>|{'
    'w%#zUKr9R8=TUj+wg%w_gi0vKj@iI^)5byITM6u5XELF)()dsYsA3V-H|SufZcfDLd6vsi0ko$_BPlo?*lH8+H=xX|7=(CK4!A}lr=nlj)U!)scCP%55Kn-fU6Fyx>KqHaZ!{*9jE8aL'
    'UhXl&#+}K)I<WA^{F?G;YNKxhv<^D~so{|Z%Pw4j!ohgwb)qsgU`PPrvSdDlh}P1hiw^KevY@Ap9Wb?V5c}JC8rCZYCUI&dp#h^_2^0mIRepdrl>wbRqB*p4nipL(LEA>XCLc4+Z44EV'
    '0tJob3?&lMdza28xmmw&hBjil)JCc6w6NS9=G1YRS&BBrg#~5gWNQaUsaON@alje%c)i7)m~P^x$9!9b7NP1p!KeA@r@555(uX3n5ni`sxkKErAcQrii-RcoBc1C#PNLGwj4aJWqKtKF'
    'NEUQZ<n*wm)1p?`=oMK#g=1d2^kayU^RY%gJw_g1{Lg>=)t|gte;B-cFg%iv-+j)bRQE{6qc(gvtF05TEU>rYL^b~7kGEM=Wp)SxIyl!2-7M%MNmc|!2W@068XHAO(B@dQLEdEhrU#o9'
    'k$(KwFprz9&v{YB!T}R89-P4>Vs1YQIv}Sh>n&Il8gPSundUrb)zoEL42Cv|#lv1)u}fl0?M16!^>ow~LU*gB7^#kI(l8sL5}p&Ca|=MND^6S{Xp;&6k}#%NhnD{eDq;XA=GPx9?3F5%'
    'L2M%qZIr^2!%+eh9&>Q2G^55BAtqKc>Ns<vsj8qWW#y3s;{;Z^*p%p<3RYAJJ+R(oi>@LF{7f2MfwigtBeaJRRU5!0JxmtL3=`47UPrhUfATNC`oo`{OB;$KiD1o~xnhqDCZcH!FVTYz'
    'BfJ<X%R&}sMNp)18mXDfBJ5duGe*&*M;x^f);E-C0sCPm(O@y=9!xZ(aD8I#O6PP!x^e23v8h_A3R;S3Gxly8i7B;a7H>A^cS0R*FAbDv;r1Ioq4ZUp!h$~51Qq@5fB5>}|LsQ$BF!%T'
    '^at%!mGI1?`^W4;O?<=(iG-+j<fHY%;1n%17d3|&!(4#TSebcEAAphu_iG$;YC{dwgpUVec~m$t>cA`RCgSDp4=M2-bq!zx;yYqR@v!7PgR({GpP3Y*KC{1BZ<-hP)INuKMdMgl?m;Jf'
    'VdPfzYD7?`{B6k1!2Uw6kae{;sElx!S^DAutK}^x_Lr>=I#Px}rKpW#@luaz_X=|fVyG!XY_oxx&EJMEgw=vH?+7K)*bF&gJNiP9R;zr>yHTlb$QrtAnynRd1H0F(;Hd;Hw&twki-sQx'
    'zYLF;t_?}0KZF0t9$+rxx7UgZOkx|+yustf41VPD%APanzM4agyQV{DUR9=yZ>0wVv1*)J);0opK|eQ{@_j+B?O~p=P6UYFf(XTLE$Pf4RK(bXfM2aS3Og|#pI4Jc(7Rq@C&xMI!Bn1>'
    'K52^RXys7c^|0<`z?An?p9RV4ql~VUh^_CF20eleh#8f3q)=#LmS~tfGqa-AAREW|N)|$(Y{a|(01sKPZIxd^i&LW<Q?E66L(U+0kg9XB_T?o514xIX!A8`sqWg)WYiYV|#j#T?>V(dy'
    'Kqp8z;k*-GOzd@>#|fjLC&;C5VTB<0%;dQOnTh%`j7&ZnV=uNTddNh1h`$9G<f-+rhM{S7=U@xQto-|!U<qS{4No#hz!+VE|Ij;knF!z^J1$$+zJ(ZWA>)KYSJvEMQHsDEdldIC66ONk'
    'Bp=g^N#o(RN@fmHQC$AW$?HXIpgJ?MXhEyZMkE87S0H=d45KJGvuM#`$eQ%V9&sMP;bN?;N8gNBr%HYbhOP*NKRgw=<q8LkO(fe2a0bzue8Fa+vK-x(wqu<nOy;{O6z$g{!;DDF-$@(E'
    'nyd3#aAOSy`;2V|&(3{#cPmkYQOfXE=Fnb2Zh&`0B)Wqh#X=#cHbueD*hS89qu3()rVG4r{2ez%<SO-9>*4_mT6cWPt{J^WnB)SoY=%lc>YV_yn>A42sS+K@2-^JvAu~Y{U<Y+b=$#0^'
    '^OfMBg@y0*k~p`2f|*NINCd~a;rvkLi!qmS(3F(cgUH|`AcbyPQ%PRlH<)!?*`2bItWtc!g#`DfW$>vWsGG-0ovy?i>J9P|Q@2!$7ITmR5?~&%#!h4HDIZ`sGzgwagD3#RJAn8vL0H|@'
    '10aF8hsJO#=2eouKnye0w1q1Ufq`z!&>rHwA@Gqz49@8VHpbwLxCKJ4W$Z?O26ZfpKdGhnG{PFf5EfovU>s;&g1j$bmxH1Kos2Y3R#Y1mk(vW%Nt{$81AZpT2INa4r^!5&y+9BwrQ%vv'
    'QLILWE=;4`H3-n4il*AjrekF>i5NW|x)f;M95YS33qREyKUP#pWCu{wugR$O*+vjo;C@AogA(UK2Dzw{CbL@4NV-=px-mHCEM*ZUJ2d*2ogV?6<~Y7|mDlGj9=cVaDM3#&0r)rZREL@0'
    '3{fMj)?J!~sirW1cZUO%4gaqByTxv~9s;~dg&RQvOzw*&+Y}%#mC+XERrr?CT96hCV}-7VwNow*DC6ig4RvLFP2nMcFALQG)dOX~orUU8GtXFI0V?<)Q7r$O9%K|S3~FQ1Xl6LcUV5CK'
    'wMNDW8=#et>Zw_qo5`aMLKOna8Fhg&f(Ji2L2x%F;FyTBfFFfvH{KgQHyD$8OKclJp$xaZm>8-ZHKNkuqE)gL*{FF(0l=QRMnkz!*k3}yOxgv6*>{G-P05?IG$Fzryz%z3R@oMNNWn=3'
    'VaP7e$C5B_fmEboQ^kwki4$MQN_lje02Nuc9Q@3+@{%7w#BT@acUuN0C)0c9kGgFg%q1BVA)IuW2>kjx-~HxK|MD!82b_?^rW;2gz2d3dE!|Qij{|}rv^lOBTq2B1nwV`lujCL2*{tW`'
    '1sI;sf@a28jYOq&J)|2)be=Jb;mRJw<P#Lg;ZC@=Ku&TM<|&6B+*-ddycdPzQVfp)CbUeCz%FRjfT>l5xnYrh-s-2t8xbP4X2p=15f2I<>`tX@#`I*u#FACU$07#3H7P^pIUCPK@=-Ic'
    '0XH;=6s1cBoexZ~D<Z%?-}h#XhW`PA`mr98&nKe}DGDj=uzu26bfUO%PT@o<w;RTK#Cx3RM+8%qb_5uZL_;i05zUqT#U6ue<X-}w+Yc`&&?G5rw5Xy$R2;%)_<gC_xD#iRCeO9n@Ha#k'
    '3mg^=Q;{2r*9L`~0i6YpfgUq5o0f2C5s^y9LKBw14&Iq*)9>dOjd3dn@v)>)uFazJf!Yn?e;%At-Vq2SdAfp`GH^fatuxQlAN-QD7(Ki#;%X2rKRsR{5_d-LtQ)EUw8oDLwme!&YU!8&'
    'kx&48-!(3GW?&@YWmu_z8UmFjDCK@wZEWn6#)O&0d@@$^QpiRTH*eV(jlgw<KRHgcSMr~e!zB;hQuvbI2&tmlUe>0Y<VZjWB>5?bsYQ<+ND8r&Ha>Zk!8V<ZKcF=$e~fhjpxN;sQPxw&'
    '_*Z^L5#&WTR5gT@pM+Rf44x&|6bL&4V%}?-bz%L@COTIOo(r-D=mTpqy{t*%zC=rkyu8{<Fdy*%AKC{*b_HZ$L5f=~_RmQx9k2*x99Ry(^csNRr^0SWYt$GXgFxZIBjBZXcjF+?ab+TY'
    'u)u%pQNa(CqbFP+3p#J`ehN~eT3|=)jfhfE+?rZs3*#QO>{tzBIN378g=7Y6KnpO0KnQ`ILNJm%n1GRPK6qeC91#^2_6borQcOCe=vW2AFiTox{4B_%1|UO-AZ*4%F+7f#Jg}Cm;_X@t'
    'jwzbw;Lu(YSPQ5biim8nycDL^095?LnLFu|>YyDUsOA`P?}^qyIdlS2r<QPfgH$|r&@cyF)ALbcfRo{<JL1!MKqA`20%DVnTfGuQHv-gk*R;3{mXQsU(UFmJtEQ^P=sn8Rn>M=>v}Q5$'
    'I|laWvJ6Z@K^B02uK5y90IINmacTROxwf<saQEQnCykU5P3Dnvs9~}(0YSA^M5T@<WZOTDjtmmY_-@q-KnSnV--y7gt^}AbASYK|M76yyM17K?ea^iM=p}$Ohf%s?x2Q`rw%J)osX6J_'
    'BfR}676+r?(Oo?^0xk0@V$DkR0N<V-rf7Cj*h+y%L;TFIyS^<piL2w{;0zqhI8&VH>D4)iUB5R#9w(!HsP0PCsN^o1-4NpEy5;=GB3r_ANI(L`96+N(E{1GIe5KR}Q^HzQEjvi~psxh8'
    'YXJQa_F-<sa7^#dkYf_gW_>}N)U=Zs1_hJR{yFKdh~Uj1=2=UZ)bTOO;_)zDch)af#O=(tscoQ6dyvIh5%o6b&8*Y}?31F>j127i5+E56WO|N4@P_8jka!|-Eub++3J7G!<w1RZC=@a+'
    '_{gei+KK*j6l`j<pw2<WNMqM?7%nm~IF0BYrc32^oRNDOaeS81*6*e(W&kuN3S0Z?rF$M7Q8A2C*e3*Zv*ki2T?dgM7_H^Q>rp}KJ#LE*@MzS=8KS<xne$rIVH65cY%hEe9S$p_a|?)9'
    'hUF<Frz%8d#C7$Co<&hYi~<<Kt`LIP;JCh32s;KGkhn&7IO4BQN_7dPD47Fy5!5hT<j0Rj^P#kCd728hSrocL)YvW2#zqzb%7C7`p+@1w01JTwlTM3HX_vKU)#3^r9r(<4Z?U%dfBu)>'
    '_}~B0<^TK#_kZ}0e&c`rzkef@cxNx0E}+0OH}==R{3qZ1{JUR%|EFL6&L5AT=C9*h#AkY3Z_mewwfb*_XT9cfFX0*Q*WQhvF)G!^EnHi^KV5nXtZDxnm--Bk(PH@etoO_91|RTleV%gZ'
    'm;2rMM~;v2@SpKko{x)v=)d`R);9ju^X{*geD!zzH=eAVukCWZyU4vT{>Gz(n}{V`#;2<{{Wm&j)zq%-j+*B4Zhhk7ZsA_8wEPcO?kPR#$E?3O63V?Se=|Sx)%u$wF|~&~Kd*3^(f*Hr'
    '_0?bhhxts$6MTf_nI44ofBR=&|Lk9V{a1hU>+gK;_-XNeyR1KL%B!7zT7Fy~IXxb+-a(l^dw*D;?RJm#iZR1AUPpa$G0qfA%v-vb+o)I{7vrgxD^Sem!{z4)8qco(MiUpL@ot`v6rLd('
    'zXjO{0eW1dC(wT*r|bO|-KCYsef&-1bJXjlJ}%c3?l(VTqw!nv{a!AY82a;4+BM$HcXcbiJ(j0?Z^^s`_j|bb<&9n2!+c{cj0e5^%uy8(|NiQae*MQknt$gKo~|!{=PKXw^j6zr+}!K='
    '@4%Yg-u$SBMk#TA^Vg@>p9;@C-)@f>(#1c$@x-tFIxfp|^dQf2ch8&t8EO2EHkyg&vt9GedP<{he#Ct5_wfk&!+NhV-k-_c9}giEdE@kC_h`>ikv>M=7+2Fcqv4XD{rZ5_aP`ia_j;u1'
    '=ViTLAyxBUU*aXXB?9<h#=(rAL2!?8VCpS$IPbnc%@go+VxMw;b9eJ|j=wd2{}M6#graQEE#F4$=@{hro1cWEpZvv_zw_O%e@<eF;uu7?F(PK4d-l^GkKb}@_ulXB_C(QO`(r=}PprSL'
    'BkA3p@nT5<xXIj7x!<Z4(rfdVa=YipIArObjMw%YkE`X&$mWk*&DL*e<>}q+KAM>@0+cg;%XssY$)hm1-7h0Q7!S&i|Nb&gna{V|Js6k%8ZM~Ek2CrhCDkohVe)YsW#TPgnfza$#&@aX'
    'XN*HLddqRuv+-T7kK5yV>G%63T(8~TtgA4dL>gzMx9jbigLR$mp|~ef&7;D;8NbC{!fkw&`?$Ezhxs|`HH{1P7_s4T_qUsI1^P9OyxrV*<l`nJ<J+cqDe-a}N3~!4C?t%7?4Bc$m-ftU'
    'grH`;eZ<r*KHly(T2d<*r&}x|d|aJ-r02ydMe_aX%N<$Q%ji>X#YikSAFlb~>wVP2&x<$y#^ZVQm+%-h<+x85ql|I>0_9<JG>`G@l2v+K?u8%YAFzvV)_1v&Kfd+cZqASMW+bN(XdYhb'
    't_$JTNY>A1eT4fcI-XaSSjJh;4}!WI;hb=IGoJdm?iV-S*`vlwzdfu^`iLX?Tu0b>UPmr5{>JFpZmrxO<u)3IaZrpCG}`IM^Onm4GmLKhjoYZ!N7fj>Yux`}{fz6V#eB`zareY$$oRIm'
    'QFYXD+rslUYFe{MtJe`Z?n~G&59<wH$KSm5+X&R@)~wU`ER8HEtN&-U-tmYXBL`it&s%Nx`}J<8jB$hSYsz?<rSnLKm&d(cZq#L$XMc?E;?07PpLyTXkQBFH{lUNc=5PMz*FXKsNy!?2'
    'b7T{DT}swbpMMk(fA8-fKQE1oxBk5Ow|?(OU;OG1zWCKozWjrKEPpfcXdmNTyHSzd(JLQEqi@ONTfVeh#lQUFS3f*|K<fuexSb#H%b)$1N!aJ{j7WW3AJ1HY|I>f|^^g8yzWj2{`M%Ub'
    'Pbbs+@uQC4Sno{d*SfpUMDv5Me*8!CcU>R%+wv;#XysG=>gV75*>~r+nBR1CCf6`-2Ai{1(!Gx4B^BCV|K>Np^(*;1m)qq!Zr&x=k@cRV6~Ej@ZSpY#nLmd=c`h&N(WI&U-9P{Ohrj&t'
    'U;Ohge({U>*+wQGss8*NZj#Tx{x3iN@^63Z|N1}v;Xjyv&tES0<<*Z2axmY&`8U6Pe9!cJT$i8qyb*}L`XB$}tKa$k({Ih=E~Lxy(_ECN_8<TH>mU8(tN;Grzx>``9QCwN5|(;eYB=A%'
    '{HuA2m`UI6%MTm3mS6jye=y$rEQ{jh@>q&(k|kgBhd=rHpZ$yZt60vI<yYk>ck36w9CvGe@c1C2EH6mLKfnH`zxVYIe|j`n{&x3kx&D~3^ao%6(XW2}+rM`_`SIWS^~qnP`Twu~_M7j_'
    'CrYQ;)?V%YZ0dqsLdchEy^VZ1Qowkjm(ejv{P=f&^v#dH_w}EBXFi0{aHPC;(+?T5eE(0s`Q4u%o!|AD>)QGGW1{-%5iabUZ_BT{Pu){FGsj2DuDSIi$({ZBZ@&M!J2V?%{n)oTb@=JO'
    'fBl_)Lm6iM%ya(o{qKJH`+xQA0qkl8u=;p}=kkjEO_J#vzz_wl>+N|2D}b4iDO!;Ux2ua=L+349k;x2-LA`T=%5w`UrLTc!bd>$MHgj{nbP96qdAs%Jax;9quOX+z$1UI18#Zg9Pa%iz'
    '=i~Z!=3;*ja-s~?)=wol>=ahb0OqU!HoiT4@$*l+OB1yPu>O4HazkNhT-{OD@x34ZjR1CkH-P!86~Ib(X16}OOYUpLpbhTVHHpmX>r>>ZuC~W*`JTC7ws0}Z|I0F18+R@)!IFq_S%ci;'
    '=-$u4N#bQ#<K=Yd_!KYuXqs>9)x6I{v_zc?-*}A#mx&Mh6m_syy067btB*B=kM8O*YOCeTRUHdQYf^7%{c93^PXVlrM(A4C2tD^<p9U)9Fz0(+KK9|7b`D@hAWT~zw1QkVf?U~xTwa4*'
    'b$wLC>-(28@=iS$q+e9wa3t4T-jZw6_1ra$wqhM<%w5!5_1yivdahVev$%UHb)BZR>sDRmG(P`wcIM*Z6yz|e2w{!BS7$}v`W&fyy^8m1w!#<z_|et?Jlma5L9srbqgYsfniSz%a5BT)'
    '-3)h+M{;e;V0{gq?1B4IHN;7kRbi~S!nFSUd`rKsLD8y7^J7gAJ&ZTCP8OpKjn1W$6*4bY$gDSi-@;)Hx`65-UGK}NHHK$fBWo|IwA=b9WFPk_B3h;4RQEZBI-_#BZ<SNWGc&A{w^=?e'
    ';gFF0Ov^p)vamSEabw^cwt;VDb9h;P&Mmby&XpJ+v9CFK@_s*s)lq`pdR*d@zdhGDN3OiCk7$ZUY-Okw4)Yt~ux#P*p0AhnNnV~|4Tt6VY;n2u?GR+%gWO2!pd^>1elf#W9#`q=A7MO_'
    '`$&tUAw-C74~HXY#dRbQo|m-7Br_0Rbq!}Vp_eUm_3`4K>$Ryjv!%5vu!~uNU7zu>Hmy@N@*KLLr}lN=U5wCW2Bgay)m$>$(R+Vf^YU7w%x-iAHafBH*RbTahO{#<P3u9LL;JrwETx;-'
    'idv;pQDF&K_ce?Idjs_H7)O3I&(}R(UY>rP=O04Jr*_opeDm7*!k-Ci*)$b2K1INbclWwn%Jyt~=o(j|w>5Ol$?h7u#>cp?uX;)yokG{;9(u0l>BOT>^#3WGSmjsU_F3a0`n8N3AO7><'
    'O^)$7yjd|RtT9OviCYuN{b7VRBXk87y5hdDezdKU>#|}#KgJ~MMm=u}?s+e3q14PtTEE<@Yulnc?V;;3Lfn0MIoE67dd87S9@_%D*KIIX?&Gtqy=SObbD%{~x@>K4x1yI-6h5Bs4*72S'
    'b>+%}YYjTr^7%R0oNB4SH1f?T3zmE%`_)sJlL69Y8z9|`keS$SEUEi)*;-KstE2KhzlJ%|QGw7LTctOGTzxypB_qhy`|Y{~xws7~-Dqp?OXPXT#^4;}td2D-K~6?)kFEanTbaiOWo@AD'
    'GT!@4eKwaMYr7gQA*SV)r{`m<&w9G0utF&23;eW5@72YT%+9~A^{uXwfcn@1>U|4xMr$ktnR9Dw)r(;Zs8$W<-wSd{*Jt^%)n{&-$=w_Cfu(7b^Q+s{IIesQx9eyi++(x^9@`Q-9EMo8'
    'aCq}pI7FSNF1d5m+-lBec9-pq?$T}HkbQ?=e$H)zqg6OGin;Qz!(mI$x`o5ryW#L&)r+N0ThFY&UE3RLgNxaQqVls$4Sl>>YlD<sTm#Q-4sAY#O>^qjtxzZJv|HQhxz+!>LtS{h+h!(R'
    '&$a6n(dYB!y3MlsQ>cS@9^<7v>LZr)q!)W$;#Q0reP*toulWRbbqa^Y^~ajl4p7S}99r$Fd!t>ws&L5XzLn+WJWAcS6lG+zHD}Dbe!>-5p{{Rx1*>+fYsi$o@44mS{6;v8TR5~fEB(E2'
    '7*#kN*LAD;?r%)*x)l!l9pka}r`_!7T`#w|4n(h|??JA2s-yKi*NYW2t#EktYdE~z9+wc#uV_S^vURM_5xmwLIN@|wb*RR2m%BNZ8__FliyIlsouk*|I)cOUd*d~2vF1K*W?K78DbcLO'
    '=>2io7Nf<8a8}3qu%p)_^~d%d^jOObVBW0Ntje!#;V|_w($`X`&D^v^ulqRJOZ2*yEqaBP+cx2geT!aqFS_FAJ9WP;(QDlLc8|+FD3|_5^tx`*%h)|cuc8;)w3ih*+oicbN3Ri4a#;%_'
    '*@~WvId&FXu#_R$DSGvmSYj^)pKKvN7rnNQwfoUP#<d%bPrc``f?VEq7*_Q1Dtfii@~zS9x<;?7C~=%_{dE*2$%<a)ST32xT!nA5!k?WPmrO`%P;t)tybZlW-io=NM|rvKI;W1{DSBOi'
    '*~KlwnZ2#qhw7=Qw7^@CyH&I1Gs-X7f*HZ-?%UcF+$Ln_6zZ%1R&@X~@g$Eo`s82+IjgAZx~LkVqHiU`EUQ1WFt}TRkSYIV9j9ffiOwVZN4Rf8<v9yK@43V6*4ABZzdYAKXm+eccdQ#o'
    'ByK^@+=})s$Xzdw=WV^3S&!w$VR-uWMc?mv4RWK2EaAD{p|-&~tgf~{)<9@(MavfCtYz-=^Cg;lzR|IU_ewPPMv%MgC=#T>*6DwJ*bCNiUHZCU6$rB~(em}N;!VQwGvC@hl(#z84Q+Nw'
    'x9jt{o~(4;I#vsjR^JYC#R_txIo}qn?cE^P+q=k)OL#MYZHri$Sk`S~8Md`)DabM`QDo+>cY>V1>ILOUH`nb43UT>!?W(zc$N-GnTFJ@ZT=ojON|TUz3WPaPf{kVr-wz+kV>I&jJ;+(R'
    'hrR?k*(+SPy+Yc+WI^;?&Tp`}>lz44zq)brmNfN<YxFXaCJ&8ov#PYm8$oX4$(Y!+umw45_YglH<ffR(ryytU9(1*5jof59zQN!WtiqYt;7f3&ZB4y@8%t8nP#1mNXk~8h_*AGf;C1)M'
    '9_lP$?ImpZw&a~#v)bjhb)!;|ZiD-|LwPII-E^okW_WW*_D-mq;;I_eVc<mao1yN$V@`~PY~2^K)vdUX{FtTdJ3u#qO6elZ!hnP|+O>LXYa1U%rZbQo;~lN2jcIv$3S;sp^7bhD*0fsa'
    'k9E6HTD<3V1wVbh&r#LdF5K5pXO89a*4SDjHyy^xsEz$&%~g2^29J|^S#R6;qFY0XqTYs&seZ5L+Q^D4`a|yG=bF~?#>g#g^_&IZGtmC-_H+*Y=yV^q@b=7?K9xxJ;8e$3akn)@O!ahy'
    '0lAHubo~mxo126Fs8E=fHX-G=f|J{V(-St|dZ+i`RCB(!>k8s|=68eB_4-~NW(KFxeLv#5grC@mH=t?7q!L`NSgtPH<y)&;BbkyKHBB_aXX-E$17hN4w*eT3B&-ac5y0P?x=moeigOl~'
    'AZ<040Zy5+0H+#jv^Tf4Y4v5DmYF^47M!fWQ_~yk(c2opF79!6Zms7;_~^6i(LALDPvzR<8p=AtzPY{Gw5D!#3r^NPAbq~sY~hVM?D_dR?4g@YbB_NltSW=t>ueH1OV_@w`no;w_xH;R'
    'in+LLLSIKtOnoD8+}5yTqD54*Y0UBGCR{^d@7J5(X5hDAV$`laU*o##t42>(ZprTf+uH=D(aPS}&TdL>eXb<RZ)_ni?{<IDzZX%=%E?-5`VBp6A;x4mb1sS6{a%)qY@Ckg8&T)JmP7!X'
    'pBuAe!*)ni-4fuwg}ks3U7=TVb$;#;Z~3uKWPO#@!#SK-Ws{CfCLp%H(fwVwS$~1Gwxyr`M)&u|7SgvjqK+OR<5IH08Pe1rGosGZZx9I)-O$@UYf^7^b|%H~`36j4A3FK#ZG$vTj`3T?'
    '&ON?Y?3m!PdUI*}3e#fkjj$tQNfmb5cv|Z|J9L9Ok*;ODgk@$k$=j!r$U=HO&0fq{aNahktvP>pZ_VH3i+&C?*3FXWIdXN}>Wi%;q8zTbjacE{7&|>z{?Y@Po3)9^&o%H^jD@lxHZBoy'
    '=Os9mM|&eUZP*7BI@^s!Br=s7oHcIn2Lp+J-zbwN^31IP%q)rC2~PP9h{WZ+;1tc}pu1keu8ow<;B@b|ZD<ptiSC!@AGhbfq46t&%Dqk4FkC`PTxl6~f;isl#NHeenG^AHdDgN*Y@X>|'
    'l2EXMQy<^6tm}?8Az_LDM6Qop_4M5OF&5HoO;TxR3s^OgUi+DV{5K}z(d@)bfa!Hx`;8C3O{GHI$3&xpsar?)SW#E~67RPalhCJ_)rrM<x!g8#alUWleG}WTbz%)EugeCf+U7rf^lFc7'
    'p>=)Qi2WUPb=}59<ELzg<tkXo&y9f67E-L*YD0mUVdwTnO=KkhS|8!D-iD`%Nf=cZ>QKuMl!2&58X)-4Ho*rIib`jGT@Ug#+}E%(4y3!T^RBz!*gY_D?(3N;&+ztiTEjfeR;=0z7&XOp'
    'ZG5pHoF*#4hD=#4)XfY#2BCZs5l$h6NAuhs%@&$WNYzb;o#!|N+x#QGfg2T3eBG|~^z3W9b|{3NLdu92SGUEB@CL!hZ(vUhn%4@qr@h*d%5teO)9sD0bJ?n$R3492?c^3WV&WyX$H?|e'
    ')pXMw$MKi0t*&xqFTu{g6E4->2s`gA*}@x@j2@o$>m%(bfog&@@h(hhEwOGUr%*r)+nh^8gms(M8S1ZfRN8pV*8cyHt@_l8S>&9@yJ+;9-qoZq7*ggME4~*};`^0MdAB)|R%;6v3PqaU'
    'sAM!Md?esp`v%j!ywN~izjda(%Plmuw=Xxp?d|&;)13`JZovq)=1Asc&uw0|HCY!NOxJEDTz3FdzqH~vF~YD_G8V|mpiOf->Uulkj=(f1H_{w^ZeE<;SZ295LW<D^i~zPGoJ($|$g3$j'
    '<KLd#G!tX_bYP&D32uDuQ<=MOYY^yZpYFJNE$cxplGxu0DXqUPbED-vMp1otc`K?fZ&oSh<i^^4-%Xg0iL%_O&7*|6URU<gj02xSN*hOfTeaPse{Ux94!gw;DRuO{Zo3T6H|QpH1#BB*'
    'n;jBK@7$gn%*So>77H#EHx-z1u<LfPuVGtd8B1*$5q+*XdKd#^0}~nFs8Z_Zhr#}xDy4oN@0c_c2sxJPbCYASb%RF$Stm2m32I$8J{Bd}Y<x_5@HXf*x8rdQDJDrIeH(?i@5))>?JC6>'
    'SXs&j_xD0dGT}R>;ED~8wj>328u2&>m+N*8u3Jd4fHXl@DV~6|-In-9NOA9ml<U^i(D>x*mh#(Hfs9;I)<WhHchQ*^+hwa#!W&IZ*tXghn|Et!Ot^O4cUeZ`V<;rx0`=T>P?yhFDg7Ou'
    'NPQ!uT;G_bXwq-H_Yk&;)6?8)7ZI^r`JB)Ec1THYhm=jFZgdv)kvHb&-uU$PxNlOHla>8el~V1H!VYr{DecXW@@AD1O@eK?0jOLzQMdAKv@*5a-YB*vG$-pNxtgVDpp1#RxxLZ&gttSA'
    'dt*-WP>hQmZzJQl&*)f{`{zT-W2;hH&(}@m;j(Xq^7zC(t-q_^-UumguC?<Uo1-@X%QB7pTuAx<8+)@|+mhuv>{kpvtDu>Err!MM&zSA$`#N0-1Z+z-NkgPb1GXiRHf_liK-m&#(=te1'
    'L;M*PdHLjDa7L_CRXazH%@ru%p!S}7t=VNpGh)OD3yW{w5tL%=ttIP?5{FCb35^>Y0vs(_Q=yX`agzQ9M*X&M>#li_95G3y%}jyGv=;5UuNgUiWi^H$+6!(AKX^vN+8}^_CrwaeBAUO6'
    '+CK<Ca*Efu2qFnTXurO}R`_O?0){dTYXk!vMSS93fN{S=M&r7*yr4~$Wi%+Pl+adm#{!dEl(qT5R^;06`5YO@)!%0hN29IChVbJs*a`#V_oiKP$5xP<Mc;=|7v7lU|F<TC6PgUT2<GW~'
    'ayP<(x8X<=Lc47+*~9OJ((h=yL7h9RCRtt#R7gw04XZFAv@36rC(x^r&fB=e2b1XqK$US<IBAYne2)9jtGgzvvM!fT9+;|zBJyp+Ojd>UbB-8D6XjQsP;ej~t{ruwu)s}r<Y7^WB`gV*'
    'a9z)RMtm|t5n1K?c98EoL4>^Ddm4Ajc6tM`ZfDh;Sy6X0NOxdgsO0epblNRR%?U{jYmlFd5mKW`0cte7pOa}7ZJer0IzOq>cr9lEeppRNh&xu%BOGFe$yVf3#?lSMx^po{Ahenzn*TfC'
    'nvIre;&K2|y3oq6`pZ1}%a-rkij|X6`r;|0tl<@)p_A5MK-!VwuF)pAanWq08-f*vD`}U@-)$@WGPk0)47C2`zO6Vhx?svg6>LR|7o_1KKnrHsy&nTBS5PH`+KPkl+(=(iGh{1^Ap+S9'
    'wxStq#jHr3FL!O*=#e?5N@Xi{GXUbP07%{q07wF!n-CKk5EE!zk=qfE(Ka5TSy>_*k=IYhmPeI~?2c$gHXdp3>850X{;m_UmA>FSM9)5Awo=lFgZmT!1*MwP-exNjwG|8qZTI5}=+>rl'
    'S0G!VS`r}fnqrGP0ICTx8XW}z1&9DWjD1b}G)^sy+SYQ%R>Zla+r*-cPiWh)hcUH%8@Y#RBByQLd9P#WRV;DEYN)>$<BH>vxT0U&xF@Q6Y>vp(W=%&h_4kvZ55(V?Q+HS*4rN{m8UHZn'
    'AarsGMM2waD`@F=E_AJnjBy$1oyuaRJwV7}z3G$R2|u_fJ_A5t+6k3OO{9^T^h8@^Zcg4|P1GHdp`^P`^_TAO$NGyigdZMF3Sp8!_#yuHilE8_;0EnH40CAF(lvTOzbfJ6VOw;$DwNP~'
    'g4p)}kkb%;7(`c>)4&obgv(mHD}bOP)B4M?U3u&ckKRr^qhM)ILsIepgaS{sr=>Xq;ca4xFyh(%XsQCxD_4c4lFCM~G@o2mCLPT~%k?&?1kRd%@zD@v49i-I2KvVwT2M8=Y=AXZZYxN?'
    'U^Li@vE7D37Qph7;!?cE;!@eM_#!#yXe%<p8cZ870}#sCVzY=drO;=TP+00!p(O{ykDlaU19m(O;fDn*4fj)(NaW<YDS~7n6|TisyQdxL*qh2$*lb08#8%9ZMKuT?fXW_)HIg~}*vw6S'
    '!5Dt5#3&P_w3)*Xi>N{2dhRKXQx<$gZaf_^IENoSnrzE9B6nLd@ZPI6{0LB7S-nePENXg~K-R+#zt>R$Vh3#mN-l+rh7PX7IU6h!StfJAB<AC4Af9bFf30V?<375LIJy^p?03VD^)iGX'
    'w;IhI^kZiod`pB5zPMA9!e;4k`UlfySsy`4Cp(-@5aleA<&IN4meY{YI5Sd8Gn!m-kBr8!hlv1F_Njfq&1UZQ1*@{gy{CVm^_L8_+F)zVtA<)FSLEz#GlE{(3axqCzL%hVuig(oF6diX'
    '+jWi1@Z>KX>_{XHkWR)Vh5Z~_2pe`B|5R3Bi}g_M!l*R|v=yYPvKws0YLFsW43fed>mBQV0LjH+u9#31v>h&>aNT~ItE&(;(6+nXP+c|mztq6(K=*u*{<O&KK)wQ0Og75dU_l6B=239~'
    'N&};l7GN+SEyA9LB5bvV76xW%NM>qBzB{JRpV%Ukwz$I>2160{MBPe>U{{D>-F@Aqv>Rv}vq_<CGPB^@UdAM{Zb<Do*CjzGZ*GQcr5PrzCR-+w_)LR-Svb&-q87RBH3w+92xiu3F_??X'
    'P+;|s6-`E6zH;NB+A@*FNXGEyuz`+)(jpKP{5(uSU^0@o7W)Twfas=`SxBUHH=aR%;jr|<(TN7#@boJh7m9cH?Ep-bqB`EeK*l(+6W_%KDDSOF;f@j#PBdU5A(`pd_LmBOwi^)6Waxu)'
    '20MUFD@=ep*cwuJ*ua!u4|69zXOC~^c|d4aP!r9yvy4OS%Wb5_ov9_&95x(gJCKZafTj;?kCC=@#L79<lTtFmeX8e%L<`nJ;ta*pYAT+(okI<A+aTHA&%1UYVlhOjWib9@v)BQLm5y#G'
    'VWj6x7V1Gfz%YcVXO?uMT=%uE!@`Ibb39NC&1)7VGiQhghz7iuIcPARtuQ;#EmS@SiTc$)M!1@_5f6?`5(TnlpL<=$R<isJt^Ye4)8e(8<AG?F+92_Owr?M!!R0UlqefUNo(m;s()N&m'
    '@c`-j*nn`wV97EQI77+%F?K%qak4EdUsS*kXjl=cP!Ow7K<hje1Z!vqLh%{eIxNbF)qoE~1L10=9cRq}<r`rHrf6t^5$b3MQmM<bfaK0@6+f+~x%AM?0l$Y0-tS=XFifD_Zxd^jCDqz;'
    'R1k3q;Sok<yWqSz*;rDIGb&ja4=V077zpMK9%o9!G?K>|7?oUIa2f=5+;!jSy1&5#Z4FVD)EMyJM$X);DS+Z16<m%6_Vtwb=cN=#{8!M@@jk8N+?rdt+#um~84~|$s40N(MGtIKI{|N`'
    'JcRY!%H|$U1Ph1fQhqh0HfHoK(~Mr^YpWmSYr}46Eq8_uZg1M68(jTu1An{PHn`TX=SY4(w=<1%#^Pd@p+F%ld12$C^r09sdS_F%fkFTqtPr6klhq1VbFBcTcWGqgLD(i6kUfax>9~gm'
    '8@#VOPzg#g8mfVZ!GkxO3`I83Ae~`@gA#fQVUKN8D{)k-lTNO(^PCqdM|1Y*@E9vvN4d{k{Aoz$-x;EBj}90`h2U)NpUOs_vt1OznISvm4@f6}f=>QokgnQnl|F#%C=eHB5008u%@Cr~'
    '3V^^B+t|98Yc}wl%RF*w(xL$mF4k)s%VDWx4AIxLjDo#+0W6LZ7nvGfPcAlK1z3iMT0(Sy?iFbV=^GxRclVV>6~k^)$|GXDTgxEEOE>u1-(VYNXNqR(eI{YDkduQMi`&@-@4<Y6rklnj'
    'z-ikxWfIcn$AdRC?ME9u_;oV{4}$rA-g8{s-!#|m)aGW1262`ZU<AM2pC?dO1DVI&_wrQfp{Lg67(t|RYu&w*gX0F5NbH3C8f$Y*eqqB6zQs0{9J4btNJeMF;w+5}i@}3qZSGie9-)J4'
    'IjEo<E6?#!C0nfN004h8!}5U(<ff3JxdWx=$T*XBVR?=zFjO-f_Xw+}9O;B={$_;bi`5h~K0G8Y*EWu4S=aM^dCqV5O+oZFQ-Hpnq~bW*TNoreOjq{xt|<t#<(g`8V=&J~7F~u01Y`g*'
    ';qLped|JFATVHM2`fAA5S3`LYH2n7-yPpreZU3fpa=bmaxB=eo&2Sv2?VX!%V+#0fFyMpwdyknQL<|eCg@s7s91uy&Vh9gLZafU;TlRHiAm6BSmJOcF($>|gsGp$jrUjJ@1(n6%>zhrE'
    '3B(ZScn&wKqD&RH{r(20?7v+78OM6Z4K29`$APccqz9Vau8D`^mpy_+HU{&n0Ft8^g7Tj3W$V=@hHw~sy*F%dfa6lXhGiRX?VuV;IrIhZMlV^oc&v=e@-X@NG-vC}eeu`?Lt53OtYA{;'
    '2JbQc6`@-y(SjOPh24w_2GvZkS<M?9hKUJ;1nlP&3`9FW7t2JRrhz;SN;pz5eZSxAQ|<@zfkSpZgGOv4S%`Lvfnc*5JossV<9358EKx8hS5NDKVB-xQ+@cB#!8{$E<ITN1r@57wX6w1O'
    '-S6<7u)%9C)sNo!20T94;N8ooaWnSQ+U1N+vj;aaXKtc?7Q*c@lNe~94%b~|jf9{Mo%=@F#^L7MY7m@{!8XGJlX@m707W%A>}I`h2dKz2h2@KZU=ydp`mD{E4R+wbx*K8A2E)XzYK!D8'
    'h4syV+MznZ9`^*cxjOUU2`X!*<5M;mpHj?&Cty%<Pk)x9K>7m%j|Jg@2JO<!s9mY%{$FF=ZFgon(AapPc|tnZRJ^Vlq2HjP9XRB~V{3H24En2^NmJ1+_v3-vZ09?6z!30LaF5PAHk9WM'
    ')K)!Z5Xcx^Pi?|vIK{RY;sHaze=GCdw*#j^{VW;O&oCY+Jr*B}Q2vny9KT!#h^9U!EkY#A4s-qeFvt*LMlYfV5kwED9q60Em(hhDD;q(@GJnprJGv8w{^W33?Z9^M2Ant=mW$4`O6{uK'
    '*steYF_h`6Aurf$W%_17_HaNRE9GDJ?SOlfhl6TGm%$ELs(8?^M;q|~<YzJeK9gygxhQ@j-p_e~8|?rcE(5)IlqH+YzP>!#HIsoMLdRw1-Cbp@<t@j0zuDFyqh8v3Gqm?6Gb~@s&9+3s'
    'R7hwGpgAW^>etxc|41}l(`KH_uo^_vvq9^F1oLG}6~<caIPsf}kV7TG(&IcJY^~|;=8bf&9qXDww!A#2JeDsmXPI${L_1c3$NAxM0UpZzbM=j)_lu#~7MwUm<f@^(zL^oZU?#{_v-THm'
    '-n6XCICOoBFnfg#opfdg9gGf|*4}8RJm0*fZ?Unr{ZNc)_Pn(m@SWF+s^&dP&tq?MTD?J4V{T(<^{Q>;&oopur*jPea%U`A1<3yH&FiQ%snivF8a>t(7sCXE6HDhJ>;$bY4!tVb;0KO='
    'BXD}Ld0yDOECTm1O_G+*A<ORjU|%1WRlE7#nz<mpnrE@m@s4yF>|qcDE(VpYX3nxNv&g4aWoxw-#J6bX#zgE}_Z7t4SIgW+-)w#B<vurNEry{a@jf@E(DXU>nCu)jUAnoI2cDPlULYi<'
    '1Js;BK`Yx7wCbdwH4nA-cQ@v?z}OL;ySl;LRT}7~(8K01@>iE^1-Ap}Z?B;Wzi6Nvwbd|G$eYX4bWT~5ar8j;+oO?dx|lU}gPBZz-j|734dv-b6sVf_V_Dg+u97SjiKN?oUwIg^)M9Q2'
    'TMZLHp!6)tI_KCi6W3~(@)K>_Eg80(yT9FBG-ROFEOxz_hiI(UK27HhLo{GxYKhfDiM5zFW;Xl5ecqT1W#W?osUN%^lYQF~$i5{*IVl+YV6aUFjN`^sfu;ilnht}AQ@-y9`DFDYcfU9K'
    'xPZe(*LA<3JL3q3`NfApb(U<*9)YD%oowpl>Kn6fUD%kbAwb=s4Af0S812bcXgRpbOzLsw+tuvTZTS50w6AeY?N1C)l}=cIPKW`jSeG&L-ILj4mSX06?8cFu*}5?wsq?ZqI4G!6kDh@7'
    'bPnAaRPkxn_oPi6iS<xl&5eE~=c$R~sMy2-`&XK;+*mPPtDziB`>Yk2+X0!|430Gzw3SXIZ4yG}M$n=D(UDf~aR4ZVZS#GndC(GVi8+;X?B_Z!GgX7Ksi~xDfW3M4G-U*+Z`zFa8Y|3B'
    'vmEAmcBiqiqCL7dvF5^)$C{T>*RQl4_NE{s2k6S7$O)BmpPi<FYt8|<25f37s$B1i8?@EX`+QkzuQ+*%PKp88R%)*v24SVcAZQkB(JYL}q>(BxoVVRM?;kRp!*MO<NVQSKhQ*&{c5@R8'
    'n%7fEyJ7`igcPBU6NqPK#HMbKIm8^mAzsE!x0*K{B|!Et+n>vrgh$jK>0$J?jeoQ5_Z{MG^Nz!biGJxiPlXdc!v@5yr5Z{q0Rq~%hXo{6{r!@P=MIqx5GBwiWuOi48T!`l9v|e>4O+)H'
    'i!tm?y6-%87P#(>#?FFBHO6a9bseppzroIv5a^oD45;}w$#?8EgN(*S$IvT^1wE`tJnoz9aCz)TJkCeQAuTWti3g&rAVQ!UY2n$hg(sN<(Po5hjs^Cej{6GGN_-j090VyXrw=g7EAEC3'
    '<qT5>Mlq0Fx(OKT*L8usk8ZlmOCfG?adh~H!wnVU7DlI8gF!sJST@wE@!msXPk#x=sM6EUV67Ww8a-+$zd$J;<T7Z4NoDl3Jr=YF9nKe%OlW+t<+PU`vRPPTH!9~)WnF0^Ed`oLcQfST'
    'A+uYfZ)4Ga%gz9~WLxQh2y09Oj15fw)KFu8Ikr&<ciZo8s6f^DD9(uzmrOYaB1~G)_cjlOESmm;uLGp07Bh>6M~19qaN>rV_2|yk8X0cqeW>JCXQV<FBOUcvAFJhUeoTorXB^nKnmyFs'
    '%me#SsYYn?V>)&$?!Hn@HVy*D4aFK)%Uvm|0O?p>x(ykhR#v}{ft&}5LAy_4$6$|clf|@678sFP+<78)b<h^kz801|hCtt@%}>N~CZ@U={EjydlxYS*r~NU-wsOJr)zb|18+*X(W|n46'
    'W@*-FkZP~@6R2%9A&NfP8cdG+;6`5V%fi5Jq9Yp)po#8B2moHTW`HbC!)^+;-DJT4IX*8)J^-P4f2`rU0n`uxj_4+{KY-C>x@L7c>j7zz@3(-h9N7#<xJUF4k8_0`YHZg^)#`MXgY&LW'
    '7r>D%z`Itni+Re5yD8_MRyv6njx)H}{e%ucxxbs-Y12jDroQa0Vqdml>H&0g(Q-DR?yQsg1nQS~<`q3NNF~tNtQwroZsu9h*lZQCqBMr#D=K)iPKRQ4I>|5>Ae$M^-aH_6v&Cj-GZQ~J'
    'RGxSFtKoh!%m<;<43i<**=<m{B{mytPlD>f%(0td_Bi#UXC5&1V>3`6y<z^~c6a@+7s}+a-W(cAwVbxGPA$$Aj6dt+qbWS?(R24PF)c#cRyEbetUaWJ9^o2`&G?6AHU7tA1t8Z?I2M2!'
    'j^675$O&9?18X82HmeS+n!?)i^b|>$8zjsN%m*g}_u@V+{?<3mxcJ*NeDi1{y)c(#kjyHE#Sa<BdiYWXyrjoyhgBoGQR7dkv)fD=nshBTYmC$~AYIZ9G9q2)wVIKx#mr$al58vIFt8p~'
    'Z#MqXfOG-tPkOFKX;go!_1^DMy+slaj6WkDY{U8&{kb^yGWY;9Y*jmRJXLVefv)(K1N<u9ryQVcJIxV}asB7Lbe}vr<W?S8|Ca+d!DlH_S;c5@6ZMgKi~fu-ZxKo-SxnYgh-oXAP%c+Y'
    'ZiLqk)*-@_Sh<$^9$gv-y13;qXWZGWu!@>3qU#OAT9#s%rDz<AguR(eaOt?q6WG#Ru7o&i4c<T<w@~IFm8Luym>JX)@*GBc7y_Rq+TWcY^$AO%L&4Iu^lusUek1AzA8m)Je<3_JFlZ*1'
    '!VE!4h3W>{9?{$(wb(kOG6isH=`fmsS&BGyUv}&eB~)1dIwZ2f{Ar6;NwkeJF9s+H6o#2@8I<ewO^reOerpE3!+rsE5p8Tdp|SBW*ng<>ZRzM+{b7?)x9*!cs%d0ZgDO=hyf?7N!H`QO'
    'h-zeTb{;D}nak?x5TemJAAYs1>Oxarn$p^%n#-)j6%FMEL+~FRooaytGO+KDvPa_ms3y;Ho0CFjoTB=k9Rnw%7<%M)LsSnPI-4}RhjCRObT9;6|BcrXwswt{vs6SrncnPTF1LYIZ}mzS'
    '$RqI)Z?rnFJ`&YnS?;v<z2?nq)wyoG`0NTk8~R?m9o~F{iL}u7O1Z@T{)o3Q!#-4HF5DmO1byw2i<CU(BC$;Czh=m4r>Mra(h}%MG{gE&)8wPJWS|!o^W-Bw;*iNM#Tofu93cOch)9K5'
    '!hJ2}TiIobY8WfyGOm9rzh2M2JxAkt@ySON{7Gj1hBH8#_5S3e1uI`9^WA12A=(*v9aY?~`|RI|gcwRbM<0>V{!^_a%W%?ch-#oSW$XD&^Mh5d-j3>IGu>jpKP({PG!RC~;ACCanX>Y%'
    'mMDZ<<DX`Z>dl=gEm*b0H{dU6tr_NOG|&<knP!MK!V(PjKbY))+V2;Lp}U%K+QTwuwbR-zr~}q>ngengC?Zq)4^e%O2iEfdQq5)-=CWtCAiJkpg#aY%Xw})sY|gb{-5<0wi^^|CBdQav'
    'sE)J8|2+N?%<BToYcnYEZis3Urt4-HaeESuUtCvUB)E9Dq??@~t33#+iLAU0X|COl?PHAO9Ik&NOb5(|d~E$J!`q9VN@tY502(0Ykuo2|Rkl%_=~z}IgeRXs_O?KwcCA+!UGDl#d&Xqd'
    '3D=bBP$z3vdtBCWZ{ady^_zj_eHaF|9)?v-M#8Z|?O3Z)wVniOJr)vOCbcS9u_YMhH(6>`6Q5@h!9~BizPA0@!;dB2bO20)%lWEa4jD&2^h00KFypKdjV8qNdEYLRVxv8MbjBI6>ODu='
    'fkjsj-urhQuE000W<Jl#`8<82ETfKM*voxARUDu|h0~*9o@p{gHJTtlu<DGs4I&n_y?r+j6?U-Ltz1x=-wj#qw#11<J+EroYrv-YL?9~E?Yu%5pXC9=wW(ZEv&JeL%~h#H@MT2cAL(fA'
    '=NeIiTrM+KvzcQR)LjugvjU!pR-Khr(W*20^o-R|2Es@`qY4nKp#tR~Ru_M@j{XV}cxu%xSPfKQceku9j?HV8Vl}njKIHW06|D5LhSRKAT@__B*{n>Ot2WV6-GM01r&MpNw40CP9HTL+'
    '@m8#|E!Op)X$4kg%L-WRU|9bctFwVt`~9fK6<e-)-i_5GV3o9a4QFAn?ig>d>dCPFp*2RC{3Bcb%!_&bCv&gaVHoxV+8|Voq&`-q-JwbwXa!c$3lBqr4r5faS=WEMthwspjrPA_^Cs1('
    'gw`0!(q9c&%|&O!?G1)EjG9_h#u6*AUVIRA1tM12TrHrYvtv}_ue6LE58uYp-dX>_u>J$bYJ@O3Vl^AB)k@7Sf!Ih)2IW<(z%s2@u3y))l{oTht{5Kad6@^BI-~s$=JjvJ>etg8)u-A1'
    'A7Eu73M{iG%6xzQ|AZQk4KFkO9<tiFcN;v$Had3aVLK)pY`Pije;{MWfggC&*0{6&PZZ5q+LA}n3@-21T1`9DLpcMd@9Gm~iM9e*ecu4?C=es9gjb36TpIuM*r%`85if}ptE@eSg&b~;'
    'r1wO6!z%QEgvGl4YckXCn_1>G7-oF0hFWbh)T$O+RtvSN{RnX#W6KprgUUON6}Ym|(9Crh==a5t)x!Eu?&?oyM0IZ7+cZ>b<5TlIHW6QIxR2_r*zn6nX>+We&Ap|)_UfBpN^{tZwJK-U'
    '=r(f|>S|_S1_J{#8Bm>Mu>VBIo6WdiW(NK^93y1l>QIfBav#;Xsh;0yzd{BYi*4xeh;&pTaSh0Hp#$UEb@Z(nVyOM%-0mbSJgNcP35M7vTI;Zp=eEwJ6;vu8<so1l%2{~`t692pjpnso'
    '?@L%?2O`zv1Rf4mLn7^mY%oN*Uxx*Dy=Gx!quk=5yF@bkkt<dG#6uwLN)M7OyY$QKFwWRnYpjK%@oc2gHqS8aA>}y3G#Ko*Gjj|$b9nE;Em%8et+CQ-ls1AkXasfU*$Nk*t+4G|8ktWQ'
    ';x_s03t+5R?JJ575h3Veu-h|kBU2976`K6RUEC%ehP>4q>^9`B!d2Lh@oyr^4Y5j-H}eOY*=}cpUTZ@B3~8I?95dmY;EV~%pKLvlYAfId1e4JkFpL^nD1ShSwJ^%Zn`4q?w^mxyX5fz%'
    '118xFmDWf)N5YXd7+?u@o2j}&SD@DAM%KeOe|QIzPlm22><VEWPuXm@S2NxMRn)%5L`7><(JxaU#}yagPx7un((Zj+X1nc-P29YXgIRcvOforfzP4jp!pQairu%%yZUZ--_HnoS`6g3n'
    'WOh5<?RZVuzzqgXMauhH4cy=r?Y3VI;1+I_&D$;U8UWvF4%sZ5UqIgQOoqBYx5g56Ht2k$syH%m_8cn|S2C(+r~K%OMcyx6u~dz1Gf$@2fz5se7su!-R;ZA!{laP(ZAV)S2>HoGw(~wZ'
    'ooo<~(wP0BHSX_phuZJdqa^0K!XAo-9zE>l*rErH)3<)`srr-mZ5=bA+>$xcC<dlhGgN;b>1GOUEszQ2N7nYb7g*aweOgf3eF2o#o2~I9b6k!!V@0W&CzK^ahFA?u#nTXJT(;`}{k5&!'
    '`G*;zaKjxS5|;t}gD6^ckR0eBVH92ZGfW`*SFOF(Tj6}Ia|s#vTKPV*S1*jBC&e>&V-e4tN~8;qPv2w8>cnmfZoH4o34hSFP4&?p=|UxZMSEoj&<|A(g<R`G^n;DnGq7;oZmaAV*7iBi'
    'M({8yt07-evcD6uKTpJFF^gOv(q?_rr&)5@KU%fNVXtjQKk9hi7Wcbr+b?`VW!cUxgGG#H)|OF!?=~ZZt?jA4<E>FNM?a{b<w2y*SCBey2J~Y!u(k-YN9HvvO!jw2(Y_gUGZGp0iapW$'
    'q)aY^zJaehMcPad%ske-@QVE2vtAGO$-uKMpoT{$%5iz6*kiZ_h6xvQ_vmSqU_CirM{tsCUE7Z^Qdsv8%8B=gbIk1Aj@_eFc;A5Rg+e>5rzvmeeN6yhWGR0WdY&p)WY~xq$o}LBU1Rs<'
    'ZF=~_xMh!f!iLw)+!?*|Tyj6$D2o>kZ>Y9!2D`mIVz-YA@VcGqy-*1|V=k#(Y_@p2@VX@F49aG^y&Hy#0*9Q=>Bfo-lhe<(YJ0g~ZM1YoLoQiTkBcLqUKX|q2oaaod>Q{H@`?<LNgAy-'
    'b}PDF7cgp|>xXL5TbNYITuI-}OhVH2DaExN=69}Uew3$?24yEwB>_6B9;=PMXH%o+YZJ1^)Uz#2LT~H(hpsnaK#dlrU*7$$PY3-GnkQb6C+-H-3()eaOXyyDoS+xIxucmYV;?fub+kGg'
    '2*`^kU(u68E?HYXDyRpS%iPh)<8A2{KcQQ^&TE_XK2-b6S<e-E3G;+&f3b=T*lk@&C#<AuV2Lc#biA4V;qSNVV;PabEi>7Qc66==)EZf`wLiWQ-)j|Ff^l8ev7&wJ2%Z^$Q6~M2S@3$9'
    'W0GvhCF^9jdq4_yd#5^eXKBs>)AKZ|RUF27%I1*=x7ZlhHjT^^mr32rIgalw%8z`g!5H@*m4J7&*zL_AuGsFcZAcQS+}+$BO7U$J;O&n(jM&{#L0no;qIy9^2D+8E-Sy;ZV7H!2G*{A#'
    'xf8z`s*Sj|nFcAh+tLRYpbw5>fK*&J7*#`0GiNWF*EWsJX?IV#ACqhrb}J}R(6)v9Z9B=`x7%(eiBooKGGKtvxkJ@jpaZU^?Hv0<{kNf1lie0NYKC5$+r|Im{+xdNy+8i(xBu{`>U>1q'
    'g?c`Mg!{At65b3wKH0Dfb~6vqu191<RCXGfuTiEl0-8fB=@eIVd^lWB@ja+U7Q>|AW<XSM%qSC@NcVSvzrPE@OqI=UU5{;yGc)M1(Ed$S(Cy!{01G}~cYhBn<Cy)`^WwW;_aj^s!bz+1'
    '-L8}{W}P`L2LASbUu)<n=B$&dQs}iog`8RVc1c(ZonPi&`{1~IdaM<)=z1A+p%DXQ*(=upV--y3U#8^M`*SgZVQu?a(>+T^`lv(Iio1^%W{6&>$~5q)cIQ_q+CSvD?w5Hq28~{%|Mxhc'
    '{}<MF+m3o%FfMbQBJ)x}^I84sytbJ-bTg|%6Rs51k!a?Q%R<%Rw!T6ji^h(7@yeqg^;hu*b|2K-g|8N%2Lok)m_P)^+iZS103g(2&v6SKMz-GXxXd0|*-Oc=V!85LOVT7i-eAmT<)7Wq'
    'ao`QzWZuk`I?T13MwqMO$KB}1{c6^8i{>6N(jz?fEcMKRF`!mpK!NfJCFA+~kX^v>6Qvw=DF3DFGOXB0v&eIY?jP*`t>H*$tC6$XJuUPq-qe9?Hny7Cef~bO=axA(p1Rt(<s?ybTsTfb'
    'kUis2p_TGcyMr(5(0jS(Z8P(lydmOEhWhw!m==`pOUr_dZ9R{7K<bzT^GPd~!{W%g?pKC!9>q``Jj|_#tC`fX8A91Oi@}Bk0#pvKF-mGPFU7;??pHI&TpyWAe_U=X<QEjflvh5Q7>~&p'
    'b@#_KxNR;%`<Xm6L2zStE!9J7v&!o<;&8jqFUnA-&V6IVHu{a2&67a+?85F3+E}l=b%)(qiVd~St^<aAxo;|xbFX(P*NCBR^^v7mD%4P})i`Y@1#>?j?RC{q5Ayfy4D&rNgVqOHMV92}'
    'SxtDNF=rGym_?idSVh*Ljg*Q0D#tMd{Z(FI6??>Tj-g$v(YzE7t3W~CFbP`E3xtv;fhLg)^&l6@hhs8w1#Jlwi?YIqPbN^H(SL#HKbuFKpVq-283=57Ju&gS!eJ<=d7Nl7)6N_;lnS&3'
    'kWD=ATSe@rR;2_Oo^xe`RfK9nJNLYdn99D}wF0UYYl@eFnYJ3H6*RsS2`a@iccy^ajJ-?6Tq#?v9Z9$pRc`{YjA>edWH%YI8^clzmZjLH3<#ukZUbK)wm&o3E^i=`d4z_RYYk(f-8M7X'
    '<}xSR76LGkB!$-N3c!1OY9yoOP=It@M7smZn3s_NY<AGunFj}C!{8WipsXKrDRz=jfhG!C(i#V$vX0L6ypK{&y12sgs-UQkbtut=TR|6&&hYACaQ8)H$9X)>3Mz}iK^taRglx^A)veiL'
    'MPe1HhWTPfDV=$Sk(;|G>I&Txry+yJk#h{t0e&H);GQGByyp$6rXF|p<hnYadwy~q$>5;VL>*tR1Or?^6o?9sbBX5DXO9gOJcB+~=k`&|Apw}vmqZ8$ED2nSOzNTWA#r4kOE$-fWSpE1'
    'h=K+=f10Hpjz?zcF6RZabS+X3yJ0CJL50nAK4)RsX_nT=m=)eZ2JMl$5DkYg#(~u^{mld5LvcmgS=qA`e~lfe7tf$6m{Sd1!__da^DxJXJcE{yze31wWO`TgSm!-h`P*m}sajgXSTXo@'
    '41oN$88YZL&tsdg$FbT@8*1i3%$r}q;$4Q3JzzOSxDW8B#&JbP@Vf~?m`G6Ipy`Bh939JqyH9fl{iwwKME}@~jgWSNUo($mfV8C>`0E^7gZ9-jWMsv(g$#U!(Kxhkw}OK%v5qqo5|$Bl'
    '<`roFE(I~etAgrpTA}K_3C>!_$xy|advddR-m#%4cjDu<dLCn}yEmRevo0`ihPYX*c*w+9P>edw)fTRy$C&@1SJPkVR)8Pu*85#8+jZY6DvI%NDY6m9;|OngT&X~T{V+%$1Vekch4viG'
    'tyqWEDx!cG9lZ*&9!maAK>l5<4*FaklL#J3q~(gv=AiTAa_(`2eXhk?_-luO@Oc>IWeg5Fz!+@Wfijk}8HX(ugH^;i1uV6Rzy)$8<gu6cYO9%nf0{LTL4%r3fs8nVVCF*j$H1JK5ybh-'
    'jOXKRxMHJ)KdP<K%=!b(z?y&zTDkXF0y$9YnK<#wFamh2wy;JgUkr^-76~J0(B7TvndgWruGQS=L}NwC-bU$|kd|m5@Hhh<BAFd@F=x<$OV8yKuu=1ni=9%1mFlno)dA8L5oydLopP_x'
    'zC=@!fLt+Bk#U9@>*F-W(sR?RK*4LupqoH<V~_u7P>KWfTG5z1frWT+ZK9U<07SUFnWyM_!@Mo%m2N(#B>}U2H>NG_+RYiXHEoI3r5GP^&}(vWbkK)|4v`E?5hei9E@|ktql0nBY71?('
    '$Of@lNLwh83@8)Z-k;<(SjFSY=Cp+ha`u~AwsFxOZZ{0{gbbRF{@J)y>?hpE44TW*(t)1d*xGC#Q+}EuZdi)i`dFd$(XbQ)VumuXD#5@i=(1-;n-hCO2}uk%;gn$un%+GVueptubAhxa'
    'g;+D_$2dN(O6X*O%@@iEFVQW_1qH|T{%qy6+=sa1`Do#<Laey*$v#pB2F143mbL`*#N?c;vEmA8ixg}31$0rsLDOlM)sP*x`|x!_0vH*10%YF4%+3qPyf(vlDNI{f0~!T$*6yIU0pebL'
    'p>&9n_BD<&Gp93<#A-2ATk2z05#rbzSZj08&B#}@(jnY+m<3wX{nnd=Br(Q$1<a7PCyd!KRl|mqgm!1bQdCu8(83Qu64MO20dl|NG{7S@=mBcQ+~-@()s|xD^KFK-#hJmJU|xzwt60rl'
    'U@4kAWe&p}`ThP<T;qM9M)QQfJ3Dqjb)YdG42$fKwA+mFk%nU6B2vsS%QOpcm-}iSmUkM8deBHK)s_>hErnY=@AnI`W15msi5t>LtI~%V*voeKnr6qeJ+>O;*0aIlp>!i_AslA}&}J)a'
    'U10!AHK;oReBC$qQQA0@Ydy@+bTun-B!go`RbHmE@ks5MObVbe9-YaRnKg@jIgZwBp)p=Q+PS5%o)Re@xGwv4xiJO6Npni`-2wGj4S1ksnT>saRE#bnz!F0bk%lGI4g<3qK$xxgn!~tw'
    '4hlP$8uzjB(R~}*Vyb|^=+D|$6^K-%=ndA)j`eW~bRv+u5w=WiZX1Vh`gYo}K5vGdH$(h(8nRk|ovEH}z3Vg=rsvr}&(qKonhu1NMR;?Bl#kOKn{lVvbC?T=MT@1Eq>`S{2p|&8Sg9I$'
    'dQ6FE0qu^>8LgQa$6KOxnQai837z$*Kxf5eMzjS>nB{(;`V}j9L|SMYho;d?vltpV<HU$A;~>j?6>iOX5VP;YOaHdNO>nWnY3>FZs^`m$h`Ci-&y{&?``9sd_-4fDnpx!JG{<JUfm+ZE'
    'DZp}H=5GO}6t#HkM7WwV&BL(F0Hf1d!v$)46!h5K)zi6$?zJ3zUN&`_kOFk4bc|hMzFjaclFmVBW-`^vQvgzJpi{zx@Sf|K1ngu&8Er>8%udr8suG!4Gi)`=hWTDdQ)c6q=34C}?z9`k'
    'ouI#?t=&!nr0jTq$9cL@b~P-=VqRvuVK7HF5T)$&(Tf8bq??Tkx3ghklxRxie|ZC@3@oYRz>@vC-+)>7`>~m_Qyvb$VA4n+en*R6BT<S18izq257m<xHFP)6fAQwRRy9mN2j+>eYwBq6'
    'j?0--0E(N@nCoE6tmk~k0*c26?R_H(>a@nHjq#v+cv(nL=Y6NyPJ=dXoABAW&ll1JR;CBsjE-x8G$DC`<3~HNpXSENW(G9e{h}3)tI%O15e)xkhGz?3X8GFPxXd=b%-GPD&9=<A$OdH~'
    'uLhz1Fo`P`*rGXtDx!`My<mhW$cxh&>qv&DS>&Wz&;x-{Iwt#uYM)Y+e3$~H^{i$sIL;UmAZ6UO$BvUDw)40E;m;78DI)Fw*s(iJ+KDF00Sz?t63rk*_3MOQx#*3{tZ<d)Bc<^#mlNPw'
    'nRQ*pK&RcF-2-dJ=2HS=gwcYrZ->@TSFmP&NoBNV&E3b%aEL=*w$*uP$L2!!QXz#Dxg2H^doc9gu7=j0(`?NsiJj3fH##tivgud~z{W+HQ-HM^WRRo5X#zoA_;?xkcz!X&X5%tbWxorQ'
    '{SeS-B_HFA#q9*ADcJsn@a$qG9j)z=X2!NG(9C!ltXa9=w!<fYP(Z_Rr#aUuBe!O0N#pFJkX*J|v%Hvbv(=!%60w8Kr8qiGkK}W;+ACP?%P>jW8#t6W-?4{X6|T8(9Uu8i2Y+dw6P69k'
    '@?yYVDO#ZuJ~B-B2(*i4uKMiUdz~(TNyDial-Xk-nW40k?Buq=%)`UbNdUPTot&J^Rl#D`WLgdKU<h!sDTR-a5Z!e($kizFw60FR<zaBS-o$|>x5K)ucAGsY_Ib$BpavT5yPXYZV)mR5'
    '_GnwHL8}3J>nPbZ8)#i@)=7d{CtNdMMt7a#yY!DW(J%D^zq1%f4y%FI70lJ=YHk5=M(a|{DHv$U3YNHoPWamH<CbAFObc#AUI7_YD6_?)7GPqnJ!-kiNaL$CBGHbf3LQ<^JOu{|#;S0>'
    'K?4bh&ajE>r!%jN-5mJRh=k5vFh(S`nk`T<G!m}{?0YAIG9CnFf<YHyGpwQg{u(Nmxf&d(b*XLlW8G#81`VyY8=BEC?#1G{fqbNoW?(yUnKq*A9*w}Zy%{}`d8FHTCkM>66YhFGfV*x;'
    'uvTaAbm#rZ7ex=W3o?RCK``SyyLm!rGQf$@8Kfw029$R(*Wi-X4jl(C;qC!TxLjwN67gsXF6^xAfSpB1fYf4vAdJS#qos)%n{)dW9Xrfkx5PsktGQ(M)nZWLhdgU@t?kQL$K?W)S{vS='
    '4=tPdE33ilA$Z-5+LB>%Wj5DH9*u`~khCrKif^)6EM6m_7Hcs~2XBVF%o%1H$9cxu6`@%_7#N+%lag_h0qDTo>yfg?ei}LyK|&y1$=7i=#><R1pLAsix{;tUAQ)?6JDp=mr<_#-`*Js+'
    '$Q#irgSzAi-X{xVV$4BmUJaUf5pBjLYM~Ep#<}q6y)4Q}=7Lwe4-sRR7G;T4bEHhwpL9AR$QF9ueZ>SCS94as8si~e8tZXPggI*MG?d2jJaK7~BijsMG6=`hmIJJ5UFF<?*5)Yclic3d'
    '-RW1?b1HxK5O|64FyqCvEK%Inu94_fszF<)BAs`Q{qkV`G^g`2Em_`D%IajivzldRi8c8X@jEj<l(WH4ZHB1%G-UYMFjMY?SchSZFb$)xeh*^`_H{AKKUA|+*ly@9#Wf^vXT;Wz8*OS@'
    'L(Ilx^BP)t3{E(>)XLE2>A+{_?iqTdl0iW6xX;zi@jf5K8>Uv3aK9JtTF9($7<Ga34O4dz%Ql|tFzbM=(X4pm46O&j5K~91ty&lJI@_%4jBCMCA{?QP&^bZSP@k@_)Hd$Xx*AHTnBjL1'
    '>tSw0DP&wq1*zm>D6ubQ?GK7Ut3(dqyrCK<Rwje!zu68oXBHUbV$@81nAJL1R8J8qsdH^(pT~+_?sO`TrNj=cDS}uY4G>F<9dd@A-~&l#OIgAg5AijmN;4jmW|Dd8>1q&oD~9%_YPK<E'
    'ZT&*C?AHIQqi%kq`dcji&s?Qp7VU_r)_?7(FTw5Hu9!mVyRT=>&Y&Ly_)xdc>4J(u017Q-ltG<KI|5ed2ta<U;D?~|!$kt6HF(r{>vr(8Vm~e#GJHREV$Pz|1#`Vw_&HDyMQcqc46w)&'
    '7*~I$`=nj9d6+)xr+EK2|K4vr{kXn<^5o;2?>;>{&NsjD5B}kA=>Pov?Zw;m-MgyYr?*3Y@8=_LKE8Z)>sb2f$cOX&v-88>f9Cddz4$Djx&7wBhhC<4U!Q1ziXU1&FWZwZ=fe+uJM{E='
    '_Whftu{Iuh(%yV6-#__*o$C3MPwjg}5%J2OE$`A>eMi$pJo#AmFVD%>J$?T1!^fNa9DLnT;-}+TdpaFy`Qyjq#k2Xq@_c{y>G{(*9r);<9q&G9&1XFD=6d$})2ljv;`O<HI<FV6rvuNn'
    '5AO4=_%$AQ^8NFV;ro|AOb5;<HNE<}1@geIPw)3HTP8;ipFcm{-;pER$EVvD?J}5-oLl++ctMV=UvhYRyq#an(^qdoUshkq61d*1A6~xv`kpPE^+mhflegs1vmchXzJ7T_4jsw8e4nou'
    '^CEEj(;wD%b$&u_{}RuS_3L!t>+9F+tM`8X#K-sR_n+MQf*g4F^@p2aFC5sPMwzlQ9r*tJ_2gZ8`DQ-w?pc2J<>h=;Z-01krf2WpPX}IJPp<t_emTFI=g;2M&u?EnnP1KM%)RYt&2#pU'
    '-?>j8mgNcCxbD@NzJLCdy*2mc%lSdw@bsyVSK8dmw`6}lzm^`Jyk5zse)sa-o6pNj@_na&|1~saeND^i(-VIkpP4CmzP@_%@$H-Wxo*$eyYto4H<cXe8Q<HN?{;z|?r&;(_n91V;fFUb'
    '-;=lTY$<P_9PdAoBd<QD58r>@$dM;*+m0`hY_9ij!u5i_z_;n;ix11Y`5_!1TXxT$%~yS_uU~&S->%bvJ%0cF`t=<#FYfy%#|@^01Mi>ackh&=g@)q2=vP0P4wUV~%lG@M>G!e6dF7ZN'
    'O2{8R{BX<<*dKL&ekAe`uQ#8*y06d4k+Z)0_~q*xc4U9@>g`vyT#hTBPrs7o^7Qrf<-IE_Ir8%LvArxG$&qe8zqUeL_0wlxpS}80$+bP*w(!Pl=#NL%PhVerUFWy*+{F(c-n^XG-t%W4'
    '-+cP~e!jBn`!`R&e)&AV`Rn;!_hXsw@_2drXP#KDefjXLef=<Rqy72%!}qVg%qDI7^!&;DcX9Td+sijwTMJos=Tm<@Us+)D_U)4=Z<bHg3%&dD_U+eK>`;F5vZW86*`M>p`gPsEu&wu|'
    'ZTkz=Hk}WBNcD;4!}FniiMz@JOov{7{`5n2%+@{qyzJ>kdrv?0<lU#}Ua&*2UOajI*?pvkmY44r#~kmGzkFJ5$=Y-oU-u7BKPww#GW?%Dym)iGr1$kQZqGlsAJ`W@EpLu5C;P&uWqb8L'
    'W_n*QU+3$MrUKKU7sYKaTqB3}*Y&yo_^HxQz5i66coy0|c^*H#efs7zyTWI$zkljf>1sNZKRtcDWE$7J*xrTRQ)B-8)61{bzoCb&Cm*B#p550EpQ?NJfi3L5H@<v-zIN;jpFPX3K5N`F'
    '9eV2Bvk#s=sHd+!pKr7SVLJ3Azh7U3XY|m!m-$I}O%JV4{2o5AL)XXcOAU1ET}S>t2DV|JonPGBB@}w->F1Z9BU^0G4)^})hxn8pdim;j6WQZ^`nJ{U%SQLto}RQ9k#5-i?UtTIwxXVG'
    'HM>31_w`G*FkQy^>iH9QJ)xi4KYxhYA~qdbKfiyoq$ebNdg8x7pM5=uH+r%x-}eltvLi3vd_7MR3OxBCKL5C$&*mdneE0I>v)AO?u2&yEH~;+yV*2anXYXEpAwkMneyGpRujC5O9KN*t'
    '^))#X&+ziu4^PRFPgmP+qrNbktV??Nt`>5{ugj-fI|Llr^OG;{%L@{(>}mP%I=p0`iSgO>>E#P{<jt|YfBBXi3EP(+u9w7@?mxWy;Ge%D&wBsZjxX1nUt+QcXv6wUkOl?8|I`2MKlvHQ'
    'aw??y@Hf6HBJ}WA!Q*eFpa8#8++z5}f*)#%q>ZPaKIQ^`bBuZVoDXHX$bwfHZ&G9rf0e4AZv{V>w3alSFQ@sNGTvZv8Lz!9)5DD9e0jQ?h|eW|yYQdk#S|L;##j8!;uiQ-xS_5Of90Ha'
    '@GIZa^jERscconLgYKr!I(%1J%5+`J{F~{IB7S*t({+|O-CxA#5}lu(f@{+U^L)!L1^lZe;)}?+=IOGQ=_$CMF6(#y#jpSIU&wEMeqBHP=2lJ~e^c;NKY#Ntzw!8~n}FKztDo=Wr{6S('
    'U+sQ=n?L;~wV$@$&%cU(`drLmI$ce8E9K{n_RA#{{HpfzoBH|gBDp*Kqa54xbR%9<PD_|R7p9vjY5J=2?R-BMDdJDh;OE~smmB^n#DJemY5Jz=Z=A<3uRlHCU#cX@<8OXiI}bkP;5UA0'
    'c(z*bWF`3Ns`2zOwCRGTzeyRtx#8cq81Rqk^hF`NWq#Ut+1>c%>8}#n)!SV0;pGN5ZRp#SwQ=`OrYEI18L@(&%Zo#6<ilj?zO@XGrgd?X>1oq<)#;3V%g!dz)%k<dT`vKRU96K$E(Nb4'
    '-=^<9{8b4{m><n_4KAh01~)f<eVraeSf=}F_^VPT<6YAHLFd!_Vy9<QQkguY!(Zj<=NpRThT`l&@VkneJ$IhgQn(4yj9xQLS0DZK($eJr`obYz5<ghx6<6A{p!3hx=$G%R(<1C^V!E!M'
    'xBr8CoC2Nj^Y(vm5i!jVdfFVdPP?kOWeT-C#&IEF{O6X4QKHXo`rPyz|FhHkCH@OPUHdPW;0k_wNPfQ1DOPV&)cx~2{N;R0nWEWSU+wV0G(DJb>kk=kXTgX%PqBH7WxDiQ(iGIEDLq*#'
    '{#7V=J7t;DnpmgjUb4rVjwNDZQKmS*N8-zLp;Mgi({#daGp4j<@%U(RnqFaEGTwAtrZe_^K0VXv?WARTttn0S6Jwd)VVyr%Tba|h>GjMnu?I`zuYO8PpMR8`^y~Wi>&Nf<%WvPg9EU!v'
    '+aceo@BgU5`s?5R{ag9|+oxRf@+sw1{7?VgU;ooT`T0=yvZ4Q@#t=T$zp%+6{nSsv!nZ>`W&F;SThq+=g*_$e=c*b({rHD}_~Y;Y_TT=qfARnQzyIWK{`9YY{r~(oH<m^J@z?+PfAQo0'
    '{$Kw1Z+^f3|Brw6-~RZo|NO^)^;`01fBvh#`PCo)&7c1Jzx^No@BZWMl74<h->%t(MJ`P5^pAe`KmO|Xe*I_v=&%3#e<ok`zy0(6_rLu3Cx7ra|NdY7&9DC8$AA0J<;UOsU;g@!e&?_M'
    'kN-;#{rP|V)qnl#fB9d@N&mzD{OkYlfByU_deXjwL%(J9#qgl|GxTyj<WNtk`h&XV8F(oBEH6drr@!~dKmPU~{&J|~BA*K6rPLx%KC$=J-$y^BJM7p0?w|hnr+@X}GMt<%k<0LX4S)Ad'
    '^nSkhMXs>1b7i@Vo1Wrt{lVY<#s4ag^!I=F$AA5Y@&NzhFMj<y`Zj;(FMs`S|BbxvfA>#*{o8-}*t6{sXzVAt_4B}q;_ap~y<fQoU+2Bx`X}Vd1AAFPUluvkGm#{h5#~4IOOdyK<Fx$A'
    'Z~gd}zk+*_+yAS7^y9z$Gx?wY;g5!uQ{`<I?Fh#k*N2}QJJj<VIqun^B-eQx6oX&r<(X&%G#%0pk?#|NkG#x84z-%T`xZ#zq5i()Q<0o%(QA*1U3-<4*w`1gBKF2Nb||#({1Vx1^-RBi'
    'VIhyOG<|~PF$KLm_SAa@BTInXRI9Q^OQa8}$c0yS2|>P&Tz3$QT<BwHS-y=f7kREFdwLC3K1D9CI=S%M+`sWiF6vAwy@)7Zm&t`Yv39P~g;d4%FOhvp7Lsf9(wn#-PnTcOyYh7Td2vDP'
    'eJpBC9Q(e$(mj2NVoP!)Ckjhe4@n+{_qwI%iK=|a(Y2hN94Ft`&2V3Rg{@^ZkcAloSrKf{R9Sh|u^Z}V=?~ShjVlH}(*=>6E;4c=c@KenTPsmqRiTeZ*LYwbl8uoTdfnpoJ>N5O$gwxk'
    'Bk1pX*v<~+rS!#;_?i@3<k*(ZvT5qVjE9)m5(9g%S-mX3b}_Lov7IaHE0C94<hAEaw~X&=sAjg^vp!n3kh2r_#w<bKxKTE4ptf8-73d3Yvc??SokgBfT@pK&e9BY%u`IG;9C?6Ejbh+N'
    'QI`d~_8tw(R%53Uj}koFyFGmt=S6o;Q@=*;s@xn0d$#?4<R7}NWhXXfByy|rg4rgm8lx6&(8ZFvLLY6_=SvUC+FWQ5qPNwk#q5{SPw44t%JP7z$!y|99lK>0<-V3c?NZY1&(4))<reZD'
    'lSaeL!-gRHw2{xK6J_?iR3}!XF#p=GE#yoMt%mW;0Lrzo&&U*+@4m6Lr>79RC37rh(D<@3V<5Jr@%8WJWZd^xb>-|+UUm&L2B~UHMK@^9nrE^@eZ%)PMqg~-9AcMf{3dRXSu0t_@(+u}'
    'oD*vmGmStN4e;1nQHM<zdHL=eD2Puz$WxE(%EiOiP}!T($49Mf){CR2G)ufyxbt-y1duhZp&|`Ug1!!BB)n#;w|Y2!s>+geEX>WCYn8x^tOOL1K3H+{{t?$9%Wt9gs}RRh=~556ub3_M'
    'vaOlNu972^K!bW$WfOQB97wuEy>FFg(K5ZQp2&t<NpRlt@+r3A`pcJ3v4<NZ!3mxP+jY_Cg<N}<4P4ogqR|>Nv62tTo?7TN$h-3NQ%T}3wn2IZBbhC8Dw=JkL^IpIK~kZ)%A&any$B8d'
    '*k1Hy>0z)-)I57xoNOD2PsxR5!}1Ob%MYD?hFYZVcqM3Lmk{LTQu9(I>)=bG?|8LYG@<L~a*=y-U72)O^^5P<!h$~yPH8UHf2;RKtw?`WZJ}YD<oJa~r;D8HM!lGgMU=f?SuiPkfGpam'
    'SOQ%wP9jrkue_INhaZyA&wJ{Bz503T6l0e3HqbmrtZ?Chkk_=GStWsz3JcYwaw8jr#;uy&QUIzH@e|DN^jns=!t*GuC=Ng`UR(%$@?K1gr*^4H80Tp|DCj`VJjZAnD6@Sp3!_E~qR0v?'
    ')cOd*TUo*?B>`Dz{Pl}Z3N#$|;<=g0cLI}EM;E)8RL3%%BAG;^_)iue*O;5=Une(ABcd$8T47PLB-(6ky1X<sPVB;iBp(c>>t`1aOqWZNwVvrBE0SQa?9#d56m_Q|g6u}m<GiNPGW}Hi'
    '?i-<C+E)?-Qv9div0NcHx4CKdM6H=zhU1}pR>#DG7_oFT>GM)v@f60;5<}xLbkU%fJ>4L?v3i;+YSKq{qZ1s|)8yDIPUd(-CoYht{6VtgM!!(%S)MM9<^{xJUL<KrfZ9hVh^A+c$yX;E'
    ')zj=fC@{#QwxE82We0M7j(*6?x`;HaTqMG2G@4&DtmK%47(ouK76l5Z_Yr5|C}`ruS+o>sWkhTfOH#Ve>d(nDkI=WVCXIAC^>YQ+_|s4i&b`l~SucIOvc*}f&?8Q{3<l{*1wqQA%z7?K'
    'HWw`xEaJf_QYohCyKjtx*%!+*q##_+<i7K?$k3OeCY5yG#ikyfI*jf+Y0%=dB*g<0!RK6~TPUUPz7bgF&5$+JW$(X#p<j4HEC86N32gO>Z9A3|6?rA>9oPPS-RROqQxr1g0E(um)Dzy~'
    'Ew(Zw%PQ1<x}>o?%jJ`V+Vo6{D_83GtK?FZdb>q(`6W@eaI3|zFTB+!SUx8aP~}0X_@??u`WiLvqacoWNSe#HxClH(Ln^Jdu?$vm>eBeTk7BoIgx;eqUpbN<<pLiuGg&PZ#q;~M2L>j2'
    'wUL#Dp50(LwHhpu(L9R=rMfO0t&0lC>1ce}4X2!n;<iCB4-U$B-|dB`@PO2LJhh%$+-N*%@seExzA|Lxas)nW#KpmR0WfG9R+>I28U{55Pie|0IJ@^W*ILAGEqsTI`}EYLMJdwK<Sj?>'
    'K$S<WUXe6<NNptB;!Q7*8z;e@**lS}&b7vayP`QT#cZ0qXof>+s=y&g*^sn`)*l0dhWZ7IbEIjESEz}arbSYw!kG<9iSZPAj<U)c<qm`(dzc0@J;3ayj)q(E%sq!aB%`PBkWbxgd74ng'
    'n3R7(a}v$<d3Mnh<Djc{`R=C?Pk6|y#U-!4+$dJGXsFBr$_=Safe#922c-~@l_{p3?<uW#u^2Z?Nsd3GMWaL(gOx0=m*!@I_y<S*X_hTeX`bJ+e~EBti7(2E4jlB5tfTRzBr$m56eL;E'
    'G;$A8ziOVoswT^p#>K5~5h)GRkXbLD?o<tbXz5a}P@E^-2eL(IIWdY?qA*YHZ{O3jy&qB#k`_=U-E%Zo34J&E$oz|wVz+CBCd@@@4-^Ysw9?1HK`(~$kt&wc0xNw^a$hW>ii`iw)0I(_'
    'FvfE!VaqrQb}v#fs~khk3iULaBMJn~c774^Tw@-;=Yf3<Mz(>9FasMaqDDnT3MUJQU80$u6z3Y{xD=tYxy+*uNx#{vPYO3UN`H}1f8iUoD6&CMC25bN4lBq~YBXmTj7kD(8Wsh`6lpx-'
    ')nCv<Vj(G!tI0B>Tp;Hbtt@gRT&zss0jb=w<3$GXfSj?SaWPNYoH{c~`w+~=(}k<6lXF?*IV}vM6wbVOZ+h)wN*oQ`HQ1xi!s*-M>4?&)G7W&TCScU8N><cp307F2eU<V<axO-~iW2!Y'
    'dMcka$f22vT0sgNMZI)t6eN7CG%(WI31uJ_!D}c(q3;1LiPM13>l@}p0maw2%hGL3*L0}*#z-g=)#_6WO|qrJF=NR^9D5<cf|QVj?nlXcOQjHi=J_<KP{K9Eld^dBMh&ab4N9ZlRw>DB'
    'S=?$*v_$L#H*nlSX0@yQsb`JTD306hk7Eh;4I^i9T@c{%5s&XAzhV#F-++=#?@C<^b?ZUuy`BTINh@kRK$DDe;qFX59a+-NsimVa&MjqI=<X5L6m=s>!4UpJ<c2BdJan7&t+i}+K61kh'
    '>`YBUK~HIRJ&^Hqnf0Kqzbv0=cox)LupOd=7Ya>EOdlvbrNoOyv0W`#QSYKaHwQx0GjfZi{Ber8^~V}{@U3AlOZ@e^8A~E5?ULFZr*Ip^=oBXA6;WlU(zTa*lILmbg2d_?lF)Zs#p$r!'
    '){53SXq+N%ox*ojw+$=l3C!hbNTkg*jb~5-v(pf(TcoC3C;HwMOy`9gWs@|<#FoU+Q@EwuZBGNDTiu<TZC#c$#Mk0AwFQe@`9fXTA}peXIS;9$)JhGe_~l1nOeyE^#JWlsN8@;qU^IcQ'
    'B(K%=M`CDQf3zT~y={+V4N+4EYBHUczS%01typO(O6_*z<gNVOw?_Io4bdIfDC0&R2J?J<#pq_F*hK4#DN*`h)^bkd-A9rl(=aM&V$Eq6QR=*$Dkfk@WjVKY-0|v=WQ?@rEy-UGD_M{t'
    'X35jsc@cV}W656+4g2k8`jCQrVPeaoNw(uFhjt`%Wh+`-3tKHhZ}W5$h(lHkjJ{k6Luk|>J7?kPcGf~DBS&{5((`)9Ac?FSmBxNadq(M%S7kHNVu+F+`4&*i!`Rl^B}iSb6yqHO%%XPI'
    'u=kf1^*A)|R5~B^d%|<}fn7w?42VVsQhN?O99x<`KDvs8Ftu=-uBa@<^KNv~Oy7splAPnkj;tXEGcH;fqT#GEe*?o=q+Fdj&LXyt(+i{uLaP=%$q{c^X+S2-ct>j|Lf!F?wLErH6+LAu'
    'X?o7+cTGVD=9s<ou6Wwjl9ZA{%Sc+1jy!=ZnpII3rfhn)=cNuy3kFGHavCs7KLjVIN|;o6Ri!Blj4n*czbmb0ELuUPEFkG<iL`XPIE@=9WmE$)mb1&2UpQdwlyN|*sq)qXEyPG#<P(p0'
    'v_{Bl{hGp3leuWROz*d8s6k1RRZKd^$rN|vFjUYEdWzN+%{$ox%!2-LE`s_MY8j<n!Z(_zDt#qU*BjKcP#9by7asfxKE+}N1?dZ~v<ZIZXeXuCo9S})0$XNB@od4g=qoI0>}gOf90f|C'
    'kqVs8o<7&8XgjS&I)x!<;Xxn|zDN677PbNXRFu?Xq07YykWA4Kuj?<-7*4r~6dRC0ZJ|J&Twh=|L_6>(d8$8E4f=UO$_Z(Nx6+F@=lw?#94G$NWi`_<PHUKaQ78yOQ=_EiYg$8a@+2Y!'
    '_mbAqs5Nj(x8!}s+NH&zSTzUKXGitfjAkUIkxD6Mi#D?{rel%o<K1~uu5UEr$(ps(vcsYkQ3{mEYG&3xDU~{Ns7BoseH{`s(6(Cv5gQ9MBwp<|%lt~zmrIMhNvteorSwR#%JEEb_C*vu'
    'xNR02!mC@0#=4Z!?d5(sVcIK9OqZYJ3V}Tg>5}yejW)#N&>Tlvs%44sbs4q&f*Nkg5Lq5wl=ndyxS<L<wa{jJC1|nqHA?|?;SrR?goXFUOC-q&L_w>U90==|p4js%;s|IRGAb#6?SYu0'
    'wuaC>P!!i?p@9?I%*i`KrK3@epkR@C@}f9@;-Q*gah#wo{-4s?lTv7TNbR*oN}DB{q;wRvkbBCGKG*&r63>gofBDP-Rf(J_G7w~Qc&emOR7rvM;7cE1k54INFNY|(TIl57@zVaH*dvV%'
    'B>oIEb6a#1a7K2J%#D^_n&h{EhkgQ!QzlDMBgf*Jp2mnD;O%*0URbc9XjY*W<{<Gg?KAG7xU#@#j_tJcN5SeU2A@m%=%b*03r(0d+$Z*AKpqowq;e!Nqpn{UX_d@N@JIW!Zx!6Y(W$K5'
    'TLuD1^@jy(Q4-b0H;B`6CNH*oB?FN&CFQMpnwN{cqPjv=RF5cyzzIy;mpTt?k`kk+y%!XgG74`CkVoS|t2sPR^vd<4l?vr8^E@%jx~0CfXi~tbHuCa$P^$qJuY<~iqQO$r#q>zyo}>%3'
    'OrVWo3`<M`EeG1bFNs8;-9S>Y_LQE{!zeFyl`E)7Di(PgMwBp%M)ArqPt==g9oh4w)M=L%jbOZrn^6c}3j5rUs1OcEF{H19t}`z<Ep<Ik2_%Ub{i0;PM&TR@hH0#+wIeDEBRztFyL+Lx'
    'c&c>Ny^G{;lu?*&ao$4Rfw(IkC<nziDBnXB0V)+OQYHwc&q{3Jc(tU->ZBCPMG=Wgi-Qu#H@+(5RJ^-dx&a*bjLM9l*C&siGiU|mEA0EC*O-#Rs^XGj;awd<4x=!JS1J;<b17+ZOp7*N'
    '-#sOwNoY|X={sohY-yoIYywYawRlOz0;OAy5&(OwCvTA!FBQPz*{5W)v2q5yqJ|V#k|2=n(kRI+rD|$jFfY7pBP%Iz838#F)iMeSo71va(TkvaASnFj8KN#}WT5zvw*N7GA^En(CA}mM'
    'N?bEhN_^3C5_yrpf=2S%q*OR?sjH6{Y6VrItmLeTBu|CJ+51ZA{<3=+_Mvu%ZVpjj^N$cyrR#2?Bn;JIqOy8P&&0`iDz(KRAayIWh#{~(2h^o!k;XNmDk`BIg`T~DyMaS!5+zdzt;!P*'
    'EUc~CW<+bavfmr0q)Ki~W%rU=*+hd-<@?grT%0Zl-n$|zj7wjNZJ{NOBr2AbCj3!g-xPV3RJFM%q^_J^UOb9QEnx|vHXd^%MZ0cTU?>r2q;d(10yCN6nen@Cvk~S{LpBtRCz51Gi8iGP'
    '_ly@lf|NHZ7aNiMDD%p+K65JVST(VuR#vi)$YXmYWN}SOT}d?Tl3>^KHiWF%2eoibHr4V7b6ho=XfP?xg9j)@8|E2GrIc;nN2c|AN|})D>!~aEV(b$IoK!rACZ%%SG<+9@P)})GPRR8>'
    'b2vxPgX}2BUyzEBIoU%Q?|eZ^Kt{WJvLIMg%uPBUJyq&cFA(_h(`by-Kvh|f#*1Q|ITOn1LZZZBfju}XEiL(proJlP#PyUHP53CauSO+SaXOLY7gSzS8hCo@#?kgDyPjHZF$jr<y4vVV'
    'A$o<V9F5e(krtk=I2F;L$+Se049H7Cxy#HW%9$c>_Y;%!NTRCB4-B!swP3NxMM)N!7fhOVurkdvr;TS629*ovs>JecIiRGjoEN~wiSkA|=?$e`UX?Es-D-kL$At<R3oJxiEvnjVwjh%7'
    'P%3Q}mps(-ei?;Acu1qrIQx`16c+R;C5=8gZIh!K-+fCLd4E(-QI=QW!dnt&2kM{{L0)*QsNr<sZb(^1i80JHx#l^7_yD^0MDeVfOp4!mEiki4LrF_i5lQ3o%;j>FU(0)-#YuS<%x2vI'
    'R5VdTF;3WYs$@yY0}`cC^+T<XW`-Y&!J({Mrxj!dM>l00Qh-h<vV4MoD8uxn%sV2q+(j`4&5{%6HV8lxcz!S2hDQu)ExGdWqHInsWvpo<1>zKzqB)yrHPLR{?i>Wfrn+=qQ4pGsNLi~s'
    '!pjIMl|$pfsyukQwZ&kvU?)n{l4;vokgz%PikA|kDJ4wtpg^S(WZzJJXjY`3_q+r}^>_<`)2b`A6hT82`qU*XV3(2A1V2(|l(5fnTdSEob=N{@=EVM>TF|V%+~jpIwyDOef$nU1uB>FF'
    'OlM|fo5qQW%XBE1%WH9BkOEg|k_S$osytM-cV%~ao^5EEhLIHI5m1axi=Tn^mPtj|^Ayi%$VovRfy=1GWAa+;<w2MzDMc>bE31yOYO}`Q6lj)K+5V-psv@>%p&UB_`ZDir)NRIAigq=#'
    ';5#b#R=E)nppR<OYFj;35|t8MV&*l94GolKC2S13TY4-dZ;-~y8ee-lb3j}g1*`?~4~(9m8;QlQO_cy>@0ghP8o1J?pblIRP*xXZ|0nHEq|8$l*`Oh!YK2j_BqgooQR69oj>?ETX?yEN'
    'hz5IA7Z-cylAbf$nPlZh>KnC8Q7N<`01FkTk&YuzIix+fP(m3+-Q*Q!s?MoV7Jm*(ZK5sWs)O^01cbbIsxPJ^0}@^QRkJFtc%sBpt`{VsH&xj$l7mD_>!?arr6mjnW_XY<aT~3xcBkNV'
    'NEv+;f-F2Dwj{fd>J2D|l!maXzsTpu=qv=r6jixAs_o-MgUe@1K$H(f3h=p`hi2wgeURt-FlrLaKBQ1AbzD_TVH|~$H9>b<QZvDWUde-K?L}T89p=+7LY5dMq-0HV=^kCQGmMKn%R=W$'
    'j!LHBqMYLRsc?HzDi>|?51JCv@elHlDtF;h6|6il6*pA*LYIxm+uF2nL}#4IJQbg5X(ouJ$d53aGzX^7Ry%hnE*P`{hT@<SeNf$61*NI_ev((87g`{dSccY+h0{yN`AC$S_<$~n7E<6r'
    'lLGe)vk~7B5}%W#00(^vUTZHDKM-V#QkR?(^{E?I@RsdQ0kx?3Nw^)M${5<q?YP{6E=ryQB^_f(*Q<m;?42+AmT37x3;kR-b5SKe%A9LTNTuFCtFkYHVUxNP8r{mN5@jVO?OS6(r}`RN'
    'zPLF<hKcCgpb~;&i|9b3ri~F)qDIqE8nkFBj-4mz>!VFgy2~hG={7usPgE2lG#wV$7m-FYTrM-H<_IGwi_>Vld@MfKQ~f&)f!Jfs>Q_0_MdNR}ZIw&MHG`9CBTzda?lT9fM<`B>%G%yu'
    'Ax$Io6|%HSqLRSX#Z)FGaG*||JH2o%LNu=LT{Vnk%U@t2&h?Wq8<{qe2|$qPJWns&g~+E^ikpd!rcm0L#-L!iI2IzxdZpvbM9<Xo$(sVrW{wC+<89(lM9}7Lwg;QmkSLTdl?FNuO%Zn5'
    '+12fC(LoRt%#tP}%1f4wmf452F)2|K;j1=d^VKgNjmAYq%ZIcEcdM4t4+-4MXG;mJkZHi~1wl-#ETuG!NQtxBM!_GfcGl2XS%STOh-<y8&=*(#ld49gWE(}*XcLdv%0@K@nu<5mW)68#'
    '>>Vc6T75+9Iq9G>`gW`Gt=acUj|>N?Ww$53r4`0t7SSnLB+v@K!lmr#MI}Dba-<h@F>_{-SdYN9WsBNa&iK_HP|A=L7=vA3bK0=Uy_&v6s{Em45}Gtfg`ZD0y+zT~xMbOfnPNx2D$RvA'
    '^-IFYnS63vo=*DGCJNeXr$lusx!0Fb&>9(g_3|ueFHBa89(h8h-9!{$sH$kf+cK27KzRXLyI{-(4OSzq6lxa=XKl$Y2%Kjqz$Kq{p<NG+2PYD@Fl&EP<F9-)fuN*(2&k+wRyHV-4P`oS'
    'K^0=TxR4~lk;_d)?HXYayc$zF!%rGsJsr=JZfbEn-;h*<O6JHI9?v^#oN}ya#;ALqPDYkJN~a%dF_4Y~^qMIpt~Xni+d)l|8Y^ZO74hU{;9K#S7I<VA^7Su^g(~HGtx^|GIuhW%aK9q4'
    'M&>*c-Jx_0`K=|57wjd6;iH+Nw&!scj=m}$kST$fvT(%E@_EofsbjR>CN42>%?54Sq@kp?-0%TqN}{7u6mqJ{sa|sFh0C(a?NZX4+*6_)u)JtJjyFI_MTsKN*(owX=OU<n04K9bJj?Zt'
    'mE^~z%ar@EP{dtgewtfrF_rC635DpG`6SR=qP9vX;E9eetrEmVIz~bCYP!Ls7?xJ|=!MG@4=m_PS*v6;JW(xPwp5y$OWMHZwJVO|s^TRniY7sQWQc2&sG#yuqg4wq>@j$)Hc{9{a|GU6'
    'A}KfHBSq~?u5_5F7V+4?s-SIrj6A0TiyTswG>Ynos-%2LwEtP7K}Hdkq=%}0Hc2YzQ0pSbCiB)CNi<WU*o<OF47!!a?YKNv(P4R%L#X8os*a`NER47zA$#JZ1jGnYB)CZVGqT_@N`Z`4'
    '-IZ%ko9d#J_NY8{l5e9^HG51c9)S{?H9w*1HOj4}PD!DK$axmB!vf`FN%%$QZL8M|g`xyPG~#?*uY7ujIqM?k@LAL6K<Ux)W+_=c-QFMDePYoHr5>m>7q9y0P%YMTqtq!bU*;7Hqt;17'
    'BIXVx-J)YToLBF{nX4K*aNJM(rdWKcbAh>xi(+TYY(#k#k;18qj>%=0pi~_y!k{EdKKMnPU*__vib2tk$17yY;+ml4Up}-^s-8TjQ`rU@hp2iPRqB-|M28zjA)OUo4N}Sim-?2M9=ST6'
    'yjeb$Pa7|(oz|C538S)=sH}>jV3{+pl~}@?l?0KY?^Zd}A@hmUvI9MBoYfXAmMhC^qLawnq9AAEjh||Xm?II_$cZ$eDjAYy9#U5?^eJg^wa~h?pb%8EPB(O-Iw;zqOLdt9{HL7DqK$I&'
    'fh&)VJ_bdz_^8-hXAyfBVs+`v+_EUel*=-TxuGI~K><_BMbRoLAE~KB6FeVirX5ZUGLX2U(vqE`n4E&7W|yK|%4IDy?9o@tU^vNB5`|{7Jcz`n1bB6HERypo14R9>%39Ig9#t@x*{`6{'
    '4Yi?CW~jVNPM)iy<BpVFPqmz-jFtK9AC-(^7_0JP6N}zk)k+^l8I+uq>1$WYJH;O~`Jz(wvYA+Vqs>)x)2f&iyPc}EN@g__3+3g%s97Ebf3pg)v)3v|cn7N<;ab*mgsK=sony~lsyarh'
    'CsUNL%FLh`)yidZ<#t(lFKFS7D%wa8KtoK0s~4KtI2}39%H`rF9G$PENC|t^VwuV#O0G>Ot*}R`%}3PQYQ>VpT#DMW6NR9Aiwn6c|DG#fE5C$g2&#g|StKGD!53CijR!h^UVB=pO1~VT'
    '7;M(60(;@QOlfYV1WiuG)~*IxO_j<3yX>qvGwsLF_83YZkzkchPM6t>zVUX!MaPCR-;vd-)4|?yXrWTcs@Xy}t3rAdp^$)-HvHVwQ7O(VQ73!YI`}HlvA)X1qM|V}WT|^R-ajW6n3<BO'
    'p(SltRNfK;JffDC_{cypW;|OJn?>6QLr`#)wv{T?k45={0Z>)wST$3m9bU3d=_*kRSooM4ZBt<zLUvK4QO=@_Q40D?vKk|;qRHl`1zx2L(ShgwhDtfEgD5+OreccjPyrWl?tJ{=t<{aw'
    '=(Q`IJt9>pW7H9CKx=$HsD{dX^qextnXlHmFP~d03z9x>ubnj1;3pNpWS6Z=l|hQ~j_3$6?G!7Oa+o#qWxHGwDmoF!-IS%N-j(vQ6ZLz_%b<6pfhfK1tn?XLg%zL7wq?}Ttw)9?$QGj#'
    'EKSiW3V2E^9Qo_J0TeWGlB9*pnMt_!2n44~m6{seea!Jm5JZ)(qI?@2%%ut<eClh|6~wMBs_Uf>NCE>s_*fo7p{!xar!p-ZXjf3BSh~O#6l)aKr+!zo_^Ay;Y?G^K76+wu`*RIN9dbmC'
    'laeRt+EN&ot?r;RADQ>p5QujIE11FX$(t+&eXWZM+py0lEJw*3>UDTuU{g4QvJZj^LeUbJ9AQFBH-Sz{C)1>f3IeIgVE#j?`4ngr^H_OHmpmUjRcp~)hFzPc{mk{oTTV+gAT(p4fwK4_'
    '+DWKBf_8!4GCgY4HPd6eOL}c8=d@OB-K3-8WCbs@sv-#;t&pnM3y&y&D0D<C_f-c)vzHgOL_u?Y&FR=$P{x(xVt=y3I8^OazKxP$6a}KjR+XjsY;eUSXkVhHwlwHe5QxGysya<qWYpY*'
    '<+f4}qC=Fu&U~cW1~(Blc0^-kO1TyGGabyTvdB~gD+-)Sr+}(78=XbrCD$svJxIQdnqlpR%9N9&N`8r!om5_rc>*Q&()>)(W-2AF<Xsy4YmXV7d70FjP~b>sUL<NBlZuwp7HBol6k8Yb'
    'n5Za9P)#jnXw-x8NeSBeLJNa}xK&Dn5XVbbiM&@juSvzi3!SW`Y(d_Isv#J?0@+<Oq7!hYK0^7BTjhN%szFOpj;5(Ud*zC((U~b4HSq>)WgGE_sw<WDENOk4w|i-EnR=b3qjY{b@|*q8'
    '`Q+o9-}ndr@HYa`Zv&K>0?;u6bh8GiSOw6a2~hJ3pbZc}T0ejm9nM(|Aa)gi<`O`LCjg-f8-@ZjdIjhu2tac~HG%*f?*Oez0mL)|XsZMOYyzO}0TlNGNa5j>`v5(x0kHZ275)IQP=K5&'
    'fVe>b%ND?#1?US7Fp?sGdPe}5BtRo|fUcqdWz_&3D*+&s0D1)|5rECgSY}0~ckI3npe7NZ4>17Q3d@ZFIyS;GS{RwdHGCd40|N|A2{5k!n;%2K^%>yj49^d)2WTJxI-~-CTLCbm07y~)'
    '*~8BfehzTI@b_c#i&TpM<4CYiG=LN|4yy_vJsp646@axDplLY(9U{QEngH_40nmvMr~Ae4gY|~zuVDXhy;eAXhWmy60G+1+;(`E;`~if=0yHuN81@t(OARpjBETev08Qrs$Q1!Zqyh+r'
    '2AC0qgFOT2MFw17KnM>Y{ue-xHGup;0Fi(IaA^RgFr364BHEh(*Aw9T1KiK_eQ>=It_S^Hg!9At0+w9=8P7L<zZ>@pj(i9KpMSu31N|?Y5B)pF3m*3e?nnF?o{xj;b9fxC2mB*wFbDKE'
    'pn@2nr7nQPWPo%vfRaT3DoX&(l>R&+zCim8{sH`HfJU+aqk94f#RO<C3oxrLz>tyvId=e|>HwO|0h(L_D4K_W@g3L~j2~e#ZU7c%fKe;~bi@1S;rr1(f_(wi+W_3J0C;PFv4R1VfCDI0'
    '1*pjc=z8cs!}HAWJTcyYcnl;Q0yJg?;Mj!8Uq$pEaQzSu!n}k4!_@<*S_BwZ6hPrOKrefM8Abu-zy%Oo3ZU;80>*D(9{_d>P>>A){Vl``pa&5G+Bb;bVV+rl7TW-zeSq%V5HKGE`v(lP'
    '0E27-hzthkmk6LT7ChP~v`1*qz#alCFMt?d0A>CFV}Sz9e+@7oCctR+{xjI)hUateGsasG--11a`RoB&_X0>T1sK2(KuN#<4A+D4ALi2q<8Qb>u&0<$d(4l(enK-{04etXLi+*6(gl!I'
    '?8ou@@i^Q+*xv=;C)hKXG88}wDZnuM07JwBsH);XBOKG*&ky&X@cZETMf@559_$;mx&;_I6F~MnfEY%ASt<dhE(aJ?*?)%T7x4Pvem&+Ra6YhCAQ#(zhWm5){cwJ;hYsxn*drKC6F>qk'
    'z?7x{I+g+EoCOfL4lt1>fY?C*v5o-JKLM!70fh1b3_%E>i`>mSe7@q(aQ%q4fIV@TpMiY<W%2;?QgCW}fKgWgrsW2p-vuZ|;}8;5f(>puKRjQsCm=b2qtJ1}8ctfoAxHt{R|S}niW8%8'
    '=xKoIas6lfKDeI<_=?B#!TSdL0CRcz&u~7l7ci45!0;ZNRM>xp^LfOR;QAn*f>{j#<oSZb{SWp8X6Oc(e-;+pp9}sy+%LpS4)JotCn4T}S*!t+uLH<t1(5g0x!pL+FF+$t0I@9`q1=B)'
    '{0+_z_7F6qanf%9{nY>}QUOFj0;t~y7!!d-Ihpc3{tW8}CQ9N2sQ{gr0chy~<i=%KI{Xax2k``GsP>=XdLSNwNkRd}p$3q*?>}Sx0iJKf?}z6D`PKsQ!~*tU0eb-|XaUBeg$40lh#z3c'
    'OMtPQ0VLo8v=#@Dng}olA%GHk{~5l|<NCqpf$ItG&*RT<zYzaGn^#!S{*3vaZ@53le9XfT;GX`#erfo9aDQlTz&?S{UVtIS{bzWdU@w=^zIhP0>OV)gez-rhFQa|-FomK2jNb?MU*Y^v'
    'uK;1*o?gQ9EO31VuCKuL6}Y|v*H_?rpgsc9dfon^J%szqXpiA~GF(rF^Jh4Jg7YP~{{-htaJ~fR13Vd8C6K*<TmodkA>9+nPuSmr>}+I{A%_f^LMS+c^Q*Ao3MYl5BoYoxL(yIj^$;9j'
    'ip{Gy><DFHP$C@Vm$5AjMUzp$4`&p4s9&O{J+|Vb^rnyayy1O7ec40(0_p9@F2+eO*dC3Pe-C&!%B`VF08ZpYsZ?yP!{MGd#sOtyaA+$I(!f~{*yD{eiBRqhJD#z%7Dr~Geih2IpiCuB'
    '0mLa%IQ;`P<FS*?Lp{Vpy$R(@aBwE7C3wJNasCeqBYME6aRMC*{CmKseZcw}>?gptQS})$4YA)DWw1~Q2Zh+Mrxqs_;sgy3^#^3EV#5OJA!7p>HaH>86=!YZ03=kWL{d9SRC>VIQGE_O'
    'v~e~k4&lM68`x!z!)0&;3y!(>fM;W4GwN#M+!mZ<>jD490qP#`a1VI62mIT6<hMZl2KYBh*Wtin97*5-??&Dub{^wYRh%G(T4*>37DthySRAT5dccc4;JY}}cGQ#p&ENdZ{~r_X^p5'
)
_OFFLINE_DB = None
_OFFLINE_LOCK = threading.RLock()
# Fast path for Hongguo channel categories.  Generated from the uploaded
# _OFFLINE_B85 data; type_id/name/order are identical to the original output.
# This avoids unpacking the complete per-film offline lookup (~3990 entries)
# on the UI thread merely to show Hongguo categories.
_HONGGUO_FAST_CLASSES = [{'type_id': 'hongguo', 'type_name': '全部片庫'},
 {'type_id': 'hongguo:topic:剧情', 'type_name': '剧情'},
 {'type_id': 'hongguo:topic:恋爱', 'type_name': '恋爱'},
 {'type_id': 'hongguo:topic:玄幻', 'type_name': '玄幻'},
 {'type_id': 'hongguo:topic:都市', 'type_name': '都市'},
 {'type_id': 'hongguo:topic:脑洞', 'type_name': '脑洞'},
 {'type_id': 'hongguo:topic:爱情', 'type_name': '爱情'},
 {'type_id': 'hongguo:topic:种田', 'type_name': '种田'},
 {'type_id': 'hongguo:topic:家庭', 'type_name': '家庭'},
 {'type_id': 'hongguo:topic:成长', 'type_name': '成长'},
 {'type_id': 'hongguo:topic:奇幻', 'type_name': '奇幻'},
 {'type_id': 'hongguo:topic:宫廷', 'type_name': '宫廷'},
 {'type_id': 'hongguo:topic:逆袭', 'type_name': '逆袭'},
 {'type_id': 'hongguo:topic:悬疑', 'type_name': '悬疑'},
 {'type_id': 'hongguo:topic:总裁', 'type_name': '总裁'},
 {'type_id': 'hongguo:topic:萌宝', 'type_name': '萌宝'},
 {'type_id': 'hongguo:topic:古装', 'type_name': '古装'},
 {'type_id': 'hongguo:topic:末世', 'type_name': '末世'},
 {'type_id': 'hongguo:topic:年代', 'type_name': '年代'},
 {'type_id': 'hongguo:topic:日常', 'type_name': '日常'},
 {'type_id': 'hongguo:topic:诡秘', 'type_name': '诡秘'},
 {'type_id': 'hongguo:topic:武侠', 'type_name': '武侠'},
 {'type_id': 'hongguo:topic:家族', 'type_name': '家族'},
 {'type_id': 'hongguo:topic:战神', 'type_name': '战神'},
 {'type_id': 'hongguo:topic:科幻', 'type_name': '科幻'},
 {'type_id': 'hongguo:topic:都市日常', 'type_name': '都市日常'},
 {'type_id': 'hongguo:topic:AI剧', 'type_name': 'AI剧'},
 {'type_id': 'hongguo:topic:冒险', 'type_name': '冒险'},
 {'type_id': 'hongguo:topic:灾难', 'type_name': '灾难'},
 {'type_id': 'hongguo:topic:3D', 'type_name': '3D'},
 {'type_id': 'hongguo:topic:志怪', 'type_name': '志怪'},
 {'type_id': 'hongguo:topic:青春', 'type_name': '青春'},
 {'type_id': 'hongguo:topic:战争', 'type_name': '战争'},
 {'type_id': 'hongguo:topic:其他', 'type_name': '其他'},
 {'type_id': 'hongguo:topic:反转', 'type_name': '反转'},
 {'type_id': 'hongguo:topic:古风', 'type_name': '古风'},
 {'type_id': 'hongguo:topic:惊悚', 'type_name': '惊悚'},
 {'type_id': 'hongguo:topic:玄幻脑洞', 'type_name': '玄幻脑洞'},
 {'type_id': 'hongguo:topic:科幻末世', 'type_name': '科幻末世'},
 {'type_id': 'hongguo:topic:古言脑洞', 'type_name': '古言脑洞'},
 {'type_id': 'hongguo:topic:喜剧', 'type_name': '喜剧'},
 {'type_id': 'hongguo:topic:现言脑洞', 'type_name': '现言脑洞'},
 {'type_id': 'hongguo:topic:都市脑洞', 'type_name': '都市脑洞'},
 {'type_id': 'hongguo:topic:东方仙侠', 'type_name': '东方仙侠'},
 {'type_id': 'hongguo:topic:乡村', 'type_name': '乡村'},
 {'type_id': 'hongguo:topic:传统玄幻', 'type_name': '传统玄幻'},
 {'type_id': 'hongguo:topic:冒险求生', 'type_name': '冒险求生'},
 {'type_id': 'hongguo:topic:动作打斗', 'type_name': '动作打斗'},
 {'type_id': 'hongguo:topic:女频衍生', 'type_name': '女频衍生'},
 {'type_id': 'hongguo:topic:快穿', 'type_name': '快穿'},
 {'type_id': 'hongguo:topic:悬疑脑洞', 'type_name': '悬疑脑洞'},
 {'type_id': 'hongguo:topic:综艺', 'type_name': '综艺'},
 {'type_id': 'hongguo:topic:都市修真', 'type_name': '都市修真'},
 {'type_id': 'hongguo:__diag__', 'type_name': '接口診斷'}]

def _offline_db():
    global _OFFLINE_DB
    if _OFFLINE_DB is None:
        with _OFFLINE_LOCK:
            if _OFFLINE_DB is None:
                blob = base64.b85decode(''.join(_OFFLINE_B85).encode('ascii'))
                _OFFLINE_DB = json.loads(zlib.decompress(blob).decode('utf-8'))
    return _OFFLINE_DB


# All channels: light-weight, precomputed category names/IDs from the existing
# embedded offline *metadata* (no offline film list or playback data).
# Built from each channel's original homeContent() result, including order and
# the diagnostic entry.  Loading these constants never initializes native SO,
# decompresses _OFFLINE_B85, or starts a catalog network request.
_QJ_FAST_CLASSES_BY_SOURCE = {'cloudfront': [{'type_id': 'cloudfront', 'type_name': '全部片庫'},
                {'type_id': 'cloudfront:6a928dfedb2cc815f75d7213', 'type_name': '🌟黄果原创大作'},
                {'type_id': 'cloudfront:6abe3c4b37ce4c932ef198d2', 'type_name': '✨果粉会员免费'},
                {'type_id': 'cloudfront:6ac0c6fef73c60d981832171', 'type_name': '💛 果果女神日记'},
                {'type_id': 'cloudfront:6a928de7db2cc815f75d720f', 'type_name': '🟡 金币专区'},
                {'type_id': 'cloudfront:6a928d54db2cc815f75d7201', 'type_name': '☀️ 魔改剧场'},
                {'type_id': 'cloudfront:6ac20435f73c60d9818324be', 'type_name': '🔆 最新预告'},
                {'type_id': 'cloudfront:__diag__', 'type_name': '接口診斷'}],
 'dsd': [{'type_id': 'dsd', 'type_name': '全部片庫'}, {'type_id': 'dsd:1', 'type_name': '独家精选'},
         {'type_id': 'dsd:2', 'type_name': '中文字幕'}, {'type_id': 'dsd:4', 'type_name': '无码破解'},
         {'type_id': 'dsd:__diag__', 'type_name': '接口診斷'}],
 'fanguo': [{'type_id': 'fanguo', 'type_name': '全部片庫'}, {'type_id': 'fanguo:都市', 'type_name': '都市'},
            {'type_id': 'fanguo:甜宠', 'type_name': '甜宠'}, {'type_id': 'fanguo:逆袭', 'type_name': '逆袭'},
            {'type_id': 'fanguo:战神', 'type_name': '战神'}, {'type_id': 'fanguo:古装', 'type_name': '古装'},
            {'type_id': 'fanguo:穿越', 'type_name': '穿越'}, {'type_id': 'fanguo:萌宝', 'type_name': '萌宝'},
            {'type_id': 'fanguo:topic:现代', 'type_name': '现代'}, {'type_id': 'fanguo:topic:大女主', 'type_name': '大女主'},
            {'type_id': 'fanguo:topic:现代言情', 'type_name': '现代言情'}, {'type_id': 'fanguo:topic:亲情', 'type_name': '亲情'},
            {'type_id': 'fanguo:topic:女性成长', 'type_name': '女性成长'},
            {'type_id': 'fanguo:topic:破镜重圆', 'type_name': '破镜重圆'}, {'type_id': 'fanguo:topic:虐恋', 'type_name': '虐恋'},
            {'type_id': 'fanguo:topic:复仇', 'type_name': '复仇'}, {'type_id': 'fanguo:topic:职场言情', 'type_name': '职场言情'},
            {'type_id': 'fanguo:topic:豪门恩怨', 'type_name': '豪门恩怨'}, {'type_id': 'fanguo:topic:追妻', 'type_name': '追妻'},
            {'type_id': 'fanguo:topic:喜剧', 'type_name': '喜剧'}, {'type_id': 'fanguo:topic:娱乐圈', 'type_name': '娱乐圈'},
            {'type_id': 'fanguo:topic:家庭', 'type_name': '家庭'}, {'type_id': 'fanguo:topic:家庭伦理', 'type_name': '家庭伦理'},
            {'type_id': 'fanguo:topic:小人物', 'type_name': '小人物'},
            {'type_id': 'fanguo:topic:强者回归', 'type_name': '强者回归'},
            {'type_id': 'fanguo:topic:扮猪吃虎', 'type_name': '扮猪吃虎'}, {'type_id': 'fanguo:topic:明星', 'type_name': '明星'},
            {'type_id': 'fanguo:topic:架空玄幻', 'type_name': '架空玄幻'},
            {'type_id': 'fanguo:topic:欢喜冤家', 'type_name': '欢喜冤家'}, {'type_id': 'fanguo:topic:母亲', 'type_name': '母亲'},
            {'type_id': 'fanguo:topic:爱情', 'type_name': '爱情'}, {'type_id': 'fanguo:topic:神医', 'type_name': '神医'},
            {'type_id': 'fanguo:topic:言情', 'type_name': '言情'}, {'type_id': 'fanguo:topic:豪门', 'type_name': '豪门'},
            {'type_id': 'fanguo:topic:都市日常', 'type_name': '都市日常'}, {'type_id': 'fanguo:topic:重生', 'type_name': '重生'},
            {'type_id': 'fanguo:topic:隐藏大佬', 'type_name': '隐藏大佬'},
            {'type_id': 'fanguo:__diag__', 'type_name': '接口診斷'}],
 'guanguo': [{'type_id': 'guanguo', 'type_name': '全部片庫'}, {'type_id': 'guanguo:topic:都市', 'type_name': '都市'},
             {'type_id': 'guanguo:topic:都市日常', 'type_name': '都市日常'},
             {'type_id': 'guanguo:topic:逆袭', 'type_name': '逆袭'},
             {'type_id': 'guanguo:topic:女性成长', 'type_name': '女性成长'},
             {'type_id': 'guanguo:topic:都市爱情', 'type_name': '都市爱情'},
             {'type_id': 'guanguo:topic:都市情感', 'type_name': '都市情感'},
             {'type_id': 'guanguo:topic:重生', 'type_name': '重生'}, {'type_id': 'guanguo:topic:总裁', 'type_name': '总裁'},
             {'type_id': 'guanguo:topic:家庭伦理', 'type_name': '家庭伦理'},
             {'type_id': 'guanguo:topic:穿越', 'type_name': '穿越'}, {'type_id': 'guanguo:topic:家庭', 'type_name': '家庭'},
             {'type_id': 'guanguo:topic:复仇', 'type_name': '复仇'}, {'type_id': 'guanguo:topic:萌宝', 'type_name': '萌宝'},
             {'type_id': 'guanguo:topic:虐恋', 'type_name': '虐恋'},
             {'type_id': 'guanguo:topic:奇幻脑洞', 'type_name': '奇幻脑洞'},
             {'type_id': 'guanguo:topic:甜宠', 'type_name': '甜宠'}, {'type_id': 'guanguo:topic:动漫', 'type_name': '动漫'},
             {'type_id': 'guanguo:topic:奇幻', 'type_name': '奇幻'},
             {'type_id': 'guanguo:topic:奇幻爱情', 'type_name': '奇幻爱情'},
             {'type_id': 'guanguo:topic:爱情', 'type_name': '爱情'},
             {'type_id': 'guanguo:topic:宫斗宅斗', 'type_name': '宫斗宅斗'},
             {'type_id': 'guanguo:topic:玄幻仙侠', 'type_name': '玄幻仙侠'},
             {'type_id': 'guanguo:topic:都市玄幻', 'type_name': '都市玄幻'},
             {'type_id': 'guanguo:topic:悬疑', 'type_name': '悬疑'}, {'type_id': 'guanguo:topic:古装', 'type_name': '古装'},
             {'type_id': 'guanguo:topic:异能', 'type_name': '异能'}, {'type_id': 'guanguo:topic:剧情', 'type_name': '剧情'},
             {'type_id': 'guanguo:topic:玄幻', 'type_name': '玄幻'}, {'type_id': 'guanguo:topic:马甲', 'type_name': '马甲'},
             {'type_id': 'guanguo:topic:女强', 'type_name': '女强'},
             {'type_id': 'guanguo:topic:都市脑洞', 'type_name': '都市脑洞'},
             {'type_id': 'guanguo:topic:历史古代', 'type_name': '历史古代'},
             {'type_id': 'guanguo:topic:年代', 'type_name': '年代'}, {'type_id': 'guanguo:topic:系统', 'type_name': '系统'},
             {'type_id': 'guanguo:topic:古风权谋', 'type_name': '古风权谋'},
             {'type_id': 'guanguo:topic:脑洞', 'type_name': '脑洞'}, {'type_id': 'guanguo:topic:战神', 'type_name': '战神'},
             {'type_id': 'guanguo:topic:修仙', 'type_name': '修仙'},
             {'type_id': 'guanguo:topic:悬疑情感', 'type_name': '悬疑情感'},
             {'type_id': 'guanguo:topic:古风爱情', 'type_name': '古风爱情'},
             {'type_id': 'guanguo:topic:古风言情', 'type_name': '古风言情'},
             {'type_id': 'guanguo:topic:成长', 'type_name': '成长'},
             {'type_id': 'guanguo:topic:年代爱情', 'type_name': '年代爱情'},
             {'type_id': 'guanguo:topic:悬疑推理', 'type_name': '悬疑推理'},
             {'type_id': 'guanguo:topic:战神归来', 'type_name': '战神归来'},
             {'type_id': 'guanguo:topic:皇后', 'type_name': '皇后'}, {'type_id': 'guanguo:topic:神豪', 'type_name': '神豪'},
             {'type_id': 'guanguo:topic:职场', 'type_name': '职场'}, {'type_id': 'guanguo:topic:乡村', 'type_name': '乡村'},
             {'type_id': 'guanguo:topic:仙侠爱情', 'type_name': '仙侠爱情'},
             {'type_id': 'guanguo:topic:打脸虐渣', 'type_name': '打脸虐渣'},
             {'type_id': 'guanguo:topic:法律正义', 'type_name': '法律正义'},
             {'type_id': 'guanguo:topic:亲情', 'type_name': '亲情'},
             {'type_id': 'guanguo:topic:江湖武侠', 'type_name': '江湖武侠'},
             {'type_id': 'guanguo:topic:公主', 'type_name': '公主'},
             {'type_id': 'guanguo:topic:婚姻生活', 'type_name': '婚姻生活'},
             {'type_id': 'guanguo:topic:民国爱情', 'type_name': '民国爱情'},
             {'type_id': 'guanguo:topic:武侠', 'type_name': '武侠'},
             {'type_id': 'guanguo:topic:现言虐恋', 'type_name': '现言虐恋'},
             {'type_id': 'guanguo:topic:神医', 'type_name': '神医'},
             {'type_id': 'guanguo:topic:赘婿逆袭', 'type_name': '赘婿逆袭'},
             {'type_id': 'guanguo:topic:仙侠情缘', 'type_name': '仙侠情缘'},
             {'type_id': 'guanguo:topic:反转', 'type_name': '反转'}, {'type_id': 'guanguo:topic:天才', 'type_name': '天才'},
             {'type_id': 'guanguo:topic:宫廷', 'type_name': '宫廷'}, {'type_id': 'guanguo:topic:志怪', 'type_name': '志怪'},
             {'type_id': 'guanguo:topic:无敌神医', 'type_name': '无敌神医'},
             {'type_id': 'guanguo:topic:末世', 'type_name': '末世'}, {'type_id': 'guanguo:topic:青春', 'type_name': '青春'},
             {'type_id': 'guanguo:topic:医疗', 'type_name': '医疗'}, {'type_id': 'guanguo:topic:古代', 'type_name': '古代'},
             {'type_id': 'guanguo:topic:强者回归', 'type_name': '强者回归'},
             {'type_id': 'guanguo:topic:悬疑灵异', 'type_name': '悬疑灵异'},
             {'type_id': 'guanguo:topic:校园', 'type_name': '校园'},
             {'type_id': 'guanguo:topic:民国传奇', 'type_name': '民国传奇'},
             {'type_id': 'guanguo:topic:犯罪', 'type_name': '犯罪'},
             {'type_id': 'guanguo:topic:种田经营', 'type_name': '种田经营'},
             {'type_id': 'guanguo:topic:诡秘', 'type_name': '诡秘'},
             {'type_id': 'guanguo:topic:乡村爱情', 'type_name': '乡村爱情'},
             {'type_id': 'guanguo:topic:体育竞技', 'type_name': '体育竞技'},
             {'type_id': 'guanguo:topic:动作', 'type_name': '动作'}, {'type_id': 'guanguo:topic:喜剧', 'type_name': '喜剧'},
             {'type_id': 'guanguo:topic:家族', 'type_name': '家族'}, {'type_id': 'guanguo:topic:异界', 'type_name': '异界'},
             {'type_id': 'guanguo:topic:正能量', 'type_name': '正能量'}, {'type_id': 'guanguo:topic:灾难', 'type_name': '灾难'},
             {'type_id': 'guanguo:topic:现代言情', 'type_name': '现代言情'},
             {'type_id': 'guanguo:topic:科幻', 'type_name': '科幻'}, {'type_id': 'guanguo:topic:群像', 'type_name': '群像'},
             {'type_id': 'guanguo:topic:荒野求生', 'type_name': '荒野求生'},
             {'type_id': 'guanguo:topic:赘婿', 'type_name': '赘婿'},
             {'type_id': 'guanguo:topic:传承觉醒', 'type_name': '传承觉醒'},
             {'type_id': 'guanguo:topic:传统玄幻', 'type_name': '传统玄幻'},
             {'type_id': 'guanguo:topic:修真', 'type_name': '修真'}, {'type_id': 'guanguo:topic:冒险', 'type_name': '冒险'},
             {'type_id': 'guanguo:topic:双男主复仇展开冲突', 'type_name': '双男主复仇展开冲突'},
             {'type_id': 'guanguo:topic:古风', 'type_name': '古风'},
             {'type_id': 'guanguo:topic:夺宝冒险', 'type_name': '夺宝冒险'},
             {'type_id': 'guanguo:topic:女频衍生', 'type_name': '女频衍生'},
             {'type_id': 'guanguo:topic:娱乐圈', 'type_name': '娱乐圈'},
             {'type_id': 'guanguo:topic:帮派纷争', 'type_name': '帮派纷争'},
             {'type_id': 'guanguo:topic:快穿', 'type_name': '快穿'}, {'type_id': 'guanguo:topic:恋爱', 'type_name': '恋爱'},
             {'type_id': 'guanguo:topic:战斗', 'type_name': '战斗'}, {'type_id': 'guanguo:topic:搞笑', 'type_name': '搞笑'},
             {'type_id': 'guanguo:topic:暗恋成真', 'type_name': '暗恋成真'},
             {'type_id': 'guanguo:topic:末世求生', 'type_name': '末世求生'},
             {'type_id': 'guanguo:topic:玄幻脑洞', 'type_name': '玄幻脑洞'},
             {'type_id': 'guanguo:topic:玄幻言情', 'type_name': '玄幻言情'},
             {'type_id': 'guanguo:topic:王妃', 'type_name': '王妃'},
             {'type_id': 'guanguo:topic:现言甜宠', 'type_name': '现言甜宠'},
             {'type_id': 'guanguo:topic:盗墓', 'type_name': '盗墓'}, {'type_id': 'guanguo:topic:穿书', 'type_name': '穿书'},
             {'type_id': 'guanguo:topic:竞技逆袭', 'type_name': '竞技逆袭'},
             {'type_id': 'guanguo:topic:绝地逃生', 'type_name': '绝地逃生'},
             {'type_id': 'guanguo:topic:职场婚恋', 'type_name': '职场婚恋'},
             {'type_id': 'guanguo:topic:豪门总裁', 'type_name': '豪门总裁'},
             {'type_id': 'guanguo:topic:追妻', 'type_name': '追妻'},
             {'type_id': 'guanguo:topic:逆袭翻身', 'type_name': '逆袭翻身'},
             {'type_id': 'guanguo:topic:重生逆袭', 'type_name': '重生逆袭'},
             {'type_id': 'guanguo:__diag__', 'type_name': '接口診斷'}],
 'heguo': [{'type_id': 'heguo', 'type_name': '全部片庫'}, {'type_id': 'heguo:462', 'type_name': '甜宠'},
           {'type_id': 'heguo:1102', 'type_name': '古装仙侠'}, {'type_id': 'heguo:1145', 'type_name': '现代言情'},
           {'type_id': 'heguo:1170', 'type_name': '青春'}, {'type_id': 'heguo:585', 'type_name': '豪门恩怨'},
           {'type_id': 'heguo:417-464', 'type_name': '逆袭'}, {'type_id': 'heguo:439-465', 'type_name': '重生'},
           {'type_id': 'heguo:1159', 'type_name': '系统'}, {'type_id': 'heguo:1147', 'type_name': '总裁'},
           {'type_id': 'heguo:943', 'type_name': '职场商战'}, {'type_id': 'heguo:topic:未分類', 'type_name': '未分類'},
           {'type_id': 'heguo:__diag__', 'type_name': '接口診斷'}],
 'hongguo': [{'type_id': 'hongguo', 'type_name': '全部片庫'}, {'type_id': 'hongguo:topic:剧情', 'type_name': '剧情'},
             {'type_id': 'hongguo:topic:恋爱', 'type_name': '恋爱'}, {'type_id': 'hongguo:topic:玄幻', 'type_name': '玄幻'},
             {'type_id': 'hongguo:topic:都市', 'type_name': '都市'}, {'type_id': 'hongguo:topic:脑洞', 'type_name': '脑洞'},
             {'type_id': 'hongguo:topic:爱情', 'type_name': '爱情'}, {'type_id': 'hongguo:topic:种田', 'type_name': '种田'},
             {'type_id': 'hongguo:topic:家庭', 'type_name': '家庭'}, {'type_id': 'hongguo:topic:成长', 'type_name': '成长'},
             {'type_id': 'hongguo:topic:奇幻', 'type_name': '奇幻'}, {'type_id': 'hongguo:topic:宫廷', 'type_name': '宫廷'},
             {'type_id': 'hongguo:topic:逆袭', 'type_name': '逆袭'}, {'type_id': 'hongguo:topic:悬疑', 'type_name': '悬疑'},
             {'type_id': 'hongguo:topic:总裁', 'type_name': '总裁'}, {'type_id': 'hongguo:topic:萌宝', 'type_name': '萌宝'},
             {'type_id': 'hongguo:topic:古装', 'type_name': '古装'}, {'type_id': 'hongguo:topic:末世', 'type_name': '末世'},
             {'type_id': 'hongguo:topic:年代', 'type_name': '年代'}, {'type_id': 'hongguo:topic:日常', 'type_name': '日常'},
             {'type_id': 'hongguo:topic:诡秘', 'type_name': '诡秘'}, {'type_id': 'hongguo:topic:武侠', 'type_name': '武侠'},
             {'type_id': 'hongguo:topic:家族', 'type_name': '家族'}, {'type_id': 'hongguo:topic:战神', 'type_name': '战神'},
             {'type_id': 'hongguo:topic:科幻', 'type_name': '科幻'},
             {'type_id': 'hongguo:topic:都市日常', 'type_name': '都市日常'},
             {'type_id': 'hongguo:topic:AI剧', 'type_name': 'AI剧'}, {'type_id': 'hongguo:topic:冒险', 'type_name': '冒险'},
             {'type_id': 'hongguo:topic:灾难', 'type_name': '灾难'}, {'type_id': 'hongguo:topic:3D', 'type_name': '3D'},
             {'type_id': 'hongguo:topic:志怪', 'type_name': '志怪'}, {'type_id': 'hongguo:topic:青春', 'type_name': '青春'},
             {'type_id': 'hongguo:topic:战争', 'type_name': '战争'}, {'type_id': 'hongguo:topic:其他', 'type_name': '其他'},
             {'type_id': 'hongguo:topic:反转', 'type_name': '反转'}, {'type_id': 'hongguo:topic:古风', 'type_name': '古风'},
             {'type_id': 'hongguo:topic:惊悚', 'type_name': '惊悚'},
             {'type_id': 'hongguo:topic:玄幻脑洞', 'type_name': '玄幻脑洞'},
             {'type_id': 'hongguo:topic:科幻末世', 'type_name': '科幻末世'},
             {'type_id': 'hongguo:topic:古言脑洞', 'type_name': '古言脑洞'},
             {'type_id': 'hongguo:topic:喜剧', 'type_name': '喜剧'},
             {'type_id': 'hongguo:topic:现言脑洞', 'type_name': '现言脑洞'},
             {'type_id': 'hongguo:topic:都市脑洞', 'type_name': '都市脑洞'},
             {'type_id': 'hongguo:topic:东方仙侠', 'type_name': '东方仙侠'},
             {'type_id': 'hongguo:topic:乡村', 'type_name': '乡村'},
             {'type_id': 'hongguo:topic:传统玄幻', 'type_name': '传统玄幻'},
             {'type_id': 'hongguo:topic:冒险求生', 'type_name': '冒险求生'},
             {'type_id': 'hongguo:topic:动作打斗', 'type_name': '动作打斗'},
             {'type_id': 'hongguo:topic:女频衍生', 'type_name': '女频衍生'},
             {'type_id': 'hongguo:topic:快穿', 'type_name': '快穿'},
             {'type_id': 'hongguo:topic:悬疑脑洞', 'type_name': '悬疑脑洞'},
             {'type_id': 'hongguo:topic:综艺', 'type_name': '综艺'},
             {'type_id': 'hongguo:topic:都市修真', 'type_name': '都市修真'},
             {'type_id': 'hongguo:__diag__', 'type_name': '接口診斷'}],
 'huaguo': [{'type_id': 'huaguo', 'type_name': '全部片庫'}, {'type_id': 'huaguo:27', 'type_name': '短剧'},
            {'type_id': 'huaguo:__diag__', 'type_name': '接口診斷'}],
 'huangdou': [{'type_id': 'huangdou', 'type_name': '全部片庫'}, {'type_id': 'huangdou:topic:单体作品', 'type_name': '单体作品'},
              {'type_id': 'huangdou:topic:黑料', 'type_name': '黑料'},
              {'type_id': 'huangdou:topic:影视魔改', 'type_name': '影视魔改'},
              {'type_id': 'huangdou:topic:甜狐', 'type_name': '甜狐'},
              {'type_id': 'huangdou:topic:里番', 'type_name': '里番'},
              {'type_id': 'huangdou:topic:动画同人', 'type_name': '动画同人'},
              {'type_id': 'huangdou:topic:古装', 'type_name': '古装'},
              {'type_id': 'huangdou:topic:异能', 'type_name': '异能'},
              {'type_id': 'huangdou:topic:游戏同人', 'type_name': '游戏同人'},
              {'type_id': 'huangdou:topic:漫剧', 'type_name': '漫剧'},
              {'type_id': 'huangdou:topic:糖心vlog', 'type_name': '糖心vlog'},
              {'type_id': 'huangdou:topic:都市', 'type_name': '都市'},
              {'type_id': 'huangdou:topic:重生', 'type_name': '重生'},
              {'type_id': 'huangdou:topic:擦边短剧', 'type_name': '擦边短剧'},
              {'type_id': 'huangdou:topic:大神精选', 'type_name': '大神精选'},
              {'type_id': 'huangdou:topic:18岁', 'type_name': '18岁'},
              {'type_id': 'huangdou:topic:麻豆', 'type_name': '麻豆'},
              {'type_id': 'huangdou:topic:黑白配', 'type_name': '黑白配'},
              {'type_id': 'huangdou:topic:国漫女神', 'type_name': '国漫女神'},
              {'type_id': 'huangdou:topic:黄豆原创', 'type_name': '黄豆原创'},
              {'type_id': 'huangdou:topic:民国', 'type_name': '民国'},
              {'type_id': 'huangdou:topic:未分类', 'type_name': '未分类'},
              {'type_id': 'huangdou:topic:香蕉秀', 'type_name': '香蕉秀'},
              {'type_id': 'huangdou:topic:鬼畜混剪', 'type_name': '鬼畜混剪'},
              {'type_id': 'huangdou:topic:贤者', 'type_name': '贤者'},
              {'type_id': 'huangdou:topic:日漫', 'type_name': '日漫'},
              {'type_id': 'huangdou:topic:探花', 'type_name': '探花'},
              {'type_id': 'huangdou:topic:美剧', 'type_name': '美剧'},
              {'type_id': 'huangdou:topic:沙雕', 'type_name': '沙雕'},
              {'type_id': 'huangdou:topic:国漫', 'type_name': '国漫'},
              {'type_id': 'huangdou:topic:国漫AI', 'type_name': '国漫AI'},
              {'type_id': 'huangdou:topic:历史', 'type_name': '历史'},
              {'type_id': 'huangdou:topic:韩剧', 'type_name': '韩剧'},
              {'type_id': 'huangdou:topic:魔改短剧', 'type_name': '魔改短剧'},
              {'type_id': 'huangdou:topic:糖心', 'type_name': '糖心'},
              {'type_id': 'huangdou:__diag__', 'type_name': '接口診斷'}],
 'huangguo-video': [{'type_id': 'huangguo-video', 'type_name': '全部片庫'},
                    {'type_id': 'huangguo-video:1', 'type_name': 'MV/音乐剧'},
                    {'type_id': 'huangguo-video:2', 'type_name': '短片'},
                    {'type_id': 'huangguo-video:3', 'type_name': '连续剧'},
                    {'type_id': 'huangguo-video:4', 'type_name': '片段'},
                    {'type_id': 'huangguo-video:__diag__', 'type_name': '接口診斷'}],
 'huangguoai': [{'type_id': 'huangguoai', 'type_name': '全部片庫'},
                {'type_id': 'huangguoai:__diag__', 'type_name': '接口診斷'}],
 'huangju': [{'type_id': 'huangju', 'type_name': '全部片庫'}, {'type_id': 'huangju:topic:短剧', 'type_name': '短剧'},
             {'type_id': 'huangju:topic:成人', 'type_name': '成人'},
             {'type_id': 'huangju:topic:成人短剧', 'type_name': '成人短剧'},
             {'type_id': 'huangju:topic:原创', 'type_name': '原创'}, {'type_id': 'huangju:topic:都市', 'type_name': '都市'},
             {'type_id': 'huangju:topic:青春', 'type_name': '青春'}, {'type_id': 'huangju:topic:占有欲', 'type_name': '占有欲'},
             {'type_id': 'huangju:topic:名媛', 'type_name': '名媛'}, {'type_id': 'huangju:topic:喜剧', 'type_name': '喜剧'},
             {'type_id': 'huangju:topic:四合院', 'type_name': '四合院'},
             {'type_id': 'huangju:topic:多人调教', 'type_name': '多人调教'},
             {'type_id': 'huangju:topic:奇幻', 'type_name': '奇幻'},
             {'type_id': 'huangju:topic:契约绑定', 'type_name': '契约绑定'},
             {'type_id': 'huangju:topic:女仆装', 'type_name': '女仆装'},
             {'type_id': 'huangju:topic:小媳妇', 'type_name': '小媳妇'}, {'type_id': 'huangju:topic:心声', 'type_name': '心声'},
             {'type_id': 'huangju:topic:服从调教', 'type_name': '服从调教'},
             {'type_id': 'huangju:topic:游艇', 'type_name': '游艇'}, {'type_id': 'huangju:topic:特训', 'type_name': '特训'},
             {'type_id': 'huangju:topic:穿越重生', 'type_name': '穿越重生'},
             {'type_id': 'huangju:topic:系统空间', 'type_name': '系统空间'},
             {'type_id': 'huangju:topic:羞辱调教', 'type_name': '羞辱调教'},
             {'type_id': 'huangju:topic:老嫂子', 'type_name': '老嫂子'}, {'type_id': 'huangju:topic:赌船', 'type_name': '赌船'},
             {'type_id': 'huangju:topic:赘婿', 'type_name': '赘婿'}, {'type_id': 'huangju:topic:金鸡', 'type_name': '金鸡'},
             {'type_id': 'huangju:topic:魔改', 'type_name': '魔改'},
             {'type_id': 'huangju:__diag__', 'type_name': '接口診斷'}],
 'maoguo': [{'type_id': 'maoguo', 'type_name': '全部片庫'}, {'type_id': 'maoguo:0', 'type_name': '推荐'},
            {'type_id': 'maoguo:__diag__', 'type_name': '接口診斷'}],
 'niuguo': [{'type_id': 'niuguo', 'type_name': '全部片庫'}, {'type_id': 'niuguo:1', 'type_name': '短剧'},
            {'type_id': 'niuguo:2', 'type_name': '电影'}, {'type_id': 'niuguo:3', 'type_name': '电视剧'},
            {'type_id': 'niuguo:4', 'type_name': '动漫'}, {'type_id': 'niuguo:5', 'type_name': '综艺'},
            {'type_id': 'niuguo:topic:未分類', 'type_name': '未分類'},
            {'type_id': 'niuguo:__diag__', 'type_name': '接口診斷'}],
 'piguo': [{'type_id': 'piguo', 'type_name': '全部片庫'}, {'type_id': 'piguo:67', 'type_name': '短劇'},
           {'type_id': 'piguo:68', 'type_name': '言情'}, {'type_id': 'piguo:70', 'type_name': '穿越'},
           {'type_id': 'piguo:71', 'type_name': '懸疑'}, {'type_id': 'piguo:73', 'type_name': '古裝'},
           {'type_id': 'piguo:80', 'type_name': '都市'}, {'type_id': 'piguo:84', 'type_name': '甜寵'},
           {'type_id': 'piguo:85', 'type_name': '戀愛'}, {'type_id': 'piguo:74', 'type_name': '其他'},
           {'type_id': 'piguo:topic:未分類', 'type_name': '未分類'}, {'type_id': 'piguo:__diag__', 'type_name': '接口診斷'}],
 'wuguo': [{'type_id': 'wuguo', 'type_name': '全部片庫'}, {'type_id': 'wuguo:__diag__', 'type_name': '接口診斷'}],
 'xifan': [{'type_id': 'xifan', 'type_name': '全部片庫'}, {'type_id': 'xifan:都市', 'type_name': '都市'},
           {'type_id': 'xifan:甜宠', 'type_name': '甜宠'}, {'type_id': 'xifan:逆袭', 'type_name': '逆袭'},
           {'type_id': 'xifan:战神', 'type_name': '战神'}, {'type_id': 'xifan:古装', 'type_name': '古装'},
           {'type_id': 'xifan:穿越', 'type_name': '穿越'}, {'type_id': 'xifan:萌宝', 'type_name': '萌宝'},
           {'type_id': 'xifan:topic:现代', 'type_name': '现代'}, {'type_id': 'xifan:topic:大女主', 'type_name': '大女主'},
           {'type_id': 'xifan:topic:现代言情', 'type_name': '现代言情'}, {'type_id': 'xifan:topic:亲情', 'type_name': '亲情'},
           {'type_id': 'xifan:topic:女性成长', 'type_name': '女性成长'}, {'type_id': 'xifan:topic:破镜重圆', 'type_name': '破镜重圆'},
           {'type_id': 'xifan:topic:虐恋', 'type_name': '虐恋'}, {'type_id': 'xifan:topic:复仇', 'type_name': '复仇'},
           {'type_id': 'xifan:topic:职场言情', 'type_name': '职场言情'}, {'type_id': 'xifan:topic:豪门恩怨', 'type_name': '豪门恩怨'},
           {'type_id': 'xifan:topic:追妻', 'type_name': '追妻'}, {'type_id': 'xifan:topic:喜剧', 'type_name': '喜剧'},
           {'type_id': 'xifan:topic:娱乐圈', 'type_name': '娱乐圈'}, {'type_id': 'xifan:topic:家庭', 'type_name': '家庭'},
           {'type_id': 'xifan:topic:家庭伦理', 'type_name': '家庭伦理'}, {'type_id': 'xifan:topic:小人物', 'type_name': '小人物'},
           {'type_id': 'xifan:topic:强者回归', 'type_name': '强者回归'}, {'type_id': 'xifan:topic:扮猪吃虎', 'type_name': '扮猪吃虎'},
           {'type_id': 'xifan:topic:明星', 'type_name': '明星'}, {'type_id': 'xifan:topic:架空玄幻', 'type_name': '架空玄幻'},
           {'type_id': 'xifan:topic:欢喜冤家', 'type_name': '欢喜冤家'}, {'type_id': 'xifan:topic:母亲', 'type_name': '母亲'},
           {'type_id': 'xifan:topic:爱情', 'type_name': '爱情'}, {'type_id': 'xifan:topic:神医', 'type_name': '神医'},
           {'type_id': 'xifan:topic:言情', 'type_name': '言情'}, {'type_id': 'xifan:topic:豪门', 'type_name': '豪门'},
           {'type_id': 'xifan:topic:都市日常', 'type_name': '都市日常'}, {'type_id': 'xifan:topic:重生', 'type_name': '重生'},
           {'type_id': 'xifan:topic:隐藏大佬', 'type_name': '隐藏大佬'}, {'type_id': 'xifan:__diag__', 'type_name': '接口診斷'}],
 'xingguo': [{'type_id': 'xingguo', 'type_name': '全部片庫'}, {'type_id': 'xingguo:1287', 'type_name': '推荐一'},
             {'type_id': 'xingguo:1288', 'type_name': '推荐二'}, {'type_id': 'xingguo:1289', 'type_name': '推荐三'},
             {'type_id': 'xingguo:1290', 'type_name': '推荐四'}, {'type_id': 'xingguo:1291', 'type_name': '推荐五'},
             {'type_id': 'xingguo:__diag__', 'type_name': '接口診斷'}],
 'yaguo': [{'type_id': 'yaguo', 'type_name': '全部片庫'}, {'type_id': 'yaguo:1', 'type_name': '剧场'},
           {'type_id': 'yaguo:9', 'type_name': '榜单'}, {'type_id': 'yaguo:topic:未分類', 'type_name': '未分類'},
           {'type_id': 'yaguo:__diag__', 'type_name': '接口診斷'}],
 'yeguo': [{'type_id': 'yeguo', 'type_name': '全部片庫'}, {'type_id': 'yeguo:theme:7', 'type_name': '野果原创'},
           {'type_id': 'yeguo:theme:8', 'type_name': '真人短剧'}, {'type_id': 'yeguo:theme:9', 'type_name': '魔改漫剧'},
           {'type_id': 'yeguo:theme:10', 'type_name': '网红改编'}, {'type_id': 'yeguo:theme:11', 'type_name': 'PMV裸舞'},
           {'type_id': 'yeguo:setting:23', 'type_name': '禁忌伦理'}, {'type_id': 'yeguo:setting:24', 'type_name': '职场反差'},
           {'type_id': 'yeguo:setting:25', 'type_name': '改造调教'}, {'type_id': 'yeguo:setting:26', 'type_name': '出轨绿帽'},
           {'type_id': 'yeguo:setting:27', 'type_name': '高H剧情'}, {'type_id': 'yeguo:setting:28', 'type_name': '后宫多人'},
           {'type_id': 'yeguo:setting:29', 'type_name': '逆袭系统'},
           {'type_id': 'yeguo:background:39', 'type_name': '校园'},
           {'type_id': 'yeguo:background:40', 'type_name': '都市'},
           {'type_id': 'yeguo:background:41', 'type_name': '年代'},
           {'type_id': 'yeguo:background:43', 'type_name': '古代'},
           {'type_id': 'yeguo:background:44', 'type_name': '玄幻'},
           {'type_id': 'yeguo:background:45', 'type_name': '末世'},
           {'type_id': 'yeguo:background:46', 'type_name': '灵异'}, {'type_id': 'yeguo:time:1', 'type_name': '7天内'},
           {'type_id': 'yeguo:time:2', 'type_name': '14天内'}, {'type_id': 'yeguo:time:3', 'type_name': '30天内'},
           {'type_id': 'yeguo:time:4', 'type_name': '90天内'}, {'type_id': 'yeguo:recommend:1', 'type_name': '最新'},
           {'type_id': 'yeguo:recommend:2', 'type_name': '最热'}, {'type_id': 'yeguo:__diag__', 'type_name': '接口診斷'}]}

# The original 全劇視界 APK contains three Huangguo native providers:
# huangguoai (AI topic labels), cloudfront (six real category IDs), and
# huangguo-video (series/video source-kind labels).  They are not interchangeable
# native category IDs.  A single Huangguo UI can dispatch to all three.
_HG_CATEGORY_ROWS = (
    ('ai-short', 'AI短劇', 'huangguoai', 'topic', 'AI 短剧'),
    ('ai-comic', 'AI漫劇', 'huangguoai', 'topic', 'AI 漫剧'),
    ('ai-face', 'AI換臉', 'huangguoai', 'topic', 'AI 换脸'),
    ('ai-remix', 'AI魔改', 'huangguoai', 'topic', 'AI 魔改'),
    ('original', '黃果原創大作', 'cloudfront', 'category', '6a928dfedb2cc815f75d7213'),
    ('fans', '果粉會員免費', 'cloudfront', 'category', '6abe3c4b37ce4c932ef198d2'),
    ('goddess', '果果女神日記', 'cloudfront', 'category', '6ac0c6fef73c60d981832171'),
    ('coins', '金幣專區', 'cloudfront', 'category', '6a928de7db2cc815f75d720f'),
    ('remix-theater', '魔改劇場', 'cloudfront', 'category', '6a928d54db2cc815f75d7201'),
    ('trailers', '最新預告', 'cloudfront', 'category', '6ac20435f73c60d9818324be'),
    ('series', 'series', 'huangguo-video', 'topic', 'series'),
    ('video', 'video', 'huangguo-video', 'topic', 'video'),
)
_HG_CATEGORY_MAP = {row[0]: row for row in _HG_CATEGORY_ROWS}
_HG_SITE_ALIASES = ('huangguo', 'cloudfront', 'huangguoai', 'huangguo-video')
_HG_NATIVE_CATEGORY_IDS = {row[4] for row in _HG_CATEGORY_ROWS if row[2]=='cloudfront'}

# Share a short-lived catalogue cache between Spider instances. The TVBox host
# can recreate a Spider for each page request, so instance-only caches miss.
_QJ_CATALOG_CACHE = {}
_QJ_CATALOG_LOCK = threading.RLock()
_QJ_PREFETCH_SEMAPHORE = threading.Semaphore(1)

class Spider(_BaseSpider):
    def getName(self):
        return "全劇視界.v2.5.18.CatalogDiagnosis"

    def init(self, extend=""):
        self.extend = extend or ""
        # Each TVBox site binds to a single native Provider.
        self.site_source = "dsd"
        if isinstance(extend, str):
            m = re.search(r"(?:^|[,;&\s])source=([a-z0-9_-]+)", extend, re.I)
            if m:
                self.site_source = m.group(1).lower()
        elif isinstance(extend, dict):
            self.site_source = str(extend.get("source") or "dsd").lower()
        self.prefer_native = _NativeCore.available_platform()
        self.native_only = False
        self.plan_diag = False
        # Shared cache: up to three pages per classification for 30 seconds.
        self._catalog_cache = _QJ_CATALOG_CACHE
        self._catalog_lock = _QJ_CATALOG_LOCK
        self._prefetch_scheduled = set()
        self._page1_fingerprints = {}
        self._detail_cache = {}
        if isinstance(extend, str):
            low = extend.lower()
            if "webonly" in low:
                self.prefer_native = False
            if "nativeonly" in low:
                self.native_only = True
                self.prefer_native = True
            if "plandiag" in low:
                self.plan_diag = True
                self.native_only = True
                self.prefer_native = True

    def destroy(self):
        pass

    def isVideoFormat(self, url):
        return bool(re.search(r"\.(?:m3u8|mp4)(?:\?|$)", str(url or ""), re.I))

    def manualVideoCheck(self):
        return False

    @staticmethod
    def _extract_native_categories(payload, src):
        """Use the actual native catalogue metadata, never fabricated genre IDs.

        A catalogue may expose `categories`, `categoryOptions`, or `filters`.
        Some providers expose none: in that case keep only confirmed content
        type codes and the complete library; do not pretend genre discovery.
        """
        out=[]
        seen=set()
        def add(cid, title):
            cid=str(cid or '').strip()
            title=str(title or cid).strip()
            if not cid or not title or len(cid)>100 or len(title)>100:
                return
            if cid in seen:
                return
            seen.add(cid)
            out.append({'type_id':src+':'+cid, 'type_name':title})
        def walk_items(obj, depth=0):
            if depth>3 or not obj: return
            if isinstance(obj,list):
                for item in obj[:100]: walk_items(item,depth+1)
            elif isinstance(obj,dict):
                cid=obj.get('id') or obj.get('value') or obj.get('key') or obj.get('category') or obj.get('code')
                title=obj.get('name') or obj.get('label') or obj.get('title') or obj.get('displayName')
                if isinstance(cid,(str,int)) and isinstance(title,str):
                    add(cid,title)
                for k in ('items','options','values','children','categories'):
                    if k in obj: walk_items(obj[k],depth+1)
        if isinstance(payload,dict):
            for k in ('categories','categoryOptions','catalogCategories','tabs','channels'):
                walk_items(payload.get(k))
            flt=payload.get('filters')
            # Only process the explicit category dimension, not unrelated genre,
            # region, theme, or sort filters which `catalog.category` cannot express.
            if isinstance(flt,dict):
                for k in ('category','categories','categoryOptions','content_type'):
                    walk_items(flt.get(k))
        return out

    @staticmethod
    def _extract_native_topics(payload, src):
        """Discover topic labels in the provider's own catalog result, not guessed APK UI tags.

        These are catalog-derived *search topics*. They MUST NOT be passed to
        native catalog.category, whose valid values are content-type codes.
        """
        if not isinstance(payload,dict): return []
        out=[]; seen=set()
        def add(v):
            if not isinstance(v,str): return
            v=v.strip()
            if not 1<len(v)<=24 or v.lower() in ('unknown','all','null','none'): return
            if v not in seen and len(out)<30:
                seen.add(v);out.append({'type_id':src+':topic:'+v,'type_name':v})
        def gather(v):
            if isinstance(v,str):
                for x in re.split(r'[,，/、|；;]+',v): add(x)
            elif isinstance(v,list):
                for x in v[:24]: gather(x)
            elif isinstance(v,dict):
                for k in ('name','label','title','tagName','tag_name'):
                    if isinstance(v.get(k),str): add(v[k]);return
        for d in (payload.get('items') or [])[:70]:
            if not isinstance(d,dict): continue
            for k in ('tags','tagList','tag_list','genres','genre','themes','theme','categories','categoryNames'):
                if k in d: gather(d[k])
        return out


    _APP_NAME = "全劇視界 v2.5.11 野果牛果星果河果修正"
    _OFFLINE_ALIASES = {'xifan': 'fanguo', 'huangguo': 'cloudfront'}
    # Only provider identifiers from the uploaded APP runtime are used.
    _NATIVE_MAP = {
        'real-drama': ('hongguo','short_play'),
        'comic-drama': ('hongguo','comic_series'),
        'ai-drama': ('hongguo','ai_series'),
        'hot-drama': ('hongguo',''),
    }
    # Original APP channels that expose an explicit 未分類 entry.
    _FORCE_UNCLASSIFIED_SOURCES = {'maoguo','heguo','xingguo','huaguo','niuguo','piguo','yaguo'}
    _UNCLASSIFIED_RULES = {
        'maoguo':  {'ids': ('0',), 'names': ('推荐','推薦')},
        'heguo':   {'ids': ('462','1102','1145','1170','585','417-464','439-465','1159','1147','943'),
                    'names': ('甜宠','古装仙侠','现代言情','青春','豪门恩怨','逆袭','重生','系统','总裁','职场商战')},
        'xingguo': {'ids': ('1287','1288','1289','1290','1291'),
                    'names': ('推荐一','推荐二','推荐三','推荐四','推荐五','推薦一','推薦二','推薦三','推薦四','推薦五')},
        'huaguo':  {'ids': ('27',), 'names': ('短剧','短劇')},
        'niuguo':  {'ids': ('1','2','3','4','5'), 'names': ('短剧','短劇','电影','電影','电视剧','電視劇','动漫','動漫','综艺','綜藝')},
        'piguo':   {'ids': ('67','68','70','71','73','80','84','85','74'),
                    'names': ('短剧','短劇','爽剧','爽劇','言情','穿越','悬疑','懸疑','古装','古裝','都市','甜宠','甜寵','恋爱','戀愛','其他')},
        'yaguo':   {'ids': ('1','9'), 'names': ('剧场','劇場','榜单','榜單')},
    }
    _CHINESE_EQUIV = str.maketrans({
        '黃':'黄','國':'国','劇':'剧','戀':'恋','愛':'爱','寵':'宠','單':'单',
        '體':'体','歷':'历','異':'异','賢':'贤','實':'实','時':'时',
        '綜':'综','藝':'艺','兒':'儿','總':'总','網':'网','未':'未',
        '類':'类','動':'动','遊':'游','寶':'宝','華':'华','蘇':'苏',
        '暫':'暂','畫':'画','換':'换','雲':'云','靈':'灵','懸':'悬','現':'现',
        '裝':'装','頻':'频','視':'视','貓':'猫','鐘':'钟','歡':'欢',
        '娛':'娱','齡':'龄','韓':'韩','觸':'触','臺':'台','題':'题',
    })

    @classmethod
    def _norm_label(cls, value):
        return re.sub(r'\s+', '', str(value or '').translate(cls._CHINESE_EQUIV)).casefold()

    @classmethod
    def _label_parts(cls, record):
        parts=[]
        for field in ('category','genre','genres','categories'):
            v=record.get(field) if isinstance(record,dict) else None
            if isinstance(v,str):
                parts.extend(re.split(r'[,，、/;；|]+',v))
            elif isinstance(v,list):
                parts.extend(str(x) for x in v if isinstance(x,(str,int)))
        tags = record.get('tags') if isinstance(record,dict) else []
        if isinstance(tags,list):
            parts.extend(str(x) for x in tags if isinstance(x,(str,int)))
        return {cls._norm_label(x) for x in parts if str(x or '').strip()}

    @classmethod
    def _unclassified_tokens(cls, item):
        ids=set(); names=set()
        if not isinstance(item,dict): return ids,names
        def add_id(v):
            if isinstance(v,bool) or v is None:return
            if isinstance(v,(int,float)):
                ids.add(str(int(v) if int(v)==v else v));return
            if isinstance(v,str):
                v=v.strip()
                if v:ids.add(v)
            elif isinstance(v,list):
                for x in v[:24]:add_id(x)
            elif isinstance(v,dict):
                for k in ('id','value','categoryId','typeId','classId'):
                    if k in v:add_id(v.get(k))
        def add_name(v):
            if isinstance(v,str):
                for x in re.split(r'[,，、/;；|]+',v):
                    x=x.strip()
                    if not x:continue
                    if re.fullmatch(r'\d+(?:-\d+)*',x):ids.add(x)
                    names.add(cls._norm_label(x))
            elif isinstance(v,list):
                for x in v[:24]:add_name(x)
            elif isinstance(v,dict):
                for k in ('id','value','categoryId','typeId','classId'):
                    if k in v:add_id(v.get(k))
                for k in ('name','label','title','categoryName','typeName','tagName'):
                    if k in v:add_name(v.get(k))
        for k in ('categoryId','categoryID','category_id','typeId','typeID','type_id','classId','classID','class_id','channelId','channel_id'):
            if k in item:add_id(item.get(k))
        for k in ('category','categoryName','category_name','type','typeName','type_name','className','class_name','genre','genres','categories','tags','tagList','tag_list'):
            if k in item:add_name(item.get(k))
        return ids,names

    @classmethod
    def _is_unclassified_item(cls, item, provider):
        rule=cls._UNCLASSIFIED_RULES.get(str(provider or ''))
        if not rule or not isinstance(item,dict):return False
        ids,names=cls._unclassified_tokens(item)
        known_ids={str(x) for x in rule.get('ids',())}
        known_names={cls._norm_label(x) for x in rule.get('names',())}
        if ids & known_ids or names & known_names:return False
        raw=str(item.get('sourceId') or item.get('id') or '')
        if raw.startswith(str(provider)+':'):raw=raw[len(str(provider))+1:]
        raw=raw.split('@',1)[0]
        ref=_offline_db().get('class_by_id',{}).get(str(provider),{})
        labels=str(ref.get(raw) or '') if isinstance(ref,dict) else ''
        if labels:
            found={cls._norm_label(x) for x in re.split(r'[,，、/；;|]+',labels) if str(x).strip()}
            if found & known_names:return False
        return True

    def _offline_catalog(self, tid, pg, query=''):
        """Classification reference only: never supply offline films to a UI."""
        return None

    def _matches_topic(self, item, provider, topic):
        wanted=self._norm_label(topic)
        if wanted in self._label_parts(item):
            return True
        ref=_offline_db().get('class_by_id',{}).get(provider,{})
        raw=str(item.get('sourceId') or item.get('id') or '')
        if raw.startswith(provider+':'): raw=raw[len(provider)+1:]
        raw=raw.split('@',1)[0]
        labels=str(ref.get(raw) or '')
        return bool(labels) and wanted in {self._norm_label(x) for x in re.split(r'[,，、/；;|]+',labels)}

    @staticmethod
    def _catalog_page_fingerprint(data):
        """Tiny identity signature, not a retained catalogue snapshot."""
        if not isinstance(data, dict):
            return ()
        items=data.get('items') or []
        if not isinstance(items,list) or len(items)<3:
            return ()
        # Include tail identities too: some providers pin the same films at
        # the beginning of otherwise different pages.
        sample=items[:8]+(items[-8:] if len(items)>8 else [])
        return (len(items), tuple((str(x.get('sourceId') or x.get('id') or ''),
                                   str(x.get('title') or x.get('name') or ''))
                                  for x in sample if isinstance(x,dict)))

    def _native_catalog(self, tid, pg, query=''):
        """Fetch ONE requested online provider page. Never sweep preceding pages."""
        tid=str(tid)
        pg=max(int(pg or 1),1)
        site=getattr(self,'site_source','hongguo')
        hg_topic = ''
        if ':' in tid:
            display_src,category=tid.split(':',1)
            if display_src!=site:
                raise RuntimeError('分類不屬於目前頻道: '+tid)
            if display_src == 'hongguo' and category in self._NATIVE_MAP:
                _src, category = self._NATIVE_MAP[category]
                display_src = _src
            elif display_src in _HG_SITE_ALIASES and category.startswith('qjhg:'):
                slug=category[len('qjhg:'):]
                mapping=_HG_CATEGORY_MAP.get(slug)
                if mapping is None:
                    raise ValueError('未知黃果分類: '+slug)
                _slug,_label,display_src,mode,value=mapping
                if mode=='topic':
                    # The APK stores these as provider source labels, not
                    # category IDs. Query + filter against LIVE result items.
                    hg_topic=value
                    query=value
                    category=''
                else:
                    category=value
            elif category.startswith('topic:'):
                query=category[len('topic:'):]
                category=''
        else:
            display_src,category=self._NATIVE_MAP.get(tid,(tid,''))
        provider=self._OFFLINE_ALIASES.get(display_src,display_src)
        key=(tid,pg,str(query or ''))
        now=time.time()
        with self._catalog_lock:
            cached=self._catalog_cache.get(key)
            if cached and now-cached[0]<30:
                return cached[1],cached[2]
            if cached:
                self._catalog_cache.pop(key,None)
        req={'action':'catalog','source':provider,'page':pg}
        if provider=='hongguo':
            # Ask the native provider for a small page. Some SO releases may
            # ignore these optional hints; _hongguo_catalog20 below then
            # slices without dropping items across page boundaries.
            req.update({'limit':20,'pageSize':20,'perPage':20})
        if category: req['category']=category
        if query: req['query']=str(query)
        try:
            data=_native.request(req)
        except Exception as e:
            raise RuntimeError('線上 catalog source=%s category=%s: %s' %
                               (provider,category or '<default>',e))
        if isinstance(data,list):
            # A native list with no paging metadata is a single unknown page.
            data={'items':data,'page':pg,'hasMore':False}
        if not isinstance(data,dict):
            raise RuntimeError('線上 catalog 格式錯誤: '+type(data).__name__)
        # Guard against providers that silently ignore page=2,3,... and
        # hand back page 1 repeatedly. Never loop or endlessly show duplicates.
        page_key=(tid,str(query or ''))
        fingerprint=self._catalog_page_fingerprint(data)
        if pg==1 and fingerprint:
            if len(self._page1_fingerprints)>=64:
                self._page1_fingerprints.clear()
            self._page1_fingerprints[page_key]=fingerprint
        elif pg>1 and fingerprint and fingerprint==self._page1_fingerprints.get(page_key):
            data={'items':[],'page':pg,'hasMore':False,
                  '_tvbox_warning':'此來源回傳與第1頁相同的影片，原生接口可能不支援翻頁'}
        # Some native providers ignore keyword query. Filter only actual online
        # records by live labels, supplemented by offline CATEGORY lookup.
        if hg_topic or ':topic:' in tid:
            topic=hg_topic or tid.split(':topic:',1)[1]
            raw=data.get('items') or []
            data=dict(data)
            matched=[r for r in raw if isinstance(r,dict) and self._matches_topic(r,provider,topic)]
            # Some APK providers ignore query and the requested topic may not occur
            # on page 1.  Scan a small number of LIVE catalogue pages only when
            # necessary; never substitute offline films.
            if hg_topic and not matched and pg == 1:
                seen=set()
                for r in raw:
                    if isinstance(r,dict):
                        rid=str(r.get('sourceId') or r.get('id') or '')
                        if rid: seen.add(rid)
                for scan_page in range(2,7):
                    try:
                        extra=_native.request({'action':'catalog','source':provider,'page':scan_page})
                    except Exception:
                        break
                    if isinstance(extra,list): extra={'items':extra,'hasMore':False}
                    if not isinstance(extra,dict): break
                    rows=extra.get('items') or []
                    if not isinstance(rows,list) or not rows: break
                    for r in rows:
                        if not isinstance(r,dict): continue
                        rid=str(r.get('sourceId') or r.get('id') or '')
                        if rid and rid in seen: continue
                        if rid: seen.add(rid)
                        if self._matches_topic(r,provider,topic): matched.append(r)
                    if matched or not self._native_has_more(extra): break
            data['items']=matched
            if hg_topic and matched:
                data['hasMore']=False
        # 30-second TTL; retain no more than three pages of each classification
        # (including different topic search strings) and 48 pages overall.
        with self._catalog_lock:
            for existing,entry in list(self._catalog_cache.items()):
                if now-entry[0]>=30:
                    self._catalog_cache.pop(existing,None)
            group=[k for k in self._catalog_cache if k[0]==tid and k[2]==str(query or '')]
            if key not in self._catalog_cache and len(group)>=3:
                oldest=min(group,key=lambda k:self._catalog_cache[k][0])
                self._catalog_cache.pop(oldest,None)
            if len(self._catalog_cache)>=48 and key not in self._catalog_cache:
                oldest=min(self._catalog_cache,key=lambda k:self._catalog_cache[k][0])
                self._catalog_cache.pop(oldest,None)
            # Do not retain empty/error/duplicate pages. These should be
            # rechecked normally and should stop speculative prefetching.
            if isinstance(data.get('items'),list) and data['items']:
                self._catalog_cache[key]=(now,data,provider)
        return data,provider

    def _hongguo_catalog20(self, tid, pg):
        """On-demand, current-category only, 20 entries per scroll page.

        The provider may ignore pageSize and return 30/50 records. Map UI page
        offsets back to *native* page offsets so splitting never drops records.
        Never fetch another category or a future UI page speculatively.
        """
        pg=max(1,int(pg or 1))
        first,source=self._native_catalog(tid,1)
        initial=first.get('items') or []
        if not isinstance(initial,list) or not initial:
            return dict(first,items=[],page=pg,hasMore=False),source
        native_size=len(initial)
        start=(pg-1)*20
        native_page=start//native_size+1
        offset=start%native_size
        collected=[]
        has_more=False
        # Normally one request per page; two when 20-entry UI boundary crosses
        # the source page boundary. A hard guard avoids unlimited network work.
        for step in range(min(21, (20+native_size-1)//native_size+1)):
            raw=first if native_page==1 else self._native_catalog(tid,native_page)[0]
            records=raw.get('items') or []
            if not isinstance(records,list):records=[]
            if not records:
                has_more=False
                break
            grabbed=records[offset:offset+(20-len(collected))]
            collected.extend(grabbed)
            next_offset=offset+len(grabbed)
            has_more=(next_offset<len(records)) or self._native_has_more(raw)
            if len(collected)>=20 or not has_more:
                break
            if next_offset<len(records):
                # Defensive guard for unexpected provider shapes.
                offset=next_offset
            else:
                native_page+=1
                offset=0
        return {'items':collected,'page':pg,'hasMore':has_more,
                'total':first.get('total') or first.get('totalCount') or 0},source

    def _prefetch_category_pages(self, tid, data):
        """Queue pages 2 and 3 after page 1 displays; never block the UI.

        Only one provider prefetch is active process-wide. Requesting page 2/3
        uses the real provider pagination and never joins pages or changes IDs.
        """
        if not self._native_has_more(data) or not self.prefer_native:
            return
        with self._catalog_lock:
            marker=(tid,)
            if marker in self._prefetch_scheduled:
                return
            self._prefetch_scheduled.add(marker)
        def worker():
            if not _QJ_PREFETCH_SEMAPHORE.acquire(False):
                with self._catalog_lock:
                    self._prefetch_scheduled.discard(marker)
                return
            try:
                for page in (2,3):
                    with self._catalog_lock:
                        # Re-entering a category extends neither TTL nor limit.
                        entry=self._catalog_cache.get((tid,page,''))
                        if entry and time.time()-entry[0]<30:
                            result=entry[1]
                        else:
                            result=None
                    if result is None:
                        try:result,_=self._native_catalog(tid,page)
                        except Exception:break
                    if not (result.get('items') and self._native_has_more(result)):
                        break
            finally:
                _QJ_PREFETCH_SEMAPHORE.release()
                with self._catalog_lock:
                    self._prefetch_scheduled.discard(marker)
        threading.Thread(target=worker,name='QJCatalogPrefetch',daemon=True).start()

    def homeContent(self, filter):
        """All providers: render categories immediately; never fetch catalog here.

        The IDs, spelling and order match the original embedded metadata.
        Films are loaded by categoryContent on demand, page by page.
        """
        src = str(getattr(self, 'site_source', 'hongguo') or 'hongguo')
        classes = _QJ_FAST_CLASSES_BY_SOURCE.get(src)
        if src == 'hongguo':
            # APK native Hongguo accepts content-type category codes, not
            # catalogue-derived topic labels.  Keep only real native types.
            classes = [
                {'type_id':'hongguo','type_name':'全部片庫'},
                {'type_id':'hongguo:real-drama','type_name':'真人短劇'},
                {'type_id':'hongguo:comic-drama','type_name':'漫劇'},
                {'type_id':'hongguo:ai-drama','type_name':'AI劇'},
                {'type_id':'hongguo:__diag__','type_name':'接口診斷'},
            ]
        elif src in _HG_SITE_ALIASES:
            # One list for the 12 classifications, but dispatch per native
            # provider so content does not silently route to the wrong source.
            classes=[{'type_id':src, 'type_name':'全部片庫'}]
            classes += [{'type_id':src+':qjhg:'+slug,'type_name':label}
                        for slug,label,*_ in _HG_CATEGORY_ROWS]
            # Preserve unrelated native categories, such as video 1/2/3/4.
            # The six cloudfront categories above replace old emoji duplicates.
            for old in _QJ_FAST_CLASSES_BY_SOURCE.get(src,()):
                tid=str(old.get('type_id') or '')
                if tid in (src,src+':__diag__'):
                    continue
                if src=='cloudfront' and tid.split(':',1)[-1] in _HG_NATIVE_CATEGORY_IDS:
                    continue
                classes.append(old)
            classes.append({'type_id':src+':__diag__','type_name':'接口診斷'})
        elif classes is None:
            # Unknown provider: do not hold the UI hostage while discovering
            # categories from an online native catalog request.
            classes = ({'type_id': src, 'type_name': '全部片庫'},
                       {'type_id': src + ':__diag__', 'type_name': '接口診斷'})
        classes=[dict(item) for item in classes]
        if src in self._FORCE_UNCLASSIFIED_SOURCES and not any(self._norm_label(x.get('type_name'))=='未分类' for x in classes):
            classes.append({'type_id':src+':topic:未分類','type_name':'未分類'})
        diagnostics=[x for x in classes if str(x.get('type_id') or '').endswith(':__diag__')]
        unclassified=[x for x in classes if self._norm_label(x.get('type_name'))=='未分类']
        normal=[x for x in classes if x not in diagnostics and x not in unclassified]
        classes=normal+unclassified+diagnostics
        return {'class': classes, 'filters': {}}

    def _catalog_diagnostic(self):
        """Collect bounded Android-native error evidence; no private media URLs/tokens."""
        site=str(getattr(self,'site_source','hongguo'))
        provider=self._OFFLINE_ALIASES.get(site,site)
        info=_NativeCore.platform_info()
        lines=['版本: v2.5.18','頻道: '+site,'原生來源: '+provider,
               'Android: '+str(info.get('is_android')),
               'ARM64: '+str(info.get('is_arm64')),
               'Python原生模式: '+str(getattr(self,'prefer_native',False)),
               'PY 檔: '+str(os.path.abspath(__file__))]
        candidates=list(_so_file_candidates('libduanju_core.so'))
        visible=[]
        for p in candidates:
            if os.path.isfile(p):
                try:visible.append('%s (%d bytes)' % (p,os.path.getsize(p)))
                except Exception:visible.append(p)
        lines.append(_configured_so_status('libduanju_core.so'))
        lines.append('找到 SO 路徑: '+str(len(visible)))
        lines.extend(visible[:5])
        if not _NativeCore.available_platform():
            lines.append('RESULT: NOT_ARM64_ANDROID - 無法使用此原生核心')
            return 'NOT_ARM64_ANDROID','\n'.join(lines)
        try:
            _native._load()
            lines.append('SO 載入: PASS')
            lines.append('載入位置: '+str(_native._loaded_path))
        except Exception as e:
            lines.append('SO 載入: FAIL')
            lines.append(str(e)[:1400])
            return 'SO_LOAD_FAIL','\n'.join(lines)
        try:
            _native._ensure_initialized()
            lines.append('核心初始化: PASS')
            lines.append('資料目錄: '+str(_native._init_directory))
        except Exception as e:
            lines.append('核心初始化: FAIL')
            lines.append(str(e)[:1200])
            return 'INIT_FAIL','\n'.join(lines)
        try:
            reply=_native.request({'action':'catalog','source':provider,'page':1})
            lines.append('原生 catalog: PASS')
            lines.append('回傳型態: '+type(reply).__name__)
            if isinstance(reply,dict):
                lines.append('回傳欄位: '+','.join(str(k) for k in list(reply)[:18]))
                items=reply.get('items')
                lines.append('items 型態: '+type(items).__name__)
                lines.append('items 數量: '+str(len(items) if isinstance(items,list) else '非 list'))
                if isinstance(items,list) and items and isinstance(items[0],dict):
                    lines.append('第一筆欄位: '+','.join(str(k) for k in list(items[0])[:18]))
                if isinstance(items,list) and items:
                    return 'CATALOG_OK','\n'.join(lines)
                return 'CATALOG_EMPTY','\n'.join(lines)
            if isinstance(reply,list):
                lines.append('列表數量: '+str(len(reply)))
                return ('CATALOG_OK' if reply else 'CATALOG_EMPTY'),'\n'.join(lines)
            return 'CATALOG_FORMAT','\n'.join(lines)
        except Exception as e:
            lines.append('原生 catalog: FAIL')
            lines.append('%s: %s' % (type(e).__name__,str(e)[:1700]))
            return 'CATALOG_FAIL','\n'.join(lines)

    def _diagnostic_category(self, pg):
        status,report=self._catalog_diagnostic()
        vid='QJDIAG.'+_pack({'status':status,'report':report})
        return {'list':[{'vod_id':vid,
                         'vod_name':'診斷結果: '+status,
                         'vod_pic':'',
                         'vod_remarks':'點開影片詳情查看完整訊息'}],
                'page':1,'pagecount':1,'limit':1,'total':1}

    def homeVideoContent(self):
        """All providers: never prefetch the home catalog / library.

        TVBox displays the category menu first; categoryContent requests only
        the selected category and page.  This avoids native network work and
        unnecessary first-page duplicate downloads on every channel switch.
        """
        return {'list': []}

    @staticmethod
    def _native_episode_count(d):
        """Use only episode-specific fields supplied by the live provider.

        Catalog item IDs, provider names, release states, and total views are
        never episode totals. The native providers do not share one fixed JSON
        layout, so process bounded nested objects and serialized JSON.
        """
        if not isinstance(d,(dict,list)):return 0
        count_keys={
            'episodes','episodecount','totalepisodes','episodequantity',
            'chapters','chaptercount','chapterscount','totalchapters',
            'episodenum','episodetotal','totalepisode','epcount',
            'totalep','eptotal','totalepcount','allepisode','allepisodes',
            'chaptertotal','totalchapter','totalchaptercount','chapternum',
            'chapterlist','chapterslist','chapterinfos','episodelist',
            'episodeinfos','videolist','playlist','currentepisodecount',
            'updateepisode','lastepisode','maxepisode',
            'totalepisodenum','totalchapter','totalchapternum',
            'totalepisodecount','totalchaptercount','totalepisodenumber',
            'totalchapternumber','episodeqty','chapterqty',
            'episodecounts','chaptercounts','chapternumbers',
        }
        count_keys.discard('')
        nest_keys={'data','result','drama','detail','info','metadata','series',
                   'book','episodeinfo','chapterinfo','videoinfo','extra',
                   'extras','ext','attributes','statistics','payload'}
        text_keys={'remark','remarks','subtitle','description','desc','intro',
                   'summary','episodetext','updatetext','updatestatus'}
        def norm(k):return re.sub(r'[^a-z0-9]','',str(k).lower())
        def parse(v):
            if isinstance(v,bool) or v is None:return 0
            if isinstance(v,(int,float)):
                if int(v)!=v:return 0
                n=int(v)
                return n if 1<=n<=10000 else 0
            if isinstance(v,list):
                return len(v) if 1<=len(v)<=10000 else 0
            if isinstance(v,str):
                st=v.strip()
                m=re.fullmatch(r'(?:共|全|已更新至|更新至|第)?\s*(\d{1,5})\s*(?:集|話|话|章|期|集全)?',st)
                if m:
                    n=int(m.group(1))
                    return n if 1<=n<=10000 else 0
            return 0
        def explicit_text(v):
            if not isinstance(v,str):return 0
            for pattern in (r'(?:共|全|更新至|已更新至|更新到|第)\s*(?:第\s*)?(\d{1,5})\s*[集話话章]',
                            r'(\d{1,5})\s*[集話话章]\s*(?:全|完結|完结|已完結|已完结)'):
                m=re.search(pattern,v)
                if m:
                    n=int(m.group(1))
                    if 1<=n<=10000:return n
            return 0
        queue=[(d,0,False)]
        seen=set(); total=0; visits=0
        while queue and visits<64:
            obj,depth,in_episode=queue.pop(0);visits+=1
            if isinstance(obj,str) and len(obj)<=40000 and obj.lstrip().startswith(('{','[')):
                try:obj=json.loads(obj)
                except (ValueError,TypeError):continue
            if isinstance(obj,list):
                if in_episode:total=max(total,parse(obj))
                # The catalog may wrap a few records in a container list, but
                # do not treat an arbitrary video list as an episode list.
                if depth<4 and not in_episode:
                    queue.extend((x,depth+1,False) for x in obj[:4] if isinstance(x,dict))
                continue
            if not isinstance(obj,dict) or id(obj) in seen:continue
            seen.add(id(obj))
            for key,val in obj.items():
                field=norm(key)
                if field in count_keys:
                    total=max(total,parse(val))
                    if isinstance(val,(dict,list,str)) and depth<4:
                        queue.append((val,depth+1,True))
                elif in_episode and field in ('count','total','number','num','quantity','size',
                                             'items','list','records'):
                    total=max(total,parse(val))
                    if isinstance(val,(list,dict,str)) and depth<4:
                        queue.append((val,depth+1,True))
                elif field in text_keys:
                    total=max(total,explicit_text(val))
                elif field in nest_keys and depth<4 and isinstance(val,(dict,list,str)):
                    queue.append((val,depth+1,in_episode or field in ('episodeinfo','chapterinfo','videoinfo')))
        return total

    @staticmethod
    def _native_remark(d):
        n=Spider._native_episode_count(d)
        return '共%d集'%n if n else ''

    @staticmethod
    def _episode_no(ch, fallback):
        """Read an episode number only from recognizable native chapter fields.

        `currentEpisode` may be a JSON RawMessage and some providers put a
        source code / drama identifier in the title. Do not extract arbitrary
        digits from such identifiers and present them as a chapter number.
        """
        if not isinstance(ch,dict):return None
        def numeric(v,zero_based=False):
            if isinstance(v,bool) or v is None:return None
            if isinstance(v,dict):
                for key in ('episodeNumber','episodeNo','episode','chapterNo','number','num',
                            'currentEpisode','episodeIndex','index'):
                    if key in v:
                        found=numeric(v[key],key in ('index','episodeIndex'))
                        if found is not None:return found
                return None
            if isinstance(v,str):
                v=v.strip()
                if not v:return None
                if v[0] in ('{','[','"'):
                    try:
                        obj=json.loads(v)
                        if obj!=v:return numeric(obj,zero_based)
                    except (ValueError,TypeError):pass
                m=re.fullmatch(r'(?:第\s*)?(\d{1,4})(?:\s*[集話话])?',v,re.I)
                if not m:return None
                v=int(m.group(1))
            if not isinstance(v,(int,float)):return None
            if int(v)!=v:return None
            n=int(v)+(1 if zero_based else 0)
            return n if 1<=n<=10000 else None
        for key in ('episodeNumber','episodeNo','episode_no','chapterNo','chapterNumber',
                    'chapterIndex','episode','number','num','seq','currentEpisode',
                    'episodeIndex','index'):
            if key in ch:
                got=numeric(ch[key],key in ('chapterIndex','episodeIndex','index'))
                if got is not None:return got
        for key in ('title','name','chapterName','episodeTitle'):
            val=str(ch.get(key) or '').strip()
            m=re.fullmatch(r'(?:第\s*(\d{1,4})\s*[集話话]|(?:Episode|Ep\.?|E)\s*0*(\d{1,4}))',val,re.I)
            if m:
                n=int(m.group(1) or m.group(2))
                if 1<=n<=10000:return n
        return None

    @staticmethod
    def _episode_numbers(chapters):
        """Accept native per-chapter numbering only if its ordered sequence is coherent."""
        nums=[Spider._episode_no(ch,i+1) for i,ch in enumerate(chapters)]
        if len(nums)==1:return [nums[0] or 1]
        valid=[n for n in nums if n is not None]
        if len(valid)!=len(nums) or len(set(valid))!=len(valid):
            return list(range(1,len(chapters)+1))
        steps=[b-a for a,b in zip(valid,valid[1:])]
        if not steps or not (all(1<=k<=10 for k in steps) or all(-10<=k<=-1 for k in steps)):
            return list(range(1,len(chapters)+1))
        return valid

    @staticmethod
    def _as_positive_int(v):
        if isinstance(v, bool) or v is None:
            return 0
        if isinstance(v, (int, float)):
            try:
                n = int(v)
                return n if n > 0 else 0
            except Exception:
                return 0
        if isinstance(v, str):
            m = re.search(r"(\d+)", v)
            if m:
                try:
                    n = int(m.group(1))
                    return n if n > 0 else 0
                except Exception:
                    pass
        if isinstance(v, dict):
            for k in ("value", "count", "total", "episodes", "episodeCount", "totalEpisode"):
                if k in v:
                    n = Spider._as_positive_int(v.get(k))
                    if n:
                        return n
        return 0

    @staticmethod
    def _detail_total(detail_drama, catalog_drama, fallback):
        # core.Drama.Episodes 是 interface{}，不同 provider 也可能放在
        # totalEpisode / episodeCount / chapterCount。
        for obj in (detail_drama or {}, catalog_drama or {}):
            for k in ("episodes", "totalEpisode", "total_episode", "episodeCount", "episode_count", "chapterCount", "chapter_count", "total"):
                n = Spider._as_positive_int(obj.get(k)) if isinstance(obj, dict) else 0
                if n:
                    return n
        return int(fallback or 0)

    @staticmethod
    def _detail_cover(detail_drama, data, drama):
        """Only find image URLs from *online* catalog/detail metadata.

        Different native providers use different casing or nested image maps.
        Avoid recursively treating videoUrl, playUrl, etc as a poster.
        """
        keys=('cover','coverUrl','coverURL','cover_url','poster','posterUrl','poster_url',
              'verticalCover','verticalCoverUrl','coverVertical','coverImage','coverImageUrl',
              'thumb','thumbnail','thumbnailUrl','thumbUrl','image','imageUrl','image_url',
              'img','imgUrl','img_url','pic','picUrl','pic_url','picture','photo','vod_pic',
              'bookCover','coverImg','coverImgUrl','coverPath','coverUri','coverList',
              'coverWap','cover_wap','coverInfo','cover_info','posterImage',
              'pictureUrl','picture_url','previewImage','preview_image',
              'shortPlayCover','short_play_cover','videoCover','video_cover',
              'images','imageList','posters')
        def normalize(raw):
            if not isinstance(raw,str):return ''
            v=unescape(raw).strip().replace(chr(92)+"/", "/")
            if v.startswith('//'):v='https:'+v
            if not v.startswith(('https://','http://')):return ''
            return v
        seen=set()
        def walk(obj,depth=0):
            if depth>3 or id(obj) in seen:return ''
            seen.add(id(obj))
            if isinstance(obj,str):return normalize(obj)
            if isinstance(obj,list):
                for child in obj[:5]:
                    url=walk(child,depth+1)
                    if url:return url
                return ''
            if not isinstance(obj,dict):return ''
            for k in keys:
                if k in obj:
                    url=walk(obj[k],depth+1)
                    if url:return url
            for k in ('url','src','uri','href'):
                if depth>0 and k in obj and len(obj)<=7:
                    url=normalize(obj[k])
                    if url:return url
            for k in ('data','Drama','drama','detail','info','metadata','result'):
                if k in obj:
                    url=walk(obj[k],depth+1)
                    if url:return url
            return ''
        for d in (detail_drama,data,drama):
            seen.clear()
            url=walk(d)
            if url:return url
        return ''

    @staticmethod
    def _cover_is_expired(url, leeway=45):
        """Recognize provider-signed image URLs; never try to forge auth_key."""
        if not isinstance(url,str) or '?' not in url:
            return False
        try:
            from urllib.parse import parse_qs
            query=parse_qs(urlparse(url).query)
            for name in ('auth_key','expires','expire','expiration','x-oss-expires'):
                value=(query.get(name) or query.get(name.upper()) or [''])[0]
                if name=='auth_key':value=value.split('-',1)[0]
                if value.isdigit():
                    timestamp=int(value)
                    # Only treat genuine Unix seconds/milliseconds as expiry.
                    if timestamp>10**12:timestamp//=1000
                    if 10**9<=timestamp<10**11:
                        return timestamp<=time.time()+leeway
        except (TypeError,ValueError):pass
        return False

    @staticmethod
    def _cover_from_online_reply(reply):
        """Read only freshly fetched online metadata; never pull covers from offline DB."""
        if not isinstance(reply,dict):return ''
        objs=[reply]
        for field in ('Drama','drama','data','detail','info'):
            obj=reply.get(field)
            if isinstance(obj,dict):objs.append(obj)
        for obj in objs:
            url=Spider._detail_cover(obj,{},{}).strip()
            if url and not Spider._cover_is_expired(url):
                if url.startswith('//'):url='https:'+url
                return url
        return ''

    def _online_poster(self, drama, cover, src, allow_refresh=True):
        """Refresh a missing/expired image using the *same online provider*.

        Never query offline data and never change live chapters or playback.
        A per-page budget avoids making large catalog pages block on many detail
        network calls. Cache failures briefly to prevent repeated requests.
        """
        targeted=('huangguoai','yeguo','xingguo','heguo')
        if src not in targeted or (cover and not self._cover_is_expired(cover)):
            return cover
        sid=str(drama.get('sourceId') or drama.get('id') or '')
        if not sid or not allow_refresh:return cover
        key=(src,sid)
        cache=getattr(self,'_poster_cache',None)
        if cache is None:
            cache={};self._poster_cache=cache
        cached=cache.get(key)
        if cached and time.time()-cached[0]<120:
            return cached[1] or cover
        refreshed=''
        try:
            clean={k:v for k,v in drama.items() if not k.startswith('__tvbox_')}
            clean['source']=src
            payload=_native.request({'action':'detail','source':src,'drama':clean})
            refreshed=self._cover_from_online_reply(payload)
        except Exception:
            pass
        if len(cache)>=50:
            cache.pop(next(iter(cache)))
        cache[key]=(time.time(),refreshed)
        return refreshed or cover

    # Do not asynchronously backfill category cards.  If counts or covers are
    # absent from online CATALOG fields, try the matching online DETAIL before
    # returning the page.  The bounded foreground budget avoids a full-page
    # serial native detail sweep (which was responsible for slow categories).
    # For these native providers each extra request may be slow and all calls
    # share one serialized native-core lock. Never send a per-card detail sweep
    # while the category UI is waiting, nor fetch future category pages ahead
    # of the user. Online catalogue-provided counts and covers still show.
    _ON_DEMAND_CATALOG_SOURCES = frozenset((
        'hongguo','huangguo','cloudfront','huangguoai','huangguo-video',
        'yeguo','niuguo'))
    _PRECATEGORY_DETAIL_SOURCES = frozenset()
    _PRECATEGORY_DETAIL_LIMIT = 0
    _PRECATEGORY_TIME_BUDGET = 0.0

    @staticmethod
    def _precategory_online_metadata(payload):
        """Derive genuine count and cover from a *single online detail response*."""
        if not isinstance(payload,dict):
            return 0,''
        count=Spider._native_episode_count(payload)
        # Some APIs expose chapter arrays under provider-specific wrappers;
        # count actual identifiable chapters, not arbitrary video list entries.
        obj=payload.get('Drama') or payload.get('drama') or {}
        if not isinstance(obj,dict):obj={}
        chapters=Spider._native_chapters(payload,obj)
        if chapters:
            real=[ch for ch in chapters if Spider._chapter_has_identity(ch)]
            if real:count=max(count,len(real))
        cover=Spider._cover_from_online_reply(payload)
        return count,cover

    def _precategory_enrich(self, records, provider):
        """Pre-render metadata only. No background updates and no fabricated counts."""
        if provider not in self._PRECATEGORY_DETAIL_SOURCES:
            return
        started=time.monotonic()
        requests=0
        for item in records:
            if not isinstance(item,dict):continue
            src=str(item.get('source') or provider)
            if src not in self._PRECATEGORY_DETAIL_SOURCES:
                continue
            count=self._native_episode_count(item)
            cover=self._detail_cover(item,{},{}).strip()
            if count and cover and not self._cover_is_expired(cover):
                continue
            # Avoid retrying the same record within the 30-second catalog TTL.
            if item.get('__tvbox_precategory_checked'):
                continue
            if requests>=self._PRECATEGORY_DETAIL_LIMIT or (requests and time.monotonic()-started>=self._PRECATEGORY_TIME_BUDGET):
                break
            sid=str(item.get('sourceId') or item.get('id') or '')
            if not sid:continue
            requests+=1
            item['__tvbox_precategory_checked']=True
            try:
                clean={k:v for k,v in item.items() if not k.startswith('__tvbox_')}
                clean['source']=src
                response=_native.request({'action':'detail','source':src,'drama':clean})
                n,image=self._precategory_online_metadata(response)
                if n:item['__tvbox_precategory_count']=n
                if image:item['__tvbox_precategory_cover']=image
            except Exception:
                # Do not fabricate count or block a category on a failed detail.
                pass

    def _native_vods(self, data, used_source, origin_tid='', origin_page=1):
        """Only accepts items from a live native catalog or search call."""
        items=data.get('items',[]) if isinstance(data,dict) else (data or [])
        vods=[]
        # Foreground pre-count before the page is displayed. Keep the existing
        # 3-page/30-second catalog cache and never schedule a backfill worker.
        # Rendering must not wait for native detail calls. A single detail
        # request can stall the shared core; use the catalogue metadata only.
        # This also prevents secondary cover / count queries from repeating on
        # every cache expiry. Detail remains available when the user opens it.
        for item in items:
            if not isinstance(item,dict):continue
            d=dict(item)
            src=str(d.get('source') or used_source or '')
            if src.startswith('hongguo-') or src in ('real-drama','comic-drama','ai-drama','hot-drama'):
                src='hongguo'
            if src=='xifan':src='fanguo'
            d['source']=src
            # Strict provenance: detail must never accept a legacy offline N. ID.
            d['__tvbox_catalog_live']='v2.5.5'
            # Live provenance: keep the originating provider page, not offline video data.
            if origin_tid: d['__tvbox_origin_tid']=str(origin_tid)
            if origin_page: d['__tvbox_origin_page']=int(origin_page)
            sid=str(d.get('sourceId') or d.get('id') or '')
            if not sid:continue
            cover=(d.get('__tvbox_precategory_cover') or self._detail_cover(d,{},{}));
            if cover.startswith('http://') and (urlparse(cover).hostname or '') in ('img.novel.wsljf.xyz',):
                cover='https://'+cover[len('http://'):]
            if src in ('huangguoai','yeguo','xingguo','heguo'):
                needs_refresh=(not cover or self._cover_is_expired(cover))
                # Never perform detail network requests while assembling a
                # category list. Previously up to EIGHT synchronous calls held
                # the page hostage on slow native providers.
                # Missing/expired covers stay blank until detail is opened.
                if needs_refresh:cover=''
                if cover:d['cover']=cover  # Only metadata; never changes playback.
            # Only counts already returned by this live catalogue record.
            # No secondary detail fetch, shared backfill cache, or fallback ID/status.
            count=d.get('__tvbox_precategory_count') or self._native_episode_count(d)
            vods.append({
                'vod_id':'N.'+_pack(d),
                'vod_name':str(d.get('title') or d.get('name') or sid),
                'vod_pic':cover,
                # Missing count stays blank; do not display provider/status codes.
                'vod_remarks':('共%d集'%count if count else ''),
            })
        return vods

    def _web_category(self, tid, pg):
        if tid == "hot-drama":
            url = BASE + "/rank/hot-drama"
        else:
            url = BASE + "/category/" + str(tid)
            if int(pg or 1) > 1:
                url += "?" + urlencode({"page": int(pg)})
        html = _http_get(url, referer=BASE + "/")
        items = _parse_cards(html)
        vods = []
        for d in items:
            vods.append({
                "vod_id": "HG." + d["id"],
                "vod_name": d["title"],
                "vod_pic": d.get("pic", ""),
                "vod_remarks": "紅果",
            })
        return vods


    def _huangdou_topic_page(self, tid, pg):
        """Huangdou-only bounded scan of LIVE provider pages, no offline VODs.

        This is intentionally isolated; every other channel uses the
        unchanged native catalog/category method.
        """
        pg=max(1,int(pg or 1))
        topic=tid.split(':topic:',1)[1]
        batch=6
        start=(pg-1)*batch+1
        found=[]
        seen=set()
        has_more=False
        scanned=0
        for native_page in range(start,start+batch):
            payload,provider=self._native_catalog('huangdou',native_page)
            raw=payload.get('items') or []
            scanned+=1
            for item in raw:
                if not isinstance(item,dict) or not self._matches_topic(item,provider,topic):
                    continue
                identity=str(item.get('sourceId') or item.get('id') or '')
                if not identity or identity in seen:continue
                seen.add(identity)
                found.append(item)
            has_more=self._native_has_more(payload)
            if not raw or not has_more:
                has_more=False
                break
        data={'items':found,'hasMore':has_more,'page':pg}
        output=self._format_catalog(data,'huangdou',pg,origin_tid=tid)
        if not found:
            output['msg']='本次檢查 %d 個線上片單頁，暫無「%s」分類影片，未使用離線影片。' % (scanned,topic)
        return output

    def _unclassified_page(self, tid, pg):
        pg=max(1,int(pg or 1))
        site=str(getattr(self,'site_source',''))
        provider=self._OFFLINE_ALIASES.get(site,site)
        if provider not in self._UNCLASSIFIED_RULES:
            return {'list':[],'page':pg,'pagecount':pg,'limit':0,'total':0,
                    'msg':'此頻道沒有原版未分類規則'}
        batch=6; start=(pg-1)*batch+1
        found=[];seen=set();has_more=False;scanned=0
        for native_page in range(start,start+batch):
            try:reply=_native.request({'action':'catalog','source':provider,'page':native_page})
            except Exception as e:
                if not found:
                    return {'list':[],'page':pg,'pagecount':pg,'limit':0,'total':0,
                            'msg':'未分類線上片單取得失敗: '+str(e)}
                break
            if isinstance(reply,list):reply={'items':reply,'hasMore':False,'page':native_page}
            if not isinstance(reply,dict):break
            rows=reply.get('items') or []
            if not isinstance(rows,list) or not rows:
                has_more=False;break
            scanned+=1
            for item in rows:
                if not isinstance(item,dict) or not self._is_unclassified_item(item,provider):continue
                identity=str(item.get('sourceId') or item.get('id') or '')
                if not identity or identity in seen:continue
                seen.add(identity);found.append(item)
            has_more=self._native_has_more(reply)
            if not has_more:break
        out=self._format_catalog({'items':found,'hasMore':has_more,'page':pg},provider,pg,origin_tid=tid)
        if not found:out['msg']='已檢查 %d 個線上片單頁，暫無未分類影片。' % scanned
        return out

    def categoryContent(self, tid, pg, filter, extend):
        try:pg=max(1,int(pg or 1))
        except Exception:pg=1
        tid=str(tid)
        site=getattr(self,'site_source','hongguo')
        if tid!=site and not tid.startswith(site+':'):
            return {'list':[],'page':pg,'pagecount':pg,'limit':0,'total':0,
                    'msg':'分類不屬於目前頻道: '+tid}
        if tid==site+':__diag__':
            return self._diagnostic_category(pg)
        if not self.prefer_native:
            return {'list':[],'page':pg,'pagecount':pg,'limit':0,'total':0,
                    'msg':'需要 Android ARM64 線上原生核心（離線資料只用於分類）'}
        try:
            if tid == site+':topic:未分類':
                return self._unclassified_page(tid,pg)
            # Only Huangdou descriptive topics use this bounded online scan.
            if site=='huangdou' and tid.startswith('huangdou:topic:'):
                return self._huangdou_topic_page(tid,pg)
            if site=='hongguo':
                # Only the active Hongguo category is fetched, 20 records
                # per visible page, never prefetch pages/categories.
                data,provider=self._hongguo_catalog20(tid,pg)
            else:
                data,provider=self._native_catalog(tid,pg)
            # Build the current page before allowing speculative native work.
            # The native core serializes all requests; prefetching first can
            # block rendering or details/playback on a congested provider.
            result=self._format_catalog(data,provider,pg,origin_tid=tid)
            if (pg==1 and provider not in self._ON_DEMAND_CATALOG_SOURCES
                    and ':topic:' not in tid and ':qjhg:' not in tid):
                self._prefetch_category_pages(tid,data)
            return result
        except Exception as e:
            return {'list':[],'page':pg,'pagecount':pg,'limit':0,'total':0,
                    'msg':'線上分類取得失敗: '+str(e)}

    def _format_catalog(self,data,used,pg,offline=False,origin_tid=""):
        # Kept signature for older TVBox integrations. Offline list is forbidden.
        if offline:
            return {'list':[],'page':int(pg),'pagecount':int(pg),'limit':0,'total':0,
                    'msg':'離線資料不能作為片單或播放來源'}
        vods=self._native_vods(data,used,origin_tid=origin_tid,origin_page=pg)
        # Native page=pg is the authoritative page requested by TVBox. Do
        # not assume the provider's own page field is reliable or issue scans.
        page=max(1,int(pg or 1))
        more=self._native_has_more(data)
        if not vods:more=False
        raw_total=(data.get('total') or data.get('totalCount')) if isinstance(data,dict) else None
        try:total=max(0,int(raw_total)) if raw_total is not None else 0
        except (TypeError,ValueError):total=0
        if not total:total=page*len(vods)+(1 if more else 0)
        out={'list':vods,'page':page,'pagecount':page+(1 if more else 0),
             'limit':len(vods),'total':total,'source':'apk-native:'+used}
        if isinstance(data,dict) and data.get('_tvbox_warning'):
            out['msg']=data['_tvbox_warning']
        return out

    @staticmethod
    def _native_has_more(data):
        if not isinstance(data,dict):return False
        v=data.get('hasMore',data.get('has_more',False))
        if isinstance(v,str):return v.strip().lower() in ('1','true','yes','y')
        return bool(v)

    @staticmethod
    def _online_intro(*objs):
        bad=('apk native direct (no decryptionkey)', 'apk native → ffmpeg cenc decrypt',
             'apk native -> ffmpeg cenc decrypt')
        for o in objs:
            if not isinstance(o,dict):continue
            for k in ('description','desc','intro','introduction','synopsis','summary','content','vod_content'):
                v=o.get(k)
                if isinstance(v,str) and v.strip() and not any(x in v.lower() for x in bad):
                    return v.strip()
        return ''

    @staticmethod
    def _native_chapters(payload,detail):
        # Provider shapes differ: some return chapters under data/Drama,
        # others expose videoList/playList in the response body. Only accept
        # real chapter objects; NEVER fabricate chapters from a count alone.
        keys=('chapters','Chapters','chapterList','chapter_list','episodeList',
              'episode_list','episodes','episodeInfos','episode_infos',
              'chapterInfos','videoList','video_list','playList','play_list')
        queue=[payload,detail]
        seen=set()
        while queue:
            obj=queue.pop(0)
            if not isinstance(obj,dict) or id(obj) in seen:continue
            seen.add(id(obj))
            for key in keys:
                v=obj.get(key)
                if isinstance(v,list) and any(Spider._chapter_has_identity(e) for e in v):
                    return v
                if isinstance(v,dict):
                    for nested in ('items','list','chapters','episodes','records','data'):
                        items=v.get(nested)
                        if isinstance(items,list) and any(Spider._chapter_has_identity(e) for e in items):
                            return items
                    queue.append(v)
            for sub in ('data','result','Drama','drama','detail','info','metadata'):
                v=obj.get(sub)
                if isinstance(v,dict):queue.append(v)
        return []

    @staticmethod
    def _same_online_title(a,b):
        def norm(t):
            return re.sub(r"[\s\W_]+", "", str(t or "")).casefold()
        return bool(norm(a) and norm(a)==norm(b))

    @staticmethod
    def _native_drama_id(d):
        if not isinstance(d,dict):return ''
        sid=str(d.get('sourceId') or '')
        if not sid:
            sid=str(d.get('id') or '')
            source=str(d.get('source') or '')
            if sid.startswith(source+':'):sid=sid[len(source)+1:]
        return sid.split('@',1)[0]

    @staticmethod
    def _chapter_has_identity(ch):
        if not isinstance(ch,dict):return False
        # Never manufacture playback chapters from a cached total-episodes count.
        return any(ch.get(k) not in (None,'',[],{}) for k in
                   ('id','sourceId','chapterId','chapter_id','videoUrl','video_url',
                    'playUrl','play_url','url','currentEpisode','episodeNo','episodeIndex',
                    'episodeNumber','chapterNo','chapterIndex','chapterNum','videoId'))

    def _online_detail(self,drama):
        """Only live provider API results can supply detail, chapters, or playback.

        A native list item is first tried unchanged, then its originating LIVE
        catalogue page is refetched if details fail. A classification snapshot
        is *never* read here. Do not substitute a same-title but different-id
        drama because that can silently play the wrong programme.
        """
        if not isinstance(drama,dict):raise RuntimeError('線上 Drama 非物件')
        source=str(drama.get('source') or self._OFFLINE_ALIASES.get(self.site_source,self.site_source))
        sid=self._native_drama_id(drama)
        if not sid:raise RuntimeError('原生 catalog 未提供影片來源 ID')
        origin_tid=str(drama.get('__tvbox_origin_tid') or '')
        try: origin_page=max(1,min(999,int(drama.get('__tvbox_origin_page') or 1)))
        except (ValueError,TypeError):origin_page=1
        original={k:v for k,v in drama.items() if not k.startswith('__tvbox_')}
        original['source']=source
        errors=[];attempted=set()

        def chapters_from_online(payload):
            if not isinstance(payload,dict):return [],{},{}
            inner=payload.get('data')
            if isinstance(inner,dict) and not self._native_chapters(payload,payload.get('Drama') or payload.get('drama') or {}):
                payload=inner
            meta=payload.get('Drama') or payload.get('drama') or {}
            if not isinstance(meta,dict):meta={}
            chapters=[ch for ch in self._native_chapters(payload,meta) if self._chapter_has_identity(ch)]
            return chapters,meta,payload

        def attempt(label,obj):
            obj={k:v for k,v in obj.items() if not k.startswith('__tvbox_')}
            obj['source']=source
            marker=(str(obj.get('sourceId') or ''),str(obj.get('id') or ''))
            if marker in attempted:return None
            attempted.add(marker)
            try:
                payload=_native.request({'action':'detail','source':source,'drama':obj})
                chapters,meta,payload=chapters_from_online(payload)
                if chapters:return payload,obj,meta,chapters
                keys=','.join(sorted(map(str,payload.keys()))[:10]) if isinstance(payload,dict) else type(payload).__name__
                errors.append('%s：detail 成功但章節為空 (欄位:%s)'%(label,keys))
            except Exception as e:
                errors.append('%s：%s'%(label,str(e)[:155]))
            return None

        # Prefer exact original online catalogue record; changing the id first
        # hides server-side failures and rarely creates valid chapters.
        result=attempt('原始線上片單',original)
        if result:return result
        raw=str(original.get('sourceId') or '')
        if raw and '@' in raw and source=='xingguo':
            obj=dict(original);obj['sourceId']=sid;obj['id']=source+':'+sid
            result=attempt('星果數字影片 ID',obj)
            if result:return result
        if raw and str(original.get('id') or '') not in (raw,source+':'+raw):
            obj=dict(original);obj['id']=source+':'+raw
            result=attempt('來源前綴 ID',obj)
            if result:return result
        # Never strip the provider prefix from drama.id. Native dispatch needs
        # that prefix for splitProviderDramaID; raw IDs route to unknown sources.

        # Re-query the exact online category/page from which TVBox displayed
        # this item. Home recommendations must carry guanguo/page1 provenance too.
        lookups=[]
        if origin_tid and (origin_tid==self.site_source or origin_tid.startswith(self.site_source+':')):
            category=origin_tid.split(':',1)[1] if ':' in origin_tid else ''
            if not category.startswith('topic:'):
                req={'action':'catalog','source':source,'page':origin_page}
                if category:req['category']=category
                lookups.append(('原分類線上片單',req))
        if not lookups:
            # Items from pre-v255 home recommendations lacked page provenance.
            # This is a last-resort LIVE list, not the offline snapshot.
            lookups.append(('線上首頁片單',{'action':'catalog','source':source,'page':1}))
        title=str(original.get('title') or original.get('name') or '').strip()
        # Query-as-search is implemented for some providers, but is not a
        # reliable Guanguo/Xingguo/Piguo search API. Do not call their default
        # 30-item catalog a successful title search.
        if source=='hongguo' and title:
            lookups.append(('紅果線上片名搜尋',{'action':'catalog','source':source,'page':1,'query':title}))
        lookupseen=set()
        for label,req in lookups:
            reqmark=(str(req.get('category') or ''),str(req.get('query') or ''),int(req['page']))
            if reqmark in lookupseen:continue
            lookupseen.add(reqmark)
            try:
                fetched=_native.request(req)
                if isinstance(fetched,list):items=fetched
                elif isinstance(fetched,dict):items=fetched.get('items') or fetched.get('list') or []
                else:items=[]
                same=[];same_title=0;foreign=0
                for r in items:
                    if not isinstance(r,dict):continue
                    if str(r.get('source') or source)!=source:
                        foreign+=1;continue
                    if title and self._same_online_title(title,r.get('title') or r.get('name')):
                        same_title+=1
                    if self._native_drama_id(r)==sid:same.append(r)
                errors.append('%s：%d 筆，原 ID 相符 %d，片名相同 %d，來源不同 %d'%
                              (label,len(items),len(same),same_title,foreign))
                for r in same[:2]:
                    r=dict(r);r['source']=source
                    ch,meta,payload=chapters_from_online(r)
                    if ch:
                        return {'Drama':r,'chapters':ch},r,r,ch
                    merged=dict(original);merged.update({k:v for k,v in r.items() if v is not None})
                    res=attempt(label+'更新後詳情',merged)
                    if res:return res
            except Exception as e:
                errors.append('%s：%s'%(label,str(e)[:155]))
        if source!='hongguo':
            errors.append('片名搜尋未重試：此來源的 native catalog(query) 尚未證實會呼叫真正搜尋接口')

        # Chapter dictionaries must be present in the *live* response; a total
        # episodes count alone is not a playable chapter list.
        chapters,meta,payload=chapters_from_online(original)
        if chapters:return {'Drama':original,'chapters':chapters},original,original,chapters
        raise RuntimeError('線上來源 %s 詳情未取得有效章節 (id=%s)。\n%s' %
                           (source,sid[:44],'\n'.join(errors)[:1500]))

    @staticmethod
    def _legacy_web_notice(s):
        """An HG/HGP ID cannot be converted to a native provider ID by guessing.

        Web series IDs and APK-native provider IDs use different namespaces.
        An old cached Web result must never masquerade as native detail or lines.
        """
        return ('這是舊版「紅果Web」片單/選集，不是本版線上原生資料。'
                '請在 OK影視重新匯入設定，清除站點與影片詳情快取，'
                '再從目前頻道的「全部片庫」重新選片。'
                '無法將舊 Web 影片 ID 自動轉換成原生章節 ID。')

    def detailContent(self, array):
        vid=array[0] if isinstance(array,(list,tuple)) else array
        s=str(vid)
        if s.startswith('QJDIAG.'):
            try:
                rec=_unpack(s[len('QJDIAG.'):])
                return {'list':[{'vod_id':s,'vod_name':'接口診斷 - '+str(rec.get('status')),
                                 'vod_content':str(rec.get('report') or ''),
                                 'vod_play_from':'','vod_play_url':''}]}
            except Exception as e:
                return {'list':[{'vod_id':s,'vod_name':'接口診斷解析失敗',
                                 'vod_content':str(e),'vod_play_url':''}]}
        # A TVBox cache entry can outlive a config change.  In native-only
        # mode never send HG.* IDs to the Web parser, especially on 黃豆.
        if self.native_only and s.startswith(('HG.','HGP.')):
            return {'list':[{'vod_id':s,'vod_name':'舊片單需要重新載入',
                             'vod_content':self._legacy_web_notice(s),
                             'vod_play_from':'舊快取（請重新整理）','vod_play_url':''}]}
        if s.startswith('N.'):
            if not self.prefer_native:
                return {'list':[{'vod_id':s,'vod_name':'需 Android ARM64 原生核心',
                                  'vod_play_from':'原生抽出','vod_play_url':'',
                                  'vod_content':'離線資料僅提供分類，不提供詳情或播放。'}]}
            drama={}
            try:
                drama=_unpack(s[2:])
                if not isinstance(drama,dict):raise ValueError('Drama payload 格式不正確')
                if drama.pop('__tvbox_catalog_live',None) not in ('v2.5.1','v2.5.2','v2.5.3','v2.5.4','v2.5.5'):
                    raise ValueError('舊版離線影片 ID 已停用，請回分類重新取得線上片單')
                source=str(drama.get('source') or '')
                if not source:raise ValueError('缺少線上 source')
                key=source+':'+str(drama.get('sourceId') or drama.get('id') or '')
                cached=self._detail_cache.get(key)
                if cached and time.time()-cached[0]<300:
                    data,actual,metadata,chapters=cached[1]
                else:
                    data,actual,metadata,chapters=self._online_detail(drama)
                    self._detail_cache[key]=(time.time(),(data,actual,metadata,chapters))
                # Native original UI has 線路1..10, not duplicate labels for route=0.
                # Each route is independently identified by 0-based `route` on resolve.
                # The underlying core decides availability; never copy route 0's URL
                # to unsupported lines or manufacture chapters from offline data.
                plays=[]
                episode_numbers=self._episode_numbers(chapters)
                for i,ch in enumerate(chapters):
                    if not isinstance(ch,dict):continue
                    epno=episode_numbers[i]
                    title=str(ch.get('title') or ch.get('name') or '').strip()
                    # These providers' native titles may be source codes or
                    # catalog labels. Match real per-chapter numbering if it
                    # forms a coherent sequence; otherwise label by live order.
                    if source in ('niuguo','yeguo','heguo','huangguo-video') or self.site_source=='huangguo-video':
                        title='第%d集'%epno
                    elif not title or title.lower() in ('unknown','null',source.lower()):
                        title='第%d集'%epno
                    title=title.replace('$','＄').replace('#','＃')
                    info={'d':actual,'c':ch,'i':i}
                    plays.append((title,info))
                if not plays:raise RuntimeError('線上 detail 沒有可用集數')
                # Show only routes that the current online item really exposes.
                # route 0..9 is merely the native core's maximum addressable range;
                # it must never be presented as ten available lines by default.
                route_indexes=[]
                declared_count=None
                for obj in (metadata,data,actual):
                    if isinstance(obj,dict) and obj.get('routeCount') is not None:
                        try:
                            declared_count=max(1,min(10,int(obj['routeCount'])))
                            route_indexes=list(range(declared_count))
                        except (ValueError,TypeError):
                            declared_count=None
                        if declared_count is not None:
                            break
                if not route_indexes:
                    # Do NOT call native resolve merely to discover routes.
                    # nativeBeginPlayback is stateful: speculative resolve calls can
                    # cancel/replace the real playback context and cause
                    # `context canceled` when the user presses play.  Only use a
                    # routeCount returned by detail or by a previous successful play.
                    route_cache=getattr(self,'_route_cache',None)
                    if route_cache is None:
                        route_cache={}; self._route_cache=route_cache
                    route_key=source+':'+str(actual.get('sourceId') or actual.get('id') or key)
                    rcached=route_cache.get(route_key)
                    if rcached and time.time()-rcached[0] < 300:
                        route_indexes=list(rcached[1])
                    else:
                        # Until the core confirms more lines, expose only the one
                        # route we can safely attempt instead of inventing 10 lines.
                        route_indexes=[0]
                line_names=['線路%d'%(r+1) for r in route_indexes]
                line_episodes=[]
                for route_index in route_indexes:
                    line_episodes.append('#'.join(title+'$NP.'+_pack(dict(info,r=route_index))
                                                  for title,info in plays))
                title=str(metadata.get('title') or metadata.get('name') or data.get('title') or
                          data.get('name') or drama.get('title') or '短劇')
                total=self._detail_total(metadata,actual,len(plays))
                # For these sources, show only actual online playable chapter count.
                if source in ('yeguo','niuguo','heguo'):
                    total=len(plays)
                return {'list':[{'vod_id':s,'vod_name':title,
                                 'vod_pic':self._detail_cover(metadata,data,actual),
                                 'vod_content':self._online_intro(metadata,data,actual),
                                 'vod_remarks':'共%d集'%(max(total,len(plays))),
                                 'vod_play_from':'$$$'.join(line_names),
                                 'vod_play_url':'$$$'.join(line_episodes)}]}
            except Exception as e:
                src=str(drama.get('source') or '') if isinstance(drama,dict) else ''
                did=str(drama.get('sourceId') or drama.get('id') or '') if isinstance(drama,dict) else ''
                return {'list':[{'vod_id':s,'vod_name':'線上原生詳情失敗',
                                 'vod_pic':self._detail_cover(drama,{},{}),
                                 'vod_content':'原生 detail: %s\nsource=%s\nid=%s\n說明：僅使用線上原生片單及章節，未使用離線影片。'%(e,src,did[:100]),
                                 'vod_play_from':'原生抽出-無可用章節','vod_play_url':''}]}
        # Existing official Hongguo-Web identifier remains supported for non-native use.
        if s.startswith('HG.'):
            try:
                sid=s[3:]
                page=BASE+'/detail?'+urlencode({'series_id':sid})
                info=_detail_info(_http_get(page,referer=BASE+'/'),sid)
                plays=[]
                # Legacy Web-only mode: do not guess playback URLs for
                # chapters that the official player reports as inaccessible.
                player_info=_router_episode_info(_http_get(BASE+'/player/'+sid,
                                                           referer=page),sid)
                allowed=player_info.get('accessible') or 0
                if allowed:
                    info['episodes']=(info.get('episodes') or [])[:allowed]
                for i,ep in enumerate(info.get('episodes') or []):
                    num=ep.get('num') or i+1
                    plays.append('第%d集$HGP.%s'%(num,_pack({'s':sid,'e':ep.get('eid',''),
                                                               'p':ep.get('page',''),'a':allowed})))
                return {'list':[{'vod_id':s,'vod_name':info['title'],'vod_pic':info['pic'],
                                 'vod_content':info['desc'],'vod_remarks':'共%d集'%len(plays),
                                 'vod_play_from':'紅果Web','vod_play_url':'#'.join(plays)}]}
            except Exception as e:
                return {'list':[{'vod_id':s,'vod_name':'紅果Web詳情失敗','vod_content':str(e),
                                 'vod_play_url':''}]}
        return {'list':[{'vod_id':s,'vod_name':'無效影片 ID',
                         'vod_content':'需要線上原生 catalog 回傳的影片 ID，請重新開啟分類。',
                         'vod_play_url':''}]}

    def searchContent(self, key, quick, pg="1"):
        try:
            pg = int(pg or 1)
        except Exception:
            pg = 1
        keyword = str(key or "").strip()
        if not keyword:
            return {"list": []}

        # Android 原生核心先搜紅果；Windows 不會進到這裡。
        if self.prefer_native:
            try:
                data, used = self._native_catalog(getattr(self, "site_source", "hongguo"), pg, query=keyword)
                vods = self._native_vods(data, used,origin_tid=getattr(self,'site_source','hongguo'),origin_page=pg)
                if vods:
                    more = self._native_has_more(data)
                    return {"list": vods, "page": pg, "pagecount": pg + (1 if more else 0),
                            "limit": len(vods), "total": len(vods)+(1 if more else 0), "source": "apk-native:" + used}
            except Exception:
                if self.native_only:
                    return {"list": [], "page": pg, "pagecount": pg, "limit": 0, "total": 0,
                            "msg": "APK 原生搜尋失敗"}

        if self.native_only:
            return {"list": [], "page": pg, "pagecount": pg, "limit": 0,
                    "total": 0, "msg": "線上原生搜尋無結果（不使用離線片庫）"}

        # 官網不同版本曾使用不同 query 名稱；逐一嘗試直到有結果。
        candidates = [
            BASE + "/search/?" + urlencode({"keyword": keyword}),
            BASE + "/search/?" + urlencode({"query": keyword}),
            BASE + "/search/?" + urlencode({"wd": keyword}),
            BASE + "/search/" + quote(keyword),
        ]
        last = None
        for u in candidates:
            try:
                html = _http_get(u, referer=BASE + "/")
                cards = _parse_cards(html)
                if cards:
                    vods = [{"vod_id": "HG." + d["id"], "vod_name": d["title"], "vod_pic": d.get("pic", ""), "vod_remarks": "紅果"} for d in cards]
                    return {"list": vods, "page": pg, "pagecount": pg + 1, "limit": len(vods), "total": len(vods)}
            except Exception as e:
                last = e
        return {"list": [], "page": pg, "pagecount": pg, "limit": 0, "total": 0, "msg": "搜尋無結果" + ((": %s" % last) if last else "")}

    def playerContent(self, flag, id, vipFlags):
        # Only the matching APK download task adds this marker. Normal playback
        # keeps the original clear-file flow unchanged.
        qj_external_download = '|QJ1DM' in str(flag or '')
        if qj_external_download:
            flag = str(flag or '').replace('|QJ1DM', '')
        sid = str(id or "")
        # Prevent an old HGP Web episode in OK影視 history from silently
        # falling back to the unsupported /player/... URL and returning 404.
        if self.native_only and (sid.startswith(('HGP.','HG.')) or str(flag or '')=='紅果Web'):
            return {'parse':1,'url':'','header':{},
                    'msg':self._legacy_web_notice(sid)}
        if sid.startswith("NP."):
            if not self.prefer_native:
                return {"parse": 1, "url": "", "header": {},
                        "msg": "此播放 ID 需要 Android ARM64 APK 原生核心"}
            try:
                p = _unpack(sid[3:])
                # Lines are numbered one-based on screen, zero-based in native core.
                # Old v2.5.3 playback IDs still work as route 0.
                selected=p.get('r',0)
                try:route_index=int(selected)
                except (TypeError,ValueError):route_index=0
                if route_index<0 or route_index>9:
                    raise ValueError('不支援的原生線路編號: %s'%selected)
                if str(flag or '').startswith('線路'):
                    try:
                        flag_route=int(str(flag)[2:])-1
                        if 0<=flag_route<=9:route_index=flag_route
                    except ValueError:pass
                req = {
                    "action": "resolve",
                    "drama": p.get("d") or {},
                    "chapter": p.get("c") or {},
                    "index": int(p.get("i") or 0),
                    "quality": 0,
                    "route": route_index,
                    # 必填：SO 的 nativeBeginPlayback 要求每次嚴格遞增。
                    "sequence": _native.next_sequence(),
                }
                d = p.get("d") or {}
                if d.get("source"):
                    req["source"] = d.get("source")
                started = time.time()
                try:
                    data = _native.request(req) or {}
                except Exception as first_e:
                    # 如果是非常快就回 context canceled，通常是 sequence 競態；
                    # 換新 sequence 只重試一次。若已等很久則不再拖第二輪。
                    if "context canceled" in str(first_e).lower() and time.time() - started < 2.0:
                        req["sequence"] = _native.next_sequence()
                        data = _native.request(req) or {}
                    else:
                        raise
                if qj_external_download and str(d.get('source') or getattr(self,'site_source','')).lower() in ('hongguo','huangguo-video'):
                    # Generic download (Hongguo/Huangguo): use an already-running native HTTP
                    # proxy only. Skip upstream URL discovery and media probes.
                    # Never pass app-private file:// or unverified network URL
                    # off as a usable 1DM+ proxy. Playback remains unchanged.
                    proxy_url=str(data.get('url') or '') if isinstance(data,dict) else ''
                    parts=urlparse(proxy_url)
                    if parts.scheme in ('http','https') and (parts.hostname or '').lower() in ('127.0.0.1','localhost','::1'):
                        out={'parse':0,'url':proxy_url,'header':data.get('headers') or {}}
                        if '.m3u8' in parts.path.lower():
                            out['format']='application/vnd.apple.mpegurl'
                        return out
                    return {'parse':1,'url':'','header':{},
                            'msg':'通用下載需要原生核心 HTTP 本機代理；目前未取得可交給 1DM+ 的代理網址'}
                # A successful real playback is the safe place to learn the
                # provider's route count. Cache it for the next detail open; this
                # avoids speculative resolve calls that disturb native playback.
                if isinstance(data,dict) and data.get('routeCount') is not None:
                    try:
                        learned=max(1,min(10,int(data.get('routeCount'))))
                        rd=p.get('d') or {}
                        rsrc=str(rd.get('source') or self._OFFLINE_ALIASES.get(self.site_source,self.site_source))
                        rid=str(rd.get('sourceId') or rd.get('id') or '')
                        if rsrc and rid:
                            route_cache=getattr(self,'_route_cache',None)
                            if route_cache is None:
                                route_cache={}; self._route_cache=route_cache
                            route_cache[rsrc+':'+rid]=(time.time(),tuple(range(learned)))
                    except (ValueError,TypeError):
                        pass
                if qj_external_download:
                    # Never hand an app-private, loopback, or encrypted playback endpoint
                    # to an external downloader: 1DM+ cannot independently access it.
                    # All Quanju providers expose the same native result envelope.
                    # Do not guess provider URLs. Use only verifiable upstream
                    # sources found in this episode's actual native response.
                    h = data.get('headers') or {} if isinstance(data, dict) else {}
                    qj_native_diagnostic = {}
                    remote, remote_fmt, remote_headers = _qj_verified_native_remote(data, h, qj_native_diagnostic)
                    if not remote:
                        # Chapter metadata occasionally includes a direct source,
                        # while the playback response chooses a local proxy.
                        qj_chapter_diagnostic = {}
                        remote, remote_fmt, remote_headers = _qj_verified_native_remote(
                            p.get('c') or {}, h, qj_chapter_diagnostic)
                    if remote:
                        return {'parse': 0, 'url': remote, 'header': remote_headers,
                                'format': remote_fmt}
                    # SO may hide the upstream HLS source behind its local master.
                    # Inspect only real remote variant playlists (never fragments).
                    qj_hls_diagnostic = {}
                    remote, remote_fmt, remote_headers = _qj_proxy_hls_origin(
                        data.get('url') if isinstance(data,dict) else '',
                        h, qj_hls_diagnostic)
                    if remote:
                        return {'parse': 0, 'url': remote, 'header': remote_headers,
                                'format': remote_fmt}
                u = (data.get("url") if isinstance(data, dict) else "") or (p.get("c") or {}).get("videoUrl") or ""
                if u:
                    try:
                        native_count=data.get('routeCount')
                        if native_count is not None and route_index>=int(native_count):
                            return {'parse':1,'url':'','header':{},
                                    'msg':'此影片原生僅有 %s 條線路；線路%s 不支援'%
                                          (native_count,route_index+1)}
                    except (TypeError,ValueError):pass
                    hdr = data.get("headers") or {}
                    if qj_external_download:
                        # The resolved core URL itself may be an upstream HTTP media
                        # stream, or it may be a private proxy. Verify real content.
                        remote_fmt = _qj_http_verify_media(u, hdr, timeout=3)
                        if remote_fmt:
                            return {'parse': 0, 'url': str(u), 'header': hdr,
                                    'format': remote_fmt}
                        parsed = urlparse(str(u))
                        host = (parsed.hostname or '').lower()
                        kind = ('local_proxy' if host in ('127.0.0.1', 'localhost', '::1')
                                else 'local_file' if parsed.scheme == 'file'
                                else 'unverified_remote' if parsed.scheme in ('http','https')
                                else 'opaque_source')
                        stats = _qj_media_candidate_summary(data)
                        diag = locals().get('qj_native_diagnostic') or {}
                        cd = locals().get('qj_chapter_diagnostic') or {}
                        reasons = list(diag.get('failures') or []) + list(cd.get('failures') or [])
                        # Never print remote URLs, header values or sensitive query strings.
                        reason = reasons[0] if reasons else 'NO_CANDIDATE'
                        return {'parse': 1, 'url': '', 'header': {},
                                'msg': 'QJDIAG_'+reason+'：'+kind+
                                       '；遠端URL=%d、本機URL=%d、媒體欄位=%d、DRM欄位=%d、驗證候選=%d、原因=%s' %
                                       (stats['remote_urls'],stats['local_urls'],stats['media_hints'],stats['drm'],
                                        int(diag.get('tried') or 0)+int(cd.get('tried') or 0),
                                        ','.join(dict.fromkeys(reasons))[:64] or 'NO_CANDIDATE') +
                                '；候選=%d、清單=%s' %
                                (int(diag.get('candidates') or 0)+int(cd.get('candidates') or 0),
                                 (locals().get('qj_hls_diagnostic') or {}).get('proxy_reason','NOT_CHECKED'))}
                    key = data.get("decryptionKey") or data.get("key") or ""
                    # Normal playback does not need to download/probe 2 MiB just to discover KID.
                    # FFmpeg/libavformat only needs the 32-hex decryption_key. Keep the heavier
                    # tenc/PSSH probe exclusively for plan diagnostics.
                    fmt = ""
                    probe = {}
                    key_info = {"ready": False, "key_len": len(str(key or "").strip()), "kid_hex": "", "kid_source": "", "media_probe": {}}
                    if self.plan_diag:
                        fmt, probe = _probe_native_media(u, hdr, timeout=3)
                        key_info = _native_clear_key_info(data, u, hdr)
                    # Native Hongguo returns an encrypted CENC MP4 and a raw 32-hex
                    # decryptionKey. Diagnostics proved tenc has a KID but the file has no PSSH;
                    # Media3 ClearKey therefore cannot initialize reliably. Match the original APK:
                    # use its own FFmpegKit/libavformat with -decryption_key, remux to a normal MP4,
                    # cache it in OK影視's private cache, then give Media3 the clear local file.
                    key_info = _native_clear_key_info(data, u, hdr)
                    key = data.get("decryptionKey") or data.get("key") or ""
                    if self.plan_diag:
                        host = urlparse(str(u)).netloc
                        keys = ",".join(sorted([str(k) for k in data.keys()])) if isinstance(data, dict) else type(data).__name__
                        mp = key_info.get("media_probe") or {}
                        pssh_txt = ";".join(mp.get("pssh") or []) or "<none>"
                        scheme_txt = ",".join(mp.get("schemes") or []) or "<none>"
                        ff=_ffmpeg.status()
                        msg = ("NativePlan host=%s format=%s local=%s keyLen=%d "
                               "kid=%s kidSrc=%s drmReady=%s mp4Bytes=%s mp4First=%s "
                               "scheme=%s pssh=%s ffmpegReady=%s ffmpegErr=%s "
                               "ct=%s fields=%s probe=%s") % (
                            host, fmt or "<auto>", data.get("local"), key_info.get("key_len", 0),
                            (key_info.get("kid_hex") or "<none>"), key_info.get("kid_source") or "<none>",
                            key_info.get("ready"), mp.get("bytes", 0), mp.get("first") or "",
                            scheme_txt, pssh_txt, ff.get("ok"), ff.get("error") or "<none>",
                            probe.get("contentType") or "", keys,
                            mp.get("error") or probe.get("error") or "OK")
                        return {"parse": 1, "url": "", "header": {}, "msg": msg}

                    if not key:
                        # Unencrypted native media can still go straight to the player.
                        if not fmt:
                            fmt, probe = _probe_native_media(u, hdr, timeout=3)
                        out={"parse":0,"url":u,"header":hdr}
                        if fmt: out["format"]=fmt
                        return out

                    clear_path, cache_hit, rc = _ffmpeg.decrypt_to_mp4(u,key,hdr,p,data)
                    # Same process owns this private cache file. Media3 accepts a file:// URI and
                    # no DRM/header is needed after decryption/remux.
                    out={
                        "parse":0,
                        "url":"file://"+clear_path,
                        "header":{},
                        "format":"video/mp4",
                    }
                    if data.get("quality") is not None:
                        out["quality"] = data.get("quality")
                    if data.get("routeCount") is not None:
                        out["routeCount"] = data.get("routeCount")
                        try:
                            if route_index>=int(data['routeCount']):
                                return {'parse':1,'url':'','header':{},
                                        'msg':'此影片原生僅有 %s 條線路；線路%s 不支援'%
                                              (data['routeCount'],route_index+1)}
                        except (ValueError,TypeError):pass
                    return out
                stats = _qj_media_candidate_summary(data) if qj_external_download else {}
                return {"parse": 1, "url": "", "header": {},
                        "msg": ("原生核心未取得播放網址；遠端URL=%d、本機URL=%d、媒體欄位=%d" %
                                (stats['remote_urls'],stats['local_urls'],stats['media_hints'])) if qj_external_download
                               else "APK 原生 resolve 未取得 URL"}
            except Exception as e:
                seq = req.get("sequence") if "req" in locals() and isinstance(req, dict) else "?"
                line_name = '線路%d'%(route_index+1) if 'route_index' in locals() else str(flag or '原生線路')
                return {"parse": 1, "url": "", "header": {}, "msg": "%s APK 原生 resolve 錯誤: %s (sequence=%s)" % (line_name, e, seq)}

        if sid.startswith("http://") or sid.startswith("https://"):
            if qj_external_download:
                media_fmt, reason = _qj_probe_origin_media(sid, {"User-Agent": UA}, timeout=3)
                if media_fmt:
                    return {"parse": 0, "url": sid, "header": {"User-Agent": UA}, "format": media_fmt}
                return {"parse": 1, "url": "", "header": {}, "msg": "QJDIAG_" + reason + "：尚未取得可由外部下載器存取的媒體"}
            return {"parse": 0 if self.isVideoFormat(sid) else 1, "url": sid, "header": {"User-Agent": UA}}

        try:
            if not sid.startswith("HGP."):
                raise RuntimeError("無效播放 id")
            p = _unpack(sid[4:])
            series_id = str(p.get("s") or "")
            episode_id = str(p.get("e") or "")
            accessible = int(p.get("a") or 0)
            page = p.get("p") or (BASE + "/player/" + series_id + (("/" + episode_id) if episode_id else ""))
            html = _http_get(page, referer=BASE + "/detail?series_id=" + series_id)
            media = _extract_media_from_html(html)
            if not media:
                media = _fallback_play_api(series_id, episode_id)
            headers = {"User-Agent": UA, "Referer": page}
            if media:
                return {"parse": 0, "url": media, "header": headers}
            # 最後退回官方播放頁，讓具備嗅探/解析器的 TVBox fork 接手。
            return {"parse": 1, "url": page, "header": headers, "msg": "此集頁面未提供 main_url；可能是官網尚未開放，交由播放器解析"}
        except HTTPError as e:
            if e.code == 404:
                return {'parse':1,'url':'','header':{'User-Agent':UA},
                        'msg':'Web 播放頁 HTTP 404：來源沒有提供此集可用頁面。'
                              '請返回線上原生片單重新進入，勿沿用舊 Web 選集。'}
            return {'parse':1,'url':'','header':{'User-Agent':UA},
                    'msg':'Web 播放頁 HTTP %d: %s'%(e.code,e.reason)}
        except Exception as e:
            return {"parse": 1, "url": "", "header": {"User-Agent": UA}, "msg": "播放解析失敗: %s" % e}
