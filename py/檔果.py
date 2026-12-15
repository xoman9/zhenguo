# -*- coding: utf-8 -*-
"""zhenguo 0.2.248 TVBox adapter: original APK Go API; SO lives on GitLab.
Only uses the native core's catalog/detail/resolve.  No DRM bypass, no
synthetic episodes, no cross-source fallbacks, no unsafe TLS exceptions.
"""
import os
import sys
import re
import ssl
import time
import json
import ctypes
import base64
import zlib
import hashlib
import threading
import builtins

# All site adapters share one Go core within the player process.
# A lock per Python module cannot prevent cross-source native calls.
_NATIVE_GATE_NAME = '_zhenguo_0248_native_gate'
if not hasattr(builtins, _NATIVE_GATE_NAME):
    setattr(builtins, _NATIVE_GATE_NAME, threading.RLock())
_NATIVE_GATE = getattr(builtins, _NATIVE_GATE_NAME)
import platform
from urllib.request import Request, urlopen
from urllib.parse import urlparse
try:
    from base.spider import Spider as BaseSpider
except ImportError:
    class BaseSpider(object): pass

SOURCE = 'dangguo'
SITE_NAME = '檔果'
ROOT_URL = 'https://raw.githubusercontent.com/xoman9/zhenguo/main/native/arm64-v8a/'
SO_MANIFEST = {
    'libduanju_core.so': (37813728, '2e576735cacd1705b8c33d461e4c24b5b91a2b87c4d74231fecbadaba9cc95a4'),
    'libc++_shared.so': (1304848, '35e56d209d7f28a79bf1e263cbf1e4bafc5038448dea0a954cba0423a28f0f6b'),
}
_SYNC = threading.RLock()
_NATIVE = None
_SEQ = int(time.time() * 1000000)


def _native_platform_info():
    """Detect Android 64-bit and defer ELF ABI matching to Android linker.

    Android Fongmi Python may report ARMv8, armv8l, or aarch64. The real
    loadability criterion is the Android 64-bit process + Android's linker,
    not one exact platform.machine() spelling.
    """
    machine = str(platform.machine() or '').lower()
    bits = ctypes.sizeof(ctypes.c_void_p) * 8
    android = bool(
        os.environ.get('ANDROID_ROOT') or os.environ.get('ANDROID_DATA') or
        os.path.isfile('/system/bin/getprop') or
        os.path.exists('/apex/com.android.runtime') or
        callable(getattr(sys, 'getandroidapilevel', None))
    )
    if not android:
        return False, '非 Android 系統 (machine=%s, process=%d-bit)' % (machine,bits)
    if bits != 64:
        return False, 'Android %d-bit Python 不支援 ARM64 原生 SO (machine=%s)' % (bits,machine)
    if machine in ('x86_64','amd64','i386','i486','i586','i686','x86'):
        return False, 'Android %s 為 x86 架構，不是 ARM64' % machine
    return True, 'Android 64-bit (machine=%s)，SO ELF ABI 由系統 linker 驗證' % machine


def _is_android_arm64():
    return _native_platform_info()[0]


def _cache_dir():
    here=os.path.abspath(os.path.dirname(__file__))
    d=here
    for _ in range(8):
        if os.path.basename(d)=='cache':
            return os.path.join(d,'zhenguo_native_0248')
        if os.path.dirname(d)==d: break
        d=os.path.dirname(d)
    return os.path.join(here,'zhenguo_native_0248')


def _matches(path,name):
    size,hsh=SO_MANIFEST[name]
    try:
        if os.stat(path).st_size!=size:return False
        h=hashlib.sha256()
        with open(path,'rb') as f:
            while True:
                b=f.read(1024*1024)
                if not b:break
                h.update(b)
        return h.hexdigest()==hsh
    except OSError:return False


def _download(name):
    ok, reason = _native_platform_info()
    if not ok:
        raise RuntimeError('原生 SO 無法載入：' + reason)
    root=_cache_dir()
    os.makedirs(root,exist_ok=True)
    dst=os.path.join(root,name)
    with _SYNC:
        if _matches(dst,name):return dst
        # Strict verification: do not silently reuse another app's similarly
        # named libduanju_core.so or an older 15.56 MB build.
        tmp=dst+'.part'
        try:
            req=Request(ROOT_URL+name,headers={'User-Agent':'zhenguo/0.2.248', 'Accept':'application/octet-stream'})
            size,expected=SO_MANIFEST[name]
            received=0;h=hashlib.sha256()
            with urlopen(req,timeout=50) as response,open(tmp,'wb') as out:
                if urlparse(response.geturl()).scheme.lower()!='https':
                    raise RuntimeError('SO 轉址不是 HTTPS')
                while True:
                    part=response.read(1024*1024)
                    if not part:break
                    received+=len(part)
                    if received>size:raise RuntimeError('SO 大小超出驗證上限')
                    h.update(part);out.write(part)
            if received!=size or h.hexdigest()!=expected:
                raise RuntimeError('線上 SO 大小或 SHA-256 不一致：'+name)
            os.chmod(tmp,0o500)
            os.replace(tmp,dst)
            return dst
        finally:
            try:os.remove(tmp)
            except OSError:pass


def _load_native():
    global _NATIVE
    with _SYNC:
        if _NATIVE is not None:return _NATIVE
        # The original Go core depends on libc++_shared.so.
        cpp=_download('libc++_shared.so')
        ctypes.CDLL(cpp,mode=getattr(ctypes,'RTLD_GLOBAL',0))
        path=_download('libduanju_core.so')
        lib=ctypes.CDLL(path)
        lib.DuanjuRequest.argtypes=[ctypes.c_char_p]
        lib.DuanjuRequest.restype=ctypes.c_void_p
        lib.DuanjuFree.argtypes=[ctypes.c_void_p]
        lib.DuanjuFree.restype=None
        _NATIVE=(lib,path)
        return _NATIVE


def _native_raw(req):
    lib,_=_load_native()
    raw=json.dumps(req,ensure_ascii=False,separators=(',',':')).encode('utf8')
    # Do not enter the Go core concurrently from other station modules.
    with _NATIVE_GATE:
        with _SYNC:
            p=lib.DuanjuRequest(raw)
            if not p:raise RuntimeError('DuanjuRequest NULL')
            try:txt=ctypes.string_at(p).decode('utf8','replace')
            finally:lib.DuanjuFree(p)
    obj=json.loads(txt)
    if isinstance(obj,dict) and 'ok' in obj:
        if not obj['ok']:raise RuntimeError(str(obj.get('error') or '原生接口失敗'))
        return obj.get('data')
    return obj


def _native(req):
    if req.get('action')!='initialize':
        _initialize()
    return _native_raw(req)

_INIT=False
_INIT_LOCK=threading.RLock()

def _initialize():
    global _INIT
    if _INIT:return
    with _INIT_LOCK:
        if _INIT:return
        directory=os.path.join(_cache_dir(),'core_data')
        os.makedirs(directory,exist_ok=True)
        _native_raw({'action':'initialize','directory':directory})
        _INIT=True


def _pack(o):
    raw=json.dumps(o,ensure_ascii=False,separators=(',',':')).encode('utf8')
    return base64.urlsafe_b64encode(zlib.compress(raw,6)).decode('ascii').rstrip('=')


def _unpack(s):
    b=str(s or '')
    return json.loads(zlib.decompress(base64.urlsafe_b64decode(b+'='*((-len(b))%4))).decode('utf8'))


def _string(obj,*keys):
    if not isinstance(obj,dict):return ''
    for k in keys:
        v=obj.get(k)
        if isinstance(v,(str,int,float)) and str(v).strip():return str(v).strip()
    return ''


def _pic(d):
    """Locate a real poster URL without initiating extra native/network requests.

    Cover paths in native catalog records may be nested, JSON encoded or protocol-relative.
    Prioritize poster/image branches; never use episode/video URLs as covers.
    """
    from html import unescape as _html_unescape
    from urllib.parse import urljoin as _urljoin
    import re as _re
    keys=('cover','coverUrl','cover_url','coverImage','cover_image',
          'poster','posterUrl','poster_url','posterImage','poster_image',
          'image','images','imageUrl','image_url','pic','picUrl','pic_url',
          'thumbnail','thumbnailUrl','thumb','thumbUrl','verticalCover',
          'vertical_cover','dramaCover','drama_cover','bookCover','book_cover',
          'frontCover','front_cover','coverInfo','cover_info')
    seen=set()
    def url(v):
        if not isinstance(v,str):return ''
        x=_html_unescape(v.strip().replace('\\/','/')).replace('\\u0026','&')
        # Native APIs sometimes serialize/percent-encode an entire image URL.
        # Decode only bounded wrappers; do not guess a host for relative paths.
        from urllib.parse import unquote as _unquote
        for _ in range(2):
            if x.lower().startswith(('https%3a%2f%2f','http%3a%2f%2f')):
                x=_unquote(x)
            else:break
        if x.startswith('//'):x='https:'+x
        if x.startswith('http://') or x.startswith('https://'):
            # Avoid treating videos as artwork.
            if _re.search(r'\.(?:m3u8|mp4|mpd|ts)(?:[?#]|$)',x,_re.I):return ''
            return x
        return ''
    def scan(v,depth=0):
        if depth>7:return ''
        if isinstance(v,str):
            direct=url(v)
            if direct:return direct
            # Native transport can wrap JSON once more as a JSON string,
            # e.g. '\"{...}\"' or '\"https://...\"'.
            if v.lstrip().startswith(('{','[','\"')) and len(v)<120000:
                try:
                    parsed=json.loads(v)
                    if parsed!=v:return scan(parsed,depth+1)
                except Exception:pass
            return ''
        if not isinstance(v,(dict,list,tuple)):return ''
        if id(v) in seen:return ''
        seen.add(id(v))
        if isinstance(v,(list,tuple)):
            for x in v[:24]:
                found=scan(x,depth+1)
                if found:return found
            return ''
        # Exact keys first, case-insensitive name variants second.
        ordered=[v[k] for k in keys if k in v]
        ordered += [val for k,val in v.items() if k not in keys and
                    any(h in str(k).lower() for h in ('cover','poster','thumb','image','pic'))]
        if depth>0:
            ordered += [v[k] for k in ('url','src','href','original','large','medium','small','value') if k in v]
        ordered += [v[k] for k in ('data','result','drama','detail','info','metadata','book','item','items') if k in v]
        for x in ordered:
            found=scan(x,depth+1)
            if found:return found
        return ''
    return scan(d)



# R30 - Dangguo cover format: [one-byte XOR key] + XOR-encrypted JPEG.
# Cover is fetched only when TVBox opens the image proxy; playback stays unchanged.
def _dg_poster_payload(data):
    if data.startswith(b'\xff\xd8\xff'):
        return data, 'plain'
    if len(data) < 8:
        raise ValueError('cover too small')
    key = data[0]
    if bytes((b ^ key) for b in data[1:4]) != b'\xff\xd8\xff':
        raise ValueError('not a key-prefixed XOR-JPEG')
    decoded = bytes((b ^ key) for b in data[1:])
    if not decoded.endswith(b'\xff\xd9'):
        raise ValueError('decoded JPEG has no EOI marker')
    return decoded, 'xor-key-prefix'


def _dg_valid_cover_url(url):
    from urllib.parse import urlsplit
    import ipaddress
    try:
        parsed = urlsplit(url)
        if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password:
            return False
        host=parsed.hostname.lower()
        if host == 'localhost' or host.endswith(('.localhost','.local','.internal')):
            return False
        try:
            ip=ipaddress.ip_address(host)
            return ip.is_global
        except ValueError:
            return True
    except Exception:
        return False


def _dg_proxy_picture(self, url):
    if not url or not _dg_valid_cover_url(url):
        return url
    from urllib.parse import urlencode, urlsplit, parse_qs
    ref=base64.urlsafe_b64encode(zlib.compress(url.encode('utf8'),6)).decode('ascii').rstrip('=')
    params={'type':'zg-dangguo-cover-r30','u':ref}
    for call in (lambda:self.getProxyUrl(), lambda:self.getProxyUrl(params)):
        try:
            v=call()
            if not isinstance(v,str) or not v.startswith(('http://127.0.0.1:','http://localhost:','proxy://')):
                continue
            parsed=urlsplit(v)
            seen=parse_qs(parsed.query if parsed.scheme != 'proxy' else (parsed.query or v[len('proxy://'):]))
            if all(str(seen.get(k,[''])[0])==str(val) for k,val in params.items()):
                return v
            return v+('&' if ('?' in v or v.startswith('proxy://') and '=' in v) else '?')+urlencode(params)
        except Exception:
            pass
    # Keep original source URL as a fallback rather than break the catalog.
    return url


def _dg_cover_proxy(params):
    import urllib.error
    try:
        ref=str((params or {}).get('u') or '')
        if len(ref)>12000:raise ValueError('reference too large')
        url=zlib.decompress(base64.urlsafe_b64decode(ref+'='*((-len(ref))%4))).decode('utf8')
        if not _dg_valid_cover_url(url):raise ValueError('invalid cover url')
        hdr={'User-Agent':'Mozilla/5.0 (Linux; Android 12; TV) AppleWebKit/537.36 Chrome/120 Mobile Safari/537.36',
             'Accept':'image/jpeg,image/*;q=0.8,*/*;q=0.5', 'Accept-Encoding':'identity'}
        with urlopen(Request(url,headers=hdr),timeout=15) as resp:
            if not _dg_valid_cover_url(resp.geturl()):raise ValueError('redirect rejected')
            status=int(getattr(resp,'status',0) or resp.getcode())
            if status != 200:raise ValueError('upstream HTTP '+str(status))
            size=int(resp.headers.get('Content-Length') or 0)
            if size>8*1024*1024:raise ValueError('cover too large')
            body=resp.read(8*1024*1024+1)
            if len(body)>8*1024*1024:raise ValueError('cover too large')
        out,mode=_dg_poster_payload(body)
        return [200,'image/jpeg',out,{'Cache-Control':'private, max-age=1800','X-ZG-Cover':'dangguo-'+mode}]
    except urllib.error.HTTPError as exc:
        return [exc.code,'text/plain; charset=utf-8','封面 HTTP '+str(exc.code)]
    except Exception as exc:
        return [502,'text/plain; charset=utf-8','檔果封面解碼失敗: '+type(exc).__name__+': '+str(exc)[:120]]

def _cover_probe(u):
    """Manual only. Compare bounded Range and plain GET, without disclosing URL."""
    if not isinstance(u,str) or not u.startswith(('https://','http://')):return 'NO_URL'
    from urllib.parse import urlparse
    import hashlib
    def signature(data):
        lead=data.lstrip().lower()
        if data.startswith(b'\xff\xd8\xff'):return 'JPEG'
        if data.startswith(b'\x89PNG\r\n\x1a\n'):return 'PNG'
        if len(data)>12 and data[:4]==b'RIFF' and data[8:12]==b'WEBP':return 'WEBP'
        if data.startswith((b'GIF87a',b'GIF89a')):return 'GIF'
        if len(data)>12 and data[4:8]==b'ftyp' and b'avif' in data[8:32]:return 'AVIF'
        if lead.startswith((b'<html',b'<!doctype',b'<script')):return 'HTML'
        if lead.startswith((b'{',b'[')):return 'JSON'
        if data.startswith(b'\x1f\x8b'):return 'GZIP'
        return 'OTHER'
    def xor_hint(data):
        # A mere 3-byte prefix is not proof of an XOR-JPEG: report candidate only.
        if len(data)<4:return 'none'
        for key in range(1,256):
            if all((data[i]^key)==b'\xff\xd8\xff'[i] for i in range(3)):
                return 'single-byte-key-candidate'
        return 'none'
    def probe(ranged):
        headers={'User-Agent':'Mozilla/5.0','Accept':'image/avif,image/webp,image/*,*/*;q=0.8','Accept-Encoding':'identity'}
        if ranged:headers['Range']='bytes=0-511'
        try:
            with urlopen(Request(u,headers=headers),timeout=6) as resp:
                status=int(getattr(resp,'status',0) or resp.getcode())
                ctype=str(resp.headers.get('Content-Type','')).split(';',1)[0].lower().strip()
                encoding=str(resp.headers.get('Content-Encoding','') or 'none')
                range_header=str(resp.headers.get('Content-Range','') or 'none')
                dest=resp.geturl()
                data=resp.read(512)
            # Only include a minimal response fingerprint; no cover URL or secrets.
            redirect='YES' if dest!=u else 'NO'
            return ('HTTP_%d mime=%s length=%d sig=%s first8=%s xor=%s redirect=%s scheme=%s '
                    'encoding=%s content_range=%s fingerprint=%s')%(status,ctype or 'unknown',len(data),signature(data),data[:8].hex(),xor_hint(data),redirect,urlparse(dest).scheme,encoding,range_header[:48],hashlib.sha256(data).hexdigest()[:12])
        except Exception as exc:
            code=getattr(exc,'code',None)
            return ('HTTP_%s'%code) if code is not None else ('ERROR_%s'%type(exc).__name__)
    return 'range=['+probe(True)+'] full=['+probe(False)+']'


def _cover_repeat_probe(url):
    """Manual-only same-URL repeat probe: identify changing XOR masks, not a decoder."""
    from urllib.parse import urlparse
    from urllib.request import Request, urlopen
    from collections import Counter
    if not isinstance(url,str) or not url.startswith(('https://','http://')):
        return 'NO_URL'
    def fetch():
        headers={'User-Agent':'Mozilla/5.0', 'Accept':'image/avif,image/webp,image/*,*/*;q=0.8',
                 'Accept-Encoding':'identity', 'Range':'bytes=0-4095'}
        try:
            with urlopen(Request(url,headers=headers),timeout=8) as resp:
                body=resp.read(4096)
                return body,'HTTP_'+str(getattr(resp,'status',0) or resp.getcode())
        except Exception as exc:
            return b'', 'ERROR_'+exc.__class__.__name__
    a,sa=fetch();b,sb=fetch()
    n=min(len(a),len(b)); mixed=bytes(x^y for x,y in zip(a[:n],b[:n]))
    uniform=(n>=64 and len(set(mixed))==1)
    # Search for a one-byte XOR key producing a genuine standard image prefix,
    # allowing for short proprietary headers. Not proof of a valid decoded image.
    magics=((b'\xff\xd8\xff','JPEG'),(b'\x89PNG\r\n\x1a\n','PNG'),(b'GIF89a','GIF'))
    candidates=[]
    for name,raw in (('A',a),('B',b)):
        found=[]
        for pattern,label in magics:
            for offset in range(min(256,max(0,len(raw)-len(pattern)+1))):
                key=raw[offset]^pattern[0]
                if all((raw[offset+i]^key)==pattern[i] for i in range(len(pattern))):
                    found.append('%s@%d:key%02x'%(label,offset,key))
                    if len(found)>=4:break
            if len(found)>=4:break
        candidates.append(name+'='+(','.join(found) if found else 'none'))
    return ('repeat status=%s,%s same_url=YES bytes=%d,%d xor_uniform=%s xor_byte=%s '
            'xor_distinct=%d magic_candidates=%s')%(
             sa,sb,len(a),len(b),'YES' if uniform else 'NO',
             ('%02x'%mixed[0]) if uniform else 'none',len(set(mixed)) if mixed else 0,
             ';'.join(candidates))


def _dg_probe_key_prefix(url):
    # Manual diagnostic only: bounded first 8 bytes; no URL/token in output.
    if not _dg_valid_cover_url(url):return 'INVALID_URL'
    try:
        with urlopen(Request(url,headers={'Range':'bytes=0-15','Accept-Encoding':'identity','User-Agent':'Mozilla/5.0'}),timeout=8) as r:
            b=r.read(16)
        if len(b)<4:return 'TOO_SHORT'
        k=b[0]
        prefix=bytes((v^k) for v in b[1:4])
        return 'prefix_key=%02X jpeg_header=%s proxy=enabled' % (k,'YES' if prefix==b'\xff\xd8\xff' else 'NO')
    except Exception as exc:
        return 'ERROR_'+type(exc).__name__

def _chapters(o):
    queue=[o];seen=set()
    for _ in range(32):
        if not queue:break
        curr=queue.pop(0)
        if id(curr) in seen:continue
        seen.add(id(curr))
        if not isinstance(curr,dict):continue
        for k in ('chapters','episodes','chapterList','chapter_list','chapterInfos','episodeList','list','items'):
            v=curr.get(k)
            if isinstance(v,list) and v and any(isinstance(x,dict) for x in v):
                return [x for x in v if isinstance(x,dict)]
            if isinstance(v,dict):queue.append(v)
        for k in ('data','result','detail','drama','Drama','metadata','info'):
            if isinstance(curr.get(k),dict):queue.append(curr[k])
    return []


def _chapter_id(ch):
    return any(ch.get(k) not in (None,'',{},[]) for k in ('id','sourceId','chapterId','chapter_id','videoUrl','playUrl','url','episodeNo','episodeIndex','chapterNo','videoId'))


class Spider(BaseSpider):
    def __init__(self):
        self.source=SOURCE
        self._page_fingerprint={}
        self._diag_log=[]
        self._category_error=""
        self._category_worker=None
        self._category_lock=threading.RLock()
        self._category_last_attempt=0
    def getName(self):return 'zhenguo.0.2.248.'+SITE_NAME
    def init(self,extend=''):
        # Every channel is bound to the source extracted from the APK.
        # Do not let stale config redirect a station to another provider.
        self.source=SOURCE
        self._diag_log=[]
    def destroy(self):pass
    def isVideoFormat(self,url):
        return bool(re.search(r'\.(m3u8|mp4|mpd)(?:\?|$)',str(url or ''),re.I))
    def manualVideoCheck(self):return False
    def _verified_fallback_categories(self):
        # Only entries previously obtained for THIS provider from the original APK's
        # live catalog; never guess other providers' names or numeric IDs.
        if SOURCE=='hongguo':
            return [
                {'id':'short_play','name':'真人劇'},
                {'id':'comic_series','name':'漫劇'},
                {'id':'ai_series','name':'AI劇'},
            ]
        return []

    def _categories_path(self):
        return os.path.join(_cache_dir(),'categories_'+SOURCE+'.json')

    def _saved_categories(self):
        try:
            with open(self._categories_path(),'r',encoding='utf-8') as f:
                data=json.load(f)
            if not isinstance(data,list):return []
            rows=[];seen=set()
            for x in data:
                if not isinstance(x,dict):continue
                ident=_string(x,'id');name=_string(x,'name')
                if not ident or not name or ident in seen:continue
                if len(ident)>120 or len(name)>90:continue
                seen.add(ident);rows.append({'id':ident,'name':name})
            return rows
        except (OSError,ValueError,TypeError):return []

    def _visible_categories(self):
        # Use native response/cache first. The known red-fruit map can still show
        # categories immediately after clearing TVBox cache or changing stations.
        rows=self._saved_categories()
        return rows if rows else self._verified_fallback_categories()

    def _store_categories(self,obj):
        """Recover native source-scoped category objects, including nested data/list.

        This function must only consume native action='categories' responses or
        explicitly category-named catalog fields, never arbitrary movie items.
        """
        names=('categoryName','category_name','type_name','typeName','class_name',
               'className','filterName','filter_name','name','label','title')
        ids=('categoryId','category_id','type_id','typeId','class_id','classId',
             'filterId','filter_id','id','value','slug','code')
        branches=('categories','categoryList','category_list','classes','class',
                  'types','typeList','type_list','genres','genreList','genresList',
                  'filters','groups','sections','tabs','tags')
        # Only a category action or explicit category node can pass these wrappers.
        wraps=('data','result','payload','response','items','list','records','children','options')
        rows=[]; seen_ids=set(); seen_obj=set(); steps=[0]
        def accept(ident,name):
            ident=str(ident).strip() if ident is not None else ''
            name=str(name).strip() if name is not None else ''
            if not ident or not name or ident==SOURCE or ident in seen_ids:return
            if len(ident)>120 or len(name)>90:return
            if name.lower() in ('全部','全部片庫','全部影片','all') and ident.lower() in ('all','0',SOURCE):return
            seen_ids.add(ident);rows.append({'id':ident,'name':name})
        def walk(o,context,depth):
            if depth>9 or steps[0]>=650 or len(rows)>=150:return
            if not isinstance(o,(list,dict)):return
            if id(o) in seen_obj:return
            seen_obj.add(id(o));steps[0]+=1
            if isinstance(o,list):
                if context:
                    for x in o[:175]:walk(x,True,depth+1)
                return
            provider=_string(o,'source','provider','sourceKey','providerId')
            if provider and provider!=SOURCE:return
            if context:
                ident=_string(o,*ids); name=_string(o,*names)
                if ident and name:accept(ident,name)
                # Some providers use {"short_play":"真人劇",...}; not movie fields.
                elif o and len(o)<=100 and all(isinstance(v,str) for v in o.values()):
                    reserved=set(names+ids+('source','provider','status','message','code','error'))
                    if not any(k in reserved for k in o):
                        for k,v in o.items():accept(k,v)
            # Native category endpoints may return nested catalog category groups.
            for k in branches:
                v=o.get(k)
                if isinstance(v,(dict,list)):walk(v,True,depth+1)
            own=o.get(SOURCE)
            if isinstance(own,(dict,list)):walk(own,True,depth+1)
            for k in wraps:
                v=o.get(k)
                if isinstance(v,(dict,list)):walk(v,context,depth+1)
        walk(obj,True,0)
        if not rows:return 0
        dest=self._categories_path()
        os.makedirs(os.path.dirname(dest),exist_ok=True)
        tmp=dest+'.tmp'
        with open(tmp,'w',encoding='utf8') as f:
            json.dump(rows,f,ensure_ascii=False,indent=2)
        os.replace(tmp,dest)
        self._category_error=''
        return len(rows)

    def _discover_native_categories(self):
        # Native core is unchanged from 0.2.248. A visible failure is not proof
        # that the APK has no category information.
        try:
            resp=_native({'action':'categories','source':SOURCE})
            n=self._store_categories(resp)
            if n:return
            self._category_error='categories: 無有效分類 ID'
        except Exception as e:
            self._category_error='categories: '+str(e)[:220]
        # Some native catalog responses include categories outside 'items'.
        try:
            resp=self._native_catalog(1)
            if isinstance(resp,dict):
                keys=('categories','categoryList','category_list','classes','class',
                      'types','typeList','genres','filters','groups','tabs')
                for k in keys:
                    val=resp.get(k)
                    if isinstance(val,(list,dict)) and self._store_categories({k:val}):return
                for wrapper in ('data','result'):
                    nested=resp.get(wrapper)
                    if not isinstance(nested,dict):continue
                    for k in keys:
                        val=nested.get(k)
                        if isinstance(val,(list,dict)) and self._store_categories({k:val}):return
        except Exception as e:
            self._category_error+='; catalog: '+str(e)[:180]

    def _ensure_native_categories(self):
        # No background native calls: the Go core may cancel an in-flight resolve
        # when a concurrent category/catalog request is started.
        # Only query while the user is entering Home, never after returning.
        if self._saved_categories():return
        with self._category_lock:
            if self._saved_categories():return
            if time.time()-self._category_last_attempt<30:return
            self._category_last_attempt=time.time()
            self._discover_native_categories()
    def homeContent(self,filter=False):
        self._ensure_native_categories()
        # Display only native-verified category IDs recovered at runtime.
        classes=[{'type_id':SOURCE,'type_name':'全部片庫'}]
        classes.extend({'type_id':SOURCE+':'+x['id'],'type_name':x['name']}
                       for x in self._visible_categories())
        classes.append({'type_id':SOURCE+':__categories__','type_name':'分類查詢／診斷'})
        classes.append({'type_id':SOURCE+':__posterdiag__','type_name':'封面診斷'})
        return {'class':classes,'filters':{}}
    def homeVideoContent(self):return {'list':[]}
    def _native_catalog(self,page=1,category='',query=''):
        req={'action':'catalog','source':SOURCE,'page':max(1,int(page))}
        if category:req['category']=category
        if query:req['query']=query
        data=_native(req)
        if isinstance(data,list):data={'items':data,'page':page,'hasMore':False}
        if not isinstance(data,dict):raise RuntimeError('catalog 格式不是 dict/list')
        return data
    def _diag(self):
        rows=['原版: zhenguojian 0.2.248 + 128 MiB + MergeNo50',
              '來源: '+SOURCE,'頻道: '+SITE_NAME,
              '系統: '+platform.platform(),
              'Android ABI 診斷: '+_native_platform_info()[1],
              'SO API: DuanjuRequest + DuanjuFree',
              'SO 網址: '+ROOT_URL+'libduanju_core.so',
              'SHA-256: '+SO_MANIFEST['libduanju_core.so'][1]]
        rows.append('classification cache: '+str(len(self._saved_categories())))
        rows.append('classification error: '+str(getattr(self,'_category_error','')))
        try:
            lib,path=_load_native()
            rows.append('SO: PASS '+path)
            _initialize();rows.append('initialize: PASS')
        except Exception as e:
            rows.append('SO/initialize: FAIL '+str(e)[:240]);return '\n'.join(rows)
        try:
            r=self._native_catalog(1)
            items=r.get('items')
            rows.append('catalog: PASS; items='+str(len(items) if isinstance(items,list) else 'invalid'))
            rows.append('response keys: '+', '.join(r.keys()))
            if isinstance(items,list) and items and isinstance(items[0],dict):
                rows.append('first item fields: '+', '.join(items[0].keys()))
                # Never display raw URLs or authorization tokens in diagnostics.
                # Field presence alone does not establish that TVBox got an image URL.
                for idx, item in enumerate(items[:3]):
                    if not isinstance(item,dict):continue
                    raw=item.get('cover')
                    pic=_pic(item)
                    typ=type(raw).__name__
                    size=len(raw) if isinstance(raw,(str,dict,list)) else 0
                    kind='empty'
                    if isinstance(raw,str) and raw.strip():
                        r0=raw.strip().lower()
                        if r0.startswith(('https://','http://')):kind='http-url'
                        elif r0.startswith('//'):kind='protocol-relative'
                        elif r0.startswith(('{','[')):kind='json-text'
                        elif r0.startswith(('https%3a','http%3a')):kind='percent-encoded-url'
                        elif r0.startswith('data:'):kind='data-uri'
                        else:kind='other-text'
                    elif isinstance(raw,(dict,list)):kind='structured'
                    mapped=bool(pic and isinstance(pic,str) and pic.startswith(('http://','https://')))
                    rows.append('cover sample %d: type=%s size=%d kind=%s parsed=%s vod_pic=%s'%(idx+1,typ,size,kind,'YES' if pic else 'NO','SET' if mapped else 'EMPTY'))
                    rows.append('cover HTTP sample %d: '%(idx+1)+(_cover_probe(pic) if mapped else 'SKIPPED_NO_URL'))
        except Exception as e:rows.append('catalog: FAIL '+str(e)[:270])
        # Probe only documented-looking actions and report failure as such.
        for action in ('categories','sources'):
            try:
                data=_native({'action':action,'source':SOURCE})
                rows.append(action+': '+json.dumps(data,ensure_ascii=False)[:2300])
                if action=='categories':
                    saved=self._store_categories(data)
                    rows.append('verified category IDs saved: '+str(saved)+(' (return to channel to view)' if saved else ''))
            except Exception as e:
                rows.append(action+': unsupported/error '+str(e)[:260])
        return '\n'.join(rows)
    def _poster_diag(self):
        # On-demand only: no image probes or extra catalog requests on normal browsing.
        rows=['封面診斷 '+SITE_NAME, '來源 '+SOURCE,
              '說明: 僅在手動點開此診斷時執行封面 HTTP 測試。',
              '圖片 URL 不直接顯示，以免洩漏簽名參數。']
        try:
            _initialize()
            data=self._native_catalog(1)
            items=data.get('items') or []
            rows.append('catalog: PASS; items='+str(len(items) if isinstance(items,list) else 'invalid'))
            if not isinstance(items,list):return '\n'.join(rows)
            for idx,item in enumerate(items[:3],1):
                if not isinstance(item,dict):continue
                original=item.get('cover')
                pic=_pic(item)
                typ=type(original).__name__
                size=len(original) if isinstance(original,(str,dict,list)) else 0
                rows.append('cover sample %d: field=cover raw_type=%s size=%d parsed=%s vod_pic=%s' % (
                    idx,typ,size,'YES' if bool(pic) else 'NO',
                    'SET' if isinstance(pic,str) and pic.startswith(('https://','http://')) else 'EMPTY'))
                if isinstance(pic,str) and pic.startswith(('https://','http://')):
                    rows.append('cover HTTP sample %d: %s' % (idx,_cover_probe(pic)))
                    rows.append('cover repeat sample %d: %s' % (idx,_cover_repeat_probe(pic)))
                    rows.append('cover codec sample %d: %s' % (idx,_dg_probe_key_prefix(pic)))
                else:rows.append('cover HTTP sample %d: SKIPPED_NO_URL' % idx)
        except Exception as e:
            rows.append('診斷錯誤: '+e.__class__.__name__+': '+str(e)[:280])
        return '\n'.join(rows)
    def categoryContent(self,tid,pg,filter=False,extend=None):
        try:page=max(1,int(pg or 1))
        except Exception:page=1
        tid=str(tid or '')
        if tid==SOURCE+':__posterdiag__':
            txt=self._poster_diag()
            v='ZGDIAG.'+_pack({'report':txt})
            return {'list':[{'vod_id':v,'vod_name':'封面診斷 '+SITE_NAME,'vod_pic':'',
                             'vod_remarks':'來源 '+SOURCE+'，點入查看'}],
                    'page':1,'pagecount':1,'limit':1,'total':1}
        if tid==SOURCE+':__categories__':
            text=self._diag()
            v='ZGDIAG.'+_pack({'report':text})
            return {'list':[{'vod_id':v,'vod_name':'原生分類／接口診斷','vod_pic':'','vod_remarks':'點入查看'}],
                    'page':1,'pagecount':1,'limit':1,'total':1}
        if tid!=SOURCE and not tid.startswith(SOURCE+':'):
            return {'list':[],'page':page,'pagecount':page,'limit':0,'total':0,'msg':'跨來源分類已阻止'}
        cat=tid[len(SOURCE)+1:] if ':' in tid else ''
        try:
            data=self._native_catalog(page,cat)
            arr=data.get('items') or []
            if not isinstance(arr,list):raise RuntimeError('items 非 list')
            if page==1:
                self._page_fingerprint[tid]=tuple(_string(x,'sourceId','id') for x in arr[:8] if isinstance(x,dict))
            elif arr and tuple(_string(x,'sourceId','id') for x in arr[:8] if isinstance(x,dict))==self._page_fingerprint.get(tid):
                arr=[]
            out=[]
            for d in arr:
                if not isinstance(d,dict):continue
                src=_string(d,'source') or SOURCE
                # Data must be native records from this provider. No synthetic titles or fake episodes.
                obj=dict(d);obj['source']=src
                v='ZG.'+_pack(obj)
                ep_hint=d.get('episodes')
                if isinstance(ep_hint,(list,tuple)):ep_hint=len(ep_hint)
                elif isinstance(ep_hint,dict):ep_hint=ep_hint.get('count') or ''
                if not ep_hint:ep_hint=d.get('episodeCount') or d.get('totalEpisodes') or ''
                out.append({'vod_id':v,'vod_name':_string(d,'title','name') or '未命名影片',
                            'vod_pic':_dg_proxy_picture(self,_pic(d)),
                            'vod_remarks':('共%s集'%ep_hint) if ep_hint else ''})
            has_more = data.get('hasMore', False)
            if isinstance(has_more,str):has_more=has_more.lower()=='true'
            return {'list':out,'page':page,'pagecount':page+int(bool(has_more)),
                    'limit':len(out),'total':len(out)+int(bool(has_more))}
        except Exception as e:
            msg='%s 原生 catalog 錯誤：%s'%(SOURCE,str(e))
            vid='ZGDIAG.'+_pack({'report':msg})
            return {'list':[{'vod_id':vid,'vod_name':'接口錯誤（點入詳情）','vod_pic':'','vod_remarks':msg[:100]}],
                    'page':page,'pagecount':page,'limit':1,'total':1}
    def detailContent(self,array):
        vid=str(array[0] if isinstance(array,(list,tuple)) else array)
        if vid.startswith('ZGDIAG.'):
            try:txt=_unpack(vid[7:]).get('report','')
            except Exception as e:txt=str(e)
            return {'list':[{'vod_id':vid,'vod_name':'zhenguo 接口診斷','vod_content':txt,'vod_play_url':''}]}
        if not vid.startswith('ZG.'):
            return {'list':[{'vod_id':vid,'vod_name':'請重新整理片單','vod_content':'舊版播放 ID 不相容','vod_play_url':''}]}
        drama={}
        try:
            drama=_unpack(vid[3:]);src=_string(drama,'source') or SOURCE
            # The APK may return sub-provider IDs (e.g. hongguo-real) within
            # a provider's trusted live catalog. Preserve the exact live ID.
            drama['source']=src
            detail=_native({'action':'detail','source':src,'drama':drama})
            chapters=[c for c in _chapters(detail) if _chapter_id(c)]
            if not chapters:raise RuntimeError('原生 detail 沒有完整集數資料（不會用試看或偽造集數補齊）')
            metadata=detail.get('Drama') or detail.get('drama') or {} if isinstance(detail,dict) else {}
            if not isinstance(metadata,dict):metadata={}
            route_count=0
            for ob in (detail,metadata,drama):
                if isinstance(ob,dict) and ob.get('routeCount') is not None:
                    try:route_count=int(ob['routeCount']);break
                    except Exception:pass
            if route_count<=0:route_count=1
            route_count=min(10,route_count)
            plays=[]
            for r in range(route_count):
                episodes=[]
                for i,ch in enumerate(chapters):
                    label=_string(ch,'title','name') or ('第%d集'%(i+1))
                    label=label.replace('$','＄').replace('#','＃')
                    pid='ZGP.'+_pack({'d':drama,'c':ch,'i':i,'r':r})
                    episodes.append(label+'$'+pid)
                plays.append('#'.join(episodes))
            return {'list':[{'vod_id':vid,
                             'vod_name':_string(metadata,'title','name') or _string(drama,'title','name') or '短劇',
                             'vod_pic':_dg_proxy_picture(self,_pic(metadata) or _pic(drama)),
                             'vod_content':_string(metadata,'description','intro') or _string(drama,'description','intro'),
                             'vod_remarks':'共%d集'%len(chapters),
                             'vod_play_from':'$$$'.join(_zg_route_labels(detail,metadata,drama,route_count)),
                             'vod_play_url':'$$$'.join(plays)}]}
        except Exception as e:
            return {'list':[{'vod_id':vid,'vod_name':_string(drama,'title','name') or '原生詳情失敗',
                             'vod_content':str(e)[:700],'vod_play_url':''}]}
    def playerContent(self,flag,id,vipFlags):
        p=str(id or '')
        if not p.startswith('ZGP.'):
            return {'parse':1,'url':'','msg':'非 zhenguo 原生集數 ID'}
        global _SEQ
        try:
            dat=_unpack(p[4:]);r=int(dat.get('r',0))
            if 'r' not in dat and str(flag or '').startswith('線路'):
                try:r=int(str(flag)[2:])-1
                except Exception:pass
            # Go core playbackSequence is process-global. R23 used microseconds,
            # which can be lower than another provider's nanosecond sequence.
            # Share a monotonic nanosecond sequence across all adapters in this
            # Python interpreter; guard it with the same native invocation gate.
            with _NATIVE_GATE:
                ns=getattr(time, 'time_ns', None)
                candidate=int(ns()) if callable(ns) else int(time.time()*1000000000)
                previous=int(getattr(builtins, '_zhenguo_0248_playback_seq', 0))
                seq=max(candidate, previous+1, _SEQ+1)
                setattr(builtins, '_zhenguo_0248_playback_seq', seq)
                _SEQ=seq
            req={'action':'resolve','source':_string(dat['d'],'source') or SOURCE,'drama':dat['d'],
                 'chapter':dat['c'],'index':int(dat['i']),
                 'quality':0,'route':r,'sequence':seq}
            data=_native(req)
            if not isinstance(data,dict):raise RuntimeError('resolve 無有效回傳內容')
            url=str(data.get('url') or '')
            if not url.startswith(('https://','http://')):
                raise RuntimeError('原生核心未提供合法播放網址，不用試看補正片')
            headers=data.get('headers') or {}
            if not isinstance(headers,dict):headers={}
            return {'parse':0,'url':url,'header':headers}
        except Exception as e:
            return {'parse':1,'url':'','header':{},'msg':'zhenguo '+SOURCE+' 原生 resolve：'+str(e)[:500]}
    def searchContent(self,key,quick=False,pg='1'):
        try:
            page=max(1,int(pg or 1))
            data=self._native_catalog(page,query=str(key or '').strip())
            out=[]
            for d in (data.get('items') or []):
                if isinstance(d,dict):
                    d=dict(d);d['source']=_string(d,'source') or SOURCE
                    out.append({'vod_id':'ZG.'+_pack(d),'vod_name':_string(d,'title','name') or '未命名影片',
                                'vod_pic':_dg_proxy_picture(self,_pic(d)),'vod_remarks':'搜尋'})
            return {'list':out,'page':page,'pagecount':page+int(bool(data.get('hasMore'))),'limit':len(out),'total':len(out)}
        except Exception as e:return {'list':[],'page':1,'pagecount':1,'limit':0,'total':0,'msg':str(e)[:200]}
    def localProxy(self,params):
        if params and str(params.get('type','')) == 'zg-dangguo-cover-r30':
            return _dg_cover_proxy(params)
        return [404,'text/plain','not implemented']

def _zg_route_labels(detail, metadata, drama, route_count):
    """Show source-provided names only when they align with playback route indices."""
    def clean(v):
        if isinstance(v, dict):
            for k in ('routeName', 'lineName', 'sourceName', 'name', 'title', 'label'):
                if isinstance(v.get(k), str) and v[k].strip():
                    return v[k].strip()
            return ''
        return v.strip() if isinstance(v, str) else ''
    channel = str(globals().get('SOURCE', '頻道') or '頻道').strip()
    raw = None
    for obj in (detail, metadata, drama):
        if not isinstance(obj, dict):
            continue
        for key in ('playRoutes', 'playLines', 'routeList', 'lineList',
                    'routes', 'lines', 'playSources', 'play_sources'):
            val = obj.get(key)
            if isinstance(val, list) and len(val) == route_count:
                names = [clean(entry) for entry in val]
                if any(names):
                    raw = names
                    break
        if raw is not None:
            break
    results = []
    seen = set()
    for i in range(route_count):
        name = raw[i] if raw and raw[i] else '%s · 線路%d' % (channel, i + 1)
        name = name.replace('$$$', ' ').replace('#', '＃').replace('$', '＄').strip()
        if not name:
            name = '%s · 線路%d' % (channel, i + 1)
        if name in seen:
            name += ' (%d)' % (i + 1)
        seen.add(name)
        results.append(name)
    return results