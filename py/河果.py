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

SOURCE = 'heguo'
SITE_NAME = '河果'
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
    """Locate an original native poster URL in catalog/detail data.

    The native providers are not consistent about nesting/field naming.
    Only inspect existing response metadata; never issue an extra network
    request (which can interfere with playback resolution).
    """
    image_keys = (
        'cover', 'coverUrl', 'cover_url', 'coverURL', 'coverImage',
        'coverImg', 'coverPath', 'cover_path', 'poster', 'posterUrl',
        'poster_url', 'posterImage', 'verticalCover', 'vertical_cover',
        'verticalPoster', 'verticalPosterUrl', 'image', 'imageUrl',
        'image_url', 'img', 'imgUrl', 'pic', 'picUrl', 'pic_url',
        'thumbnail', 'thumbnailUrl', 'thumb', 'thumbUrl', 'vod_pic',
        'dramaCover', 'dramaPoster', 'dramaImg', 'bookCover',
    )
    nested_keys = ('data', 'result', 'Drama', 'drama', 'metadata', 'info',
                   'details', 'detail', 'images', 'imageInfo', 'posterInfo',
                   'coverInfo', 'resource', 'video', 'book')
    def clean(value):
        if not isinstance(value, str):
            return ''
        value = value.strip()
        if value.startswith('//'):
            value = 'https:' + value
        if value.startswith(('https://', 'http://')):
            return value
        return ''
    queue = [d]
    visited = set()
    while queue and len(visited) < 48:
        obj = queue.pop(0)
        if id(obj) in visited:
            continue
        visited.add(id(obj))
        if isinstance(obj, str):
            url = clean(obj)
            if url:
                return url
        elif isinstance(obj, dict):
            for key in image_keys:
                if key not in obj:
                    continue
                v = obj[key]
                url = clean(v)
                if url:
                    return url
                if isinstance(v, (dict, list)):
                    queue.insert(0, v)
            for key in ('url', 'src', 'original', 'large', 'medium'):
                url = clean(obj.get(key))
                if url:
                    return url
            for key in nested_keys:
                v = obj.get(key)
                if isinstance(v, (dict, list)):
                    queue.append(v)
            # Dynamic image-prefixed names, e.g. cover_url_v2.
            for key, value in obj.items():
                if (isinstance(key, str) and
                    any(word in key.lower() for word in ('cover', 'poster', 'thumb', 'image', 'pic'))):
                    url = clean(value)
                    if url:
                        return url
                    if isinstance(value, (dict, list)):
                        queue.append(value)
        elif isinstance(obj, list):
            queue.extend(x for x in obj[:12] if isinstance(x, (dict, list, str)))
    return ''


def _hg_poster_payload(data):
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


def _hg_valid_cover_url(url):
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


def _hg_proxy_picture(self, url):
    if not url or not _hg_valid_cover_url(url):
        return url
    from urllib.parse import urlencode, urlsplit, parse_qs
    ref=base64.urlsafe_b64encode(zlib.compress(url.encode('utf8'),6)).decode('ascii').rstrip('=')
    params={'type':'zg-heguo-cover-r32','u':ref}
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


def _hg_cover_proxy(params):
    import urllib.error
    try:
        ref=str((params or {}).get('u') or '')
        if len(ref)>12000:raise ValueError('reference too large')
        url=zlib.decompress(base64.urlsafe_b64decode(ref+'='*((-len(ref))%4))).decode('utf8')
        if not _hg_valid_cover_url(url):raise ValueError('invalid cover url')
        hdr={'User-Agent':'Mozilla/5.0 (Linux; Android 12; TV) AppleWebKit/537.36 Chrome/120 Mobile Safari/537.36',
             'Accept':'image/jpeg,image/*;q=0.8,*/*;q=0.5', 'Accept-Encoding':'identity'}
        with urlopen(Request(url,headers=hdr),timeout=15) as resp:
            if not _hg_valid_cover_url(resp.geturl()):raise ValueError('redirect rejected')
            status=int(getattr(resp,'status',0) or resp.getcode())
            if status != 200:raise ValueError('upstream HTTP '+str(status))
            size=int(resp.headers.get('Content-Length') or 0)
            if size>8*1024*1024:raise ValueError('cover too large')
            body=resp.read(8*1024*1024+1)
            if len(body)>8*1024*1024:raise ValueError('cover too large')
        out,mode=_hg_poster_payload(body)
        return [200,'image/jpeg',out,{'Cache-Control':'private, max-age=1800','X-ZG-Cover':'heguo-'+mode}]
    except urllib.error.HTTPError as exc:
        return [exc.code,'text/plain; charset=utf-8','封面 HTTP '+str(exc.code)]
    except Exception as exc:
        return [502,'text/plain; charset=utf-8','河果封面解碼失敗: '+type(exc).__name__+': '+str(exc)[:120]]


def _hg_cover_probe(u):
    """Manual only. Compare bounded Range and plain GET, without disclosing URL."""
    if not _hg_valid_cover_url(u):return 'INVALID_URL'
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


def _hg_cover_repeat_probe(url):
    """Manual-only same-URL repeat probe: identify changing XOR masks, not a decoder."""
    from urllib.parse import urlparse
    from urllib.request import Request, urlopen
    from collections import Counter
    if not _hg_valid_cover_url(url):
        return 'INVALID_URL'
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



def _hg_probe_key_prefix(url):
    # Manual diagnostic only: bounded first 8 bytes; no URL/token in output.
    if not _hg_valid_cover_url(url):return 'INVALID_URL'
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
        classes.append({'type_id':SOURCE+':__covers__','type_name':'封面診斷'})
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
    def _cover_diagnostic(self):
        rows=['封面診斷 河果','來源 heguo',
              '說明: 只在手動點開時檢查圖片；不顯示完整封面 URL。']
        try:
            data=self._native_catalog(1)
            arr=data.get('items') or []
            rows.append('catalog: PASS; items=%d' % len(arr))
            for i,d in enumerate(arr[:3],1):
                if not isinstance(d,dict):continue
                raw=d.get('cover')
                pic=_pic(d)
                mapped=_hg_proxy_picture(self,pic) if pic else ''
                rows.append('cover sample %d: field=cover raw_type=%s size=%d parsed=%s vod_pic=%s proxy=%s' %
                            (i,type(raw).__name__,len(str(raw or '')), 'YES' if pic else 'NO',
                             'SET' if mapped else 'EMPTY', 'YES' if mapped and mapped!=pic else 'NO'))
                if pic:
                    rows.append('cover HTTP sample %d: %s' % (i,_hg_cover_probe(pic)))
                    rows.append('cover repeat sample %d: %s' % (i,_hg_cover_repeat_probe(pic)))
                    rows.append('cover codec sample %d: %s' % (i,_hg_probe_key_prefix(pic)))
        except Exception as e:
            rows.append('diagnostic ERROR: %s: %s' % (type(e).__name__,str(e)[:180]))
        return '\n'.join(rows)

    def categoryContent(self,tid,pg,filter=False,extend=None):
        try:page=max(1,int(pg or 1))
        except Exception:page=1
        tid=str(tid or '')
        if tid==SOURCE+':__covers__':
            # Diagnostic is evaluated only on detail open, never in ordinary catalog.
            v='ZGCOVER.'+_pack({'source':SOURCE})
            return {'list':[{'vod_id':v,'vod_name':'封面診斷 河果',
                             'vod_pic':'','vod_remarks':'來源 heguo｜點入查看'}],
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
                            'vod_pic':_hg_proxy_picture(self,_pic(d)),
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
        if vid.startswith('ZGCOVER.'):
            text=self._cover_diagnostic()
            return {'list':[{'vod_id':vid,'vod_name':'封面診斷 河果',
                             'vod_content':text,'vod_play_url':''}]}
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
                             'vod_pic':_hg_proxy_picture(self,_pic(metadata) or _pic(detail) or _pic(drama)),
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
        try:
            dat=_unpack(p[4:]);r=int(dat.get('r',0))
            if 'r' not in dat and str(flag or '').startswith('線路'):
                try:r=int(str(flag)[2:])-1
                except Exception:pass
            # Shared Go native core: monotonic nanosecond sequence across TVBox channels.
            with _NATIVE_GATE:
                name='_zhenguo_0248_global_playback_sequence'
                previous=int(getattr(builtins,name,0))
                clock=getattr(time,'time_ns',None)
                candidate=int(clock()) if callable(clock) else int(time.time()*1000000000)
                seq=max(candidate,previous+1)
                setattr(builtins,name,seq)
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
                                'vod_pic':_hg_proxy_picture(self,_pic(d)),'vod_remarks':'搜尋'})
            return {'list':out,'page':page,'pagecount':page+int(bool(data.get('hasMore'))),'limit':len(out),'total':len(out)}
        except Exception as e:return {'list':[],'page':1,'pagecount':1,'limit':0,'total':0,'msg':str(e)[:200]}
    def localProxy(self,params):
        if params and str(params.get('type','')) == 'zg-heguo-cover-r32':
            return _hg_cover_proxy(params)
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