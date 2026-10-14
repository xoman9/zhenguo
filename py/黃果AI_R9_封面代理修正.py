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
import platform
from urllib.request import Request, urlopen
from urllib.parse import urlparse
try:
    from base.spider import Spider as BaseSpider
except ImportError:
    class BaseSpider(object): pass

SOURCE = 'huangguoai'
SITE_NAME = '黃果AI'
ROOT_URL = 'https://gitlab.com/xoman9/zhenguo/-/raw/main/native/arm64-v8a/'
SO_MANIFEST = {
    'libduanju_core.so': (37813728, '2e576735cacd1705b8c33d461e4c24b5b91a2b87c4d74231fecbadaba9cc95a4'),
    'libc++_shared.so': (1304848, '35e56d209d7f28a79bf1e263cbf1e4bafc5038448dea0a954cba0423a28f0f6b'),
}
_SYNC = threading.RLock()
_NATIVE = None
_SEQ = int(time.time() * 1000000)


def _native_platform_info():
    """Android host check. Let the system linker verify the native ELF ABI.

    Some ARM64 Android Python runtimes report platform.machine()='armv8'
    or 'armv8l' even while ctypes pointers are 64-bit. Exact machine-name
    comparisons incorrectly reject those supported hosts before loading SO.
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
        return False, '非 Android 環境 (machine=%s, process=%d-bit)' % (machine, bits)
    if bits != 64:
        return False, 'Android Python 為 %d-bit，無法載入 ARM64 SO (machine=%s)' % (bits, machine)
    if machine in ('x86_64', 'amd64', 'i386', 'i486', 'i586', 'i686', 'x86'):
        return False, 'Android 模擬器為 %s，無法載入 ARM64 SO' % machine
    return True, 'Android 64-bit (machine=%s)；由系統動態載入器確認 ELF ABI' % machine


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



# R3: native poster normalization; never invent a provider URL or token.
from html import unescape as _pic_unescape
from urllib.parse import unquote as _pic_unquote, urlparse as _pic_urlparse, parse_qs as _pic_parse_qs
_POSTER_CACHE={}
_POSTER_LOCK=threading.RLock()
_POSTER_METRICS={'native_detail_ok':0,'native_detail_empty':0,'native_detail_fail':0,'direct':0}
_POSTER_HINT_KEYS=('cover','coverurl','cover_url','coverimg','coverimage','posters','poster','posterurl','poster_url','pic','picurl','pic_url','pictures','image','images','imageurl','image_url','img','imgurl','thumb','thumbnail','thumbnailurl','verticalcover','horizontalcover','verticalposter','horizontalposter','vod_pic','vodpic','photo','artwork','artworks','smallcover','largecover','coverurls','playcover','albumcover')
_POSTER_NEST_KEYS=('metadata','detail','drama','data','result','info','media','item','content','attributes','images','posters','pictures','cover','poster','thumbnail','image','artwork')

def _pic_clean(u):
    if not isinstance(u,str):return ''
    u=_pic_unescape(u.strip()).replace('\\/','/')
    if u.startswith('%68%74%74%70'):u=_pic_unquote(u)
    if u.startswith('//'):u='https:'+u
    if u.startswith('www.'):u='https://'+u
    if u.startswith(('http://','https://')):
        try:
            p=_pic_urlparse(u)
            if p.hostname and not (p.username or p.password) and len(u)<4096:
                # Expired provider signatures must be reissued by native detail;
                # never forge or extend the signature.
                q=_pic_parse_qs(p.query)
                for k in ('auth_key','expires','expire','expiration','x-oss-expires'):
                    raw=(q.get(k) or q.get(k.upper()) or [''])[0].split('-',1)[0]
                    if raw.isdigit():
                        t=int(raw)
                        if t>10**12:t//=1000
                        if 10**9<t<time.time()+30:return ''
                return u.replace(' ','%20')
        except (ValueError,TypeError):pass
    return ''

def _pic_deep(root):
    # Cover can be embedded JSON, a dictionary, or a nested metadata object.
    # Never mistake a streaming video URL for a poster URL.
    queue=[(root,0,True)]
    seen=set()
    while queue and len(seen)<180:
        obj,depth,allow_url=queue.pop(0)
        if depth>6:continue
        if isinstance(obj,(dict,list)):
            if id(obj) in seen:continue
            seen.add(id(obj))
        if isinstance(obj,str):
            if allow_url:
                url=_pic_clean(obj)
                if url:return url
                if obj.lstrip().startswith(('{','[')) and len(obj)<20000:
                    try:queue.append((json.loads(obj),depth+1,True))
                    except (ValueError,TypeError):pass
            continue
        if isinstance(obj,list):
            for item in obj[:35]:queue.append((item,depth+1,allow_url))
        elif isinstance(obj,dict):
            for k,v in obj.items():
                key=str(k).lower().replace('-','').replace('_','')
                if any(key==x.replace('_','') for x in _POSTER_HINT_KEYS):
                    queue.insert(0,(v,depth+1,True))
                elif depth==0 and key in ('url','src') and isinstance(v,str):
                    queue.append((v,depth+1,True))
                elif key in _POSTER_NEST_KEYS or key in ('metadata','attributes','media','info','dramainfo'):
                    queue.append((v,depth+1,False))
                elif allow_url and key in ('url','src','href','original','large','small','medium','hd','sd','default','vertical','horizontal'):
                    queue.insert(0,(v,depth+1,True))
    return ''

def _pic(obj):
    if not isinstance(obj,(dict,list,str)):return ''
    return _pic_deep(obj)

def _poster_for_drama(drama,allow_detail=False):
    direct=_pic(drama)
    if direct:
        _POSTER_METRICS['direct']+=1
        return direct
    if not allow_detail or not isinstance(drama,dict):return ''
    source=_string(drama,'source') or SOURCE
    ident=_string(drama,'sourceId','id','dramaId','vod_id')
    if not ident:return ''
    cache_key=(source,ident)
    now=time.time()
    with _POSTER_LOCK:
        val=_POSTER_CACHE.get(cache_key)
        if val and val[0]>now:return val[1]
    try:
        detail=_native({'action':'detail','source':source,'drama':drama})
        url=_pic(detail)
        with _POSTER_LOCK:_POSTER_CACHE[cache_key]=(now+(3600 if url else 180),url)
        _POSTER_METRICS['native_detail_ok' if url else 'native_detail_empty']+=1
        return url
    except Exception:
        with _POSTER_LOCK:_POSTER_CACHE[cache_key]=(now+120,'')
        _POSTER_METRICS['native_detail_fail']+=1
        return ''



def _poster_magic(b):
    """Classify bytes, never trust a filename or octet-stream MIME alone."""
    if not b:return '空內容'
    if b.startswith(b'\xff\xd8\xff'):return 'JPEG'
    if b.startswith(b'\x89PNG\r\n\x1a\n'):return 'PNG'
    if b.startswith((b'GIF87a',b'GIF89a')):return 'GIF'
    if len(b)>=12 and b[:4]==b'RIFF' and b[8:12]==b'WEBP':return 'WebP'
    if b.startswith(b'BM'):return 'BMP'
    if b.startswith((b'II\x2a\x00',b'MM\x00\x2a')):return 'TIFF'
    if b.startswith(b'\xff\x0a') or b.startswith(b'\x00\x00\x00\x0cJXL '):return 'JPEG XL'
    if len(b)>12 and b[4:8]==b'ftyp':
        brands=b[8:40]
        if any(k in brands for k in (b'avif',b'avis')):return 'AVIF'
        if any(k in brands for k in (b'heic',b'heix',b'hevc',b'hevx',b'mif1',b'msf1')):return 'HEIF/HEIC'
        return 'ISO-BMFF('+brands[:4].decode('ascii','replace')+')'
    if b.startswith(b'\x1f\x8b'):return 'GZIP'
    if b.startswith(b'PK\x03\x04'):return 'ZIP'
    if b.startswith((b'\x28\xb5\x2f\xfd',)):return 'ZSTD'
    stripped=b.lstrip()[:32].lower()
    if stripped.startswith((b'<html',b'<!doctype',b'<?xml',b'<svg')):return 'HTML/XML/SVG'
    if stripped.startswith((b'{',b'[')):return 'JSON文本'
    if b.startswith(b'%PDF'):return 'PDF'
    # Some image origins respond with base64 text. Only inspect decoded header;
    # do not assume an arbitrary octet-stream can be transformed into a JPEG.
    if len(b)>48 and re.match(br'^[A-Za-z0-9+/=\r\n]+$',b[:48]):
        try:
            x=base64.b64decode(b[:48],validate=False)
            k=_poster_magic_no_b64(x)
            if k not in ('未知格式','空內容'):return 'Base64('+k+')'
        except (ValueError,TypeError):pass
    return '未知格式'


def _poster_magic_no_b64(b):
    if not b:return '空內容'
    if b.startswith(b'\xff\xd8\xff'):return 'JPEG'
    if b.startswith(b'\x89PNG\r\n\x1a\n'):return 'PNG'
    if b.startswith((b'GIF87a',b'GIF89a')):return 'GIF'
    if len(b)>=12 and b[:4]==b'RIFF' and b[8:12]==b'WEBP':return 'WebP'
    return '未知格式'


def _poster_http_probe(u):
    """Read 512 bytes on Android; reveal headers and 16-byte HEX, NOT URLs/tokens."""
    import urllib.error as _ue
    import ipaddress as _ip
    from urllib.parse import urlparse as _parse
    p=_parse(u)
    if p.scheme not in ('http','https') or not p.hostname:
        return 'URL不正確'
    try:
        addr=_ip.ip_address(p.hostname)
        if not addr.is_global:return '拒絕非公網圖片測試'
    except ValueError:pass
    headers={
        'User-Agent':'Mozilla/5.0 (Linux; Android 12; TV) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Mobile Safari/537.36',
        'Accept':'image/avif,image/webp,image/png,image/jpeg,image/*;q=0.8,*/*;q=0.5',
        'Accept-Encoding':'identity'
    }
    try:
        with urlopen(Request(u,headers=headers),timeout=8) as resp:
            final=_parse(resp.geturl())
            if final.scheme!='https' or not final.hostname:
                return '圖片轉址不安全/非HTTPS'
            try:
                address=_ip.ip_address(final.hostname)
                if not address.is_global:return '轉址至非公網位址，拒絕'
            except ValueError:pass
            b=resp.read(512)
            mime=str(resp.headers.get('Content-Type','')).split(';')[0].strip()[:64]
            encoding=str(resp.headers.get('Content-Encoding','identity'))[:32]
            cl=str(resp.headers.get('Content-Length','?'))[:32]
            kind=_poster_magic(b)
            # Only show first 16 binary bytes; no image URL or access-token logs.
            start=b[:16].hex(' ')
            return ('HTTP %s; MIME=%s; 長度=%s; Encoding=%s; 格式=%s; HEX16=%s; 讀取=%d bytes' %
                    (getattr(resp,'status',200),mime,cl,encoding,kind,start,len(b)))
    except _ue.HTTPError as e:
        return 'HTTP %s; MIME=%s'%(e.code,str(e.headers.get('Content-Type',''))[:70])
    except _ue.URLError as e:return '網路/TLS：'+str(e.reason)[:120]
    except Exception as e:return '取圖錯誤：'+type(e).__name__+': '+str(e)[:120]


def _poster_detail_alternate(drama,original):
    """Only compare provider-native detail cover against catalog cover."""
    try:
        src=_string(drama,'source') or SOURCE
        d=_native({'action':'detail','source':src,'drama':drama})
        alt=_pic(d)
        if not alt:return '原生詳情沒有封面網址'
        from urllib.parse import urlparse as _up
        if alt==original:return '原生詳情與片單封面相同'
        return '原生詳情有不同封面：域名='+str(_up(alt).hostname or '?')
    except Exception as e:
        return '原生詳情查詢失敗：'+type(e).__name__+': '+str(e)[:100]

def _zg9_old_poster_diagnostic(self):
    lines=['封面診斷 '+SITE_NAME,'來源 '+SOURCE,'原生 SO 必須通過 SHA-256 驗證']
    try:
        data=self._native_catalog(1)
        items=data.get('items') or []
        lines.append('片單筆數：'+str(len(items)))
        probe_count=0
        for obj in items[:5]:
            if not isinstance(obj,dict):continue
            val=obj.get('cover')
            pic=_pic(obj)
            from urllib.parse import urlparse
            lines.append('%s：cover類型=%s，協定=%s，網址域名=%s' %
                         (_string(obj,'title','name')[:25],type(val).__name__,
                          (urlparse(pic).scheme if pic else '-'),
                          (urlparse(pic).hostname if pic else '尚無直接封面')))
            if pic and probe_count<2:
                # Perform only two small bounded reads. Avoid blocking the TV
                # catalog, and preserve provider's original signed image URL.
                lines.append('  Android原生取圖：'+_poster_http_probe(pic))
                lines.append('  '+_poster_detail_alternate(obj,pic))
                probe_count+=1
            if not pic:
                detail_pic=_poster_for_drama(obj,True)
                lines.append('  原生詳情補圖：'+(urlparse(detail_pic).hostname if detail_pic else '未取得'))
        lines.append('補圖計數：'+json.dumps(_POSTER_METRICS,ensure_ascii=False))
        lines.append('200+octet-stream 不是正常圖片證據；請回傳 HEX16/長度/格式。原生詳情替代封面若有效，再實作安全補圖。')
    except Exception as e:lines.append('原生圖片診斷失敗：'+str(e)[:220])
    return '\n'.join(lines)



# ---- R9: Unified poster proxy (based on working Cloudfront R8) ----
# Only poster transport has changed. Native SO, catalog/detail/resolve untouched.
import ipaddress as _zg9_ip
import socket as _zg9_socket
from collections import OrderedDict as _ZG9_OrderedDict
from urllib.parse import urlsplit as _zg9_split
from urllib.request import HTTPRedirectHandler as _ZG9_RedirectBase, build_opener as _zg9_build_opener

_ZG9_KEY=b'2019ysapp7527'  # present in original APK; used only on recognized XOR JPEG
_ZG9_MAX=8*1024*1024
_ZG9_COUNTS={'proxied':0,'served':0,'failed':0,'plain':0,'xor_all':0,'xor_header':0}
_ZG9_CACHE=_ZG9_OrderedDict()
_ZG9_CACHE_SIZE=0
_ZG9_CACHE_MAX=16*1024*1024
_ZG9_CACHE_LOCK=threading.RLock()

def _zg9_safe_url(url):
    # The encrypted proxy parameter must never be usable for local file/metadata requests.
    try:
        p=_zg9_split(str(url or ''))
        if p.scheme!='https' or not p.hostname or p.username or p.password:return False
        if p.port not in (None,443) or len(url)>4096:return False
        host=p.hostname.lower().rstrip('.')
        if '.' not in host or host.endswith(('.local','.localhost','.internal','.invalid','.test')):return False
        try:
            _zg9_ip.ip_address(host)
            return False  # allow DNS names only; reject all raw IP literals
        except ValueError:pass
        if not re.fullmatch(r'[a-z0-9.-]+',host) or '..' in host:return False
        return True
    except (TypeError,ValueError):return False

def _zg9_public_dns(url):
    p=_zg9_split(url)
    if not _zg9_safe_url(url):return False
    try:
        ips=_zg9_socket.getaddrinfo(p.hostname,443,type=_zg9_socket.SOCK_STREAM)
        return bool(ips) and all(_zg9_ip.ip_address(item[4][0]).is_global for item in ips)
    except (OSError,ValueError):return False

class _ZG9_RedirectGuard(_ZG9_RedirectBase):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        if not _zg9_public_dns(newurl):raise ValueError('圖片轉址非可信公網 HTTPS')
        return super().redirect_request(req,fp,code,msg,headers,newurl)

def _zg9_restore(raw):
    if not 10<=len(raw)<=_ZG9_MAX:raise ValueError('圖片長度無效')
    if raw.startswith(b'\xff\xd8\xff') and raw.endswith(b'\xff\xd9'):
        return raw,'image/jpeg','plain'
    if raw.startswith(b'\x89PNG\r\n\x1a\n'):
        return raw,'image/png','plain'
    if len(raw)>12 and raw[:4]==b'RIFF' and raw[8:12]==b'WEBP':
        return raw,'image/webp','plain'
    if raw.startswith((b'GIF87a',b'GIF89a')):
        return raw,'image/gif','plain'
    k=_ZG9_KEY
    if len(raw)<20 or not all((raw[i]^k[i%len(k)])==b'\xff\xd8\xff'[i] for i in range(3)):
        raise ValueError('未知封面格式，非 JPEG/PNG/WebP/GIF/XOR-JPEG')
    decoded=bytes(byte^k[i%len(k)] for i,byte in enumerate(raw))
    if decoded.startswith(b'\xff\xd8\xff') and decoded.endswith(b'\xff\xd9'):
        return decoded,'image/jpeg','xor_all'
    # Some providers only XOR the leading header bytes.
    header=bytes(raw[i]^k[i%len(k)] for i in range(16))+raw[16:]
    if header.startswith(b'\xff\xd8\xff') and header.endswith(b'\xff\xd9'):
        return header,'image/jpeg','xor_header'
    raise ValueError('JPEG XOR 解碼後結尾無效')

def _zg9_decode_url(value):
    if not isinstance(value,str) or not value or len(value)>6200:return ''
    try:
        b=base64.urlsafe_b64decode(value+'='*((-len(value))%4))
        obj=zlib.decompressobj()
        s=obj.decompress(b,4097)
        if not obj.eof or obj.unconsumed_tail or len(s)>4096:return ''
        u=s.decode('utf8')
        return u if _zg9_safe_url(u) else ''
    except (ValueError,UnicodeError,zlib.error,TypeError):return ''

def _zg9_proxy_url_with_params(self, params):
    """Accommodate both Python Spider getProxyUrl(local=True) and newer
    getProxyUrl(params) host signatures; NEVER return a URL missing params.

    Some FongMi forks return a prefix like http://127.0.0.1:9978/proxy?do=py
    or proxy://do=py. Other forks accept a dict and build the full URL.
    """
    from urllib.parse import urlencode, urlsplit, parse_qs
    errors=[]
    candidates=[]
    try:
        base=self.getProxyUrl()
        candidates.append(('base-noargs',base))
    except Exception as exc:
        errors.append('base-noargs:'+type(exc).__name__+':'+str(exc)[:80])
    try:
        full=self.getProxyUrl(params)
        candidates.append(('dict',full))
    except Exception as exc:
        errors.append('dict:'+type(exc).__name__+':'+str(exc)[:80])
    for mode,val in candidates:
        if not isinstance(val,str) or not val.strip():
            continue
        val=val.strip()
        if not (val.startswith('http://127.0.0.1:') or val.startswith('http://localhost:') or val.startswith('proxy://') or val.startswith('https://127.0.0.1:')):
            errors.append(mode+':unsupported-base-url')
            continue
        if mode=='dict':
            # Some implementations accept the dict but treat it as boolean
            # local=True, silently ignoring the supplied parameters.
            try:
                parsed=urlsplit(val)
                seen=parse_qs(parsed.query)
                if parsed.scheme=='proxy' and not parsed.query:
                    seen=parse_qs(val[len('proxy://'):])
                if all(str(seen.get(k,[''])[0])==str(v) for k,v in params.items()):
                    return val,mode
            except Exception:
                pass
        # Append arguments to the base URL in either its standard HTTP
        # or legacy proxy://do=py form.  Do not duplicate the payload.
        sep='&' if ('?' in val or val.startswith('proxy://') and '=' in val) else '?'
        url=val+sep+urlencode(params)
        if all((k+'=') in url for k in ('type','u')):
            return url,mode+'+append'
    raise RuntimeError('getProxyUrl 無可用的參數網址: '+' | '.join(errors)[:260])

def _zg9_poster_proxy_url(self,url):
    if not url or not _zg9_safe_url(url):
        return url
    import base64,zlib
    encoded=base64.urlsafe_b64encode(zlib.compress(url.encode('utf8'),9)).decode('ascii').rstrip('=')
    params={'type':'zg-cover-r9','u':encoded}
    try:
        proxy,mode=_zg9_proxy_url_with_params(self,params)
        _ZG9_COUNTS['proxied']+=1
        _ZG9_COUNTS['proxy_mode']=mode
        return proxy
    except Exception as exc:
        _ZG9_COUNTS['proxy_error']=type(exc).__name__+': '+str(exc)[:160]
        # Expose the actual failure in the '封面診斷' page.  Never pretend
        # a raw XOR JPEG is a normal cover, and never invent a local port.
        return url


def _zg9_cover_proxy(params):
    import urllib.error as ue
    url=_zg9_decode_url(str((params or {}).get('u') or ''))
    if not url:return [400,'text/plain; charset=utf-8','Invalid cover reference']
    cachekey=hashlib.sha256(url.encode('utf8')).hexdigest()
    with _ZG9_CACHE_LOCK:
        rec=_ZG9_CACHE.get(cachekey)
        if rec and rec[0]>time.time():
            _ZG9_CACHE.move_to_end(cachekey)
            return [200,rec[2],rec[1],{'Cache-Control':'private,max-age=900','X-ZG9-Poster':'cache'}]
    if not _zg9_public_dns(url):return [403,'text/plain; charset=utf-8','圖片來源非公網 HTTPS']
    headers={'User-Agent':'Mozilla/5.0 (Linux; Android 12; TV) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Mobile Safari/537.36',
             'Accept':'image/avif,image/webp,image/png,image/jpeg,image/*;q=0.8,*/*;q=0.5',
             'Accept-Encoding':'identity'}
    try:
        opener=_zg9_build_opener(_ZG9_RedirectGuard())
        with opener.open(Request(url,headers=headers),timeout=16) as resp:
            if not _zg9_public_dns(resp.geturl()):raise ValueError('圖片轉址已失效')
            if getattr(resp,'status',200)!=200:raise ValueError('HTTP '+str(resp.status))
            cl=resp.headers.get('Content-Length','')
            if cl.isdigit() and int(cl)>_ZG9_MAX:raise ValueError('圖片超過8MiB')
            raw=resp.read(_ZG9_MAX+1)
        data,mime,kind=_zg9_restore(raw)
        _ZG9_COUNTS['served']+=1
        _ZG9_COUNTS[kind]+=1
        global _ZG9_CACHE_SIZE
        if len(data)<=_ZG9_CACHE_MAX//2:
            with _ZG9_CACHE_LOCK:
                _ZG9_CACHE[cachekey]=(time.time()+900,data,mime)
                _ZG9_CACHE.move_to_end(cachekey)
                _ZG9_CACHE_SIZE+=len(data)
                while _ZG9_CACHE and _ZG9_CACHE_SIZE>_ZG9_CACHE_MAX:
                    _,v=_ZG9_CACHE.popitem(last=False)
                    _ZG9_CACHE_SIZE-=len(v[1])
        return [200,mime,data,{'Cache-Control':'private,max-age=900','X-ZG9-Poster':kind}]
    except ue.HTTPError as e:
        _ZG9_COUNTS['failed']+=1
        return [e.code,'text/plain; charset=utf-8','圖片HTTP '+str(e.code)]
    except Exception as e:
        _ZG9_COUNTS['failed']+=1
        return [502,'text/plain; charset=utf-8','圖片解碼錯誤：'+type(e).__name__+': '+str(e)[:140]]

def _zg9_poster_diagnostic(self):
    try:txt=_zg9_old_poster_diagnostic(self)
    except Exception as e:txt='舊版封面診斷錯誤：'+type(e).__name__+': '+str(e)[:150]
    try:
        dat=self._native_catalog(1)
        img=next((_pic(x) for x in (dat.get('items') or [])[:10] if isinstance(x,dict) and _pic(x)), '')
        if not img:
            return txt+'\nR9：前10筆沒有可用封面網址（需取得原生封面）'
        from urllib.parse import urlsplit,parse_qs
        url=_zg9_poster_proxy_url(self,img)
        if url==img:
            return txt+'\nR9 代理生成失敗：'+str(_ZG9_COUNTS.get('proxy_error','unknown'))
        info='R9 代理已生成：'+urlsplit(url).scheme+'，模式='+str(_ZG9_COUNTS.get('proxy_mode','?'))
        if url.startswith(('http://127.0.0.1:','http://localhost:')):
            try:
                with urlopen(Request(url,headers={'User-Agent':'Mozilla/5.0'}),timeout=16) as response:
                    b=response.read(16)
                    info+='；代理回應 HTTP='+str(response.status)+'，MIME='+response.headers.get('Content-Type','?')+'，HEX16='+b.hex(' ')
            except Exception as e:info+='；代理請求失敗：'+type(e).__name__+': '+str(e)[:150]
        else:info+='；代理使用主程式內部 scheme，請以封面顯示驗證'
        return txt+'\n'+info
    except Exception as e:return txt+'\nR9 診斷失敗：'+type(e).__name__+': '+str(e)[:150]

# ---- End R9 poster proxy ----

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
    def _saved_categories(self):
        """Show only IDs actually returned by this core's category action."""
        path=os.path.join(_cache_dir(),'categories_'+SOURCE+'.json')
        try:
            with open(path,'r',encoding='utf8') as f:out=json.load(f)
            return out if isinstance(out,list) else []
        except (OSError,ValueError,TypeError):return []
    def _store_categories(self,obj):
        if isinstance(obj,dict):
            for key in ('categories','list','items','data','result'):
                v=obj.get(key)
                if isinstance(v,list):obj=v;break
                if isinstance(v,dict) and isinstance(v.get('categories'),list):
                    obj=v['categories'];break
        if not isinstance(obj,list):return 0
        categories=[];seen=set()
        for item in obj[:200]:
            if not isinstance(item,dict):continue
            ident=_string(item,'categoryId','type_id','id','slug','value','code')
            name=_string(item,'name','categoryName','type_name','title','label')
            if not ident or not name or len(ident)>96 or len(name)>70:continue
            if ident==SOURCE or ident in seen:continue
            seen.add(ident);categories.append({'id':ident,'name':name})
        if not categories:return 0
        dest=os.path.join(_cache_dir(),'categories_'+SOURCE+'.json')
        os.makedirs(os.path.dirname(dest),exist_ok=True)
        tmp=dest+'.tmp'
        with open(tmp,'w',encoding='utf8') as f:
            json.dump(categories,f,ensure_ascii=False)
        os.replace(tmp,dest)
        return len(categories)
    def homeContent(self,filter=False):
        # Display only native-verified category IDs recovered at runtime.
        classes=[{'type_id':SOURCE,'type_name':'全部片庫'}]
        classes.extend({'type_id':SOURCE+':'+x['id'],'type_name':x['name']}
                       for x in self._saved_categories())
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
    def categoryContent(self,tid,pg,filter=False,extend=None):
        try:page=max(1,int(pg or 1))
        except Exception:page=1
        tid=str(tid or '')
        if tid in (SOURCE+':__categories__',SOURCE+':__posterdiag__'):
            text=(self._diag() if tid.endswith('__categories__') else _zg9_poster_diagnostic(self))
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
            # Some APK catalogs return 1000+ items on every page. Bound poster
            # detail lookups and render a genuine local window instead of 2495 images.
            snapshot_len = len(arr)
            snapshot_mode = snapshot_len > 300
            if snapshot_mode:
                start=(page-1)*24
                arr=arr[start:start+24]
            elif page==1:
                self._page_fingerprint[tid]=tuple(_string(x,'sourceId','id') for x in arr[:8] if isinstance(x,dict))
            elif arr and tuple(_string(x,'sourceId','id') for x in arr[:8] if isinstance(x,dict))==self._page_fingerprint.get(tid):
                arr=[]
            out=[]
            poster_started=time.monotonic()
            detail_checked=0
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
                pic=_pic(d)
                if not pic and detail_checked<24 and time.monotonic()-poster_started<12.0:
                    detail_checked+=1
                    pic=_poster_for_drama(obj,True)
                out.append({'vod_id':v,'vod_name':_string(d,'title','name') or '未命名影片',
                            'vod_pic':_zg9_poster_proxy_url(self,pic),
                            'vod_remarks':('共%s集'%ep_hint) if ep_hint else ''})
            has_more=(snapshot_mode and page*24<snapshot_len) or data.get('hasMore',False)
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
                             'vod_pic':_zg9_poster_proxy_url(self,_pic(metadata) or _pic(detail) or _pic(drama)),
                             'vod_content':_string(metadata,'description','intro') or _string(drama,'description','intro'),
                             'vod_remarks':'共%d集'%len(chapters),
                             'vod_play_from':'$$$'.join('線路%d'%(x+1) for x in range(route_count)),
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
            if str(flag or '').startswith('線路'):
                try:r=int(str(flag)[2:])-1
                except Exception:pass
            with _SYNC:
                _SEQ=max(_SEQ+1,int(time.time()*1000000))
                seq=_SEQ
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
                                'vod_pic':_zg9_poster_proxy_url(self,_poster_for_drama(d,False)),'vod_remarks':'搜尋'})
            return {'list':out,'page':page,'pagecount':page+int(bool(data.get('hasMore'))),'limit':len(out),'total':len(out)}
        except Exception as e:return {'list':[],'page':1,'pagecount':1,'limit':0,'total':0,'msg':str(e)[:200]}
    def localProxy(self,params):
        if isinstance(params,dict) and str(params.get('type',''))=='zg-cover-r9':return _zg9_cover_proxy(params)
        return [404,'text/plain','not implemented']
