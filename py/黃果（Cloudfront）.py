# -*- coding: utf-8 -*-
"""zhenguo 0.2.248 R8 cover proxy compatibility adapter: original APK Go API; SO lives on GitLab.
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

SOURCE = 'cloudfront'
SITE_NAME = '黃果（Cloudfront）'
ROOT_URL = 'https://raw.githubusercontent.com/xoman9/zhenguo/main/native/arm64-v8a/'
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



# Shared process-level native gate for rapid station switching.
import builtins as _qj_gate_builtins
import threading as _qj_gate_threading
if not hasattr(_qj_gate_builtins, '_zhenguo_0248_native_gate'):
    _qj_gate_builtins._zhenguo_0248_native_gate = _qj_gate_threading.RLock()
_QJ_CROSS_NATIVE_GATE = _qj_gate_builtins._zhenguo_0248_native_gate

def _native_raw(req):
    lib,_=_load_native()
    raw=json.dumps(req,ensure_ascii=False,separators=(',',':')).encode('utf8')
    with _QJ_CROSS_NATIVE_GATE, _SYNC:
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

def _poster_diagnostic(self):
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
        lines.append('R8 加密封面: XOR 13-byte 2019ysapp7527')
        lines.append('計數僅為目前 Python 實例；跨 Spider 實例不共享：'+json.dumps(_ZG_COVER_COUNTS,ensure_ascii=False))
        # Active check on THIS same instance. The previous counter-only
        # method returned all zeros even when a different Spider rendered
        # the actual category. No signed origin URL is shown in the report.
        if items and isinstance(items[0],dict):
            cover=_pic(items[0])
            if _zg_poster_url_ok(cover):
                try:
                    ref=_zg_poster_proxy_url(self,cover)
                    from urllib.parse import urlsplit,parse_qs
                    from urllib.request import Request,urlopen
                    if ref==cover:
                        lines.append('代理生成：FAIL '+str(_ZG_COVER_COUNTS.get('proxy_error','未生成新 URL')))
                    else:
                        q=urlsplit(ref).query if not ref.startswith('proxy://') else ref[len('proxy://'):]
                        args=parse_qs(q)
                        ok=str(args.get('type',[''])[0])=='zg-cover-r8' and bool(args.get('u',[''])[0])
                        lines.append('代理生成：PASS; scheme='+urlsplit(ref).scheme+'; 帶參數='+str(ok)+'; 模式='+str(_ZG_COVER_COUNTS.get('proxy_mode','?')))
                        if ref.startswith(('http://127.0.0.1:','http://localhost:')):
                            try:
                                with urlopen(Request(ref,headers={'User-Agent':'Mozilla/5.0'}),timeout=20) as resp:
                                    sample=resp.read(64)
                                    lines.append('實際代理HTTP：'+str(resp.status)+'; MIME='+str(resp.headers.get('Content-Type','?'))+'; magic='+_poster_magic(sample))
                            except Exception as e:
                                lines.append('實際代理HTTP：FAIL '+type(e).__name__+': '+str(e)[:170])
                        else:
                            lines.append('實際代理HTTP：非本機HTTP網址，僅能在 FongMi 圖片載入時驗證')
                except Exception as e:
                    lines.append('代理診斷錯誤：'+type(e).__name__+': '+str(e)[:170])
        lines.append('圖片來源仍為 HTTP200/octets/XOR；只有代理回傳 image/jpeg 才算解碼成功。')
        lines.append('200+octet-stream 不是正常圖片證據；請回傳 HEX16/長度/格式。原生詳情替代封面若有效，再實作安全補圖。')
    except Exception as e:lines.append('原生圖片診斷失敗：'+str(e)[:220])
    return '\n'.join(lines)




# R7: This provider XOR-obfuscates JPEG bytes with a repeating 13-byte key.
# Verified by recovering exact JFIF/Exif signatures from two live HEX16 samples;
# the same key exists as a literal in the APK's ARM64 native Go core.
_ZG_COVER_XOR_KEY = b'2019ysapp7527'
_ZG_COVER_MAX_BYTES = 8 * 1024 * 1024
_ZG_COVER_PROVIDER = 'zzzznnn.lkkwip.cn'
_ZG_COVER_COUNTS = {'proxied': 0, 'served': 0, 'failed': 0, 'plain': 0, 'xor_all': 0, 'xor_header': 0}

def _zg_xor(buf):
    k=_ZG_COVER_XOR_KEY
    return bytes(c^k[i%len(k)] for i,c in enumerate(buf))

def _zg_jpeg_candidate(buf):
    return len(buf)>20 and buf[:3]==b'\xff\xd8\xff' and buf[-2:]==b'\xff\xd9'

def _zg_deobfuscate_cover(raw):
    if _zg_jpeg_candidate(raw):
        return raw,'plain'
    if len(raw)<20 or len(raw)>_ZG_COVER_MAX_BYTES:
        raise ValueError('圖片長度不合法')
    if _zg_xor(raw[:16])[:3]!=b'\xff\xd8\xff':
        raise ValueError('未識別的來源圖片編碼，不會偽造 JPEG')
    # The APK literal is a cyclic key; support both full-body XOR and a
    # header-only obfuscation variant, but accept only JPEG with end marker.
    full=_zg_xor(raw)
    if _zg_jpeg_candidate(full):return full,'xor_all'
    header=(_zg_xor(raw[:16])+raw[16:])
    if _zg_jpeg_candidate(header):return header,'xor_header'
    raise ValueError('XOR 還原後 JPEG 結尾不完整；請檢查回傳資料')

def _zg_poster_url_ok(url):
    import ipaddress
    from urllib.parse import urlsplit
    try:
        p=urlsplit(str(url or ''))
        if p.scheme!='https' or not p.hostname or p.username or p.password:return False
        if p.port not in (None,443):return False
        if p.hostname.lower()!=_ZG_COVER_PROVIDER:return False
        return len(url)<4096
    except (ValueError,TypeError):return False

def _zg_decode_poster_ref(payload):
    import base64,zlib
    if not isinstance(payload,str) or len(payload)>6200 or not payload:return ''
    try:
        packed=base64.urlsafe_b64decode(payload+'='*((-len(payload))%4))
        inflater=zlib.decompressobj()
        decoded=inflater.decompress(packed,4097)
        if len(decoded)>4096 or inflater.unconsumed_tail or not inflater.eof:return ''
        url=decoded.decode('utf8')
    except (ValueError,UnicodeError,zlib.error,TypeError):return ''
    return url if _zg_poster_url_ok(url) else ''

def _zg_proxy_url_with_params(self, params):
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

def _zg_poster_proxy_url(self,url):
    if not url or not _zg_poster_url_ok(url):
        return url
    import base64,zlib
    encoded=base64.urlsafe_b64encode(zlib.compress(url.encode('utf8'),9)).decode('ascii').rstrip('=')
    params={'type':'zg-cover-r8','u':encoded}
    try:
        proxy,mode=_zg_proxy_url_with_params(self,params)
        _ZG_COVER_COUNTS['proxied']+=1
        _ZG_COVER_COUNTS['proxy_mode']=mode
        return proxy
    except Exception as exc:
        _ZG_COVER_COUNTS['proxy_error']=type(exc).__name__+': '+str(exc)[:160]
        # Expose the actual failure in the '封面診斷' page.  Never pretend
        # a raw XOR JPEG is a normal cover, and never invent a local port.
        return url

def _zg_cover_proxy(params):
    import urllib.error as ue
    url=_zg_decode_poster_ref(str(params.get('u') or ''))
    if not url:return [400,'text/plain; charset=utf-8','無效的封面代理參數']
    headers={
        'User-Agent':'Mozilla/5.0 (Linux; Android 12; TV) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Mobile Safari/537.36',
        'Accept':'image/jpeg,image/*;q=0.8,*/*;q=0.5',
        'Accept-Encoding':'identity',
    }
    try:
        with urlopen(Request(url,headers=headers),timeout=16) as resp:
            final=str(resp.geturl())
            if not _zg_poster_url_ok(final):raise ValueError('圖片不安全的轉址')
            if getattr(resp,'status',200)!=200:raise ValueError('HTTP '+str(resp.status))
            clen=resp.headers.get('Content-Length','')
            if clen.isdigit() and int(clen)>_ZG_COVER_MAX_BYTES:
                raise ValueError('圖片大於 8MiB')
            raw=resp.read(_ZG_COVER_MAX_BYTES+1)
        out,method=_zg_deobfuscate_cover(raw)
        _ZG_COVER_COUNTS[method]+=1
        _ZG_COVER_COUNTS['served']+=1
        return [200,'image/jpeg',out,{'Cache-Control':'private, max-age=3600','X-ZG-Poster':'R7-'+method}]
    except ue.HTTPError as e:
        _ZG_COVER_COUNTS['failed']+=1
        return [e.code,'text/plain; charset=utf-8','圖片伺服器 HTTP '+str(e.code)]
    except Exception as e:
        _ZG_COVER_COUNTS['failed']+=1
        return [502,'text/plain; charset=utf-8','封面解碼失敗：'+type(e).__name__+': '+str(e)[:160]]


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



import struct

_R17_FF_MANIFEST = {
    'libavutil.so':(554968,'dab25386eec7b7f79adf14bfaf504b97a7464ef3f6092000c8d20b002aa1c650'),
    'libswresample.so':(72424,'160c0f7ab6eba27b01489085c5eac9354d496f41ef53162858aea2326f7f0558'),
    'libavcodec.so':(11749360,'979ee763830e7c9258012070287721cb69e54a4baca742c1ecdcc194bfbd65fe'),
    'libavformat.so':(2186576,'f4edb19fe8ccab6479564d2937931d27c17abe06f0a759b38d2eada1ad26f954'),
    'libswscale.so':(536080,'ebece4556b6434312ad898e15677b09509051459d30f573ebc283f424a60ed43'),
    'libavfilter.so':(3158088,'5c4478e725d9c7aa66f9d2d96787eb1050135907a1b6ad7f5dc9c50ed3f3783f'),
    'libavdevice.so':(55440,'8b437cdf64f75e7028f4dd58da9a24aed9216f4f23581cf5ee6daa99077c0a6f'),
    'libffmpegkit.so':(463848,'05215cfb15a88ef25b84c5defa6523f7d8c13fcc54e461401556d0fe199634d5'),
}
_R17_NAMES={
    'libavutil.so':'libqjutil.so','libswresample.so':'libqjresample.so',
    'libavcodec.so':'libqjcodec.so','libavformat.so':'libqjformat.so',
    'libswscale.so':'libqjscale.so','libavfilter.so':'libqjfilter.so',
    'libavdevice.so':'libqjdevice.so','libffmpegkit.so':'libqjmpegkit.so',
}
assert all(len(k)==len(v) for k,v in _R17_NAMES.items())
_R17_SOURCE_ROOT='https://raw.githubusercontent.com/xoman9/zhenguo/main/native/arm64-v8a/'

def _r17_hexkey(v):
    if isinstance(v,bytes) and len(v)==16:return v.hex()
    if not isinstance(v,str):return ''
    v=v.strip().replace('-','').replace(':','').replace(' ','')
    if re.fullmatch(r'[0-9a-fA-F]{32}',v):return v.lower()
    try:
        value=base64.urlsafe_b64decode(v+'='*((-len(v))%4))
        if len(value)==16:return value.hex()
    except Exception:pass
    return ''

def _r17_patch_elf(binary):
    """Rename ONLY arm64 .dynstr dependency names, never unrelated text/code."""
    b=bytearray(binary)
    if len(b)<64 or b[:6]!=b'\x7fELF\x02\x01' or struct.unpack_from('<H',b,18)[0]!=183:
        raise RuntimeError('FFmpeg 相依檔案非 arm64 ELF64')
    shoff=struct.unpack_from('<Q',b,40)[0]
    ents,num,idx=struct.unpack_from('<HHH',b,58)
    if not shoff or ents<64 or not num or idx>=num or shoff+ents*num>len(b):
        raise RuntimeError('FFmpeg ELF section header 格式錯誤')
    def section(i):
        pos=shoff+i*ents
        return (struct.unpack_from('<I',b,pos)[0],struct.unpack_from('<I',b,pos+4)[0],
                struct.unpack_from('<Q',b,pos+24)[0],struct.unpack_from('<Q',b,pos+32)[0])
    _,_,no,nl=section(idx)
    if no+nl>len(b):raise RuntimeError('ELF section names 越界')
    names=bytes(b[no:no+nl]); dyn=None
    for i in range(num):
        nameoff,typ,off,sz=section(i)
        if nameoff>=len(names):continue
        end=names.find(b'\0',nameoff)
        if end<0:continue
        if names[nameoff:end]==b'.dynstr' and typ==3:dyn=(off,sz);break
    if not dyn or dyn[0]+dyn[1]>len(b):raise RuntimeError('FFmpeg ELF 找不到 dynstr')
    off,sz=dyn; area=bytes(b[off:off+sz]);changes=0
    for old,new in _R17_NAMES.items():
        x,y=old.encode()+b'\0',new.encode()+b'\0'
        count=area.count(x)
        if count:area=area.replace(x,y);changes+=count
    if not changes:raise RuntimeError('FFmpeg .dynstr 無可驗證的相依名稱')
    b[off:off+sz]=area
    return bytes(b)

# R24: Explicit cooperative cancellation. Never kill the Python thread or
# terminate the Android process. Native ffmpeg-kit cancellation is used ONLY
# if this exact isolated SO exports cancel_operation(long).
class _R24Cancelled(RuntimeError):
    pass

class _R17FFmpeg:
    ORDER=('libavutil.so','libswresample.so','libavcodec.so','libavformat.so',
           'libswscale.so','libavfilter.so','libavdevice.so','libffmpegkit.so')
    def __init__(self):
        self.lock=threading.RLock()
        self.fn=None
        self.handles=[]
        self._r24_active_lock=threading.RLock()
        self._r24_owner=None
        self._r24_cancel=None
        self.path=os.path.join(_cache_dir(),'cloudfront_hg3_ffmpeg')
    def _get(self,name):
        size,sha=_R17_FF_MANIFEST[name]
        os.makedirs(self.path,exist_ok=True)
        p=os.path.join(self.path,name)
        if _matches_r17(p,size,sha):return p
        tmp=p+'.part'
        try:
            url=_R17_SOURCE_ROOT+name
            req=Request(url,headers={'User-Agent':'zhenguo/0.2.248-R17'})
            hasher=hashlib.sha256();got=0
            with urlopen(req,timeout=50) as response,open(tmp,'wb') as stream:
                if urlparse(response.geturl()).scheme!='https':
                    raise RuntimeError('FFmpeg SO 下載轉址非 HTTPS')
                while True:
                    block=response.read(1024*1024)
                    if not block:break
                    got+=len(block)
                    if got>size:raise RuntimeError('FFmpeg SO 大小超過限制')
                    hasher.update(block);stream.write(block)
            if got!=size or hasher.hexdigest()!=sha:
                raise RuntimeError('FFmpeg SO 校驗不符: '+name)
            os.chmod(tmp,0o500);os.replace(tmp,p)
        finally:
            try:os.remove(tmp)
            except OSError:pass
        return p
    def load(self):
        if self.fn:return
        with self.lock:
            if self.fn:return
            if not _is_android_arm64():raise RuntimeError('FFmpeg 解密只支援 Android ARM64')
            # Use the original zhenguo C++ shared library that native core loaded.
            _load_native()
            paths={name:self._get(name) for name in self.ORDER}
            isolated=os.path.join(self.path,'isolated')
            os.makedirs(isolated,exist_ok=True)
            ordered=[]
            for name in self.ORDER:
                data=_r17_patch_elf(open(paths[name],'rb').read())
                target=os.path.join(isolated,_R17_NAMES[name]);h=hashlib.sha256(data).hexdigest()
                if not _matches_r17(target,len(data),h):
                    tmp=target+'.tmp'
                    try:
                        with open(tmp,'wb') as f:f.write(data)
                        os.chmod(tmp,0o500);os.replace(tmp,target)
                    finally:
                        try:os.remove(tmp)
                        except OSError:pass
                ordered.append(target)
            libs=[ctypes.CDLL(p,mode=getattr(ctypes,'RTLD_GLOBAL',0)) for p in ordered]
            fn=libs[-1].ffmpeg_execute
            fn.argtypes=[ctypes.c_int,ctypes.POINTER(ctypes.c_char_p)]
            fn.restype=ctypes.c_int
            self.handles=libs;self.fn=fn
            # On some FFmpegKit builds this is exported by the C bridge.
            # Never guess a function address or send process-wide signals.
            cancel=getattr(libs[-1],'cancel_operation',None)
            if cancel is not None:
                cancel.argtypes=[ctypes.c_long]
                cancel.restype=None
            self._r24_cancel=cancel
            print('[ZG-R24] native_cancel_available=%d'%int(cancel is not None),flush=True)
    def _r24_execute(self,args):
        job=getattr(threading.current_thread(),'_zg_red24_job',None)
        argv=(ctypes.c_char_p*len(args))(*(a.encode('utf8') for a in args))
        with self._r24_active_lock:
            if job is not None and job.cancelled:raise _R24Cancelled('superseded before ffmpeg')
            self._r24_owner=job
        try:
            rc=int(self.fn(len(args),argv))
        finally:
            with self._r24_active_lock:
                self._r24_owner=None
        if job is not None and job.cancelled:raise _R24Cancelled('superseded while ffmpeg')
        return rc
    def _r24_cancel_stale(self,stale_tokens):
        # Called only after a DIFFERENT chapter was selected. Synchronize
        # with _r24_execute to avoid canceling the new chapter by accident.
        with self._r24_active_lock:
            job=self._r24_owner
            if job is None or job.token not in stale_tokens:return 'not_running'
            if self._r24_cancel is None:return 'unsupported'
            try:
                self._r24_cancel(0)
                return 'requested'
            except Exception:
                return 'failed'
    def decrypt(self,url,key,headers,ref,streaming_notify=None):
        key=_r17_hexkey(key)
        if not key:raise RuntimeError('原生 CENC key 格式錯誤，無法進入 MPV')
        with self.lock:
            root=os.path.join(self.path,'clear_mp4')
            os.makedirs(root,exist_ok=True)
            drama=ref.get('d') or {}; chapter=ref.get('c') or {}
            fingerprint='|'.join([_string(drama,'source'),_string(drama,'sourceId','id'),
                       _string(chapter,'sourceId','id','videoId','chapterId'),str(ref.get('i',0)),
                       str(ref.get('r',0))])
            if not _string(drama,'sourceId','id') and not _string(chapter,'sourceId','id','videoId','chapterId'):
                fingerprint+='|'+str(url)
            name=hashlib.sha256(fingerprint.encode('utf8')).hexdigest()[:32]+'.mp4'
            final=os.path.join(root,name)
            if os.path.isfile(final) and os.path.getsize(final)>256*1024:
                os.utime(final,None)
                if streaming_notify:streaming_notify(final)
                return final
            self.load()
            tmp=final+'.tmp.mp4'
            try:os.remove(tmp)
            except OSError:pass
            args=['ffmpeg','-hide_banner','-loglevel','error','-nostdin','-y','-decryption_key',key]
            if not isinstance(headers,dict):headers={}
            ua=str(headers.get('User-Agent') or headers.get('user-agent') or '')
            if ua:args.extend(['-user_agent',ua])
            pairs=[]
            for k,v in headers.items():
                k=str(k).strip();v=str(v).strip()
                if k and v and '\r' not in k+v and '\n' not in k+v and k.lower() not in ('user-agent','range','host','content-length','connection'):
                    pairs.append(k+': '+v)
            if pairs:args.extend(['-headers','\r\n'.join(pairs)+'\r\n'])
            args.extend(['-i',str(url),'-map','0:v?','-map','0:a?','-sn','-dn','-c','copy'])
            if streaming_notify:
                # Fragmented MP4 allows a nearby HTTP client to read completed
                # fragments WHILE FFmpeg continues decrypting the rest of the
                # episode. A plain MP4 needs final moov metadata and stalls.
                args.extend(['-movflags','+frag_keyframe+empty_moov+default_base_moof',
                             '-frag_duration','1000000','-flush_packets','1'])
            args.extend(['-f','mp4',tmp])
            if streaming_notify:streaming_notify(tmp)
            try:
                rc=self._r24_execute(args)
                if rc or not os.path.isfile(tmp) or os.path.getsize(tmp)<64*1024:
                    raise RuntimeError('FFmpeg 解密失敗 rc='+str(rc))
                os.replace(tmp,final)
            finally:
                try:os.remove(tmp)
                except OSError:pass
            # Trim oldest files to limit private app cache growth.
            rows=[(os.path.getmtime(os.path.join(root,n)),os.path.getsize(os.path.join(root,n)),os.path.join(root,n))
                  for n in os.listdir(root) if n.endswith('.mp4') and os.path.isfile(os.path.join(root,n))]
            used=sum(x[1] for x in rows)
            for _,sz,path in sorted(rows):
                if used<=512*1024*1024:break
                if path==final:continue
                try:os.remove(path);used-=sz
                except OSError:pass
            return final

def _matches_r17(p,size,sha):
    try:
        if os.stat(p).st_size!=size:return False
        h=hashlib.sha256()
        with open(p,'rb') as f:
            for block in iter(lambda:f.read(1024*1024),b''):h.update(block)
        return h.hexdigest()==sha
    except OSError:return False

_ZG_FFMPEG=_R17FFmpeg()
# HG3: Source-scoped resolver bridge and stage-based diagnostics.
# No synthetic films, URLs, provider substitutions or bypassed TLS checks.
def _zg_hg3_resolve(flag, token, expected_source):
    global _SEQ
    stage='decode'; current_url=''; decrypt_key=''; source=str(expected_source)
    elapsed=[]
    def log(stage,detail):
        # Never include URLs, headers, auth cookies or decryption material.
        line='[ZG-HG3] source=%s stage=%s %s' % (source,stage,str(detail)[:180])
        try:print(line,flush=True)
        except Exception:pass
    try:
        dat=_unpack(token)
        if not isinstance(dat,dict) or not isinstance(dat.get('d'),dict) or not isinstance(dat.get('c'),dict):
            raise RuntimeError('Invalid episode payload. Re-enter the drama detail')
        source=_string(dat['d'],'source') or str(expected_source)
        # Do not redirect a provider to another station.
        if source!=expected_source and not source.startswith(expected_source+'-'):
            raise RuntimeError('Episode source does not match station')
        route=int(dat.get('r',0))
        if str(flag or '').startswith('線路'):
            try:route=int(str(flag)[2:])-1
            except (ValueError,TypeError):pass
        route=max(0,min(9,route))
        req={'action':'resolve','source':source,'drama':dat['d'], 'chapter':dat['c'],
             'index':int(dat['i']), 'quality':0,'route':route,'sequence':0}
        stage='native_resolve'
        data=None
        for attempt in range(1,3):
            with _SYNC:
                t_ns=getattr(time,'time_ns',None)
                _SEQ=max(_SEQ+1,t_ns() if callable(t_ns) else int(time.time()*1000000000))
                req['sequence']=_SEQ
            t0=time.monotonic()
            try:
                data=_native(req)
                ms=round((time.monotonic()-t0)*1000)
                log('native_resolve','attempt=%d elapsed_ms=%d result=%s' % (attempt,ms,type(data).__name__))
                break
            except Exception as e:
                ms=round((time.monotonic()-t0)*1000)
                reason=str(e)
                # Retry only cancellation errors, at most once. A late
                # context cancellation may reflect an upstream timeout.
                log('native_resolve','attempt=%d elapsed_ms=%d error=%s' % (attempt,ms,type(e).__name__))
                if attempt==2 or 'context canceled' not in reason.lower():
                    raise RuntimeError('native resolve failed (%d ms): %s' % (ms,reason[:140]))
                time.sleep(0.4)
        if not isinstance(data,dict):raise RuntimeError('Native resolve did not return a mapping')
        # The native response is authoritative. Never invent a playback URL.
        stage='native_response'
        current_url=str(data.get('url') or '').strip()
        if not current_url.startswith(('http://','https://')):
            raise RuntimeError('Native resolve did not supply a valid video URL')
        headers=data.get('headers') or {}
        if not isinstance(headers,dict):headers={}
        headers={str(k):str(v) for k,v in headers.items()
                 if isinstance(k,str) and isinstance(v,(str,int,float))
                 and not any(x in k+str(v) for x in ('\r','\n'))}
        decrypt_key=data.get('decryptionKey') or data.get('key') or ''
        if decrypt_key:
            stage='ffmpeg_decrypt'
            dat['r']=route
            if '_ZG_FFMPEG' not in globals():
                raise RuntimeError('No verified FFmpeg bridge in this provider')
            t0=time.monotonic()
            path=_ZG_FFMPEG.decrypt(current_url,decrypt_key,headers,dat)
            if not os.path.isfile(path) or os.path.getsize(path)<1024:
                raise RuntimeError('FFmpeg did not generate a valid local file')
            log('ffmpeg_decrypt','elapsed_ms=%d mp4_bytes=%d' %
                (round((time.monotonic()-t0)*1000),os.path.getsize(path)))
            return {'parse':0,'url':'file://'+path,'header':{},'format':'video/mp4'}
        stage='player_handoff'
        ans={'parse':0,'url':current_url,'header':headers}
        ext=urlparse(current_url).path.lower()
        if ext.endswith(('.mp4','.m4v','.mov')):ans['format']='video/mp4'
        elif ext.endswith('.m3u8'):ans['format']='application/x-mpegURL'
        elif ext.endswith('.mpd'):ans['format']='application/dash+xml'
        log('player_handoff','format=%s has_headers=%s' % (ans.get('format','auto'),bool(headers)))
        return ans
    except Exception as e:
        detail=str(e)
        # Native details may contain provider URLs; redact credentials.
        if current_url:detail=detail.replace(current_url,'[URL]')
        if decrypt_key:detail=detail.replace(str(decrypt_key),'[KEY]')
        # Errors are shown in the app, making failure stage visible.
        log(stage,'failed_type='+type(e).__name__)
        return {'parse':1,'url':'','header':{},
                'msg':'%s HG3 %s: %s'%(expected_source,stage,detail[:230])}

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
        # R16: six real category IDs restored from OKTV source metadata.
        # No native SO work or cache is required just to show the categories.
        base=(
            ('6a928dfedb2cc815f75d7213','黃果原創大作'),
            ('6abe3c4b37ce4c932ef198d2','果粉會員免費'),
            ('6ac0c6fef73c60d981832171','果果女神日記'),
            ('6a928de7db2cc815f75d720f','金幣專區'),
            ('6a928d54db2cc815f75d7201','魔改劇場'),
            ('6ac20435f73c60d9818324be','最新預告'),
        )
        classes=[{'type_id':SOURCE,'type_name':'全部片庫'}]
        seen=set()
        for ident,name in base:
            seen.add(ident)
            classes.append({'type_id':SOURCE+':'+ident,'type_name':name})
        # Preserve other category IDs verified by this exact APK build.
        for x in self._saved_categories():
            if not isinstance(x,dict):continue
            ident=_string(x,'id');name=_string(x,'name')
            if ident and name and ident not in seen:
                seen.add(ident)
                classes.append({'type_id':SOURCE+':'+ident,'type_name':name})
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
            text=(self._diag() if tid.endswith('__categories__') else _poster_diagnostic(self))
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
                pic=_zg_poster_proxy_url(self,pic)
                out.append({'vod_id':v,'vod_name':_string(d,'title','name') or '未命名影片',
                            'vod_pic':pic,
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
                             'vod_pic':_zg_poster_proxy_url(self,_pic(metadata) or _pic(detail) or _pic(drama)),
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
            return {'parse':1,'url':'','msg':'Non-native episode ID: refresh details'}
        return _zg_hg3_resolve(flag,p[4:],SOURCE)
    def searchContent(self,key,quick=False,pg='1'):
        try:
            page=max(1,int(pg or 1))
            data=self._native_catalog(page,query=str(key or '').strip())
            out=[]
            for d in (data.get('items') or []):
                if isinstance(d,dict):
                    d=dict(d);d['source']=_string(d,'source') or SOURCE
                    out.append({'vod_id':'ZG.'+_pack(d),'vod_name':_string(d,'title','name') or '未命名影片',
                                'vod_pic':_zg_poster_proxy_url(self,_poster_for_drama(d,False)),'vod_remarks':'搜尋'})
            return {'list':out,'page':page,'pagecount':page+int(bool(data.get('hasMore'))),'limit':len(out),'total':len(out)}
        except Exception as e:return {'list':[],'page':1,'pagecount':1,'limit':0,'total':0,'msg':str(e)[:200]}
    def localProxy(self,params):
        if params and str(params.get('type','')) in ('zg-cover-r7','zg-cover-r8'):
            return _zg_cover_proxy(params)
        return [404,'text/plain','not implemented']

# ZG_CATALOG_FAST_V1_BEGIN
# Bounded native catalog cache. Does not change source requests, search, covers,
# detail calls, media resolutions or poster encoding.
import threading as _zg_fast_threading
import time as _zg_fast_time
from collections import OrderedDict as _zg_fast_ordered

_ZG_FAST_LOCK = _zg_fast_threading.RLock()
_ZG_FAST_CACHE = _zg_fast_ordered()
_ZG_FAST_CACHE_SIZE = 8
_ZG_FAST_CACHE_SECONDS = 75.0
_ZG_FAST_ORIGINAL_CATALOG = Spider._native_catalog

def _zg_fast_has_more(data):
    value = data.get('hasMore', False)
    if isinstance(value, str):
        return value.strip().lower() in ('true', '1', 'yes')
    return bool(value)

def _zg_fast_copy(data):
    # Callers may rebind dictionary fields. Protect the cache dictionary itself.
    # Item objects are passed unchanged to preserve the original native metadata.
    return dict(data)

def _zg_fast_native_catalog(self, page=1, category='', query=''):
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    category = str(category or '')
    query = str(query or '')
    key = (page, category, query)
    first_key = (1, category, query)
    with _ZG_FAST_LOCK:
        now = _zg_fast_time.monotonic()
        # Expire old items (including the original catalog snapshots).
        for oldkey, (expires, _) in list(_ZG_FAST_CACHE.items()):
            if expires <= now:
                _ZG_FAST_CACHE.pop(oldkey, None)
        cached = _ZG_FAST_CACHE.get(key)
        if cached is not None:
            _ZG_FAST_CACHE.move_to_end(key)
            return _zg_fast_copy(cached[1])
        # If page 1 was conclusively a complete non-paginated snapshot,
        # serve all later local windows without fetching the same huge list.
        first = _ZG_FAST_CACHE.get(first_key) if page > 1 else None
        if first is not None and first[1].get('_zg_fast_snapshot', False):
            _ZG_FAST_CACHE.move_to_end(first_key)
            return _zg_fast_copy(first[1])
        # Lock coalesces simultaneous identical requests; original implementation
        # serializes all native calls under its own native RLock anyway.
        result = _ZG_FAST_ORIGINAL_CATALOG(self, page, category, query)
        if not isinstance(result, dict):
            return result
        items = result.get('items')
        if not isinstance(items, list):
            return result
        # Do not cache explicit errors or empty pages: avoid stale blank categories.
        if result.get('error') or result.get('msg') or not items:
            return result
        data = _zg_fast_copy(result)
        if page == 1 and len(items) > 300 and not _zg_fast_has_more(result):
            data['_zg_fast_snapshot'] = True
        _ZG_FAST_CACHE[key] = (now + _ZG_FAST_CACHE_SECONDS, data)
        _ZG_FAST_CACHE.move_to_end(key)
        while len(_ZG_FAST_CACHE) > _ZG_FAST_CACHE_SIZE:
            _ZG_FAST_CACHE.popitem(last=False)
        return _zg_fast_copy(data)

Spider._native_catalog = _zg_fast_native_catalog
# ZG_CATALOG_FAST_V1_END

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