# -*- coding: utf-8 -*-
"""zhenguo 0.2.248 TVBox adapter: original APK Go API; SO lives on GitLab.
Only uses the native core's catalog/detail/resolve. No DRM bypass, no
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

SOURCE = 'hongguo'
SITE_NAME = '紅果'
ROOT_URL = 'https://gitlab.com/xoman9/zhenguo/-/raw/main/native/arm64-v8a/'
SO_MANIFEST = {
    'libduanju_core_hongguo_r28.so': (37813728, '079b6540588fd472cd98dcb85df3683bb7d5bfd29b1608798e001dd51d75840c'),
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
        path=_download('libduanju_core_hongguo_r28.so')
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


def _pic(d):
    for k in ('cover','coverUrl','cover_url','poster','posterUrl','image','pic','thumbnail'):
        v=d.get(k) if isinstance(d,dict) else None
        if isinstance(v,dict):v=v.get('url') or v.get('src') or v.get('image')
        if isinstance(v,str) and v.startswith(('https://','http://')):return v
    return ''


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



# R16: OKTV classification reference.  These labels are UI/search topics, never
# fake native catalog.category identifiers. Validate against LIVE item tags.
_R16_EQUIV=str.maketrans({'劇':'剧','戀':'恋','愛':'爱','種':'种','腦':'脑','長':'长',
    '宮':'宫','襲':'袭','懸':'悬','總':'总','寶':'宝','裝':'装','劍':'剑','詭':'诡',
    '俠':'侠','戰':'战','風':'风','險':'险','難':'难','爭':'争','轉':'转',
    '驚':'惊','現':'现','東':'东','鄉':'乡','統':'统','動':'动','頻':'频',
    '藝':'艺','門':'门','劇':'剧','麗':'丽','幣':'币','頁':'页','網':'网'})
def _r16_norm(v):
    return re.sub(r'\s+','',str(v or '').translate(_R16_EQUIV)).casefold()
def _r16_record_labels(d):
    """Read provider-supplied genre/tag metadata only, not title/description."""
    labels=[]
    def walk(v,depth=0):
        if depth>4 or len(labels)>120:return
        if isinstance(v,str):
            labels.extend(x.strip() for x in re.split(r'[,，、/;；|]+',v) if x.strip())
        elif isinstance(v,(list,tuple)):
            for x in v[:32]:walk(x,depth+1)
        elif isinstance(v,dict):
            for k in ('name','label','tagName','tag_name','genreName','categoryName','typeName'):
                if k in v:walk(v[k],depth+1)
            for k in ('items','list','tags','values','genres','children'):
                if k in v:walk(v[k],depth+1)
    if isinstance(d,dict):
        for key in ('tags','tagList','tag_list','genres','genre','themes','theme',
                    'categories','categoryNames','categoryName','category_name','typeName','type_name',
                    'labels','labelList','subject','topic','topicList'):
            if key in d:walk(d[key])
    return {_r16_norm(x) for x in labels if x}
def _r16_has_more(d):
    v=d.get('hasMore',False) if isinstance(d,dict) else False
    return v is True or (isinstance(v,str) and v.lower()=='true') or v==1

_R16_RED_TOPICS = ('剧情', '恋爱', '玄幻', '都市', '脑洞', '爱情', '种田', '家庭', '成长', '奇幻', '宫廷', '逆袭', '悬疑', '总裁', '萌宝', '古装', '末世', '年代', '日常', '诡秘', '武侠', '家族', '战神', '科幻', '都市日常', 'AI剧', '冒险', '灾难', '3D', '志怪', '青春', '战争', '其他', '反转', '古风', '惊悚', '玄幻脑洞', '科幻末世', '古言脑洞', '喜剧', '现言脑洞', '都市脑洞', '东方仙侠', '乡村', '传统玄幻', '冒险求生', '动作打斗', '女频衍生', '快穿', '悬疑脑洞', '综艺', '都市修真')
_R16_RED_TYPE_CODES = (('short_play','真人劇'),('comic_series','漫劇'),('ai_series','AI劇'))


# R17/R18: Native media pipeline with low-latency progressive fMP4 playback.
# MPV is selected in the FongMi app; the spider supplies a playable file/URL.
# Native encrypted CENC MP4 must NOT be returned unchanged as if it were clear.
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
_R17_SOURCE_ROOT='https://gitlab.com/xoman9/oktv/-/raw/main/native/arm64-v8a/'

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
        self.path=os.path.join(_cache_dir(),'hongguo_r17_ffmpeg')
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

_RED_FFMPEG=_R17FFmpeg()


# R18: The R17 synchronous path waited until an entire encrypted episode had
# been downloaded and remuxed. Return a private loopback URL immediately and
# run the same authenticated FFmpeg copy/decrypt in a background worker.
# No server port is exposed to LAN, no decrypt key is placed in the player URL.
import secrets
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

class _R18Job:
    def __init__(self, token, identity):
        self.token=token
        self.identity=identity
        self.path=None
        self.done=False
        self.error=''
        self.finished=threading.Event()
        self.updated=time.monotonic()

class _R18HTTP(ThreadingHTTPServer):
    daemon_threads=True
    allow_reuse_address=True
    def __init__(self, addr, handler, streams):
        self.streams=streams
        super().__init__(addr,handler)

class _R18Handler(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    def log_message(self,*args):pass
    def do_HEAD(self):self._serve(True)
    def do_GET(self):self._serve(False)
    def _serve(self, head):
        # Restrict to the exact random capability token, no path traversal.
        token=str(self.path or '').split('?',1)[0]
        if not token.startswith('/red/') or not token.endswith('.mp4'):
            self.send_error(404);return
        token=token[len('/red/'):-len('.mp4')]
        with self.server.streams.lock:
            job=self.server.streams.jobs.get(token)
        if job is None:
            self.send_error(404);return
        job.updated=time.monotonic()
        # Wait for the first FFmpeg file (or cache hit). This is important on
        # first launch when FFmpeg ARM64 libraries are still being downloaded.
        deadline=time.monotonic()+120
        path=None
        while time.monotonic()<deadline:
            path=job.path
            if path and os.path.isfile(path) and os.path.getsize(path)>32:
                break
            if job.done:break
            time.sleep(.12)
        path=job.path
        if job.done and job.error:
            self.send_error(502,'Red stream preparation failed');return
        if not path or not os.path.isfile(path) or os.path.getsize(path)<=32:
            self.send_error(504,'Red stream not ready');return
        completed=job.done and not job.error
        current_size=os.path.getsize(path)
        # Once fully cached, implement standard byte ranges for seeking.
        if completed:
            self._completed(path,head,current_size)
            return
        # FFmpeg produces fMP4 (ftyp/moov then timed moof/mdat fragments).
        # While conversion is ongoing, Content-Length isn't known; stream to
        # EOF over a close-delimited HTTP response (libavformat supports it).
        self.send_response(200)
        self.send_header('Content-Type','video/mp4')
        self.send_header('Cache-Control','no-store')
        self.send_header('Connection','close')
        self.end_headers()
        if head:return
        self.close_connection=True
        try:
            with open(path,'rb',buffering=0) as f:
                deadline=time.monotonic()+4*3600
                while time.monotonic()<deadline:
                    b=f.read(128*1024)
                    if b:
                        self.wfile.write(b)
                        continue
                    if job.done:break
                    time.sleep(.18)
        except (OSError,BrokenPipeError,ConnectionError):
            pass
    def _completed(self,path,head,size):
        start,end=0,size-1
        rng=self.headers.get('Range','')
        if rng:
            match=re.fullmatch(r'bytes=(\d*)-(\d*)',rng.strip())
            if not match:
                self.send_error(416);return
            first,last=match.groups()
            if first:
                start=int(first);end=min(size-1,int(last)) if last else size-1
            elif last:
                start=max(0,size-int(last))
            if start>=size or end<start:
                self.send_response(416)
                self.send_header('Content-Range','bytes */'+str(size))
                self.send_header('Content-Length','0')
                self.end_headers();return
        n=end-start+1
        self.send_response(206 if rng else 200)
        self.send_header('Content-Type','video/mp4')
        self.send_header('Accept-Ranges','bytes')
        self.send_header('Content-Length',str(n))
        if rng:self.send_header('Content-Range','bytes %d-%d/%d'%(start,end,size))
        self.send_header('Cache-Control','private, no-store')
        self.end_headers()
        if head:return
        try:
            with open(path,'rb') as f:
                f.seek(start)
                while n:
                    b=f.read(min(n,128*1024))
                    if not b:break
                    self.wfile.write(b);n-=len(b)
        except (OSError,BrokenPipeError,ConnectionError):pass

class _R18Streams:
    def __init__(self):
        self.lock=threading.RLock()
        self.jobs={}
        self.identity_to_token={}
        self.server=None
    def start(self,url,key,headers,ref):
        # Include the resolved URL, key hash, and episode ref to prevent an
        # old fragment being reused when the authenticated link rotates.
        identity=hashlib.sha256((str(url)+'|'+_r17_hexkey(key)+'|'+
                  json.dumps(ref,ensure_ascii=False,sort_keys=True,default=str)).encode('utf8')).hexdigest()
        with self.lock:
            if self.server is None:
                self.server=_R18HTTP(('127.0.0.1',0),_R18Handler,self)
                t=threading.Thread(target=self.server.serve_forever,daemon=True,name='zg-red-http')
                t.start()
            previous=self.identity_to_token.get(identity)
            job=self.jobs.get(previous) if previous else None
            if job is None or (job.done and job.error):
                token=secrets.token_urlsafe(24)
                job=_R18Job(token,identity)
                self.jobs[token]=job
                self.identity_to_token[identity]=token
                thread=threading.Thread(target=self._worker,args=(job,url,key,headers,ref),
                                        daemon=True,name='zg-red-decrypt')
                thread.start()
            job.updated=time.monotonic()
            # Prune only finished jobs. Never interrupt active FFmpeg jobs.
            if len(self.jobs)>40:
                stale=sorted((j for j in self.jobs.values() if j.done and j is not job),
                             key=lambda x:x.updated)[:len(self.jobs)-30]
                for item in stale:
                    self.jobs.pop(item.token,None)
                    if self.identity_to_token.get(item.identity)==item.token:
                        self.identity_to_token.pop(item.identity,None)
            return 'http://127.0.0.1:%d/red/%s.mp4'%(self.server.server_port,job.token)
    def _worker(self,job,url,key,headers,ref):
        def ready(path):
            job.path=path
        try:
            p=_RED_FFMPEG.decrypt(url,key,headers,ref,streaming_notify=ready)
            job.path=p
        except Exception as e:
            # Deliberately never log raw URL, cookies, DRM key or bearer token.
            job.error='FFmpeg remux failed: '+type(e).__name__
            print('[ZG-R18] background remux failed:',type(e).__name__,flush=True)
        finally:
            job.done=True
            job.finished.set()

_RED_STREAMS=_R18Streams()


# R22: MPV-friendly MPEG-TS progressive remux. The Python playerContent()
# must NEVER synchronously wait for full-length MP4 conversion (FongMi has a
# ~30-second spider request timeout). Native resolve still happens normally;
# only the expensive remux is offloaded to a daemon worker.
# The known-good finished R17 MP4 cache continues to be preferred for replay.

def _r22_cache_mp4(url, ref):
    drama=ref.get('d') or {}; chapter=ref.get('c') or {}
    fingerprint='|'.join([_string(drama,'source'),_string(drama,'sourceId','id'),
                _string(chapter,'sourceId','id','videoId','chapterId'),str(ref.get('i',0)),
                str(ref.get('r',0))])
    if not _string(drama,'sourceId','id') and not _string(chapter,'sourceId','id','videoId','chapterId'):
        fingerprint+='|'+str(url)
    name=hashlib.sha256(fingerprint.encode('utf8')).hexdigest()[:32]+'.mp4'
    candidate=os.path.join(_RED_FFMPEG.path,'clear_mp4',name)
    try:
        if os.path.isfile(candidate) and os.path.getsize(candidate)>256*1024:
            return candidate
    except OSError:
        pass
    return None

def _r22_ts_convert(self,url,key,headers,target):
    """Write a growing MPEG-TS transport stream; FFmpeg remux uses -c copy."""
    key=_r17_hexkey(key)
    if not key:raise RuntimeError('invalid media key')
    with self.lock:
        self.load()
        if not isinstance(headers,dict):headers={}
        args=['ffmpeg','-hide_banner','-loglevel','error','-nostdin','-y','-decryption_key',key]
        ua=str(headers.get('User-Agent') or headers.get('user-agent') or '')
        if ua:args.extend(['-user_agent',ua])
        pairs=[]
        for k,v in headers.items():
            k=str(k).strip();v=str(v).strip()
            if k and v and '\r' not in k+v and '\n' not in k+v and k.lower() not in ('user-agent','range','host','content-length','connection'):
                pairs.append(k+': '+v)
        if pairs:args.extend(['-headers','\r\n'.join(pairs)+'\r\n'])
        args.extend(['-i',str(url),'-map','0:v?','-map','0:a?','-sn','-dn','-c','copy',
                     '-mpegts_flags','+resend_headers','-muxdelay','0','-muxpreload','0',
                     '-flush_packets','1','-f','mpegts',target])
        rc=self._r24_execute(args)
        if rc or not os.path.isfile(target) or os.path.getsize(target)<188*5:
            raise RuntimeError('mpegts remux rc='+str(rc))
        return target

_R17FFmpeg.convert_ts=_r22_ts_convert

class _R22TSJob:
    def __init__(self,token,identity,path):
        self.token=token
        self.identity=identity
        self.path=path
        self.error=''
        self.done=False
        self.updated=time.monotonic()
        self.created=time.monotonic()

class _R22TSServer(ThreadingHTTPServer):
    daemon_threads=True
    allow_reuse_address=True
    def __init__(self,address,handler,manager):
        self.manager=manager
        super().__init__(address,handler)

class _R22TSHandler(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.0'
    def log_message(self,*args):pass
    def do_HEAD(self):self._serve(True)
    def do_GET(self):self._serve(False)
    def _serve(self,head):
        path=str(self.path).split('?',1)[0]
        if not (path.startswith('/red22/') and path.endswith('.ts')):
            self.send_error(404);return
        token=path[7:-3]
        with self.server.manager.lock:
            job=self.server.manager.jobs.get(token)
        if job is None:
            self.send_error(404);return
        job.updated=time.monotonic()
        file_path=job.path
        # The stream can be requested before the FFmpeg libraries are loaded;
        # HEAD must not block, allowing MPV to proceed with GET.
        if head:
            self.send_response(200)
            self.send_header('Content-Type','video/mp2t')
            self.send_header('Connection','close')
            self.send_header('Cache-Control','no-store')
            self.end_headers();return
        # Wait for at least one TS packet. There is no MP4 moov atom and the
        # demuxer can start as soon as PAT/PMT plus a keyframe arrive.
        deadline=time.monotonic()+150
        while time.monotonic()<deadline:
            try:size=os.path.getsize(file_path)
            except OSError:size=0
            if size>=188*5:break
            if job.done:break
            time.sleep(.12)
        else:
            print('[ZG-R22] stream wait timeout',flush=True)
        try:size=os.path.getsize(file_path)
        except OSError:size=0
        if size<188*5:
            self.send_error(502,'Hongguo stream not ready');return
        self.send_response(200)
        self.send_header('Content-Type','video/mp2t')
        self.send_header('Connection','close')
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff')
        self.end_headers()
        self.close_connection=True
        first=True
        try:
            with open(file_path,'rb',buffering=0) as stream:
                deadline=time.monotonic()+4*3600
                while time.monotonic()<deadline:
                    block=stream.read(128*1024)
                    if block:
                        self.wfile.write(block)
                        if first:
                            first=False
                            print('[ZG-R22] stream first-bytes ms=%d' %
                                  round((time.monotonic()-job.created)*1000),flush=True)
                        continue
                    if job.done:break
                    time.sleep(.12)
        except (OSError,BrokenPipeError,ConnectionError,TimeoutError):
            pass

class _R22TSManager:
    def __init__(self):
        self.lock=threading.RLock()
        self.server=None
        self.jobs={}
        self.by_identity={}
    def start(self,url,key,headers,ref):
        identity=hashlib.sha256((str(url)+'|'+_r17_hexkey(key)+'|'+
                  json.dumps(ref,ensure_ascii=False,sort_keys=True,default=str)).encode('utf8')).hexdigest()
        with self.lock:
            if self.server is None:
                self.server=_R22TSServer(('127.0.0.1',0),_R22TSHandler,self)
                threading.Thread(target=self.server.serve_forever,daemon=True,name='zg-red22-server').start()
            old_token=self.by_identity.get(identity)
            job=self.jobs.get(old_token) if old_token else None
            if job is None or (job.done and job.error):
                token=secrets.token_urlsafe(24)
                root=os.path.join(_RED_FFMPEG.path,'progressive_ts')
                os.makedirs(root,exist_ok=True)
                filename=hashlib.sha256(identity.encode('ascii')).hexdigest()[:32]+'.ts'
                path=os.path.join(root,filename)
                job=_R22TSJob(token,identity,path)
                self.jobs[token]=job
                self.by_identity[identity]=token
                threading.Thread(target=self._convert,args=(job,url,key,headers),daemon=True,
                                 name='zg-red22-ffmpeg').start()
            job.updated=time.monotonic()
            if len(self.jobs)>35:
                finished=sorted((j for j in self.jobs.values() if j.done and j is not job),key=lambda j:j.updated)
                for item in finished[:len(self.jobs)-25]:
                    self.jobs.pop(item.token,None)
                    if self.by_identity.get(item.identity)==item.token:self.by_identity.pop(item.identity,None)
            return 'http://127.0.0.1:%d/red22/%s.ts'%(self.server.server_port,job.token)
    def _convert(self,job,url,key,headers):
        target=job.path
        try:
            try:os.remove(target)
            except OSError:pass
            print('[ZG-R22] background remux begin',flush=True)
            # Stream readers MUST see the actively growing target, not a file
            # renamed only when conversion is finished.
            _RED_FFMPEG.convert_ts(url,key,headers,target)
            print('[ZG-R22] background remux done ms=%d'%round((time.monotonic()-job.created)*1000),flush=True)
        except Exception as e:
            job.error=type(e).__name__
            print('[ZG-R22] remux error '+type(e).__name__,flush=True)
        finally:
            if job.error:
                try:os.remove(target)
                except OSError:pass
            job.done=True

_RED_R22_TS=_R22TSManager()


# R23: R22 returned a URL in 205ms but Android logs show "remux error
# RuntimeError" and a subsequent 502. Avoid indefinite buffering when TS
# cannot be produced by falling back to the R17 known-good full MP4 decoder.
# Both paths run outside playerContent to avoid its ~30 second timeout.
# Only the Hongguo Spider references this manager.

class _R23Job:
    def __init__(self,token,identity,ts_path):
        self.token=token
        self.identity=identity
        self.ts_path=ts_path
        self.mp4_path=''
        self.ts_failed=False
        self.cancelled=False
        self.ref_sig=''
        self.done=False
        self.error=False
        self.created=time.monotonic()
        self.updated=self.created
        self.stage='created'
        self.prefetch=False
        self.ref=None

class _R23Handler(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.0'
    def log_message(self,*args):pass
    def do_HEAD(self):self._serve(True)
    def do_GET(self):self._serve(False)
    def _serve(self,head):
        path=str(self.path).split('?',1)[0]
        if not (path.startswith('/red23/') and path.endswith('.stream')):
            self.send_error(404);return
        token=path[len('/red23/'):-len('.stream')]
        manager=self.server.manager
        with manager.lock:job=manager.jobs.get(token)
        if job is None:self.send_error(404);return
        job.updated=time.monotonic()
        # R25 always prepares the known-good complete MP4 in background.
        # R24 blocked before sending *any HTTP response header*, allowing
        # MPV to time out; retrying after conversion was complete then worked.
        if job.done and job.mp4_path and os.path.isfile(job.mp4_path):
            if head:
                self.send_response(200)
                self.send_header('Content-Type','video/mp4')
                self.send_header('Content-Length',str(os.path.getsize(job.mp4_path)))
                self.send_header('Accept-Ranges','bytes')
                self.send_header('Connection','close');self.end_headers()
                return
            return self._serve_mp4(job.mp4_path)
        self.send_response(200)
        self.send_header('Content-Type','video/mp4')
        self.send_header('Cache-Control','no-store')
        self.send_header('Connection','close')
        self.end_headers()
        if head:return
        print('[ZG-R25] http_early_headers_ms=%d'%(
              (time.monotonic()-job.created)*1000),flush=True)
        deadline=time.monotonic()+240
        while time.monotonic()<deadline:
            if job.mp4_path and os.path.isfile(job.mp4_path):
                try:
                    with open(job.mp4_path,'rb') as f:
                        first=True
                        while True:
                            part=f.read(128*1024)
                            if not part:break
                            self.wfile.write(part)
                            if first:
                                print('[ZG-R25] http_mp4_firstbytes_ms=%d'%(
                                      (time.monotonic()-job.created)*1000),flush=True)
                                first=False
                    return
                except (BrokenPipeError,ConnectionError,OSError):
                    print('[ZG-R25] http_client_left_before_ready',flush=True)
                    return
            if job.done or job.cancelled:break
            time.sleep(.15)
        print('[ZG-R25] http_no_media stage=%s'%job.stage,flush=True)
        self.close_connection=True
    def _serve_mp4(self,filename):
        try:
            size=os.path.getsize(filename)
            if size<256*1024:raise OSError('invalid cache file')
            low=0;high=size-1;partial=False
            header=self.headers.get('Range','')
            if header.startswith('bytes='):
                import re as _re
                m=_re.fullmatch(r'(\d*)-(\d*)',header[6:].strip())
                if m and (m.group(1) or m.group(2)):
                    if m.group(1):
                        low=int(m.group(1));high=int(m.group(2)) if m.group(2) else high
                    else:low=max(0,size-int(m.group(2)))
                    if low>=size or low>high:
                        self.send_response(416)
                        self.send_header('Content-Range','bytes */%d'%size)
                        self.end_headers();return
                    high=min(size-1,high);partial=True
            self.send_response(206 if partial else 200)
            self.send_header('Content-Type','video/mp4')
            self.send_header('Accept-Ranges','bytes')
            self.send_header('Content-Length',str(high-low+1))
            if partial:self.send_header('Content-Range','bytes %d-%d/%d'%(low,high,size))
            self.send_header('Cache-Control','no-store')
            self.send_header('Connection','close')
            self.end_headers()
            with open(filename,'rb') as f:
                f.seek(low);remaining=high-low+1
                while remaining>0:
                    block=f.read(min(128*1024,remaining))
                    if not block:break
                    self.wfile.write(block);remaining-=len(block)
            print('[ZG-R23] http_mp4_ok',flush=True)
        except (BrokenPipeError,ConnectionError,OSError):pass
    def _serve_ts(self,job):
        # MPV can decode PAT/PMT + first keyframe before the episode finishes.
        try:
            self.send_response(200)
            self.send_header('Content-Type','video/mp2t')
            self.send_header('Cache-Control','no-store')
            self.send_header('Connection','close')
            self.end_headers()
            first=True
            with open(job.ts_path,'rb',buffering=0) as f:
                end=time.monotonic()+7200
                while time.monotonic()<end:
                    block=f.read(128*1024)
                    if block:
                        self.wfile.write(block)
                        if first:
                            print('[ZG-R23] http_ts_firstbytes_ms=%d'%
                                  round((time.monotonic()-job.created)*1000),flush=True)
                            first=False
                    elif job.done:break
                    else:time.sleep(.12)
        except (BrokenPipeError,ConnectionError,OSError):pass

class _R23Manager:
    def __init__(self):
        self.lock=threading.RLock()
        self.jobs={};self.identity={};self.server=None
        self.current_ref=None
        self.ts_failures=2  # R22 device log: TS remux failed; prioritize R17 MP4.
        self.neighbors={}
        self.resolved={}
        self.prewarming=set()
    def register_sequence(self,drama,chapters,route_count):
        # Only compute lightweight reference lookups, do not query the Go
        # catalog. Bound work for large dramas and keep max 2 routes.
        mapping={}
        n=min(len(chapters),500)
        for route in range(min(2,max(1,int(route_count)))):
            for i in range(n-1):
                ref={'d':drama,'c':chapters[i],'i':i,'r':route}
                follow={'d':drama,'c':chapters[i+1],'i':i+1,'r':route}
                mapping[self._ref_sig(ref)]=follow
        with self.lock:self.neighbors=mapping
    def take_resolved(self,ref):
        sig=self._ref_sig(ref)
        with self.lock:row=self.resolved.get(sig)
        if not row:return None
        timestamp,data=row
        if time.monotonic()-timestamp>60:return None
        print('[ZG-R25] next_episode_resolve_cache_hit',flush=True)
        return data
    def prewarm_next(self,ref):
        sig=self._ref_sig(ref)
        with self.lock:
            next_ref=self.neighbors.get(sig)
            if not next_ref:return
            next_sig=self._ref_sig(next_ref)
            if next_sig in self.prewarming:return
            self.prewarming.add(next_sig)
        threading.Thread(target=self._prewarm,args=(next_ref,next_sig),daemon=True,
                         name='zg-red25-next-episode').start()
    def _prewarm(self,ref,sig):
        try:
            # Do not prefetch if a different episode is already selected.
            with self.lock:
                if self.current_ref==sig:return
            global _SEQ
            with _SYNC:
                now=getattr(time,'time_ns',None)
                _SEQ=max(_SEQ+1,now() if callable(now) else int(time.time()*1000000000))
                seq=_SEQ
            req={'action':'resolve','source':_string(ref['d'],'source') or SOURCE,
                 'drama':ref['d'],'chapter':ref['c'],'index':int(ref['i']),
                 'quality':0,'route':int(ref['r']),'sequence':seq}
            data=_native(req)
            if not isinstance(data,dict):return
            url=str(data.get('url') or '')
            if not url.startswith(('https://','http://')):return
            with self.lock:self.resolved[sig]=(time.monotonic(),data)
            key=data.get('decryptionKey') or data.get('key')
            if not key:return
            if _r22_cache_mp4(url,ref):return
            with self.lock:
                # Keep only the current plus one next episode.
                if self.current_ref==sig:return
                has_other_prefetch=any(j.prefetch and not j.done for j in self.jobs.values())
                if has_other_prefetch:return
            self.start(url,key,data.get('headers') or {},ref,prefetch=True)
            print('[ZG-R25] next_episode_preload_started',flush=True)
        except Exception as e:
            print('[ZG-R25] preload_error=%s'%type(e).__name__,flush=True)
        finally:
            with self.lock:self.prewarming.discard(sig)
    @staticmethod
    def _ref_sig(ref):
        return hashlib.sha256(json.dumps(ref,ensure_ascii=False,sort_keys=True,default=str).encode('utf8')).hexdigest()
    def switch_to(self,ref):
        # This runs as soon as a chapter is selected, before native resolve.
        # Mark any older job stale even when its Python worker is waiting for
        # the global FFmpeg lock, so it cannot begin later out of order.
        sig=self._ref_sig(ref)
        stale=set(); retained=0
        with self.lock:
            if self.current_ref==sig:return
            self.current_ref=sig
            with _RED_FFMPEG._r24_active_lock:
                active=_RED_FFMPEG._r24_owner
                has_cancel=_RED_FFMPEG._r24_cancel is not None
            for j in self.jobs.values():
                if j.done or j.ref_sig==sig:continue
                # An already-running uncancellable FFmpeg job will finish
                # in the background and populate MP4 cache. Repeated taps
                # MUST NOT throw away its work and then restart from zero.
                if j is active and not has_cancel:
                    retained+=1;continue
                j.cancelled=True;stale.add(j.token)
        if stale:
            status=_RED_FFMPEG._r24_cancel_stale(stale)
        else:status='not_needed'
        print('[ZG-R25] episode_switch stale=%d cancel=%s retained_running=%d'%(
              len(stale),status,retained),flush=True)
    def start(self,url,key,headers,ref,prefetch=False):
        if not prefetch:self.switch_to(ref)
        fingerprint=hashlib.sha256((str(url)+'|'+_r17_hexkey(key)+'|'+
              json.dumps(ref,ensure_ascii=False,sort_keys=True,default=str)).encode('utf8')).hexdigest()
        with self.lock:
            if self.server is None:
                self.server=_R22TSServer(('127.0.0.1',0),_R23Handler,self)
                threading.Thread(target=self.server.serve_forever,daemon=True,name='zg-red23-http').start()
            old=self.identity.get(fingerprint)
            job=self.jobs.get(old) if old else None
            if job is None or job.cancelled or (job.done and job.error):
                token=secrets.token_urlsafe(24)
                root=os.path.join(_RED_FFMPEG.path,'progressive_ts')
                os.makedirs(root,exist_ok=True)
                # Unique per job; an old canceled worker cannot delete the
                # next episode's temporary TS file.
                ts_path=os.path.join(root,hashlib.sha256(token.encode()).hexdigest()[:32]+'.ts')
                job=_R23Job(token,fingerprint,ts_path)
                job.ref_sig=self._ref_sig(ref)
                job.prefetch=prefetch
                job.ref=ref
                self.jobs[token]=job;self.identity[fingerprint]=token
                threading.Thread(target=self._work,args=(job,url,key,headers,ref),daemon=True,
                                 name='zg-red23-ffmpeg').start()
            job.updated=time.monotonic()
            if len(self.jobs)>35:
                for j in sorted(self.jobs.values(),key=lambda j:j.updated):
                    if len(self.jobs)<=25:break
                    if j is job or not j.done:continue
                    self.jobs.pop(j.token,None)
                    if self.identity.get(j.identity)==j.token:self.identity.pop(j.identity,None)
            return 'http://127.0.0.1:%d/red23/%s.stream'%(self.server.server_port,job.token)
    def _work(self,job,url,key,headers,ref):
        threading.current_thread()._zg_red24_job=job
        try:
            if job.cancelled:raise _R24Cancelled('old episode before begin')
            # Avoid repeatedly trying an incompatible MPEG-TS mux on the
            # same session after two real failures; the MP4 fallback remains.
            with self.lock: skip_ts=self.ts_failures>=2
            if skip_ts:
                job.ts_failed=True
                print('[ZG-R24] skip_ts_previous_failures',flush=True)
            else:
                self._run_ts(job,url,key,headers)
            if job.cancelled:raise _R24Cancelled('old episode before mp4')
            if not job.ts_failed:return
            job.stage='mp4_begin';print('[ZG-R24] mp4_fallback_begin',flush=True)
            ready=_RED_FFMPEG.decrypt(url,key,headers,ref)
            if job.cancelled:raise _R24Cancelled('old episode after mp4')
            if not (os.path.isfile(ready) and os.path.getsize(ready)>256*1024):
                raise RuntimeError('MP4 cache not ready')
            job.mp4_path=ready;job.stage='mp4_done'
            print('[ZG-R25] mp4_ready_ms=%d'%round((time.monotonic()-job.created)*1000),flush=True)
            if not job.prefetch and not job.cancelled:
                with self.lock:still_current=(self.current_ref==job.ref_sig)
                if still_current:self.prewarm_next(ref)
        except _R24Cancelled:
            job.error=True;job.stage='cancelled'
            print('[ZG-R24] old_episode_cancelled',flush=True)
        except Exception as e:
            job.error=True;job.stage='failed'
            err=str(e);rc=re.search(r'\brc\s*=\s*(-?\d+)',err)
            print('[ZG-R24] failure type=%s rc=%s elapsed_ms=%d'%(
                  type(e).__name__,rc.group(1) if rc else '?',
                  round((time.monotonic()-job.created)*1000)),flush=True)
        finally:
            job.done=True
            threading.current_thread()._zg_red24_job=None
    def _run_ts(self,job,url,key,headers):
        if job.cancelled:raise _R24Cancelled('old episode before ts')
        job.stage='ts_begin'
        print('[ZG-R24] ts_begin',flush=True)
        try:
            try:os.remove(job.ts_path)
            except OSError:pass
            _RED_FFMPEG.convert_ts(url,key,headers,job.ts_path)
            if job.cancelled:raise _R24Cancelled('old episode after ts')
            job.stage='ts_done'
            print('[ZG-R24] ts_done_ms=%d'%round((time.monotonic()-job.created)*1000),flush=True)
        except _R24Cancelled:
            try:os.remove(job.ts_path)
            except OSError:pass
            raise
        except Exception as e:
            if job.cancelled:raise _R24Cancelled('old episode during ts failure')
            job.ts_failed=True;job.stage='ts_failed'
            with self.lock:self.ts_failures+=1
            msg=str(e);rc=re.search(r'\brc\s*=\s*(-?\d+)',msg)
            print('[ZG-R24] ts_failed type=%s rc=%s fallback=MP4'%(
                   type(e).__name__,rc.group(1) if rc else '?'),flush=True)
            try:os.remove(job.ts_path)
            except OSError:pass

_RED_R23_STREAM=_R23Manager()

# R20: Shared, bounded catalog cache across Spider instances. Avoid requesting
# the same expensive native page again when switching among 52 topic tabs.
_R20_RAW_LOCK=threading.RLock()
_R20_RAW_CACHE={}
_R20_INFLIGHT={}
_R20_VIEW_LOCK=threading.RLock()
_R20_VIEWS={}
_R20_RAW_TTL=180.0
_R20_CACHE_LIMIT=6
_R20_ROWS_PER_VIEW=24
_R20_SCAN_PER_VIEW=150

# HG_R29_PUBLIC_WEB_START
# Public, anonymous official web page only; no session/cookie/key reuse.
def _r29_public_web_fallback(ref):
    """Return a verified public media URL for exactly this episode, or None."""
    import ipaddress
    import html as _html
    from urllib.parse import urlsplit
    if not isinstance(ref, dict):
        return None
    drama, episode = ref.get('d'), ref.get('c')
    if not isinstance(drama, dict) or not isinstance(episode, dict):
        return None
    def numeric_id(obj, fields):
        for key in fields:
            val = str(obj.get(key) or '').strip()
            if re.fullmatch(r'[0-9]{1,32}', val):
                return val
        return ''
    sid = numeric_id(drama, ('sourceId', 'source_id', 'series_id', 'id'))
    vid = numeric_id(episode, ('sourceId', 'videoId', 'video_id', 'vid', 'id'))
    if not sid or not vid:
        return None
    base = 'https://novelquickapp.com'
    page_url = base + '/player/' + sid + '/' + vid
    headers = {'User-Agent': 'Mozilla/5.0', 'Accept': 'text/html,application/json'}
    try:
        response = urlopen(Request(page_url, headers=headers), timeout=9)
        with response:
            effective = urlsplit(response.geturl())
            if effective.scheme != 'https' or (effective.hostname or '').lower() not in (
                'novelquickapp.com', 'www.novelquickapp.com', 'applink.novelquickapp.com'):
                return None
            mime = (response.headers.get('Content-Type') or '').lower()
            if not any(x in mime for x in ('text/html', 'application/json', 'text/plain')):
                return None
            payload = response.read(1024 * 1024 + 1)
    except Exception:
        return None
    if len(payload) > 1024 * 1024:
        return None
    text = _html.unescape(payload.decode('utf-8', 'replace'))
    # Parse structured JSON only; never scan unrelated HTML links or ads.
    candidates = []
    dec = json.JSONDecoder()
    for m in re.finditer(r'(?:window\.)?_ROUTER_DATA\s*=\s*', text):
        try:
            candidates.append(dec.raw_decode(text[m.end():].lstrip())[0])
        except Exception:
            pass
    for m in re.finditer(r'<script[^>]*type=["\']application/json["\'][^>]*>(.*?)</script>', text, re.I | re.S):
        try:
            candidates.append(json.loads(m.group(1)))
        except Exception:
            pass
    try:
        candidates.append(json.loads(text))
    except Exception:
        pass
    def valid_media(url):
        if not isinstance(url, str) or len(url) > 8192:
            return False
        url = url.strip()
        u = urlsplit(url)
        if u.scheme not in ('https', 'http') or not u.hostname or u.username or u.password:
            return False
        host = u.hostname.lower().strip('.')
        if host in ('localhost',) or host.endswith(('.local', '.internal')):
            return False
        try:
            ip = ipaddress.ip_address(host)
            if not ip.is_global:
                return False
        except ValueError:
            pass
        return ('preview' not in u.path.lower() and not u.path.lower().endswith(
            ('.html', '.htm', '.jpg', '.png', '.webp', '.gif', '.js', '.css')))
    def media_from_info(info):
        if not isinstance(info, dict):
            return None
        encrypted = info.get('encrypt_info') or info.get('encryption')
        if isinstance(encrypted, dict) and (encrypted.get('spade_a') or encrypted.get('encrypt') or encrypted.get('drm')):
            return None
        if info.get('drm') or info.get('is_encrypted'):
            return None
        for key in ('main_url', 'backup_url', 'backup_url_1', 'backup_url_2', 'backup_urls', 'url_list'):
            v = info.get(key)
            if isinstance(v, str) and valid_media(v):
                return v.strip()
            if isinstance(v, list):
                for item in v[:12]:
                    if isinstance(item, str) and valid_media(item):
                        return item.strip()
        return None
    for root in candidates[:12]:
        if not isinstance(root, dict):
            continue
        # Validate both identifiers against the same structured response.
        try:
            serialized = json.dumps(root, ensure_ascii=False, separators=(',', ':'))
        except (TypeError, ValueError):
            continue
        if not re.search(r'"(?:series_id|seriesId)"\s*:\s*"?' + re.escape(sid) + r'"?', serialized):
            continue
        if not re.search(r'"(?:vid|video_id|videoId)"\s*:\s*"?' + re.escape(vid) + r'"?', serialized):
            continue
        queue = [root]
        seen = set()
        for _ in range(300):
            if not queue:
                break
            item = queue.pop(0)
            if id(item) in seen:
                continue
            seen.add(id(item))
            if isinstance(item, dict):
                info = item.get('video_player_info')
                candidate = media_from_info(info)
                if candidate:
                    return candidate
                queue.extend(v for v in item.values() if isinstance(v, (dict, list)))
            elif isinstance(item, list):
                queue.extend(v for v in item[:30] if isinstance(v, (dict, list)))
    return None
# HG_R29_PUBLIC_WEB_END

# HG_R30_PUBLIC_WEB_START
# Public playback page fallback; never reuses tokens, cookies, or protected keys.
def _r30_public_web_fallback(ref):
    import ipaddress
    import html as _html
    from urllib.parse import urlsplit
    from urllib.error import HTTPError, URLError
    if not isinstance(ref, dict) or not isinstance(ref.get('d'), dict) or not isinstance(ref.get('c'), dict):
        return None, 'INVALID_REF'
    drama, episode = ref['d'], ref['c']
    def numeric_id(obj, fields):
        for key in fields:
            val = str(obj.get(key) or '').strip()
            if re.fullmatch(r'[0-9]{1,32}', val):
                return val
        return ''
    sid = numeric_id(drama, ('sourceId', 'source_id', 'series_id', 'id'))
    vid = numeric_id(episode, ('sourceId', 'videoId', 'video_id', 'vid', 'id'))
    if not sid or not vid:
        return None, 'ID_MISSING'
    # The public web player uses /player/{seriesID}; the old R29 probe
    # incorrectly appended a second /{videoID} path component.
    base = 'https://novelquickapp.com'
    page_url = base + '/player/' + sid
    headers = {'User-Agent': 'Mozilla/5.0', 'Accept': 'text/html,application/json'}
    try:
        with urlopen(Request(page_url, headers=headers), timeout=9) as response:
            effective = urlsplit(response.geturl())
            if effective.scheme != 'https' or (effective.hostname or '').lower() not in (
                    'novelquickapp.com', 'www.novelquickapp.com', 'applink.novelquickapp.com'):
                return None, 'REDIRECT'
            mime = (response.headers.get('Content-Type') or '').lower()
            if not any(x in mime for x in ('text/html', 'application/json', 'text/plain')):
                return None, 'CONTENT_TYPE'
            payload = response.read(1024 * 1024 + 1)
    except HTTPError as ex:
        return None, 'HTTP_%d' % int(ex.code)
    except (URLError, TimeoutError):
        return None, 'NETWORK'
    except Exception:
        return None, 'FETCH_ERROR'
    if len(payload) > 1024 * 1024:
        return None, 'PAGE_TOO_LARGE'
    text = _html.unescape(payload.decode('utf-8', 'replace'))
    candidates = []
    dec = json.JSONDecoder()
    for m in re.finditer(r'(?:window\.)?_ROUTER_DATA\s*=\s*', text):
        try:
            candidates.append(dec.raw_decode(text[m.end():].lstrip())[0])
        except Exception:
            pass
    for m in re.finditer(r'<script[^>]*type=["\']application/json["\'][^>]*>(.*?)</script>', text, re.I | re.S):
        try:
            candidates.append(json.loads(m.group(1)))
        except Exception:
            pass
    try:
        candidates.append(json.loads(text))
    except Exception:
        pass
    if not candidates:
        return None, 'NO_STRUCTURED_JSON'
    def valid_media(url):
        if not isinstance(url, str) or len(url) > 8192:
            return False
        u = urlsplit(url.strip())
        if u.scheme not in ('https', 'http') or not u.hostname or u.username or u.password:
            return False
        host = u.hostname.lower().strip('.')
        if host in ('localhost',) or host.endswith(('.local', '.internal')):
            return False
        try:
            if not ipaddress.ip_address(host).is_global:
                return False
        except ValueError:
            pass
        return 'preview' not in u.path.lower() and not u.path.lower().endswith((
            '.html', '.htm', '.jpg', '.png', '.webp', '.gif', '.js', '.css'))
    def media_from_info(info):
        if not isinstance(info, dict) or info.get('drm') or info.get('is_encrypted'):
            return None
        encrypted = info.get('encrypt_info') or info.get('encryption')
        if isinstance(encrypted, dict) and any(encrypted.get(k) for k in ('spade_a', 'encrypt', 'drm')):
            return None
        for key in ('main_url', 'backup_url', 'backup_url_1', 'backup_url_2', 'backup_urls', 'url_list'):
            v = info.get(key)
            if isinstance(v, str) and valid_media(v):
                return v.strip()
            if isinstance(v, list):
                for item in v[:12]:
                    if isinstance(item, str) and valid_media(item):
                        return item.strip()
        return None
    # Identity validation must follow the same series/episode subtree; never
    # select an unrelated URL simply because IDs appear elsewhere in the page.
    def first_id(obj, keys):
        for k in keys:
            if k in obj and isinstance(obj[k], (str, int)):
                return str(obj[k]).strip()
        return None
    series_keys = ('series_id', 'seriesId', 'book_id', 'bookId')
    video_keys = ('video_id', 'videoId', 'vid', 'item_id', 'itemId')
    for root in candidates[:12]:
        queue = [(root, False, False, 0)]
        seen = set()
        while queue and len(seen) < 500:
            obj, sid_ok, vid_ok, depth = queue.pop(0)
            if depth > 16 or id(obj) in seen:
                continue
            seen.add(id(obj))
            if isinstance(obj, dict):
                s = first_id(obj, series_keys)
                v = first_id(obj, video_keys)
                if s is not None and s != sid:
                    continue
                if v is not None and v != vid:
                    continue
                sid_ok = sid_ok or s == sid
                vid_ok = vid_ok or v == vid
                if sid_ok and vid_ok:
                    candidate = media_from_info(obj.get('video_player_info'))
                    if candidate:
                        return candidate, 'MEDIA_MATCH'
                queue.extend((child, sid_ok, vid_ok, depth+1)
                             for child in obj.values() if isinstance(child, (dict, list)))
            elif isinstance(obj, list):
                queue.extend((child, sid_ok, vid_ok, depth+1)
                             for child in obj[:50] if isinstance(child, (dict, list)))
    return None, 'NO_EPISODE_MEDIA'
# HG_R30_PUBLIC_WEB_END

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
        if self._saved_categories():return
        with self._category_lock:
            t=self._category_worker
            if t is not None and t.is_alive():pass
            elif time.time()-self._category_last_attempt<10:return
            else:
                self._category_last_attempt=time.time()
                t=threading.Thread(target=self._discover_native_categories,daemon=True,
                                   name='zg-cat-'+SOURCE)
                self._category_worker=t
                t.start()
        # Short first wait when native library is not yet cached (39MB download).
        # Avoid a permanent once-only failure; retry on entering homeContent again.
        loaded=_NATIVE is not None
        t.join(7 if loaded else 2.5)
    def homeContent(self,filter=False):
        # Display category labels immediately: SO download/initialization must not
        # hold the UI hostage or cause classes to disappear on a cold start.
        classes=[{'type_id':SOURCE,'type_name':'全部片庫'}]
        classes.extend({'type_id':SOURCE+':'+code,'type_name':label}
                       for code,label in _R16_RED_TYPE_CODES)
        classes.extend({'type_id':SOURCE+':topic:'+name,'type_name':name}
                       for name in _R16_RED_TOPICS)
        known={x['type_id'] for x in classes}
        for x in self._saved_categories():
            key=SOURCE+':'+x['id']
            if key not in known:
                known.add(key);classes.append({'type_id':key,'type_name':x['name']})
        classes.append({'type_id':SOURCE+':__categories__','type_name':'分類查詢／診斷'})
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
              'SO 網址: '+ROOT_URL+'libduanju_core_hongguo_r28.so',
              'SHA-256: '+SO_MANIFEST['libduanju_core_hongguo_r28.so'][1]]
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
    # R19: A real Android 9/ARM64-through-Houdini log captured the original
    # Go provider_hongguo_catalog.go:142 panicking after a category request.
    # Go panics from a ctypes call terminate the WHOLE TVBox process, so Python
    # try/except cannot protect the call. Never send category/query arguments
    # when browsing the 52 topic tabs or three content-type tabs.
    def _r19_safe_page(self,page):
        # At most one native call per raw page, even when the app creates several
        # spider objects. Do not start concurrent Go catalog calls for speed:
        # the original Go category implementation has crashed in an emulator.
        page=max(1,int(page))
        while True:
            with _R20_RAW_LOCK:
                now=time.monotonic()
                cached=_R20_RAW_CACHE.get(page)
                if cached and now-cached[0]<_R20_RAW_TTL:
                    return cached[1]
                event=_R20_INFLIGHT.get(page)
                if event is None:
                    event=threading.Event()
                    _R20_INFLIGHT[page]=event
                    leader=True
                else:leader=False
            if leader:break
            # Wait for an existing request. On failure it will release us and
            # one caller may retry; no simultaneous native calls are launched.
            if not event.wait(35):
                raise RuntimeError('紅果片單查詢逾時，避免重複並行請求')
        start=time.monotonic()
        try:
            data=self._native_catalog(page)
            elapsed=round((time.monotonic()-start)*1000)
            with _R20_RAW_LOCK:
                _R20_RAW_CACHE[page]=(time.monotonic(),data)
                while len(_R20_RAW_CACHE)>_R20_CACHE_LIMIT:
                    oldest=min(_R20_RAW_CACHE,key=lambda k:_R20_RAW_CACHE[k][0])
                    _R20_RAW_CACHE.pop(oldest,None)
            print('[ZG-R20] raw catalog page=%d items=%d elapsed_ms=%d' %
                  (page,len(data.get('items') or []),elapsed),flush=True)
            return data
        finally:
            with _R20_RAW_LOCK:
                _R20_INFLIGHT.pop(page,None)
                event.set()

    def _r19_record_types(self,item):
        """Use type information actually attached to this catalog item."""
        candidates=[]
        for k in ('contentType','content_type','dramaType','drama_type',
                  'sourceType','source_type','bookType','book_type',
                  'videoType','video_type','categoryId','category_id',
                  'typeId','type_id','type','category'):
            value=item.get(k)
            if isinstance(value,str):candidates.append(value.strip().lower())
        # Some lists distinguish types by their real sub-provider identifier.
        sub=item.get('source')
        if isinstance(sub,str):candidates.append(sub.strip().lower())
        codes=set()
        for v in candidates:
            if v in ('short_play','shortplay','real_drama','hongguo-real'):
                codes.add('short_play')
            elif v in ('comic_series','comicseries','hongguo-comic'):
                codes.add('comic_series')
            elif v in ('ai_series','aiseries','hongguo-ai'):
                codes.add('ai_series')
        # Do not infer a type from title, descriptions or unsupported IDs.
        return codes

    def _r19_filtered_catalog(self,page,topic=None,group=None):
        return self._r20_windowed_catalog(page,topic=topic,group=group)

    def _r20_windowed_catalog(self,page,topic=None,group=None):
        """Return at most 24 live records from at most 150 raw records.

        One UI page never makes more than ONE new native catalog request.
        Any surplus records remain available on the next UI page via its
        cursor, so limiting the first display doesn't silently discard shows.
        """
        page=max(1,int(page))
        key=(_r16_norm(topic) if topic is not None else '', group or '')
        with _R20_VIEW_LOCK:
            now=time.monotonic()
            state=_R20_VIEWS.get(key)
            if state is None or now-state['created']>_R20_RAW_TTL:
                state={'created':now,'views':{},'next':{1:(1,0)}}
                _R20_VIEWS[key]=state
            if page in state['views']:
                return state['views'][page]
            # For jumps or re-created Spider instances, rebuild only the
            # missing cursor windows, reusing cached raw pages where possible.
            for idx in range(1,page+1):
                if idx in state['views']:continue
                cursor=state['next'].get(idx)
                if cursor is None:
                    return {'items':[],'page':page,'hasMore':False}
                native_page,offset=cursor
                data=self._r19_safe_page(native_page)
                raw_items=data.get('items') or []
                if not isinstance(raw_items,list):raise RuntimeError('items 非 list')
                found=[];seen=set();missing_tags=0;unknown_types=0
                scanned=0;i=offset
                wanted=_r16_norm(topic) if topic is not None else None
                # Output only a first screenful. No full-page serialization,
                # multiple-provider scans, or native topic/category requests.
                while i<len(raw_items) and scanned<_R20_SCAN_PER_VIEW and len(found)<_R20_ROWS_PER_VIEW:
                    item=raw_items[i];i+=1;scanned+=1
                    if not isinstance(item,dict):continue
                    if topic is not None:
                        tags=_r16_record_labels(item)
                        if not tags:missing_tags+=1
                        if wanted not in tags:continue
                    if group is not None:
                        types=self._r19_record_types(item)
                        if not types:unknown_types+=1
                        if group not in types:continue
                    ident=_string(item,'sourceId','id','title','name')
                    if not ident or ident in seen:continue
                    seen.add(ident);found.append(item)
                if i<len(raw_items):
                    next_cursor=(native_page,i)
                elif _r16_has_more(data):
                    next_cursor=(native_page+1,0)
                else:
                    next_cursor=None
                res={'items':found,'page':idx,'hasMore':next_cursor is not None,
                     'r16MissingTags':missing_tags,'r19UnknownTypes':unknown_types,
                     'r20RawPage':native_page,'r20Scanned':scanned}
                state['views'][idx]=res
                if next_cursor is not None:state['next'][idx+1]=next_cursor
                print('[ZG-R20] view=%d native=%d offset=%d scanned=%d shown=%d hasMore=%s' %
                      (idx,native_page,offset,scanned,len(found),bool(next_cursor)),flush=True)
            # A few recent genre filters, not 52 full copies, retained in RAM.
            if len(_R20_VIEWS)>12:
                oldest=min(_R20_VIEWS,key=lambda k:_R20_VIEWS[k]['created'])
                if oldest!=key:_R20_VIEWS.pop(oldest,None)
            return state['views'][page]

    def _r16_topic_catalog(self,topic,page):
        # R19 deliberately never calls native catalog(category=...,query=...).
        return self._r19_filtered_catalog(page,topic=topic)

    def categoryContent(self,tid,pg,filter=False,extend=None):
        try:page=max(1,int(pg or 1))
        except Exception:page=1
        tid=str(tid or '')
        if tid==SOURCE+':__categories__':
            text=self._diag()
            v='ZGDIAG.'+_pack({'report':text})
            return {'list':[{'vod_id':v,'vod_name':'原生分類／接口診斷','vod_pic':'','vod_remarks':'點入查看'}],
                    'page':1,'pagecount':1,'limit':1,'total':1}
        if tid!=SOURCE and not tid.startswith(SOURCE+':'):
            return {'list':[],'page':page,'pagecount':page,'limit':0,'total':0,'msg':'跨來源分類已阻止'}
        cat=tid[len(SOURCE)+1:] if ':' in tid else ''
        try:
            if cat.startswith('topic:'):
                label=cat[6:]
                if label not in _R16_RED_TOPICS:
                    return {'list':[],'page':page,'pagecount':page,
                            'limit':0,'total':0,'msg':'未知紅果題材，拒絕錯誤分類'}
                data=self._r16_topic_catalog(label,page)
            else:
                if cat in dict(_R16_RED_TYPE_CODES):
                    data=self._r19_filtered_catalog(page,group=cat)
                elif cat:
                    # A saved category ID may be genuine, but this particular
                    # Go ARM64 build has a fatal category path. Refuse to call
                    # it from the player process until the native bug is fixed.
                    return {'list':[],'page':page,'pagecount':page,'limit':0,
                            'total':0,'msg':'原生細分類查詢存在崩潰風險，暫停直接呼叫；全部片庫可正常使用'}
                else:
                    data=self._r20_windowed_catalog(page)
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
                            'vod_pic':_pic(d),
                            'vod_remarks':('共%s集'%ep_hint) if ep_hint else ''})
            has_more=data.get('hasMore',False)
            if isinstance(has_more,str):has_more=has_more.lower()=='true'
            if (cat.startswith('topic:') or cat in dict(_R16_RED_TYPE_CODES)) and not out and not has_more:
                reason='目前一般片單未找到符合此細分類的影片'
                if data.get('r16MissingTags'):
                    reason+='；部分原生影片沒有題材標籤'
                if data.get('r19UnknownTypes'):
                    reason+='；部分原生影片沒有內容類型 ID'
                return {'list':[],'page':page,'pagecount':page,
                        'limit':0,'total':0,'msg':reason}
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
            _RED_R23_STREAM.register_sequence(drama,chapters,route_count)
            return {'list':[{'vod_id':vid,
                             'vod_name':_string(metadata,'title','name') or _string(drama,'title','name') or '短劇',
                             'vod_pic':_pic(metadata) or _pic(drama),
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
            dat=_unpack(p[4:]);route=int(dat.get('r',0))
            if str(flag or '').startswith('線路'):
                try:route=int(str(flag)[2:])-1
                except Exception:pass
            route=max(0,min(9,route))
            with _SYNC:
                now=getattr(time,'time_ns',None)
                candidate=now() if callable(now) else int(time.time()*1000000000)
                _SEQ=max(_SEQ+1,candidate)
                seq=_SEQ
            _RED_R23_STREAM.switch_to(dat)
            req={'action':'resolve','source':_string(dat['d'],'source') or SOURCE,
                 'drama':dat['d'],'chapter':dat['c'],'index':int(dat['i']),
                 'quality':0,'route':route,'sequence':seq}
            started=time.monotonic()
            cached=_RED_R23_STREAM.take_resolved(dat)
            try:
                data=cached if cached is not None else _native(req)
            except Exception as first:
                if 'context canceled' in str(first).lower() and time.monotonic()-started<2:
                    with _SYNC:
                        now=getattr(time,'time_ns',None)
                        _SEQ=max(_SEQ+1,now() if callable(now) else int(time.time()*1000000000))
                        req['sequence']=_SEQ
                    data=_native(req)
                else:raise
            print('[ZG-R25] native resolve elapsed_ms=%d' % round((time.monotonic()-started)*1000),flush=True)
            if not isinstance(data,dict):raise RuntimeError('resolve 未回傳資料')
            count=data.get('routeCount')
            if count is not None:
                try:
                    if route>=int(count):raise RuntimeError('原生僅有 %s 條線路'%count)
                except ValueError:pass
            url=str(data.get('url') or '')
            if not url.startswith(('https://','http://')):
                raise RuntimeError('原生核心未提供有效播放 URL')
            hdr=data.get('headers') or {}
            if not isinstance(hdr,dict):hdr={}
            key=data.get('decryptionKey') or data.get('key')
            if key:
                # R22 never waits for a full episode inside playerContent.
                # A finished R17 clear MP4 remains the fastest and most stable
                # option. Otherwise remux to MPEG-TS asynchronously for MPV.
                ready=_r22_cache_mp4(url,dat)
                if ready:
                    print('[ZG-R25] finished-MP4 cache hit',flush=True)
                    _RED_R23_STREAM.prewarm_next(dat)
                    return {'parse':0,'url':'file://'+ready,'header':{},'format':'video/mp4'}
                local_url=_RED_R23_STREAM.start(url,key,hdr,dat)
                print('[ZG-R25] async playback handoff ms=%d' %
                      round((time.monotonic()-started)*1000),flush=True)
                return {'parse':0,'url':local_url,'header':{},'format':'video/mp4'}
            result={'parse':0,'url':url,'header':hdr}
            path=urlparse(url).path.lower()
            if path.endswith(('.mp4','.m4v','.mov')):result['format']='video/mp4'
            elif path.endswith('.m3u8'):result['format']='application/x-mpegURL'
            elif path.endswith('.mpd'):result['format']='application/dash+xml'
            return result
        except Exception as e:
            # Never leak URLs, decryption keys or cookies to the player UI.
            # HG_R29_HANDLER_START
            # HG_R30_HANDLER_START
            try:
                public_url, public_status = _r30_public_web_fallback(locals().get('dat'))
                if public_url:
                    path = urlparse(public_url).path.lower()
                    result = {'parse': 0, 'url': public_url,
                              'header': {}}
                    if path.endswith('.m3u8'):
                        result['format'] = 'application/x-mpegURL'
                    elif path.endswith('.mp4'):
                        result['format'] = 'video/mp4'
                    return result
            except Exception:
                public_status = 'FALLBACK_EXCEPTION'
            # Visible diagnostic label proves this specific Python branch was executed.
            # The native core's original error is preserved after the sanitized label.
            e = RuntimeError('[HG-R30:%s] %s' % (str(public_status)[:40], str(e)))
            # HG_R30_HANDLER_END
            try:
                # Only after the native resolve fails, try a public unauthenticated page.
                # Never bypass official authorization or DRM.
                public_url = _r29_public_web_fallback(locals().get('dat'))
                if public_url:
                    print('[HG-R29] Public web episode identity matched', flush=True)
                    public_path = urlparse(public_url).path.lower()
                    media_type = ('application/x-mpegURL' if public_path.endswith('.m3u8')
                                  else 'video/mp4' if public_path.endswith('.mp4') else '')
                    output = {'parse': 0, 'url': public_url,
                              'header': {'Referer': 'https://novelquickapp.com/'}}
                    if media_type: output['format'] = media_type
                    return output
            except Exception:
                pass
            # HG_R29_HANDLER_END
            msg=str(e)
            prior_url=locals().get('url')
            if prior_url:msg=msg.replace(str(prior_url),'[URL]')
            if 'key' in locals() and key:msg=msg.replace(str(key),'[KEY]')
            return {'parse':1,'url':'','header':{},'msg':'紅果 R25 播放失敗：'+msg[:240]}
    def searchContent(self,key,quick=False,pg='1'):
        try:
            page=max(1,int(pg or 1))
            data=self._native_catalog(page,query=str(key or '').strip())
            out=[]
            for d in (data.get('items') or []):
                if isinstance(d,dict):
                    d=dict(d);d['source']=_string(d,'source') or SOURCE
                    out.append({'vod_id':'ZG.'+_pack(d),'vod_name':_string(d,'title','name') or '未命名影片',
                                'vod_pic':_pic(d),'vod_remarks':'搜尋'})
            return {'list':out,'page':page,'pagecount':page+int(bool(data.get('hasMore'))),'limit':len(out),'total':len(out)}
        except Exception as e:return {'list':[],'page':1,'pagecount':1,'limit':0,'total':0,'msg':str(e)[:200]}
    def localProxy(self,params):return [404,'text/plain','not implemented']
