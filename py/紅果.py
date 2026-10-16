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

SOURCE = 'hongguo'
SITE_NAME = '紅果'
ROOT_URL = 'https://gitlab.com/xoman9/zhenguo/-/raw/main/native/arm64-v8a/'
SO_MANIFEST = {
    'libduanju_core.so': (37813728, '2e576735cacd1705b8c33d461e4c24b5b91a2b87c4d74231fecbadaba9cc95a4'),
    'libc++_shared.so': (1304848, '35e56d209d7f28a79bf1e263cbf1e4bafc5038448dea0a954cba0423a28f0f6b'),
}
_SYNC = threading.RLock()
_NATIVE = None
_SEQ = int(time.time() * 1000000)


def _is_android_runtime():
    # Termux / embedded Android Python often reports sys.platform == "linux".
    # Android Bionic presence matters more than the Python platform string.
    return bool(sys.platform.startswith('android')
                or os.environ.get('ANDROID_ROOT')
                or os.path.isfile('/system/bin/getprop')
                or os.path.isfile('/system/bin/linker64')
                or os.path.isfile('/system/bin/linker'))


def _python_bits():
    # The ARMv8 CPU can execute 32-bit Python.  AArch64 ELF requires a
    # 64-bit PROCESS, not merely a 64-bit-capable CPU.
    return ctypes.sizeof(ctypes.c_void_p) * 8


def _is_android_arm64():
    mach=platform.machine().lower().replace('_','-')
    is_arm=(mach in ('aarch64','arm64','arm64-v8a','armv8','armv8l','armv8-a')
            or mach.startswith('armv8'))
    return bool(_is_android_runtime() and _python_bits()==64 and is_arm)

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
    if not _is_android_arm64():
        raise RuntimeError('載入 .so 需 Android ARM64 64 位元 Python；目前 %s / %s / %d 位元'%(sys.platform,platform.machine(),_python_bits()))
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



# Native bridge is optional. Do not confuse Android users with Windows ADB
# commands, and do not equate an ARMv8 CPU with a 64-bit Python process.
def _bridge_native(req):
    from urllib.error import URLError, HTTPError
    port=int(os.environ.get('ZHENGUO_BRIDGE_PORT','39128'))
    if not 1 <= port <= 65535:raise RuntimeError('非法橋接連接埠')
    url='http://127.0.0.1:%d/api'%port
    payload=json.dumps({'request':req},ensure_ascii=False,separators=(',',':')).encode('utf8')
    try:
        request=Request(url,data=payload,headers={'Content-Type':'application/json; charset=utf-8',
                                                    'User-Agent':'zhenguo/0.2.248-R4'},method='POST')
        with urlopen(request,timeout=180) as response:
            raw=response.read(8*1024*1024+1)
        if len(raw)>8*1024*1024:raise RuntimeError('Android 橋接回應過大')
        result=json.loads(raw.decode('utf8'))
    except (OSError,URLError,HTTPError,ValueError) as e:
        env='Android' if _is_android_runtime() else sys.platform
        msg='目前 Python 環境：%s / %s / %d 位元；Android ARM64 .so 需要 Android 64 位元 Python。'%(env,platform.machine(),_python_bits())
        if _is_android_runtime():
            if _python_bits()==32:
                msg+='目前是 32 位元 Python，無法直接載入 64 位元 .so；請改用 64 位元的播放器/PythonLoader。'
            else:
                msg+='執行架構未被確認為 ARM64，不能直接載入此 .so。'
            msg+='若已另外在同一台 Android 的 64 位元 Termux 啟動 tools/zhenguo_android_bridge.py，可用 127.0.0.1:%d；同機 Android 不需 Windows adb forward。'%port
        else:
            msg+='需要在 ARM64 Android 啟動 tools/zhenguo_android_bridge.py；若 Python 位於 Windows 電腦，才需要 Windows adb forward tcp:%d tcp:%d。'%(port,port)
        raise RuntimeError(msg+'本機橋接 127.0.0.1:%d 連線失敗：%s'%(port,e))
    if not isinstance(result,dict) or result.get('ok') is not True:
        raise RuntimeError('Android 橋接原生接口：'+str(result.get('error') if isinstance(result,dict) else '回應格式錯誤')[:450])
    return result.get('data')

def _native(req):
    if not _is_android_arm64():
        return _bridge_native(req)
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



# R36 isolated HongguoTV 0.1.12 experimental fallback for PLAYBACK ONLY.
# Keep the zhenguo catalog/detail provider and shared core untouched.
_HG_TV_SO_NAME = 'libduanju_hongguotv_0112.so'
_HG_TV_SO_SIZE = 15523632
_HG_TV_SO_SHA = '7ea17def5cc0d66b0d9814531715a2bbe54e53528d2641c7e08b29e00870450a'
_HG_TV_LIB = None
_HG_TV_LOCK = threading.RLock()

def _hg_r36_log(message):
    try:
        p = os.path.join(_cache_dir(), 'hongguo_r36.log')
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p,'a',encoding='utf-8') as f:
            f.write(time.strftime('%Y-%m-%d %H:%M:%S')+' '+str(message)[:650]+'\n')
    except Exception:
        pass

def _hg_r36_load():
    global _HG_TV_LIB
    if _HG_TV_LIB is not None:
        return _HG_TV_LIB
    with _HG_TV_LOCK:
        if _HG_TV_LIB is not None:
            return _HG_TV_LIB
        paths = [
            os.path.join(os.path.dirname(__file__), '..', 'native', 'arm64-v8a', _HG_TV_SO_NAME),
            '/storage/emulated/0/oktv/native/arm64-v8a/'+_HG_TV_SO_NAME,
            '/storage/emulated/0/zhenguo/native/arm64-v8a/'+_HG_TV_SO_NAME,
        ]
        source = next((p for p in paths if os.path.isfile(p)), None)
        if not source:
            # Online-pack deployment: fetch only the hash-pinned standalone red-fruit core.
            online = ROOT_URL + _HG_TV_SO_NAME
            download_dir=os.path.join(_cache_dir(),'hongguo_r36')
            os.makedirs(download_dir,exist_ok=True)
            source=os.path.join(download_dir,_HG_TV_SO_NAME)
            if not os.path.isfile(source) or os.stat(source).st_size!=_HG_TV_SO_SIZE:
                temp=source+'.part'
                h=hashlib.sha256()
                count=0
                try:
                    with urlopen(Request(online,headers={'User-Agent':'zhenguo/0.2.248'}),timeout=30) as response,open(temp,'wb') as f:
                        if urlparse(response.geturl()).scheme.lower()!='https':
                            raise RuntimeError('SO redirect not HTTPS')
                        for buf in iter(lambda:response.read(1024*1024),b''):
                            count+=len(buf)
                            if count>_HG_TV_SO_SIZE:raise RuntimeError('SO exceeds pinned size')
                            h.update(buf);f.write(buf)
                    if count!=_HG_TV_SO_SIZE or h.hexdigest()!=_HG_TV_SO_SHA:
                        raise RuntimeError('SO online signature mismatch')
                    os.chmod(temp,0o500)
                    os.replace(temp,source)
                finally:
                    try:os.remove(temp)
                    except OSError:pass
        if os.stat(source).st_size != _HG_TV_SO_SIZE:
            raise RuntimeError('R36 isolated SO size mismatch')
        # Hash streamed to avoid large allocation on Android.
        digest=hashlib.sha256()
        with open(source,'rb') as f:
            for buf in iter(lambda:f.read(1024*1024),b''):
                digest.update(buf)
        if digest.hexdigest() != _HG_TV_SO_SHA:
            raise RuntimeError('R36 isolated SO hash mismatch')
        dst_dir=os.path.join(_cache_dir(),'hongguo_r36')
        os.makedirs(dst_dir,exist_ok=True)
        dst=os.path.join(dst_dir,_HG_TV_SO_NAME)
        if not os.path.isfile(dst) or os.stat(dst).st_size!=_HG_TV_SO_SIZE:
            tmp=dst+'.tmp'
            with open(source,'rb') as inp,open(tmp,'wb') as output:
                for buf in iter(lambda:inp.read(1024*1024),b''):
                    output.write(buf)
            os.chmod(tmp,0o500)
            os.replace(tmp,dst)
        lib=ctypes.CDLL(dst)
        lib.DuanjuRequest.argtypes=[ctypes.c_char_p]
        lib.DuanjuRequest.restype=ctypes.c_void_p
        lib.DuanjuFree.argtypes=[ctypes.c_void_p]
        lib.DuanjuFree.restype=None
        _HG_TV_LIB=lib
        _hg_r36_log('SO loaded '+dst)
        return lib

def _hg_r36_call(req):
    lib=_hg_r36_load()
    raw=json.dumps(req,ensure_ascii=False,separators=(',',':')).encode('utf8')
    with _HG_TV_LOCK:
        ptr=lib.DuanjuRequest(raw)
        if not ptr:
            raise RuntimeError('DuanjuRequest returned NULL')
        try:
            text=ctypes.string_at(ptr).decode('utf-8','replace')
        finally:
            lib.DuanjuFree(ptr)
    obj=json.loads(text)
    if isinstance(obj,dict) and obj.get('ok') is False:
        raise RuntimeError(str(obj.get('error','unknown native error'))[:200])
    return obj.get('data',obj) if isinstance(obj,dict) else obj

def _hg_r36_try_resolve(req):
    # Experimental; this APK core previously returned not-ready to bare commands.
    # Initialize once per invocation, then try the exact same resolver request.
    _hg_r36_log('resolve fallback start')
    try:
        directory=os.path.join(_cache_dir(),'hongguo_r36','core_data')
        os.makedirs(directory,exist_ok=True)
        try:
            init=_hg_r36_call({'action':'initialize','directory':directory})
            _hg_r36_log('initialize '+str(init)[:180])
        except Exception as e:
            _hg_r36_log('initialize error '+str(e)[:180])
        data=_hg_r36_call(req)
        if isinstance(data,dict) and isinstance(data.get('url'),str) and data['url'].startswith(('http://','https://')):
            _hg_r36_log('resolve success')
            return data
        _hg_r36_log('resolve empty '+str(data)[:240])
    except Exception as e:
        _hg_r36_log('resolve exception '+str(e)[:300])
    return None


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
        """Read categories fetched from the real native provider, never guessed."""
        path=os.path.join(_cache_dir(),'categories_'+SOURCE+'.json')
        try:
            with open(path,'r',encoding='utf8') as f:out=json.load(f)
            if not isinstance(out,list):return []
            return [x for x in out if isinstance(x,dict) and x.get('id') and x.get('name')][:200]
        except (OSError,ValueError,TypeError):return []
    def _category_groups(self,obj,from_catalog=False):
        """Recognize common native categories response envelopes, not movie rows."""
        keys=('categories','categoryList','category_list','categorys',
              'types','typeList','type_list','classes','class','genres',
              'genreList','tags','tagList','filters','subCategories',
              'subcategories','channels','channelsList')
        wrapper=('data','result','payload','response','body')
        queue=[(obj,0,False)];seen=set();groups=[]
        while queue and len(seen)<90:
            cur,depth,inside=queue.pop(0)
            if depth>5 or id(cur) in seen:continue
            seen.add(id(cur))
            if isinstance(cur,list):
                if not from_catalog or inside:groups.append(cur)
                for item in cur[:20]:
                    if isinstance(item,dict) and any(k in item for k in keys):
                        queue.append((item,depth+1,inside))
            elif isinstance(cur,dict):
                for k in keys:
                    v=cur.get(k)
                    if isinstance(v,list):groups.append(v)
                    elif isinstance(v,dict):queue.append((v,depth+1,True))
                # 'list'/'items' are accepted only for responses to the category action.
                if not from_catalog or inside:
                    for k in ('list','items','rows','records'):
                        v=cur.get(k)
                        if isinstance(v,list):groups.append(v)
                for k in wrapper:
                    v=cur.get(k)
                    if isinstance(v,(dict,list)):queue.append((v,depth+1,inside))
        return groups
    def _store_categories(self,obj,from_catalog=False):
        groups=self._category_groups(obj,from_catalog=from_catalog)
        categories=[];seen=set()
        for group in groups:
            for item in group[:250]:
                if not isinstance(item,dict):continue
                # Do not misinterpret a list of dramas as a category list.
                if any(k in item for k in ('chapters','episodes','episodeCount',
                      'playUrl','videoUrl','dramaId','vod_id','sourceId')):continue
                ident=_string(item,'categoryId','category_id','type_id','typeId',
                              'id','slug','value','code','cid','tid','genreId','tagId')
                name=_string(item,'categoryName','category_name','type_name',
                             'typeName','name','title','label','text','displayName')
                if not ident or not name or len(ident)>100 or len(name)>80:continue
                if ident in (SOURCE,'all','ALL','-1') or ident in seen:continue
                if not re.search(r'[^\s\d]',name):continue
                seen.add(ident);categories.append({'id':ident,'name':name})
                if len(categories)>=200:break
            if len(categories)>=200:break
        if not categories:return 0
        dest=os.path.join(_cache_dir(),'categories_'+SOURCE+'.json')
        os.makedirs(os.path.dirname(dest),exist_ok=True)
        tmp=dest+'.tmp'
        try:
            with open(tmp,'w',encoding='utf8') as f:
                json.dump(categories,f,ensure_ascii=False)
            os.replace(tmp,dest)
        finally:
            try:os.remove(tmp)
            except OSError:pass
        return len(categories)
    def _auto_load_categories(self):
        """Discover once on entry; cache failed probes briefly to avoid retry storms."""
        categories=self._saved_categories()
        marker=os.path.join(_cache_dir(),'categories_'+SOURCE+'_probe.json')
        now=time.time(); last=0.0
        try:
            with open(marker,'r',encoding='utf8') as f:
                last=float(json.load(f).get('checked',0))
        except (OSError,ValueError,TypeError,OverflowError):pass
        ttl=86400 if categories else 600
        if now-last<ttl:return categories
        # Native categories is preferred; catalog metadata is a second option.
        # Failure must never disable the site's normal all-videos route.
        try:
            try:
                result=_native({'action':'categories','source':SOURCE})
                if self._store_categories(result):return self._saved_categories()
            except Exception as e:
                self._category_error=str(e)[:250]
            # Some providers embed a category list in their catalog response.
            try:
                result=self._native_catalog(1)
                if self._store_categories(result,from_catalog=True):
                    return self._saved_categories()
            except Exception as e:
                self._category_error=str(e)[:250]
        finally:
            # Best-effort probe state; don't fail homeContent if storage is readonly.
            try:
                os.makedirs(os.path.dirname(marker),exist_ok=True)
                tmp=marker+'.tmp'
                with open(tmp,'w',encoding='utf8') as f:json.dump({'checked':now},f)
                os.replace(tmp,marker)
            except (OSError,ValueError):pass
        return categories
    def homeContent(self,filter=False):
        classes=[{'type_id':SOURCE,'type_name':'全部片庫'}]
        classes.extend({'type_id':SOURCE+':'+x['id'],'type_name':x['name']}
                       for x in self._auto_load_categories())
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
              'SO API: DuanjuRequest + DuanjuFree',
              'SO 網址: '+ROOT_URL+'libduanju_core.so',
              'SHA-256: '+SO_MANIFEST['libduanju_core.so'][1]]
        try:
            if _is_android_arm64():
                lib,path=_load_native()
                rows.append('SO: PASS '+path)
                _initialize();rows.append('initialize: PASS')
            else:
                rows.append('SO: external Android bridge required for this Python process')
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
            if page==1 and not cat:
                try:self._store_categories(data,from_catalog=True)
                except (OSError,ValueError,TypeError):pass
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
            primary_error=None
            try:
                data=_native(req)
            except Exception as primary_exc:
                primary_error=str(primary_exc)
                data=None
            if not isinstance(data,dict) or not str(data.get('url') or '').startswith(('https://','http://')):
                _hg_r36_log('primary resolve empty '+str(primary_error or data)[:260])
                fallback=_hg_r36_try_resolve(req)
                if isinstance(fallback,dict):data=fallback
            if not isinstance(data,dict):
                raise RuntimeError('resolve 無有效回傳內容; 原版錯誤='+str(primary_error)[:160])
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
                                'vod_pic':_pic(d),'vod_remarks':'搜尋'})
            return {'list':out,'page':page,'pagecount':page+int(bool(data.get('hasMore'))),'limit':len(out),'total':len(out)}
        except Exception as e:return {'list':[],'page':1,'pagecount':1,'limit':0,'total':0,'msg':str(e)[:200]}
    def localProxy(self,params):return [404,'text/plain','not implemented']
