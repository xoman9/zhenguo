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

SOURCE = 'shuangguoai'
SITE_NAME = '爽果AI'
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

_ZG_COOLDOWN=0.0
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

# R3: native source error remains explicit; no spoofed pages or TLS bypass.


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
        self._ensure_native_categories()
        # Display only native-verified category IDs recovered at runtime.
        classes=[{'type_id':SOURCE,'type_name':'全部片庫'}]
        classes.extend({'type_id':SOURCE+':'+x['id'],'type_name':x['name']}
                       for x in self._visible_categories())
        classes.append({'type_id':SOURCE+':__categories__','type_name':'分類查詢／診斷'})
        return {'class':classes,'filters':{}}
    def homeVideoContent(self):return {'list':[]}
    def _native_catalog(self,page=1,category='',query=''):
        req={'action':'catalog','source':SOURCE,'page':max(1,int(page))}
        if category:req['category']=category
        if query:req['query']=query
        # Distinguish upstream outages from parser, SO and catalog failures.
        # Every action is still executed by the original signed Go core.
        global _ZG_COOLDOWN
        try:
            if SOURCE=='guazi' and time.time() < _ZG_COOLDOWN:
                raise RuntimeError('瓜子來源回傳 HTTP 403；請等待 60 秒後再重試（不會連續觸發限制）')
            data=_native(req)
        except Exception as exc:
            e=str(exc)
            if SOURCE=='guazi' and ('403' in e or '60秒' in e or '60 秒' in e):
                _ZG_COOLDOWN=max(_ZG_COOLDOWN,time.time()+60)
                raise RuntimeError('來源 HTTP 403（拒絕／頻率限制），已暫停重試 60 秒，需由來源端恢復或授權') from exc
            if SOURCE=='miguo' and ('certificate' in e.lower() or 'x509' in e.lower()):
                raise RuntimeError('來源 TLS 憑證鏈不受信任；保持驗證，需來源站更新有效憑證：'+e[:120]) from exc
            if SOURCE=='wuguo' and ('404' in e or 'not found' in e.lower()):
                raise RuntimeError('原版伍果 www.duanju55.com 回 HTTP 404，原生接口目前失效，需要有效新接口：'+e[:120]) from exc
            if SOURCE=='shuangguoai' and ('不包含此站源' in e or 'not include' in e.lower()):
                raise RuntimeError('目前 APK 核心沒有爽果AI 來源，不能用其他站源冒充；需支援此來源的原版核心') from exc
            if SOURCE=='rebo' and ('EOF' in e or 'timeout' in e.lower()):
                raise RuntimeError('熱播上游 http://v.rbotv.cn 拒絕／中斷 HTTP POST，請確認伺服器及網路連通性：'+e[:120]) from exc
            raise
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
            arr=data.get('items') or []
            _zg_fast_snapshot = bool(data.get('_zg_fast_snapshot', False))
            _zg_fast_snapshot_count = len(arr) if _zg_fast_snapshot else 0
            if _zg_fast_snapshot:
                _zg_fast_pos = (page - 1) * 24
                arr = arr[_zg_fast_pos:_zg_fast_pos + 24]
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
            has_more = (_zg_fast_snapshot and page * 24 < _zg_fast_snapshot_count) or data.get('hasMore', False)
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
                                'vod_pic':_pic(d),'vod_remarks':'搜尋'})
            return {'list':out,'page':page,'pagecount':page+int(bool(data.get('hasMore'))),'limit':len(out),'total':len(out)}
        except Exception as e:return {'list':[],'page':1,'pagecount':1,'limit':0,'total':0,'msg':str(e)[:200]}
    def localProxy(self,params):return [404,'text/plain','not implemented']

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
