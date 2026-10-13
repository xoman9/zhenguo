# -*- coding: utf-8 -*-
"""Extract VERIFIED provider-specific category IDs via original Android core.
No imaginary category IDs, account bypass, DRM edits, or cross-source fallbacks.
Run: python tools/extract_all_categories.py  (64-bit Android Python preferred)
"""
from pathlib import Path
import csv, json, sys, importlib.util, traceback, time
ROOT=Path(__file__).resolve().parents[1]


def load_module(name, path):
    spec=importlib.util.spec_from_file_location('zg_export_'+str(name),str(path))
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run():
    cfg=json.loads((ROOT/'zhenguo.json').read_text(encoding='utf8'))
    mapper=json.loads((ROOT/'py_filename_map.json').read_text(encoding='utf8'))['sources']
    results=[]
    start=time.time()
    for i,site in enumerate(cfg['sites'],1):
        source=site['ext'].split('source=',1)[-1]
        name=site['name']
        row={'source':source,'name':name,'categories':[],'status':'pending','error':''}
        try:
            mod=load_module(i,ROOT/'py'/mapper[source])
            spider=mod.Spider()
            native_err=''
            try:
                raw=mod._native({'action':'categories','source':source})
                spider._store_categories(raw)
            except Exception as e:
                native_err=str(e)[:500]
            saved=spider._saved_categories()
            if not saved:
                try:
                    cat=spider._native_catalog(1)
                    spider._store_categories(cat,from_catalog=True)
                    saved=spider._saved_categories()
                except Exception as e:
                    row['error']=str(e)[:500]
            row['categories']=saved
            row['status']='verified' if saved else 'no_verified_categories'
            if not saved and not row['error']:row['error']=native_err
        except Exception as e:
            row['status']='error';row['error']=str(e)[:500]
        results.append(row)
        print('[%02d/%02d] %-16s %s (%d categories)' %
              (i,len(cfg['sites']),name,row['status'],len(row['categories'])),flush=True)
    out=ROOT/'category_exports'
    out.mkdir(parents=True,exist_ok=True)
    (out/'zhenguo_categories_all.json').write_text(json.dumps({
        'version':'R5','verification':'Only real native responses; no inferred provider category IDs',
        'elapsed_seconds':round(time.time()-start,1),'sites':results},ensure_ascii=False,indent=2)+'\n',encoding='utf8')
    with (out/'zhenguo_categories_all.csv').open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.writer(f)
        w.writerow(['頻道','來源代碼','分類名稱','原生分類ID','結果','錯誤'])
        for row in results:
            if row['categories']:
                for c in row['categories']:
                    w.writerow([row['name'],row['source'],c['name'],c['id'],row['status'],''])
            else:
                w.writerow([row['name'],row['source'],'','','待實機確認' if row['status']!='verified' else row['status'],row['error']])
    print('Finished:',len(results),'channels; verified:',sum(x['status']=='verified' for x in results))
    print('JSON:',out/'zhenguo_categories_all.json')
    print('CSV: ',out/'zhenguo_categories_all.csv')

if __name__=='__main__':
    run()
