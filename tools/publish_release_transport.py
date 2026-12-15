#!/usr/bin/env python3
"""Publish a byte-verified, uncompressed GitHub Release transport for the existing 52 scripts."""
import concurrent.futures as cf
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
from urllib.parse import unquote, urlsplit
from urllib.request import Request, urlopen

ROOT=Path(__file__).resolve().parents[1]
STAGE=ROOT/".transport-staging"
RAW="https://raw.githubusercontent.com/xoman9/zhenguo/main/"
TAG="zhenguo-python-transport-v1"
ASSET="https://github.com/xoman9/zhenguo/releases/download/"+TAG+"/"
CFG=ROOT/"zhenguo.json"
BACKUP=ROOT/"zhenguo-raw.json"

def prepare():
    source=json.loads(CFG.read_bytes())
    assert len(source["sites"])==52, "Expected all 52 sites"
    if STAGE.exists(): shutil.rmtree(STAGE)
    STAGE.mkdir()
    final=json.loads(CFG.read_bytes())
    manifest={}
    for site in final["sites"]:
        key=site["key"]
        assert re.fullmatch(r"[a-zA-Z0-9_.-]+",key),key
        assert site["api"].startswith(RAW+"py/"),site["api"]
        p=ROOT/unquote(site["api"][len(RAW):])
        assert p.is_file() and p.suffix==".py", str(p)
        fn=key+".py"
        assert fn not in manifest
        body=p.read_bytes()
        compile(body,str(p),"exec")
        (STAGE/fn).write_bytes(body)
        manifest[fn]={"path":str(p.relative_to(ROOT)),"size":len(body),"sha256":hashlib.sha256(body).hexdigest()}
        site["api"]=ASSET+fn
    body=(json.dumps(final,ensure_ascii=False,indent=2)+"\n").encode()
    (STAGE/"zhenguo.json").write_bytes(body)
    manifest["zhenguo.json"]={"path":"generated interface","size":len(body),"sha256":hashlib.sha256(body).hexdigest()}
    (STAGE/"verification.json").write_text(json.dumps(manifest,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
    print("Prepared", len(manifest), "immutable assets")

def fetch_verify(name, expected, encoding):
    last=None
    # If release CDN has not yet propagated, allow bounded retries.
    for attempt in range(3):
        try:
            req=Request(ASSET+name,headers={"Accept-Encoding":encoding,"User-Agent":"zhenguo-release-verification/1.0"})
            with urlopen(req,timeout=30) as r:
                body=r.read(expected["size"]+1)
                header=r.headers.get("Content-Length")
                content_encoding=r.headers.get("Content-Encoding","identity")
                final_host=urlsplit(r.geturl()).hostname
                result={"status":r.status,"content_length":header,"content_encoding":content_encoding,
                        "bytes":len(body),"sha256":hashlib.sha256(body).hexdigest(),"final_host":final_host}
                result["verified"]=(r.status==200 and content_encoding in ("","identity") and header is not None and header.isdigit()
                                    and int(header)==expected["size"]==len(body) and result["sha256"]==expected["sha256"])
                if result["verified"]: return result
                last=result
        except Exception as exc:
            last={"verified":False,"error":str(exc)[:200]}
        if attempt<2: time.sleep(2)
    return last

def publish():
    prepare()
    files=[str(p) for p in sorted(STAGE.iterdir()) if p.name!="verification.json"]
    subprocess.run(["gh","release","create",TAG,"--prerelease","--latest=false","--title","Zhenguo Python interface transport v1",
                    "--notes","Uncompressed, SHA-256-verified mirrors of the existing 52 Python interface files; no APK release.",*files],check=True)
    manifest=json.loads((STAGE/"verification.json").read_bytes())
    def one(item):
        name,expected=item
        return name,{"identity":fetch_verify(name,expected,"identity"),"gzip":fetch_verify(name,expected,"gzip")}
    with cf.ThreadPoolExecutor(max_workers=10) as pool:
        verified=dict(pool.map(one,manifest.items()))
    failures=[name for name,r in verified.items() if not r["identity"]["verified"] or not r["gzip"]["verified"]]
    report={"release_tag":TAG,"sites":52,"assets":len(manifest),"verified_uncompressed":len(manifest)-len(failures),
            "failures":failures,"checks":verified,
            "scope":"Public release downloads only; no Android application or provider playback executed."}
    (ROOT/"GITHUB_RELEASE_TRANSPORT_REPORT.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    print(json.dumps({k:v for k,v in report.items() if k!="checks"},ensure_ascii=False))
    if failures:
        print("Release transport did not pass; original interface is unchanged.")
        return
    if BACKUP.exists(): raise RuntimeError("Refusing to overwrite existing raw backup")
    BACKUP.write_bytes(CFG.read_bytes())
    CFG.write_bytes((STAGE/"zhenguo.json").read_bytes())
    assert len(json.loads(CFG.read_bytes())["sites"])==52
    print("Switched all 52 sites to verified release asset URLs.")

if __name__=="__main__":
    publish()
