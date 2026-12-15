#!/usr/bin/env python3
"""Compare GitLab and GitHub transport without changing the interface or executing scripts."""
import concurrent.futures as cf
import gzip
import hashlib
import json
import time
from pathlib import Path
from urllib.parse import unquote, urlsplit
from urllib.request import Request, urlopen
import zipfile

ROOT = Path(__file__).resolve().parents[1]
CFG = json.loads((ROOT/"zhenguo.json").read_bytes())
GH = "https://raw.githubusercontent.com/xoman9/zhenguo/main/"
GL = "https://gitlab.com/xoman9/zhenguo/-/raw/main/"
FOCUS = {"zhenguo_maoguo","zhenguo_yaguo","zhenguo_xingguo"}
LIMIT = 2 * 1024 * 1024

def probe(url, expected, encoding, original=False):
    result = {"encoding_requested":encoding}
    started = time.monotonic()
    try:
        req = Request(url,headers={"User-Agent":"zhenguo-transport-diagnostic/1.0","Accept-Encoding":encoding})
        with urlopen(req,timeout=25) as r:
            raw = r.read(LIMIT+1)
            if len(raw)>LIMIT:
                raise RuntimeError("Payload exceeded diagnostic limit")
            result.update(status=r.status, final_host=urlsplit(r.geturl()).hostname,
                          content_length=r.headers.get("Content-Length"),
                          content_encoding=r.headers.get("Content-Encoding"),
                          transfer_encoding=r.headers.get("Transfer-Encoding"),
                          content_type=r.headers.get("Content-Type"),
                          wire_bytes=len(raw))
            declared = result["content_length"]
            result["wire_length_matches"] = int(declared)==len(raw) if declared and declared.isdigit() else None
            body = gzip.decompress(raw) if result["content_encoding"]=="gzip" else raw
            result["decoded_bytes"] = len(body)
            result["sha256"] = hashlib.sha256(body).hexdigest()
            if original:
                body = body.replace(GL.encode(),GH.encode())
            result["matches_local"] = body==expected
            result["decoded_length_differs_from_wire"] = len(body)!=len(raw)
    except Exception as e:
        result["error"] = f"{type(e).__name__}: {e}"[:240]
    result["duration_ms"] = round((time.monotonic()-started)*1000)
    return result

def inspect_apks():
    result = []
    needles=["下载不完整","接口载入失败","下載不完整","接口載入失敗"]
    for apk in ROOT.glob("*.apk"):
        found = []
        with zipfile.ZipFile(apk) as z:
            for item in z.infolist():
                if not (item.filename.endswith(".dex") or item.filename.endswith("/libapp.so")):
                    continue
                if item.file_size>80 *1024*1024:
                    continue
                data = z.read(item)
                matches=[needle for needle in needles if needle.encode("utf-8") in data or needle.encode("utf-16-le") in data]
                if matches:
                    found.append({"entry":item.filename,"matched_error_text":matches,
                                  "content_length_literal":b"content-length" in data.lower()})
        result.append({"apk":apk.name,"matches":found})
    return result

def main():
    assert len(CFG["sites"])==52
    def one(site):
        url=site["api"]
        assert url.startswith(GH)
        suffix=url[len(GH):]
        path=ROOT/unquote(suffix)
        expected=path.read_bytes()
        out={"name":site["name"],"key":site["key"],"path":str(path.relative_to(ROOT)),"local_bytes":len(expected)}
        out["github_identity"]=probe(url,expected,"identity")
        out["github_gzip"]=probe(url,expected,"gzip")
        if site["key"] in FOCUS:
            out["gitlab_identity"]=probe(GL+suffix,expected,"identity",True)
            out["gitlab_gzip"]=probe(GL+suffix,expected,"gzip",True)
            out["github_refs_identity"]=probe(url.replace("/main/","/refs/heads/main/",1),expected,"identity")
        return out
    with cf.ThreadPoolExecutor(max_workers=10) as pool:
        rows=list(pool.map(one,CFG["sites"]))
    report={"sites":len(rows),"github_identity_matches":sum(r["github_identity"].get("matches_local",False) for r in rows),
            "github_gzip_matches":sum(r["github_gzip"].get("matches_local",False) for r in rows),
            "github_gzip_wire_decoded_different":sum(r["github_gzip"].get("decoded_length_differs_from_wire",False) for r in rows),
            "rows":rows,"apk_error_text_search":inspect_apks(),
            "scope":"HTTP transport from GitHub Actions; not an Android device or actual provider playback. GitLab comparison normalizes migrated URL."}
    (ROOT/"GITHUB_TRANSPORT_DIAGNOSTIC.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    print(json.dumps({k:v for k,v in report.items() if k!="rows"},ensure_ascii=False))
    for r in rows:
        if r["key"] in FOCUS or not r["github_identity"].get("matches_local") or not r["github_gzip"].get("matches_local"):
            print(json.dumps(r,ensure_ascii=False))
if __name__=="__main__":
    main()
