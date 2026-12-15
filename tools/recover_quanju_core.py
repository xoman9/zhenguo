#!/usr/bin/env python3
"""Recover the previously referenced core only if its original integrity pin matches."""
import hashlib
import json
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT/"GITHUB_MIGRATION_REPORT.json"
TARGET = ROOT/"native/arm64-v8a/libduanju_core_quanju.so"
ORIGIN = "https://gitlab.com/xoman9/oktv/-/raw/main/native/arm64-v8a/libduanju_core.so"
SIZE = 15560816
SHA = "cdf2d3c3594c62954d74f954b6670023ef9a2bc7946a6fa01fa8288b0c92e30f"

report = json.loads(REPORT.read_bytes())
try:
    req = Request(ORIGIN, headers={"User-Agent":"zhenguo-migration-integrity-check/1.0"})
    with urlopen(req, timeout=35) as res:
        if urlparse(res.geturl()).scheme != "https":
            raise RuntimeError("Non-HTTPS redirect refused")
        chunks = []
        size = 0
        hasher = hashlib.sha256()
        for chunk in iter(lambda: res.read(256*1024), b""):
            size += len(chunk)
            if size > SIZE:
                raise RuntimeError("Source exceeds pinned size")
            hasher.update(chunk)
            chunks.append(chunk)
    if size != SIZE or hasher.hexdigest() != SHA:
        raise RuntimeError("Source does not match the pinned SHA-256 and size")
    data = b"".join(chunks)
except Exception as exc:
    report["quanju_recovery_attempt"] = {"verified":False,"reason":str(exc)[:200]}
    REPORT.write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    print("Quanju core not recovered:",str(exc)[:200])
else:
    changes = []
    for name, prev in [("帝果.py","https://gitlab.com/xoman9/oktv/-/raw/main/"),("紅果.py","https://gitlab.com/xoman9/zhenguo/-/raw/main/")]:
        path = ROOT/"py"/name
        raw = path.read_bytes()
        anchor = ("url=("+repr(prev)+"+'native/arm64-v8a/'+name) if name == 'libduanju_core.so' else (_QJ_GITLAB_RAW+'native/arm64-v8a/'+name)").encode()
        assert raw.count(anchor)==1, f"Unexpected downloader: {name}"
        fixed = raw.replace(anchor,b"url=_QJ_GITLAB_RAW+'native/arm64-v8a/'+('libduanju_core_quanju.so' if name == 'libduanju_core.so' else name)")
        compile(fixed,str(path),"exec")
        changes.append((path,fixed))
    TARGET.write_bytes(data)
    for path,fixed in changes:
        path.write_bytes(fixed)
    report.update(quanju_core_verified=True,quanju_core_origin=ORIGIN,remaining_legacy_core_downloads=[],quanju_recovery_attempt={"verified":True})
    REPORT.write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    print("Recovered verified Quanju core; updated both downloaders.")
