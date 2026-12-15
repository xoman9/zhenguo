#!/usr/bin/env python3
"""Repair repository-relative download locations after the GitLab import.

Do not execute native code, or alter provider logic or pinned SHA-256 checks.
"""
import ast
import hashlib
import json
from pathlib import Path
import zipfile
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
NATIVE = ROOT / "native/arm64-v8a"
OLD = "https://gitlab.com/xoman9/zhenguo/-/raw/main/"
LEGACY = "https://gitlab.com/xoman9/oktv/-/raw/main/"
NEW = "https://raw.githubusercontent.com/xoman9/zhenguo/main/"
QJ_SIZE = 15560816
QJ_HASH = "cdf2d3c3594c62954d74f954b6670023ef9a2bc7946a6fa01fa8288b0c92e30f"
QJ_NAME = "libduanju_core_quanju.so"

def digest(p):
    h = hashlib.sha256()
    with p.open("rb") as f:
        for part in iter(lambda: f.read(1024 * 1024), b""):
            h.update(part)
    return h.hexdigest()

def verified(p, size, sha):
    return p.is_file() and p.stat().st_size == size and digest(p) == sha

def assignment(path, name):
    tree = ast.parse(path.read_bytes(), filename=str(path))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return ast.literal_eval(node.value)
    raise RuntimeError(f"{name} missing from {path}")

def main():
    cfg_path = ROOT/"zhenguo.json"
    cfg = json.loads(cfg_path.read_bytes())
    sites = cfg["sites"]
    assert len(sites) == 52, "Unexpected interface baseline"
    # Check every published Python path before switching.
    for site in sites:
        url = site["api"]
        assert url.startswith(OLD) or url.startswith(NEW), url
        path = unquote(url.split("/raw/main/", 1)[1] if url.startswith(OLD) else url[len(NEW):])
        assert path.startswith("py/") and (ROOT/path).is_file(), path

    # Validate the existing binary payloads against the imported SHA-256 pins.
    manifest = json.loads((ROOT/"native_manifest.json").read_bytes())["libraries"]
    for name, entry in manifest.items():
        assert verified(NATIVE/name, entry["size"], entry["sha256"]), f"Native payload failed verification: {name}"
    ffmpeg = assignment(ROOT/"py/黃果AI.py", "_R17_FF_MANIFEST")
    for name, (size, sha) in ffmpeg.items():
        assert verified(NATIVE/name, size, sha), f"FFmpeg payload failed verification: {name}"
    red = NATIVE/"libduanju_hongguotv_0112.so"
    assert verified(red, 15523632, "7ea17def5cc0d66b0d9814531715a2bbe54e53528d2641c7e08b29e00870450a"), "Red core pin mismatch"

    # The Quanju-specific 15.56 MB core is not the standard 37.81 MB core.
    # Recover it only if one of the imported APKs contains the exact pinned
    # binary. Never change the expected hash to make an incompatible SO pass.
    target = NATIVE/QJ_NAME
    qj_origin = None
    if verified(target, QJ_SIZE, QJ_HASH):
        qj_origin = "existing verified file"
    else:
        for apk in ROOT.glob("*.apk"):
            with zipfile.ZipFile(apk) as z:
                for item in z.infolist():
                    if not item.filename.endswith(".so") or item.file_size != QJ_SIZE:
                        continue
                    data = z.read(item)
                    if hashlib.sha256(data).hexdigest() == QJ_HASH:
                        target.write_bytes(data)
                        qj_origin = apk.name + ":" + item.filename
                        break
            if qj_origin:
                break

    changed = []
    for path in sorted((ROOT/"py").glob("*.py")):
        old = path.read_bytes()
        updated = old.replace(OLD.encode(), NEW.encode())
        # The R17 FFmpeg downloaders use only the verified imported libraries.
        updated = updated.replace(
            (LEGACY+"native/arm64-v8a/").encode(),
            (NEW+"native/arm64-v8a/").encode()
        )
        if path.name in ("帝果.py", "紅果.py"):
            # Quanju uses a different core pin. All common dependencies have
            # been checked above; route the core separately if recovered.
            updated = updated.replace(LEGACY.encode(), NEW.encode())
            anchor = b"url=_QJ_GITLAB_RAW+'native/arm64-v8a/'+name"
            if qj_origin:
                replacement = b"url=_QJ_GITLAB_RAW+'native/arm64-v8a/'+('libduanju_core_quanju.so' if name == 'libduanju_core.so' else name)"
            else:
                # Preserve the pre-import core origin, not the incompatible
                # same-name standard core. Its availability is unverified.
                previous = LEGACY if path.name == "帝果.py" else OLD
                replacement = ("url=("+repr(previous)+"+'native/arm64-v8a/'+name) if name == 'libduanju_core.so' else (_QJ_GITLAB_RAW+'native/arm64-v8a/'+name)").encode()
            assert updated.count(anchor)==1, f"Unexpected Quanju downloader: {path}"
            updated = updated.replace(anchor,replacement)
        if updated != old:
            # Compile syntax only: do not import or run third-party code.
            compile(updated, str(path), "exec")
            path.write_bytes(updated)
            changed.append(path.relative_to(ROOT).as_posix())

    raw = cfg_path.read_bytes()
    cfg_path.write_bytes(raw.replace(OLD.encode(),NEW.encode()))
    final_cfg = json.loads(cfg_path.read_bytes())
    assert len(final_cfg["sites"]) == 52
    assert all(s["api"].startswith(NEW+"py/") and (ROOT/unquote(s["api"][len(NEW):])).is_file() for s in final_cfg["sites"])
    readme = ROOT/"README_zhenguo.txt"
    readme.write_bytes(readme.read_bytes().replace(OLD.encode(),NEW.encode()))
    report = dict(
        sites=len(sites), python_files_updated=len(changed), python_files=changed,
        standard_native_sha256_verified=list(manifest),
        ffmpeg_sha256_verified=list(ffmpeg), red_native_sha256_verified=True,
        quanju_core_verified=bool(qj_origin), quanju_core_origin=qj_origin,
        remaining_legacy_core_downloads=[] if qj_origin else ["py/帝果.py", "py/紅果.py"],
        validation="All 52 Python paths exist. Changed Python files syntax-compiled. No native code or actual source playback executed."
    )
    (ROOT/"GITHUB_MIGRATION_REPORT.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    print(json.dumps({k:v for k,v in report.items() if k!="python_files"}, ensure_ascii=False))

if __name__=="__main__":
    main()
