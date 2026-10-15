# -*- coding: utf-8 -*-
"""Zhenguo R4 native Android bridge (run locally on ARM64 Android / Termux).

Only binds to Android localhost. With USB debugging enabled on the phone, run
on Windows: adb forward tcp:39128 tcp:39128

Allows only read-only catalog/detail/resolve/categories/sources requests;
never accepts native initialize directory from clients.
"""
import sys, os, json, platform, importlib.util
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT=Path(__file__).resolve().parent.parent
PY=ROOT/'py'/'芽果_R5_R15_分類恢復.py'
PORT=int(os.environ.get('ZHENGUO_BRIDGE_PORT','39128'))
MAX_BYTES=2*1024*1024
ALLOWED={'catalog','detail','resolve','categories','sources'}

def load_core():
    spec=importlib.util.spec_from_file_location('zhenguo_native_adapter',str(PY))
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if not module._is_android_arm64():
        raise SystemExit('此服務需在真正的 64 位元 Android ARM64 Python 執行：%s / %s / %d 位元'%(sys.platform,platform.machine(),module._python_bits()))
    return module

class Handler(BaseHTTPRequestHandler):
    core=None
    def log_message(self,format,*args):
        print('[%s] %s'%(self.address_string(),format%args),flush=True)
    def respond(self,status,obj):
        body=json.dumps(obj,ensure_ascii=False,separators=(',',':')).encode('utf8')
        self.send_response(status)
        self.send_header('Content-Type','application/json; charset=utf-8')
        self.send_header('Content-Length',str(len(body)))
        self.send_header('Cache-Control','no-store')
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        if self.path!='/health':return self.respond(404,{'ok':False,'error':'not found'})
        return self.respond(200,{'ok':True,'platform':sys.platform,'machine':platform.machine(),'bits':self.core._python_bits()})
    def do_POST(self):
        if self.path!='/api':return self.respond(404,{'ok':False,'error':'not found'})
        try:
            length=int(self.headers.get('Content-Length','-1'))
            if length < 1 or length > MAX_BYTES:
                return self.respond(413,{'ok':False,'error':'payload size exceeds limit'})
            req=json.loads(self.rfile.read(length).decode('utf8'))
            native=req.get('request') if isinstance(req,dict) else None
            if not isinstance(native,dict) or native.get('action') not in ALLOWED:
                return self.respond(400,{'ok':False,'error':'disallowed action'})
            # All backend core initialization uses its own Android-private directory.
            data=self.core._native(native)
            return self.respond(200,{'ok':True,'data':data})
        except (Exception,) as e:
            print('[NATIVE ERROR]',repr(e),flush=True)
            return self.respond(200,{'ok':False,'error':str(e)[:1000]})

def main():
    if not 1<=PORT<=65535:raise SystemExit('invalid port')
    Handler.core=load_core()
    print('zhenguo Android ARM64 bridge at 127.0.0.1:%d'%PORT,flush=True)
    print('Windows: adb forward tcp:%d tcp:%d'%(PORT,PORT),flush=True)
    srv=ThreadingHTTPServer(('127.0.0.1',PORT),Handler)
    try:srv.serve_forever()
    except KeyboardInterrupt:pass
    finally:srv.server_close()

if __name__=='__main__':main()
