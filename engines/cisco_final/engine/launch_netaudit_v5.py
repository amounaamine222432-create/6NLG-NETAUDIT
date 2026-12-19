import argparse,os,sys,tempfile
from pathlib import Path
from webapp_cis90_v2.app import create_app
from netaudit_unified_v5 import install
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--huawei',required=True);p.add_argument('--huawei-python',default=sys.executable);p.add_argument('--port',type=int,default=5050);a=p.parse_args();os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='netaudit-unified-') as storage:
        app=install(create_app(),Path(a.huawei),a.huawei_python,storage);app.run(host='127.0.0.1',port=a.port,debug=False,use_reloader=False,threaded=False)
