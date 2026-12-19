#!/usr/bin/env python3
"""Launch the integrated, local-only NetAudit application."""
import argparse,os
from pathlib import Path

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--port',type=int,default=5050);a=parser.parse_args()
    if not 1024<=a.port<=65535:parser.error('Port entre 1024 et 65535 requis.')
    os.umask(0o077);os.chdir(Path(__file__).resolve().parent)
    from webapp_cis90_v2.app import create_app
    app=create_app();app.run(host='127.0.0.1',port=a.port,debug=False,use_reloader=False,threaded=False)
if __name__=='__main__':main()
