#!/usr/bin/env python3
"""Start the C2 server fully detached (Windows). Usage: python c2/run_bg.py [port]"""
import os
import subprocess
import sys

port = sys.argv[1] if len(sys.argv) > 1 else "8443"
here = os.path.dirname(os.path.abspath(__file__))
log = open(os.path.join(here, "c2.log"), "w")
DETACHED_PROCESS = 0x00000008
CREATE_NEW_PROCESS_GROUP = 0x00000200
subprocess.Popen(
    [sys.executable, os.path.join(here, "server.py"), "--port", port],
    stdout=log, stderr=subprocess.STDOUT,
    creationflags=DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP,
)
print(f"c2 starting on port {port} (log: c2/c2.log)")
