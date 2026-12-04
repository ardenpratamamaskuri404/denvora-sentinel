import pickle
import requests
import subprocess
import yaml

def unsafe_handlers(blob, cmd):
    obj = pickle.loads(blob)
    subprocess.run(cmd, shell=True)
    requests.get("https://example.com", verify=False)
    # SafeLoader should NOT trigger CODE-PY-001
    cfg = yaml.load("a: 1", Loader=yaml.SafeLoader)
    return obj, cfg
