# Synthetic vulnerable Python fixture for Phase 2 tests (DO NOT deploy).
import pickle
import yaml
import subprocess


def load_profile(raw_blob, raw_yaml, target_host):
    profile = pickle.loads(raw_blob)
    cfg = yaml.load(raw_yaml)
    subprocess.run("ping -c 1 " + target_host, shell=True)
    return profile, cfg


@csrf_exempt
def update_email(request):
    return {"status": "ok"}
