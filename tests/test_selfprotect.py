import json
import subprocess
import sys
import time

import psutil

from bastion import core, harden


def test_settings_tamper_is_caught_and_put_back(tmp_path):
    s = core.Settings(tmp_path / "s.json")
    s["auto_respond"] = True
    assert not s.tampered()
    d = json.loads((tmp_path / "s.json").read_text("utf8"))
    d["auto_respond"] = False
    (tmp_path / "s.json").write_text(json.dumps(d), "utf8")
    assert s.tampered()
    assert json.loads((tmp_path / "s.json").read_text("utf8"))["auto_respond"] is True
    assert not s.tampered()


def test_protected_process_cannot_be_ended_by_another_process():
    code = "import sys; sys.path.insert(0, '.'); from bastion import core; print(core.protect_process(), flush=True); import time; time.sleep(20)"
    p = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
    try:
        assert p.stdout.readline().strip() == "True"
        victim = psutil.Process(p.pid)
        try:
            victim.kill()
        except psutil.AccessDenied:
            pass
        time.sleep(0.5)
        assert victim.is_running()
    finally:
        subprocess.run(["taskkill", "/f", "/pid", str(p.pid)], capture_output=True)
        p.kill() if p.poll() is None else None


def test_status_lists_updates_and_backup():
    names = [r[0] for r in harden.status({"rt": 1, "bm": 1, "tp": 1, "pua": 1, "np": 1, "cloud": 2, "asr": 0, "cfa": 0, "upd": 10})]
    assert "Windows up to date" in names and "Backup" in names
    assert "Start-MpWDOScan" in harden.offline_script()
