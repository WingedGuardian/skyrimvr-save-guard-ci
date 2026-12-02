"""Protected preparation/named loading of one Shinso test pair. No save API."""
import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DIR = Path.home() / "Documents/My Games/Skyrim VR/Saves"
PROFILE = DEFAULT_DIR.parent
GIT_BASH = "C:/Program Files/Git/bin/bash.exe"
WORK = ROOT / "_CLAUDE_OUTPUT/shinso-guarded-headless-20261014"

def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def parse_request(path):
    p = Path(path)
    if not p.is_absolute() or not p.is_file() or p.stat().st_size > 65536:
        raise ValueError("Exact bounded request file required")
    data = json.loads(p.read_text(encoding="utf-8-sig"))
    if data.get("schema") != 1:
        raise ValueError("Unsupported request")
    for field in ("source", "test"):
        value = data[field]
        file = Path(value)
        if not file.is_absolute() or file.resolve().parent != DEFAULT_DIR.resolve():
            raise ValueError("Only the qualified default profile directory is supported")
        if file.suffix.lower() != ".ess" or not re.fullmatch(r"[A-Za-z0-9_-]+\.ess", file.name):
            raise ValueError("Invalid literal save name")
        data[field] = str(file.resolve())
    if data["source"] == data["test"] or not Path(data["test"]).stem.startswith(("HeadlessSave_", "ShinsoObserver_Headless_")):
        raise ValueError("Separate explicitly named test copy required")
    return data

def guard_module():
    path = ROOT / ".claude/hooks/protect-save-access.py"
    spec = importlib.util.spec_from_file_location("save_pair_guard", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def preserve_pairs(paths, operation):
    # This path is deliberately capped independently of PreToolUse enforcement.
    if not 1 <= len(paths) <= 2:
        raise ValueError("Only one or two explicitly named pairs are supported")
    guard = guard_module()
    rows = guard.backup_pairs(paths, operation, "guarded-runtime-load", "protected named test workflow", "none")
    for row in rows:
        for kind, original in zip(("ess", "skse"), row["originals"]):
            item = row[kind]
            if item is None:
                if Path(original).exists():
                    raise ValueError("Missing member appeared after preservation")
            elif digest(item["backup"]) != item["sha256"] or digest(original) != item["sha256"]:
                raise ValueError("Pair backup verification failed")
    return rows

def process_info():
    code = "@(Get-Process -Name SkyrimVR,sksevr_loader -ErrorAction SilentlyContinue) | Select-Object Id,ProcessName,Path,@{Name='StartTime';Expression={$_.StartTime.ToUniversalTime().ToString('o')}} | ConvertTo-Json -Compress"
    result = subprocess.run(["powershell.exe", "-NoProfile", "-Command", code],
                            capture_output=True, text=True, check=True, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if not result.stdout.strip():
        return []
    value = json.loads(result.stdout)
    return value if isinstance(value, list) else [value]

def cli(*args):
    result = subprocess.run([GIT_BASH, str(ROOT / "tools/resaver-cli.sh"), *map(str, args)],
                            cwd=ROOT, capture_output=True, text=True, timeout=90, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    lines = [x for x in result.stdout.splitlines() if x.startswith("{")]
    if result.returncode or not lines:
        raise RuntimeError("ReSaver command failed: " + result.stderr[-1500:])
    value = json.loads(lines[-1])
    if not value.get("ok") or value.get("error"):
        raise RuntimeError("ReSaver rejected operation: " + str(value))
    return value

def writer_settings(save):
    found = cli("dump", save, "scriptinstances", "--script", "SSSO3MCM", "--limit", 4)
    matches = [x for x in found["items"] if x["script"].lower() == "ssso3mcm"]
    if len(matches) != 1 or matches[0]["undefined"] or matches[0]["unattached"]:
        raise ValueError("One defined attached SSSO settings instance required")
    variables = cli("set-var", save, matches[0]["id"])["variables"]
    flags = {x["name"].lower(): x for x in variables}
    enable = flags["::bmodenable_var"]
    if enable["type"] != "BOOLEAN":
        raise ValueError("Unexpected SSSO enable variable type")
    if flags["::bdelayed_var"]["value"] != "BOOLEAN:false":
        raise ValueError("Pending SSSO load delay is not qualified")
    scan = cli("writer-scan", save)
    if scan["pending_writer_calls"]:
        raise ValueError("Save contains a pending writer beyond the disable gate")
    return {"instance": matches[0]["id"], "enable": enable, "writer_scan": scan}

def inputs():
    # Pin the inspected writer bytecode and the stock-library-based tooling.
    return {p: digest(ROOT / p) for p in [
        "tools/resaver-cli/ResaverCLI.java", "tools/resaver-cli.sh", "tools/resaver-cli/ReSaver.jar",
        "Data/Scripts/SSSO3MCM.pex", "Data/Scripts/SSSO3TimedSave.pex",
        "Data/Scripts/SSSO3SafeSaveMonitor.pex", "Data/Scripts/SSSO3EventSettings.pex"]}

def changed_inputs(recorded, current):
    """The pinned inputs whose fingerprint differs from when the pair was prepared. The ReSaver native runtime replaces
    this with one that also accepts listed equivalent earlier versions (tools/resaver-native-runtime.py)."""
    return sorted(k for k in set(recorded) | set(current) if recorded.get(k) != current.get(k))

def validate_profile():
    prefs = (PROFILE / "SkyrimPrefs.ini").read_text(encoding="utf-8-sig")
    for key in ("bSaveOnPause", "bSaveOnTravel", "bSaveOnWait", "bSaveOnRest"):
        values = re.findall(r"^\s*" + key + r"\s*=\s*(\S+)\s*$", prefs, re.I | re.M)
        if values != ["0"]:
            raise ValueError("Native autosave setting is not uniquely disabled: " + key)
    ini = (PROFILE / "SkyrimVR.ini").read_text(encoding="utf-8-sig")
    directories = re.findall(r"^\s*sLocalSavePath\s*=\s*(.*?)\s*$", ini, re.I | re.M)
    if directories and directories != ["Saves\\"]:
        raise ValueError("Nondefault save-directory mapping is unqualified")

def verify_source(data):
    for kind, suffix in (("source_sha256", ".ess"), ("source_skse_sha256", ".skse")):
        file = Path(data["source"]).with_suffix(suffix)
        actual = digest(file) if file.is_file() else None
        if actual != data[kind]:
            raise ValueError("Original pair changed since request")

def prepare(data):
    if process_info():
        raise ValueError("Prepare only while game/loader are closed")
    validate_profile(); verify_source(data)
    target = Path(data["test"])
    if target.exists() or target.with_suffix(".skse").exists():
        raise ValueError("Refuse overwrite of any existing test pair")
    preserved = preserve_pairs([data["source"], data["test"]], "test-copy-create")
    settings = writer_settings(data["source"])
    planned = cli("set-var", data["source"], settings["instance"], settings["enable"]["index"],
                  "false", target, "--type", "bool")
    if not planned.get("dryRun") or planned["newValue"] != "BOOLEAN:false":
        raise ValueError("Unexpected edit preview")
    # Backups are verified again immediately before the approved library write.
    preserve_pairs([data["source"], data["test"]], "test-copy-create-final")
    result = cli("set-var", data["source"], settings["instance"], settings["enable"]["index"],
                 "false", target, "--type", "bool", "--apply")
    if not result.get("verified") or not result.get("wroteFile"):
        raise ValueError("Unverified test copy: never load it")
    verify_source(data)
    co = target.with_suffix(".skse")
    if (digest(co) if co.is_file() else None) != data["source_skse_sha256"]:
        raise ValueError("Test co-save differs from the backed-up original")
    if os.path.samefile(target, data["source"]):
        raise ValueError("Test copy aliases original")
    # Part of creating the new pair: retain source dates so it is not loadLast.
    for suffix in (".ess", ".skse"):
        original = Path(data["source"]).with_suffix(suffix)
        copy = target.with_suffix(suffix)
        if copy.exists():
            st = original.stat(); os.utime(copy, ns=(st.st_atime_ns, st.st_mtime_ns))
    verified_settings = writer_settings(target)
    if verified_settings["enable"]["value"] != "BOOLEAN:false":
        raise ValueError("Test writer remains enabled")
    rows = preserve_pairs([str(target)], "test-copy-prepared")
    receipt = {"schema": 1, "source": data["source"], "test": str(target),
        "original_hashes": [data["source_sha256"], data["source_skse_sha256"]],
        "test_sha256": digest(target), "test_skse_sha256": digest(co) if co.is_file() else None,
        "source_pair_backups": preserved, "test_pair_backups": rows,
        "ssso": verified_settings, "inputs": inputs(), "library_verification": result,
        "original_pair_unchanged": True}
    (WORK / "prepared-pair.json").write_text(json.dumps(receipt, indent=2) + "\n")
    return {"prepared": True, "original_pair_unchanged": True, "test_writer_enabled": False,
            "test": str(target), "ess_and_cosave_backed_up": True}

def http(path, body=None):
    url = "http://127.0.0.1:8921/api/" + path
    payload = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=8) as response:
        return json.load(response)

def load_named(data):
    validate_profile(); verify_source(data)
    prepared = json.loads((WORK / "prepared-pair.json").read_text())
    if prepared["source"] != data["source"] or prepared["test"] != data["test"]:
        raise ValueError("Prepared pair was made for a different source or test pair; prepare one for this request")
    current = inputs()
    changed = changed_inputs(prepared["inputs"], current)
    if changed:
        raise ValueError("Pinned inputs changed since this pair was prepared: " + ", ".join(changed)
                         + ". Prepare a fresh pair under a new name")
    test = Path(data["test"])
    if digest(test) != prepared["test_sha256"] or (digest(test.with_suffix(".skse")) if test.with_suffix(".skse").is_file() else None) != prepared["test_skse_sha256"]:
        raise ValueError("Prepared test pair changed")
    settings = writer_settings(test)
    if settings["enable"]["value"] != "BOOLEAN:false":
        raise ValueError("SSSO writer must be disabled in the test copy")
    session = json.loads((WORK / "owned-session.json").read_text(encoding="utf-8-sig"))
    running = process_info()
    if len(running) != 1 or running[0]["ProcessName"] != "SkyrimVR" or running[0]["Id"] != session["Id"] or running[0]["StartTime"] != session["StartTime"]:
        raise ValueError("Owned startup process identity does not match")
    if Path(running[0]["Path"]).resolve() != (ROOT / "SkyrimVR.exe").resolve() or session.get("prelaunch_no_game") is not True:
        raise ValueError("Not an isolated agent-owned startup")
    stamp = session["StartTime"].replace("Z", "+00:00")
    # PowerShell emits seven fractional digits; Python3.10 accepts six.
    stamp = re.sub(r"(\.\d{6})\d+(?=[+-]\d{2}:\d{2}$)", r"\1", stamp)
    start = datetime.fromisoformat(stamp)
    if not 0 <= (datetime.now(timezone.utc) - start).total_seconds() < 900:
        raise ValueError("Owned startup authorization is stale")
    health = http("health")
    if health.get("pid") != session["Id"] or health.get("lastLifecycle") != "dataLoaded" or not health.get("ok"):
        raise ValueError("Owned main-menu startup not established")
    # This local gate executes even if a hosting hook times out or is unavailable.
    rows = preserve_pairs([str(test)], "controlled-named-load")
    validate_profile(); verify_source(data)
    if digest(test) != prepared["test_sha256"] or (digest(test.with_suffix(".skse")) if test.with_suffix(".skse").is_file() else None) != prepared["test_skse_sha256"]:
        raise ValueError("Pair changed after backup")
    # Exact named load only. No save/loadLast/console fallback/retry.
    queued = http("tool/game", {"action": "load", "name": test.stem})
    (WORK / "load-dispatch.json").write_text(json.dumps({"queued_response": queued, "pair_backups": rows,
        "pid": session["Id"], "complete": False}, indent=2) + "\n")
    if queued.get("queued") is not True or queued.get("name") != test.stem:
        raise ValueError("Unexpected load response; do not retry")
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        health = http("health")
        if health.get("pid") != session["Id"] or not health.get("ok"):
            raise ValueError("Owned game changed during load")
        if health.get("lastLifecycle") == "postLoadGame":
            result = {"load_dispatched": True, "post_load_lifecycle_observed": True,
                      "health": health, "pair_backups": rows, "gameplay_ready": False}
            (WORK / "load-lifecycle.json").write_text(json.dumps(result, indent=2) + "\n")
            return result
        time.sleep(1)
    raise TimeoutError("Load completion unobserved; do not retry or cast")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "load"))
    parser.add_argument("--request", required=True)
    args = parser.parse_args()
    data = parse_request(args.request)
    result = prepare(data) if args.action == "prepare" else load_named(data)
    print(json.dumps(result))

if __name__ == "__main__":
    main()
