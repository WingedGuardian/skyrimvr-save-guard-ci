#!/usr/bin/env python3
"""Headless frame-cost A/B benchmark campaigns for this Skyrim VR install (agent-owned, no human in the headset).

    python tools/bench-campaign.py run SPEC.json --desktop background|current --dry-run
    python tools/bench-campaign.py run SPEC.json --desktop background --launch-approved
    python tools/bench-campaign.py summarize CAMPAIGN_DIR          # recompute summary from the raw files

A campaign is a list of VARIANTS (INI/JSON config edits that need a restart) measured at fixed VIEWPOINTS
(console commands). Each variant is one headless launch through the qualified lifecycle
(`tools/vr-headless.py run --park --desktop <choice>`), one named load of the prepared test pair through the
pinned guarded route (`tools/resaver-native-runtime.py load`), then per viewpoint PresentMon + nvidia-smi +
DevBench frame-counter captures. LIVE variants (console-only toggles) run inside each launch, at the same
viewpoint, between base captures. The first variant is the baseline and is repeated at the end by default, so
drift between the two baseline launches gives a noise estimate.

Never: saves (DevBench game.save, console save), generic loads, plugin or plugins.txt edits, stopping a game
this tool did not start, visible console windows. Every config edit is backed up byte-exact first and
restored + hash-verified in `finally`. The SkyrimNet database is backed up before the first launch and restored
after every launch (user ruling 2026-11-16: test runs answer the "older save" box with Delete History).
Launch approval: one user-approved campaign covers its own launches (ruling 2026-11-17) while the user is not in
the game; the desktop choice is asked per session and passed as --desktop. See tools/bench-campaign.md.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import importlib.util
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / "tools"
OUT_ROOT = ROOT / "_CLAUDE_OUTPUT" / "bench-campaigns"
PROFILE = Path.home() / "Documents" / "My Games" / "Skyrim VR"
PLUGINS_TXT = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData/Local"))) / "Skyrim VR" / "plugins.txt"
PRESENTMON = Path(r"C:\Users\Moona\Tools\presentmon\PresentMon-2.6.0-x64.exe")
GIT_BASH = Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Git" / "bin" / "bash.exe"
DEVBENCH = "http://127.0.0.1:8921"
SKYRIMNET_DB = ROOT / "Data/SKSE/Plugins/SkyrimNet/data"
sys.path.insert(0, str(Path(__file__).resolve().parent))
import skyrimnet_db_guard  # noqa: E402  (next to this file; shared with vr-headless.py)
LOADER_WORK = ROOT / "_CLAUDE_OUTPUT/resaver-upgrade-33-20261028/runtime"
LOADER_NAMES = ("prepared-pair.json", "owned-session.json", "load-dispatch.json", "load-lifecycle.json")
NATIVE_RUNTIME = TOOLS / "resaver-native-runtime.py"
OWNER = "bench-campaign"
NO_WINDOW = 0x08000000  # CREATE_NO_WINDOW: children inherit the hidden console, so nothing pops up
SLOTS = ("active_shared_config_owner", "active_live_test_owner")

# Console commands a spec may never send. Saving/loading/quitting belong to the guarded route and lifecycle.
FORBIDDEN_CMDS = re.compile(r"^\s*(save|savegame|load|loadgame|qqq|qqqq|quitgame|quit|bat|coe|"
                            r"resetinventory|killall|enableplayercontrols)\b", re.I)
# Matched against the last captured console lines; deliberately narrow so an older line cannot abort a run.
CONSOLE_ERRORS = ("not found", "invalid", "unknown command")


class SpecError(ValueError):
    """The campaign spec is malformed or asks for something this tool refuses."""


class Refused(RuntimeError):
    """A preflight or safety check failed; nothing (more) is launched."""


class RestoreError(RuntimeError):
    """A config file could not be restored byte-exact. The campaign keeps its claim."""


def sha(path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hidden(args, timeout=60, **kw):
    """Run a helper with no console window (ruling 2026-11-14)."""
    return subprocess.run([str(a) for a in args], capture_output=True, text=True, stdin=subprocess.DEVNULL,
                          creationflags=NO_WINDOW, timeout=timeout, **kw)


def now_stamp() -> str:
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


def module_from(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


# ----------------------------------------------------------------------------------------------- spec

def resolve_target(raw: str) -> Path:
    """An edit target: an existing .ini/.json config under Data/ or the VR profile folder, never a plugin,
    load-order file, save, harness file or SkyrimNet database."""
    path = Path(raw)
    path = (path if path.is_absolute() else ROOT / path).resolve()
    low = str(path).lower().replace("\\", "/")
    if path.suffix.lower() not in (".ini", ".json"):
        raise SpecError("edit target must be an .ini or .json config file: %s" % raw)
    bad = ("/.claude/", "/saves/", "/skyrimnet/data/", "/.git/")
    if any(b in low + "/" for b in bad) or path.name.lower() in ("plugins.txt", "loadorder.txt"):
        raise SpecError("edit target is in a protected location: %s" % raw)
    inside = [ROOT / "Data", PROFILE]
    if not any(_is_relative(path, base.resolve()) for base in inside):
        raise SpecError("edit target must be under Data/ or %s: %s" % (PROFILE, raw))
    return path


def _is_relative(path: Path, base: Path) -> bool:
    try:
        path.relative_to(base)
        return True
    except ValueError:
        return False


# A live CSX feature toggle through its DevBench bridge (needs a DEVBENCH_BRIDGE=ON CSX build):
# "csx:<FeatureShortName>=on|off" -> communityshaders.performance_tuning set_feature_enabled.
CSX_CMD = re.compile(r"^csx:([A-Za-z][A-Za-z0-9]*)=(on|off)$")
WAIT_CMD = re.compile(r"^wait:([1-9][0-9]?)$")
# "ref:<id>:disable|enable" -> Papyrus ObjectReference.Disable/Enable on that reference, then IsDisabled is read back.
# 2026-11-26: in headless sessions `prid X` no longer carried over to the next console command (even `prid 14` then
# `getpos z` printed nothing), so `prid` + `disable` silently did nothing (F31 void). Papyrus needs no selection.
REF_CMD = re.compile(r"^ref:(\{[a-z_]+\}|[0-9A-Fa-f]{8}):(disable|enable)$")
CSX_TOOL = "communityshaders.performance_tuning"
# Our DEVBENCH_BRIDGE build's feature API; reload_settings re-reads SettingsUser.json like the menu's Load button.
FEATURE_API = "communityshaders.feature_api"
CSX_SETTINGS = ROOT / "Data/SKSE/Plugins/CommunityShaders/SettingsUser.json"
RELOAD_TRAVEL_GAP_S = 8


def reply_tail(reply, n=3):
    """Last lines of a command reply for the apply_log. Console and ref: commands answer with a list of lines, a CSX
    toggle with a dict (2026-11-27: slicing that dict crashed F29 at its first toggle)."""
    if reply is None:
        return []
    if isinstance(reply, (list, tuple)):
        return [str(x)[:200] for x in reply[-n:]]
    return [json.dumps(reply, default=str)[:200]]


def _check_cmds(cmds, where):
    if not isinstance(cmds, list) or not all(isinstance(c, str) and c.strip() for c in cmds):
        raise SpecError("%s: commands must be a list of non-empty strings" % where)
    for c in cmds:
        if c.startswith("csx:") and not CSX_CMD.match(c):
            raise SpecError("%s: malformed CSX toggle %r (want csx:<Feature>=on|off)" % (where, c))
        if c.startswith("ref:") and not REF_CMD.match(c):
            raise SpecError("%s: malformed reference command %r (want ref:<{placeholder}|8 hex>:disable|enable)"
                            % (where, c))
        if FORBIDDEN_CMDS.match(c):
            raise SpecError("%s: forbidden console command %r" % (where, c))


NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


def validate_spec(spec: dict, check_files=True) -> dict:
    """Validate and normalise a campaign spec. Returns a new dict with defaults filled in."""
    if not isinstance(spec, dict) or spec.get("schema") != 1:
        raise SpecError("spec must be an object with schema 1")
    if not NAME.match(str(spec.get("name", ""))):
        raise SpecError("spec name must be a short slug")
    out = dict(spec)
    capture = dict(dict(captures=2, capture_s=30, warmup_s=10, settle_s=15, arrive_timeout_s=120),
                   **spec.get("capture", {}))
    for key in ("captures", "capture_s"):
        if not isinstance(capture[key], int) or capture[key] < 1:
            raise SpecError("capture.%s must be a positive integer" % key)
    for key in ("warmup_s", "settle_s", "arrive_timeout_s"):
        if not isinstance(capture[key], (int, float)) or capture[key] < 0:
            raise SpecError("capture.%s must be >= 0" % key)
    if not isinstance(capture.get("screenshot", False), bool):
        raise SpecError("capture.screenshot must be true or false")
    out["capture"] = capture
    conditions = dict(dict(timescale=0, gamehour=12, weather="0000081A", god_mode=True), **spec.get("conditions", {}))
    if not re.fullmatch(r"[0-9A-Fa-f]{1,8}", str(conditions["weather"])):
        raise SpecError("conditions.weather must be a hex form id")
    out["conditions"] = conditions
    load = spec.get("load") or {}
    for key in ("request", "prepared_receipt"):
        if not isinstance(load.get(key), str):
            raise SpecError("load.%s (path) is required" % key)
    if not isinstance(load.get("keep_history", False), bool):
        raise SpecError("load.keep_history must be true or false")
    if not isinstance(load.get("accept_missing_content", False), bool):
        raise SpecError("load.accept_missing_content must be true or false")
    out["load"] = dict(load, ok_notices=list(load.get("ok_notices", [])),
                       accept_missing_content=load.get("accept_missing_content", False))
    out["presentmon_processes"] = list(spec.get("presentmon_processes", ["SkyrimVR.exe"]))
    headless = spec.get("headless") or {}
    if not isinstance(headless, dict) or set(headless) - {"render", "start_timeout_s"}:
        raise SpecError("headless: only {render: 'WxH', start_timeout_s: 60..3600} is supported")
    hl = {}
    if "start_timeout_s" in headless:
        # A changed shader makes CSX recompile its whole set before the menu (3,165 lighting shaders took 7:09 on
        # 2026-11-25, past the 420 s default); a spec that swaps shaders asks for more time here.
        t = headless["start_timeout_s"]
        if not isinstance(t, int) or isinstance(t, bool) or not 60 <= t <= 3600:
            raise SpecError("headless.start_timeout_s must be an integer 60..3600")
        hl["start_timeout_s"] = t
    if "render" in headless:
        m = re.fullmatch(r"(\d{3,4})x(\d{3,4})", str(headless["render"]))
        if not m or not all(640 <= int(v) <= 8192 for v in m.groups()):
            raise SpecError("headless.render must be WxH with each side 640..8192")
        hl["render"] = str(headless["render"])
    if hl:
        out["headless"] = hl
    out["repeat_baseline"] = bool(spec.get("repeat_baseline", True))
    collect = spec.get("collect_files", [])
    if not isinstance(collect, list) or not all(isinstance(c, str) and c for c in collect):
        raise SpecError("collect_files must be a list of file paths")
    for c in collect:
        if not _is_relative(Path(c).resolve(), PROFILE.resolve()):
            raise SpecError("collect_files entries must be under %s: %s" % (PROFILE, c))
    out["collect_files"] = [str(Path(c).resolve()) for c in collect]

    variants = spec.get("variants")
    if not isinstance(variants, list) or not variants:
        raise SpecError("at least one variant is required (the first is the baseline)")
    names, norm = set(), []
    for v in variants:
        if not isinstance(v, dict) or not NAME.match(str(v.get("name", ""))) or v["name"] in names:
            raise SpecError("variant names must be unique slugs: %r" % (v.get("name") if isinstance(v, dict) else v))
        names.add(v["name"])
        edits = []
        for i, e in enumerate(v.get("edits", [])):
            where = "variant %s edit %d" % (v["name"], i)
            if not isinstance(e, dict) or "file" not in e or "value" not in e or "baseline" not in e:
                raise SpecError("%s: needs file, value and baseline" % where)
            kind = "json" if "json_path" in e else "ini"
            if kind == "ini" and not (isinstance(e.get("section"), str) and isinstance(e.get("key"), str)):
                raise SpecError("%s: an INI edit needs section and key" % where)
            if kind == "json" and (not isinstance(e["json_path"], list) or not e["json_path"]):
                raise SpecError("%s: json_path must be a non-empty list" % where)
            target = resolve_target(e["file"])
            if (kind == "json") != (target.suffix.lower() == ".json"):
                raise SpecError("%s: json_path edits go to .json files, section/key edits to .ini files" % where)
            if check_files and not target.is_file():
                raise SpecError("%s: target does not exist: %s" % (where, target))
            edits.append(dict(e, kind=kind, path=str(target)))
        norm.append(dict(v, edits=edits))
    out["variants"] = norm

    viewpoints = spec.get("viewpoints")
    if not isinstance(viewpoints, list) or not viewpoints:
        raise SpecError("at least one viewpoint is required")
    vnames = set()
    for vp in viewpoints:
        if not isinstance(vp, dict) or not NAME.match(str(vp.get("name", ""))) or vp["name"] in vnames:
            raise SpecError("viewpoint names must be unique slugs")
        vnames.add(vp["name"])
        _check_cmds(vp.get("cmds"), "viewpoint " + vp["name"])
        if "gamehour" in vp and (isinstance(vp["gamehour"], bool) or not isinstance(vp["gamehour"], (int, float))
                                 or not 0 <= vp["gamehour"] < 24):
            raise SpecError("viewpoint %s: gamehour must be a number in [0, 24)" % vp["name"])
        if "stand_m" in vp and (isinstance(vp["stand_m"], bool) or not isinstance(vp["stand_m"], (int, float))
                                or not 1.0 <= vp["stand_m"] <= 2.2):
            raise SpecError("viewpoint %s: stand_m must be a headset height in metres [1.0, 2.2]" % vp["name"])
    out["viewpoints"] = [dict(vp) for vp in viewpoints]

    lives, lnames = [], {"base"}
    for lv in spec.get("live_variants", []):
        if not isinstance(lv, dict) or not NAME.match(str(lv.get("name", ""))) or lv["name"] in lnames:
            raise SpecError("live variant names must be unique slugs (not 'base')")
        lnames.add(lv["name"])
        if "walk" in lv:
            w = lv["walk"]
            if not isinstance(w, dict) or set(w) - {"seconds", "forward", "turn", "hmd_height_m"} \
                    or not 5 <= float(w.get("seconds", 30)) <= 120 \
                    or not all(-1.0 <= float(w.get(k, 0)) <= 1.0 for k in ("forward", "turn")) \
                    or not 0.0 <= float(w.get("hmd_height_m", 1.7)) <= 2.2:
                raise SpecError("live variant %s: walk is {seconds 5..120, forward/turn -1..1, hmd_height_m 0..2.2}"
                                % lv["name"])
            lv = dict(lv, apply=lv.get("apply") or [], revert=lv.get("revert") or [])
            for cmds, where in ((lv["apply"], "apply"), (lv["revert"], "revert")):
                if cmds:
                    _check_cmds(cmds, "live variant %s %s" % (lv["name"], where))
        elif "settings" in lv:
            st = lv["settings"]
            if not isinstance(st, list) or not st or not all(
                    isinstance(x, dict) and isinstance(x.get("json_path"), list) and x["json_path"] and "value" in x
                    and set(x) <= {"json_path", "value", "note"} for x in st):
                raise SpecError("live variant %s: settings is a non-empty list of {json_path, value}" % lv["name"])
            hosts = [v for v in out["variants"] if not lv.get("in_variants") or v["name"] in lv["in_variants"]]
            for v in hosts:
                if not any(Path(e["path"]) == CSX_SETTINGS for e in v["edits"]):
                    raise SpecError("live variant %s: variant %s must edit SettingsUser.json itself, so its byte-exact "
                                    "restore covers live settings writes" % (lv["name"], v["name"]))
            lv = dict(lv, apply=lv.get("apply") or [], revert=lv.get("revert") or [])
            for cmds, where in ((lv["apply"], "apply"), (lv["revert"], "revert")):
                if cmds:
                    _check_cmds(cmds, "live variant %s %s" % (lv["name"], where))
        else:
            _check_cmds(lv.get("apply"), "live variant %s apply" % lv["name"])
            _check_cmds(lv.get("revert"), "live variant %s revert" % lv["name"])
        for vpn in lv.get("viewpoints", []):
            if vpn not in vnames:
                raise SpecError("live variant %s names unknown viewpoint %s" % (lv["name"], vpn))
        for vn in lv.get("in_variants", []):
            if vn not in names:
                raise SpecError("live variant %s names unknown variant %s" % (lv["name"], vn))
        for ph, res in (lv.get("resolve") or {}).items():
            if not re.fullmatch(r"[a-z_]+", ph) or not isinstance(res, dict) or not res.get("plugin") \
                    or not re.fullmatch(r"(0x)?[0-9A-Fa-f]{1,6}", str(res.get("local_id", ""))):
                raise SpecError("live variant %s: resolve entries are {placeholder: {plugin, local_id}}" % lv["name"])
        lives.append(dict(lv))
    out["live_variants"] = lives
    return out


def launch_sequence(spec: dict) -> list:
    """Variants in launch order; the baseline repeats at the end when asked (noise / drift estimate)."""
    seq = [dict(v, run_id=v["name"], baseline=(i == 0)) for i, v in enumerate(spec["variants"])]
    if spec["repeat_baseline"]:
        seq.append(dict(spec["variants"][0], run_id=spec["variants"][0]["name"] + "@repeat", baseline=True,
                        repeat=True))
    return seq


def live_for(spec: dict, variant_name: str, viewpoint: str) -> list:
    return [lv for lv in spec["live_variants"]
            if (not lv.get("viewpoints") or viewpoint in lv["viewpoints"])
            and (not lv.get("in_variants") or variant_name in lv["in_variants"])]


# ------------------------------------------------------------------------------------- config edits

def _decode(data: bytes):
    bom = b"\xef\xbb\xbf" if data.startswith(b"\xef\xbb\xbf") else b""
    return bom, data[len(bom):].decode("utf-8", errors="surrogateescape")


def _encode(bom: bytes, text: str) -> bytes:
    return bom + text.encode("utf-8", errors="surrogateescape")


SECTION = re.compile(r"^\s*\[([^\]]*)\]")


def ini_span(text: str, section: str, key: str):
    """(start, end) of the one value of KEY in [SECTION] (case-insensitive). The value runs to the end of the
    line, minus trailing blanks; line endings, spacing and comments around it are untouched."""
    current, pos, found = None, 0, []
    pattern = re.compile(r"^([ \t]*" + re.escape(key) + r"[ \t]*=[ \t]*)(.*?)([ \t]*)(\r?\n|\r)?$", re.I)
    for line in text.splitlines(keepends=True):
        head = SECTION.match(line)
        if head:
            current = head.group(1).strip().lower()
        elif current == section.lower() and not line.lstrip().startswith((";", "#")):
            m = pattern.match(line)
            if m:
                found.append((pos + m.start(2), pos + m.end(2)))
        pos += len(line)
    if len(found) != 1:
        raise SpecError("[%s] %s found %d times (exactly one required)" % (section, key, len(found)))
    return found[0]


_WS = " \t\r\n"
_DEC = json.JSONDecoder()


def _skip(text, i):
    while i < len(text) and text[i] in _WS:
        i += 1
    return i


def json_span(text: str, path: list):
    """(start, end) of the value at PATH (object keys / array indices) in the JSON TEXT, without re-serialising
    anything else. Duplicate keys refuse."""
    i = _skip(text, 0)
    for step in path:
        if isinstance(step, int):
            if text[i:i + 1] != "[":
                raise SpecError("json path %r: not an array at %r" % (path, step))
            i, n, found = _skip(text, i + 1), 0, None
            while text[i:i + 1] != "]":
                if n == step:
                    found = i
                _, i = _DEC.raw_decode(text, i)
                i = _skip(text, i)
                if text[i:i + 1] == ",":
                    i = _skip(text, i + 1)
                n += 1
        else:
            if text[i:i + 1] != "{":
                raise SpecError("json path %r: not an object at %r" % (path, step))
            i, found = _skip(text, i + 1), None
            while text[i:i + 1] != "}":
                if text[i:i + 1] != '"':
                    raise SpecError("json path %r: malformed object" % (path,))
                name, i = json.decoder.scanstring(text, i + 1)
                i = _skip(text, i)
                if text[i:i + 1] != ":":
                    raise SpecError("json path %r: malformed object" % (path,))
                i = _skip(text, i + 1)
                if name == step:
                    if found is not None:
                        raise SpecError("json path %r: duplicate key %r" % (path, step))
                    found = i
                _, i = _DEC.raw_decode(text, i)
                i = _skip(text, i)
                if text[i:i + 1] == ",":
                    i = _skip(text, i + 1)
        if found is None:
            raise SpecError("json path %r: %r not found" % (path, step))
        i = found
    _, end = _DEC.raw_decode(text, i)
    return i, end


def _same_json(a, b) -> bool:
    return a == b and isinstance(a, bool) == isinstance(b, bool)


def settings_equal(live, want) -> bool:
    """CSX stores floats as float32, so 1.55 reads back as 1.5499999523162842."""
    if isinstance(live, bool) or isinstance(want, bool):
        return _same_json(live, want)
    if isinstance(live, (int, float)) and isinstance(want, (int, float)):
        return abs(float(live) - float(want)) <= 1e-4 * max(1.0, abs(float(want)))
    return live == want


def read_value(data: bytes, edit: dict):
    _, text = _decode(data)
    if edit["kind"] == "ini":
        s, e = ini_span(text, edit["section"], edit["key"])
        return text[s:e]
    s, e = json_span(text, edit["json_path"])
    return json.loads(text[s:e])


def value_is(data: bytes, edit: dict, expected) -> bool:
    value = read_value(data, edit)
    if edit["kind"] == "ini":
        return value.strip() == str(expected).strip()
    return _same_json(value, expected)


def matches_baseline(data: bytes, edit: dict) -> bool:
    return value_is(data, edit, edit["baseline"])


def apply_edit(data: bytes, edit: dict) -> bytes:
    bom, text = _decode(data)
    if edit["kind"] == "ini":
        s, e = ini_span(text, edit["section"], edit["key"])
        new = str(edit["value"])
        if "\n" in new or "\r" in new:
            raise SpecError("INI values cannot contain line breaks")
    else:
        s, e = json_span(text, edit["json_path"])
        new = json.dumps(edit["value"])
    return _encode(bom, text[:s] + new + text[e:])


def atomic_write(path: Path, data: bytes):
    tmp = path.with_name(path.name + ".bench-campaign.tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


class ConfigTransaction:
    """Apply a variant's edits with byte-exact backups; restore and hash-verify on exit, success or not."""

    def __init__(self, edits: list, backup_dir: Path):
        self.edits, self.backup_dir = edits, Path(backup_dir)
        self.files = {}  # path -> dict(original, applied)
        self.report = None

    def __enter__(self):
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        by_file = {}
        for e in self.edits:
            by_file.setdefault(e["path"], []).append(e)
        try:
            for n, (path, edits) in enumerate(by_file.items()):
                p = Path(path)
                original = p.read_bytes()
                for e in edits:
                    if not matches_baseline(original, e):
                        raise Refused("%s: current value %r is not the declared baseline %r"
                                      % (p, read_value(original, e), e["baseline"]))
                backup = self.backup_dir / ("%02d-%s" % (n, p.name))
                backup.write_bytes(original)
                if sha(backup) != sha_bytes(original):
                    raise Refused("backup of %s did not verify" % p)
                applied = original
                for e in edits:
                    applied = apply_edit(applied, e)
                for e in edits:
                    if not value_is(applied, e, e["value"]):
                        raise Refused("edit did not take: %s" % e)
                self.files[path] = dict(original=original, applied=applied, backup=str(backup),
                                        original_sha256=sha_bytes(original), applied_sha256=sha_bytes(applied))
                atomic_write(p, applied)
                if sha(p) != sha_bytes(applied):
                    raise Refused("edited %s does not read back" % p)
        except BaseException:
            self.restore()
            raise
        (self.backup_dir / "edits.json").write_text(json.dumps(
            {p: {k: v for k, v in f.items() if k not in ("original", "applied")} for p, f in self.files.items()},
            indent=1), encoding="utf-8")
        return self

    def restore(self) -> dict:
        report, failures = {}, []
        for path, f in self.files.items():
            p = Path(path)
            try:
                current = p.read_bytes() if p.exists() else None
                if current is not None and current not in (f["applied"], f["original"]):
                    (self.backup_dir / ("changed-during-run-" + p.name)).write_bytes(current)
                if current != f["original"]:
                    atomic_write(p, f["original"])
                ok = sha(p) == f["original_sha256"]
                report[path] = dict(restored=ok, changed_during_run=current not in (f["applied"], f["original"]))
                if not ok:
                    failures.append(path)
            except OSError as error:
                report[path] = dict(restored=False, error=str(error))
                failures.append(path)
        self.report = report
        if failures:
            raise RestoreError("config restore did not verify for: %s (backups in %s)"
                               % (", ".join(failures), self.backup_dir))
        return report

    def __exit__(self, *exc):
        self.restore()
        return False


# ------------------------------------------------------------------------------------ raw parsing

PM_COLUMNS = {
    "app": ("Application", "ProcessName"),
    "time_ms": ("TimeInMs", "CPUStartTimeInMs"),
    "time_s": ("TimeInSeconds", "CPUStartTime"),
    "frame_time_ms": ("MsBetweenPresents", "FrameTime", "msBetweenPresents"),
    "display_ms": ("MsBetweenDisplayChange", "DisplayedTime", "msBetweenDisplayChange"),
    "gpu_busy_ms": ("MsGPUBusy", "GPUBusy", "msGPUActive", "MsGPUActive"),
    "gpu_time_ms": ("MsGPUTime", "GPUTime"),
    "cpu_busy_ms": ("MsCPUBusy", "CPUBusy"),
}


def _num(value):
    try:
        x = float(value)
    except (TypeError, ValueError):
        return None
    return x if x == x else None  # NaN -> None


def parse_presentmon(path, process_names=("SkyrimVR.exe",), warmup_ms=0.0) -> dict:
    """PresentMon 2.x CSV -> lists per metric, rows of the named processes only, rows before warmup_ms dropped.
    Tolerant of a BOM, missing columns (metric stays empty) and NA cells. Header assumed from 2.6.0 output
    captured on this machine 2026-11-17 (Application, TimeInMs, MsBetweenPresents, MsGPUBusy, ...)."""
    import csv
    wanted = {n.lower() for n in process_names}
    out = {k: [] for k in PM_COLUMNS if k not in ("app", "time_ms", "time_s")}
    rows = dropped = foreign = 0
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as fh:
        reader = csv.reader(fh)
        header = next(reader, None)
        if not header:
            return dict(out, rows=0, warmup_dropped=0, other_process_rows=0, columns=[], missing=list(out))
        header = [h.strip() for h in header]
        col = {}
        for name, aliases in PM_COLUMNS.items():
            col[name] = next((header.index(a) for a in aliases if a in header), None)
        for row in reader:
            if not row:
                continue
            if col["app"] is not None and wanted and row[col["app"]].strip().lower() not in wanted:
                foreign += 1
                continue
            t = None
            if col["time_ms"] is not None:
                t = _num(row[col["time_ms"]])
            elif col["time_s"] is not None:
                t = _num(row[col["time_s"]])
                t = None if t is None else t * 1000.0
            if t is not None and t < warmup_ms:
                dropped += 1
                continue
            rows += 1
            for name in out:
                idx = col[name]
                if idx is not None and idx < len(row):
                    v = _num(row[idx])
                    if v is not None:
                        out[name].append(v)
    return dict(out, rows=rows, warmup_dropped=dropped, other_process_rows=foreign, columns=header,
                missing=[k for k in out if col[k] is None])


def parse_nvsmi(path, start_epoch: float, warmup_s: float) -> dict:
    """nvidia-smi --query-gpu=timestamp,utilization.gpu,memory.used,power.draw,clocks.gr csv,noheader,nounits."""
    util, power, mem = [], [], []
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 4:
            continue
        try:
            t = datetime.datetime.strptime(parts[0], "%Y/%m/%d %H:%M:%S.%f").timestamp()
        except ValueError:
            continue
        if t < start_epoch + warmup_s:
            continue
        for bucket, value in ((util, parts[1]), (mem, parts[2]), (power, parts[3])):
            v = _num(value)
            if v is not None:
                bucket.append(v)
    return dict(card_load_pct=util, power_w=power, mem_used_mib=mem)


def frames_to_fps(samples, start_epoch: float, warmup_s: float, bucket_s=1.0) -> list:
    """(epoch, frame) samples -> fps over consecutive ~bucket_s intervals after the warm-up."""
    pts = [(t, f) for t, f in samples if t >= start_epoch + warmup_s and f is not None]
    fps, anchor = [], None
    for t, f in pts:
        if anchor is None:
            anchor = (t, f)
            continue
        if t - anchor[0] >= bucket_s:
            fps.append((f - anchor[1]) / (t - anchor[0]))
            anchor = (t, f)
    return fps


def read_frames_csv(path) -> list:
    out = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        parts = line.split(",")
        if len(parts) == 2 and parts[1].lstrip("-").isdigit():
            out.append((float(parts[0]), int(parts[1])))
    return out


# --------------------------------------------------------------------------------------- statistics

def percentile(values, p) -> float | None:
    """Linear-interpolated percentile (numpy 'linear'), p in 0..100."""
    if not values:
        return None
    s = sorted(values)
    k = (len(s) - 1) * p / 100.0
    lo, hi = int(k), min(int(k) + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (k - lo)


def describe(values) -> dict:
    if not values:
        return dict(n=0, median=None, p95=None)
    return dict(n=len(values), median=round(statistics.median(values), 4), p95=round(percentile(values, 95), 4))


BUDGET_MS = 1000.0 / 45.0   # the user's 45 fps target (VD spacewarp half rate)
HITCH_MS = 50.0


def frame_extremes(values) -> dict:
    """For frame times: p99, max, share of frames over the 45 fps budget, and hitches (>= 50 ms)."""
    if not values:
        return dict(p99=None, max=None, over_budget_pct=None, hitches=None)
    return dict(p99=round(percentile(values, 99), 4), max=round(max(values), 4),
                over_budget_pct=round(100.0 * sum(v > BUDGET_MS for v in values) / len(values), 2),
                hitches=sum(v >= HITCH_MS for v in values))


METRICS = ("gpu_busy_ms", "frame_time_ms", "gpu_time_ms", "cpu_busy_ms", "card_load_pct", "devbench_fps")


def capture_stats(pm: dict, nv: dict, fps: list) -> dict:
    return dict(gpu_busy_ms=describe(pm.get("gpu_busy_ms", [])),
                frame_time_ms=dict(describe(pm.get("frame_time_ms", [])), **frame_extremes(pm.get("frame_time_ms", []))),
                gpu_time_ms=describe(pm.get("gpu_time_ms", [])), cpu_busy_ms=describe(pm.get("cpu_busy_ms", [])),
                card_load_pct=describe(nv.get("card_load_pct", [])), power_w=describe(nv.get("power_w", [])),
                devbench_fps=describe(fps), presentmon_rows=pm.get("rows", 0))


def point_stats(captures: list) -> dict:
    """Pool a point's captures: medians/p95 over all samples, plus the spread of the per-capture medians."""
    pooled = {}
    for m in METRICS:
        values = [v for c in captures for v in c["samples"].get(m, [])]
        meds = [c["stats"][m]["median"] for c in captures if c["stats"][m]["median"] is not None]
        pooled[m] = dict(describe(values), spread=round(max(meds) - min(meds), 4) if len(meds) > 1 else None)
    pooled["frame_time_ms"].update(frame_extremes([v for c in captures for v in c["samples"].get("frame_time_ms", [])]))
    pooled["presentmon_rows"] = sum(c["stats"]["presentmon_rows"] for c in captures)
    return pooled


def _delta(a, b):
    if a is None or b is None:
        return None
    return dict(abs=round(a - b, 4), pct=round((a - b) / b * 100.0, 2) if b else None)


def summarize(points: list, baseline_run: str, repeat_run: str | None) -> dict:
    """points: [{run, variant, live, viewpoint, stats}] -> summary with deltas vs the baseline launch and noise.

    noise(metric, viewpoint, live) = max(|repeat - baseline| median drift, the capture spreads of both points).
    A delta is flagged `exceeds_noise` only when its |abs| is larger than that noise; without a noise estimate
    the flag is None (unknown), never False."""
    idx = {(p["run"], p["live"], p["viewpoint"]): p["stats"] for p in points}
    rows = []
    for p in points:
        base = idx.get((baseline_run, p["live"], p["viewpoint"]))
        base_live = idx.get((p["run"], "base", p["viewpoint"])) if p["live"] != "base" else None
        repeat = idx.get((repeat_run, p["live"], p["viewpoint"])) if repeat_run else None
        row = dict(run=p["run"], variant=p["variant"], live=p["live"], viewpoint=p["viewpoint"], metrics={})
        for m in METRICS:
            cur = p["stats"][m]
            entry = dict(median=cur["median"], p95=cur["p95"], n=cur["n"], spread=cur.get("spread"))
            noise_parts = []
            if base and repeat and base[m]["median"] is not None and repeat[m]["median"] is not None:
                noise_parts.append(abs(repeat[m]["median"] - base[m]["median"]))
            for s in (base, p["stats"]):
                if s and s[m].get("spread") is not None:
                    noise_parts.append(s[m]["spread"])
            noise = round(max(noise_parts), 4) if noise_parts else None
            entry["noise"] = noise
            if base is not None and p["run"] != baseline_run:
                d = _delta(cur["median"], base[m]["median"])
                if d:
                    d["exceeds_noise"] = None if noise is None else abs(d["abs"]) > noise
                entry["vs_baseline"] = d
            if base_live is not None:
                d = _delta(cur["median"], base_live[m]["median"])
                if d:
                    sp = [x for x in (cur.get("spread"), base_live[m].get("spread")) if x is not None]
                    d["exceeds_noise"] = None if not sp else abs(d["abs"]) > max(sp)
                entry["vs_same_launch_base"] = d
            row["metrics"][m] = entry
        row["presentmon_rows"] = p["stats"].get("presentmon_rows")
        rows.append(row)
    return dict(baseline_run=baseline_run, repeat_run=repeat_run, rows=rows)


def render_md(summary: dict, meta: dict) -> str:
    lines = ["# Bench campaign %s" % meta.get("name"), "",
             "Baseline launch: `%s`; repeat: `%s`. Medians over post-warm-up samples; deltas are vs the baseline "
             "launch at the same viewpoint and live state. `*` = larger than the noise estimate "
             "(baseline drift and capture spread); `?` = no noise estimate." % (
                 summary["baseline_run"], summary["repeat_run"]), ""]
    if meta.get("errors"):
        lines += ["**Errors:**", ""] + ["- " + e for e in meta["errors"]] + [""]
    for vp in dict.fromkeys(r["viewpoint"] for r in summary["rows"]):
        lines += ["## " + vp, "",
                  "| run | live | GPU busy med (p95) ms | d vs baseline | d vs same-launch base | frame time med (p95) ms "
                  "| d frame vs baseline | card load % | DevBench fps | noise (GPU busy) | PM rows |",
                  "|---|---|---|---|---|---|---|---|---|---|---|"]
        for r in (r for r in summary["rows"] if r["viewpoint"] == vp):
            m = r["metrics"]

            def mp(k):
                return "%s (%s)" % (_f(m[k]["median"]), _f(m[k]["p95"]))

            def dl(k, ref):
                d = m[k].get(ref)
                if not d:
                    return "-"
                mark = {True: "*", False: "", None: "?"}[d.get("exceeds_noise")]
                return "%+.3f (%s%%)%s" % (d["abs"], _f(d["pct"]), mark)
            lines.append("| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
                r["run"], r["live"], mp("gpu_busy_ms"), dl("gpu_busy_ms", "vs_baseline"),
                dl("gpu_busy_ms", "vs_same_launch_base"), mp("frame_time_ms"), dl("frame_time_ms", "vs_baseline"),
                _f(m["card_load_pct"]["median"]), _f(m["devbench_fps"]["median"]), _f(m["gpu_busy_ms"]["noise"]),
                r["presentmon_rows"]))
        lines.append("")
    return "\n".join(lines) + "\n"


def _f(x):
    return "-" if x is None else ("%.3f" % x if isinstance(x, float) else str(x))


def summarize_folder(folder: Path) -> dict:
    """Recompute summary.json/md from results.json (which carries every capture's raw-file paths)."""
    results = json.loads((folder / "results.json").read_text(encoding="utf-8"))
    points = []
    for pt in results["points"]:
        caps = []
        for c in pt["captures"]:
            pm = parse_presentmon(c["presentmon_csv"], results["presentmon_processes"], c["warmup_s"] * 1000.0) \
                if c.get("presentmon_csv") and Path(c["presentmon_csv"]).is_file() else {}
            nv = parse_nvsmi(c["gpu_csv"], c["start_epoch"], c["warmup_s"]) \
                if c.get("gpu_csv") and Path(c["gpu_csv"]).is_file() else {}
            fps = frames_to_fps(read_frames_csv(c["frames_csv"]), c["start_epoch"], c["warmup_s"]) \
                if c.get("frames_csv") and Path(c["frames_csv"]).is_file() else []
            samples = dict(gpu_busy_ms=pm.get("gpu_busy_ms", []), frame_time_ms=pm.get("frame_time_ms", []),
                           gpu_time_ms=pm.get("gpu_time_ms", []), cpu_busy_ms=pm.get("cpu_busy_ms", []),
                           card_load_pct=nv.get("card_load_pct", []), devbench_fps=fps)
            caps.append(dict(stats=capture_stats(pm, nv, fps), samples=samples))
        points.append(dict(run=pt["run"], variant=pt["variant"], live=pt["live"], viewpoint=pt["viewpoint"],
                           stats=point_stats(caps)))
    summary = summarize(points, results["baseline_run"], results.get("repeat_run"))
    summary["errors"] = results.get("errors", [])
    (folder / "summary.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")
    (folder / "summary.md").write_text(render_md(summary, dict(name=results["name"], errors=results.get("errors"))),
                                       encoding="utf-8")
    return summary


# ------------------------------------------------------------------------------------- live runtime

class DevBench:
    def __init__(self, base=DEVBENCH):
        self.base = base
        self.sequence_until = 0.0  # monotonic end of the last vrTrackedSet sequence this runner started

    def _http(self, path, body=None, timeout=8):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as reply:
            return json.loads(reply.read())

    def health(self):
        try:
            return self._http("/api/health", timeout=3)
        except (OSError, ValueError):
            return None

    BUSY_WAIT_S = 90

    def _drain(self, deadline):
        """After a 504 (main thread busy), wait until DevBench reports no queued task and frames advance."""
        last = None
        while time.monotonic() < deadline:
            h = self.health()
            if h and h.get("pendingTasks", 1) == 0 and last is not None and h.get("frame", -1) > last:
                return True
            last = h.get("frame") if h else None
            time.sleep(1)
        return False

    def settle_after_load(self, timeout=300, quiet_s=10):
        """Off-thread health only (no main-thread task): wait until frames advance with no queued task for
        QUIET_S seconds in a row. A real playthrough save keeps the main thread busy for minutes after load
        (2026-11-21: >90 s on the user's Save9), which made the first tool call 504."""
        end, quiet, last = time.monotonic() + timeout, 0, None
        while time.monotonic() < end:
            h = self.health()
            if h and h.get("pendingTasks", 1) == 0 and last is not None and h.get("frame", -1) > last:
                quiet += 1
                if quiet >= quiet_s:
                    return True
            else:
                quiet = 0
            last = h.get("frame") if h else None
            time.sleep(1)
        return False

    def tool(self, name, body, timeout=20):
        """A 504 means the game's main thread was busy, not that DevBench failed. Read-only calls are retried
        once the queue drains; a console exec is never re-sent (the queued task still runs), so a 504 there
        waits for the drain and returns None for the caller's own read-back to judge."""
        deadline = time.monotonic() + self.BUSY_WAIT_S
        exec_call = name == "console" and body.get("action") == "exec"
        while True:
            try:
                return self._http("/api/tool/" + name, body, timeout=timeout)
            except urllib.error.HTTPError as error:
                if error.code != 504 or not self._drain(deadline):
                    raise
                if exec_call:
                    return None

    def console(self, cmd, settle=0.7, check=True):
        self.tool("console", {"action": "exec", "command": cmd, "capture": True})
        time.sleep(settle)
        lines = [str(x) for x in self.tool("console", {"action": "read"}).get("lines", [])]
        if check and any(err in line.lower() for line in lines[-6:] for err in CONSOLE_ERRORS):
            raise Refused("console command %r failed: %s" % (cmd, lines[-6:]))
        return lines

    def run(self, cmd, settle=0.7, check=True):
        """A spec command: a CSX live toggle, `wait:<seconds>`, or a console command."""
        w = WAIT_CMD.match(cmd)
        if w:
            # 2026-11-22: setpos sent 1.5 s after player.moveto was lost (the move completes later and places the
            # player at the target again). wait:N lets the move land and the game settle before the next command.
            time.sleep(int(w.group(1)))
            self.wait_safe(timeout=120, consecutive=3)
            return []
        r = REF_CMD.match(cmd)
        if r:
            ref, want_off = "0x" + r.group(1).upper(), r.group(2) == "disable"
            call = dict(action="call", script="ObjectReference", self=ref)
            reply = self.tool("papyrus", dict(call, function="Disable" if want_off else "Enable", args=[False]))
            time.sleep(settle)
            state = self.tool("papyrus", dict(call, function="IsDisabled", args=[])) or {}
            if check and state.get("returned") is not want_off:
                raise Refused("%s did not take: IsDisabled=%r (%s)" % (cmd, state.get("returned"),
                                                                       json.dumps(reply)[:200]))
            return ["%s -> IsDisabled %s" % (cmd, state.get("returned"))]
        m = CSX_CMD.match(cmd)
        if not m:
            return self.console(cmd, settle=settle, check=check)
        try:
            reply = self.tool(CSX_TOOL, {"action": "set_feature_enabled", "featureShortName": m.group(1),
                                         "enabled": m.group(2) == "on"})
        except urllib.error.HTTPError as error:
            if not 400 <= error.code < 500:
                raise
            try:
                body = error.read().decode("utf-8", "replace")[:400]
            except OSError:
                body = ""
            raise Refused("CSX toggle %r refused (HTTP %d): %s" % (cmd, error.code, body))
        if not isinstance(reply, dict) or reply.get("error"):
            raise Refused("CSX toggle %r refused: %s" % (cmd, json.dumps(reply)[:400]))
        time.sleep(settle)
        return reply

    _command_ids = 0

    def feature_api(self, action, timeout=60, **fields):
        DevBench._command_ids += 1
        body = dict(contractMajor=1, clientId=OWNER, commandId="%s-%d" % (action, DevBench._command_ids),
                    action=action, **fields)
        try:
            reply = self.tool(FEATURE_API, body, timeout=timeout)
        except urllib.error.HTTPError as error:
            if not 400 <= error.code < 500:
                raise
            raise Refused("CSX feature_api %s refused (HTTP %d)" % (action, error.code))
        if not isinstance(reply, dict) or reply.get("ok") is False or reply.get("error"):
            raise Refused("CSX feature_api %s refused: %s" % (action, json.dumps(reply)[:400]))
        return reply.get("result", reply)

    def live_settings(self, settings: list, settle) -> tuple:
        """Write SETTINGS into SettingsUser.json and have CSX re-read it (reload_settings). Returns the original bytes
        (for revert_live_settings) and a per-setting read-back from CSX's own feature settings."""
        original = CSX_SETTINGS.read_bytes()
        edits = [dict(kind="json", json_path=x["json_path"], value=x["value"]) for x in settings]
        data = original
        for e in edits:
            data = apply_edit(data, e)
        atomic_write(CSX_SETTINGS, data)
        try:
            self.feature_api("reload_settings")
        except BaseException:
            atomic_write(CSX_SETTINGS, original)
            raise
        time.sleep(settle)
        return original, self.verify_settings(edits)

    def revert_live_settings(self, original: bytes, settle=3):
        atomic_write(CSX_SETTINGS, original)
        self.feature_api("reload_settings")
        time.sleep(settle)

    def verify_settings(self, edits: list) -> list:
        """Best effort: map the JSON section to a feature short name and compare CSX's live value."""
        try:
            feats = self.feature_api("features").get("features", [])
        except Refused as error:
            return [dict(path=e["json_path"], live=None, error=str(error)) for e in edits]
        names = {}
        for f in feats:
            for k in ("name", "displayName", "shortName"):
                if f.get(k):
                    names[f[k]] = f.get("shortName")
        out = []
        for e in edits:
            short = names.get(e["json_path"][0])
            row = dict(path=e["json_path"], want=e["value"], live=None)
            if short:
                try:
                    x = self.feature_api("settings", featureShortName=short).get("settings")
                    for k in e["json_path"][1:]:
                        x = x[k]
                    row["value"] = x
                    row["live"] = settings_equal(x, e["value"])
                except (Refused, KeyError, IndexError, TypeError) as error:
                    row["error"] = str(error)
            out.append(row)
        return out

    def csx_feature_costs(self, out: Path, timeout=1200):
        """CSX's own on/off batch for every eligible enabled feature; raw status kept, judged later."""
        # CSX's batch refuses to time while a HUD overlay menu is listed as blocking (2026-11-22: the VR activate
        # prompt facing the Lady Stone stopped it after the first case). Close the overlays it names first.
        status = self.tool(CSX_TOOL, {"action": "status", "maximumTraceSamples": 1}) or {}
        for menu in status.get("blockedBy") or []:
            if isinstance(menu, dict) and menu.get("name") in HUD_OVERLAY_MENUS:
                try:
                    self.tool("menu", {"action": "close", "name": menu["name"]})
                except urllib.error.HTTPError:
                    pass
        start = self.tool(CSX_TOOL, {"action": "start_feature_costs"})
        end, last = time.monotonic() + timeout, None
        time.sleep(5)
        while time.monotonic() < end:
            last = self.tool(CSX_TOOL, {"action": "status", "maximumTraceSamples": 1})
            batch = (last or {}).get("featureBatch") or {}
            if not batch.get("active") and not (last or {}).get("active"):
                break
            time.sleep(5)
        else:
            self.tool(CSX_TOOL, {"action": "cancel"})
            last = dict(last or {}, timedOut=True)
        out.write_text(json.dumps(dict(start=start, status=last), indent=1, default=str), encoding="utf-8")
        return last

    def position(self):
        scene = self.tool("inspect", {"kind": "scene"}) or {}
        pos = scene.get("position")
        return [float(v) for v in pos] if isinstance(pos, list) and len(pos) == 3 else None

    def walk(self, seconds, forward=1.0, turn=0.0, hmd_height_m=1.7, step_ms=50):
        """Drive the left thumbstick forward (and the right one sideways for a smooth turn) for `seconds` through
        DevBench's vrTrackedSet input, starting from the observed headset/controller state; the headset is lifted to
        standing height when the observed pose sits on the floor. Returns the start reply; the sequence runs async."""
        # DevBench owns one tracked-set sequence at a time and refuses a new one (409) while ours still runs
        # (2026-11-22 W3: the next state's standing hold started before the previous hold ended). Wait it out.
        wait = self.sequence_until - time.monotonic()
        if wait > 0:
            time.sleep(wait + 0.5)
        obs = self.tool("input", {"device": "vrTrackedSet", "action": "observe"}) or {}
        base = obs.get("frame")
        # The exact availability field is not documented here; any of these true counts as available.
        def present(dev):
            return isinstance(dev, dict) and any(dev.get(k) is True for k in
                                                 ("valid", "available", "connected", "poseIsValid", "deviceIsConnected"))
        complete = isinstance(base, dict) and all(present(base.get(r)) for r in ("hmd", "left", "right"))
        if complete:
            self.last_full_frame = json.loads(json.dumps(base))
        elif getattr(self, "last_full_frame", None):
            # 2026-11-22: at a water-level spot observe reported the controllers unavailable and DevBench refused a
            # sequence built from it (400 "frames[0] must make hmd, left, and right available"). Reuse the last
            # complete observed pose of this session.
            base = json.loads(json.dumps(self.last_full_frame))
        if not isinstance(base, dict):
            raise Refused("vrTrackedSet observe gave no frame: %s" % json.dumps(obs)[:300])
        frames, n = [], int(seconds * 1000 // step_ms)
        for i in range(n + 1):
            f = json.loads(json.dumps(base))
            f["tMs"], f["seq"] = i * step_ms, i + 1
            f.pop("timing", None)
            hmd = f.get("hmd") or {}
            m = hmd.get("matrix")
            if hmd.get("valid") and isinstance(m, list) and len(m) == 12 and m[7] < 0.5:
                m[7] = hmd_height_m
            for role, axis in (("left", [0.0, forward]), ("right", [turn, 0.0])):
                dev = f.get(role) or {}
                ctl = dev.get("controller")
                if isinstance(ctl, dict) and isinstance(ctl.get("axes"), list) and len(ctl["axes"]) == 5:
                    ctl["axes"][0] = axis
                    ctl["packetNumber"] = int(ctl.get("packetNumber") or 0) + i + 1
            frames.append(f)
        reply = self.tool("input", {"device": "vrTrackedSet", "action": "sequence", "owner": OWNER,
                                    "frames": frames, "tailMs": 200}, timeout=60)
        if not isinstance(reply, dict) or reply.get("error") or reply.get("accepted") is False:
            raise Refused("vrTrackedSet sequence refused: %s" % json.dumps(reply)[:400])
        self.sequence_until = time.monotonic() + n * step_ms / 1000.0 + 0.2
        return dict(reply=reply, observed=base)

    def safe(self):
        """tools/devbench-cli.sh safe (live, advancing, not loading, nothing queued, no blocking menu)."""
        try:
            done = hidden([GIT_BASH, ROOT / "tools/devbench-cli.sh", "safe"], timeout=30, cwd=ROOT)
        except subprocess.TimeoutExpired:
            return False, "safe check timed out"
        lines = (done.stdout + done.stderr).strip().splitlines()
        return done.returncode == 0, lines[-1] if lines else "no answer"

    def wait_safe(self, timeout=60, consecutive=1):
        end, streak, reason = time.monotonic() + timeout, 0, ""
        while time.monotonic() < end:
            ok, reason = self.safe()
            if not ok and overlay_only(reason):
                ok, reason = True, reason + " (HUD overlay only; frames advance, tolerated)"
            streak = streak + 1 if ok else 0
            if streak >= consecutive:
                return reason
            time.sleep(1)
        raise Refused("DevBench not safe to act after %ss: %s" % (timeout, reason))


# Menus DevBench lists in blockedBy that are HUD overlays, not modal: they open on their own when an enemy is near
# and do not pause the game. Named one by one; anything else still blocks. (WSEnemyMeters: 2026-11-18 14:2x.)
# WSActivateRollover = VR's in-world activate prompt while facing an activator (Lady Stone, 2026-11-21 20:4x).
HUD_OVERLAY_MENUS = frozenset({"WSEnemyMeters", "WSActivateRollover"})
_BLOCKED = re.compile(r"^UNSAFE: a blocking menu is open \((.*)\)$")


def overlay_only(reason: str) -> bool:
    """True when the safe check's only objection is open HUD overlay menus (the check already passed the frame,
    load and queue tests before it looks at menus)."""
    m = _BLOCKED.match((reason or "").strip())
    if not m:
        return False
    names = {n.strip() for n in m.group(1).split(",") if n.strip()}
    return bool(names) and names <= HUD_OVERLAY_MENUS


def menu_buttons(box: dict) -> list:
    buttons = next((v for k, v in box.items() if "button" in k.lower() and isinstance(v, list)), [])
    out = []
    for pos, b in enumerate(buttons):
        label = b if isinstance(b, str) else str(b.get("text") or b.get("label") or "")
        index = b.get("index", pos) if isinstance(b, dict) else pos
        out.append((index, label))
    return out


MISSING_CONTENT = "This save relies on content that is no longer present"


def decide_menu(box: dict, ok_notices=(), accept_missing_content=False, *, keep_history=False) -> tuple:
    """One described modal -> ('none'|'accept', index, why). Unknown boxes refuse: never blind-accept.
    SkyrimNet's older-save box -> Delete History by label (ruling 2026-11-16); a mod notice with one Ok
    button whose text names an allow-listed mod or says 'update' -> Ok."""
    if not box.get("messageBoxOpen") and not box.get("bodyText"):
        return ("none", None, "no message box")
    text = str(box.get("bodyText", ""))
    buttons = menu_buttons(box)
    if "older save being loaded" in text.lower():
        if keep_history:
            matches = [index for index, label in buttons if label.strip().casefold() == "keep history"]
            if len(matches) != 1:
                raise Refused("SkyrimNet timeline box has no unique Keep History button: %s" % json.dumps(box)[:400])
            return ("accept", matches[0], "SkyrimNet timeline box: Keep History")
        for index, label in buttons:
            if "delete" in label.lower():
                return ("accept", index, "SkyrimNet timeline box: Delete History")
        raise Refused("SkyrimNet timeline box has no Delete button I can name: %s" % json.dumps(box)[:400])
    if accept_missing_content and MISSING_CONTENT in text:
        # Spec opt-in (user ruling 2026-11-20: plugins unticked on purpose). The test copy is never saved.
        for index, label in buttons:
            if label.strip().lower() == "yes":
                return ("accept", index, "missing-content box (spec opt-in): Yes")
        raise Refused("missing-content box has no Yes button I can name: %s" % json.dumps(box)[:400])
    oks = [(i, l) for i, l in buttons if l.strip().lower() in ("ok", "okay")]
    if len(buttons) == 1 and oks and ("update" in text.lower() or any(n in text for n in ok_notices)):
        return ("accept", oks[0][0], "single-Ok notice: " + text[:60])
    raise Refused("unexpected message box, not answering it: %s" % json.dumps(box)[:400])


class Claims:
    """Both shared slots, claimed for this process (released only after verified restoration)."""

    def __init__(self):
        self.sc = module_from(TOOLS / "shared_claims.py", "bench_shared_claims")
        self.held = []

    def status(self):
        return self.sc.status()

    def claim(self, reason):
        try:
            for slot in SLOTS:
                self.sc.claim(slot, OWNER, reason, pid=os.getpid(), session="bench-campaign", also_free=SLOTS)
                self.held.append(slot)
        except self.sc.Refused as error:
            self.release()
            raise Refused("shared slots are not free: %s" % error)

    def touch(self):
        if self.held:
            self.sc.touch(OWNER)

    def release(self):
        for slot in list(self.held):
            self.sc.release(slot, OWNER)
            self.held.remove(slot)


class HeadlessSession:
    """Wraps `tools/vr-headless.py run --park --desktop D --owner bench-campaign` (hidden console) and its `stop`.
    The lifecycle owns setup, launch, exit wait and normal-VR restoration; this class never reimplements it."""

    def __init__(self, desktop, log_dir: Path, render=None):
        self.desktop, self.log_dir, self.render = desktop, Path(log_dir), render
        self.proc, self.lines, self.started = None, [], None
        self._reader = None

    def _env(self, timeout):
        """Child environment: headset render size when asked, and a main-menu limit for vr-headless when the start
        limit is above the default (it waits 300 s on its own otherwise, which a shader recompile overruns)."""
        extra = {}
        if self.render:
            extra["VR_HEADLESS_RENDER"] = self.render
        if timeout > 420:
            extra["VR_HEADLESS_MENU_TIMEOUT_S"] = str(min(3600, timeout - 60))
        return dict(os.environ, **extra) if extra else None

    def start(self, timeout=420):
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.proc = subprocess.Popen(
            [sys.executable, "-B", str(TOOLS / "vr-headless.py"), "run", "--park", "--desktop", self.desktop,
             "--owner", OWNER], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
            text=True, creationflags=NO_WINDOW,
            env=self._env(timeout))
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if self.started:
                return self.started
            if self.proc.poll() is not None:
                self._reader.join(5)
                raise Refused("headless run exited before startup: %s" % "".join(self.lines[-15:]))
            time.sleep(1)
        raise Refused("managed_session_started not seen within %ss" % timeout)

    def _read(self):
        with open(self.log_dir / "vr-headless-run.log", "a", encoding="utf-8") as log:
            for line in self.proc.stdout:
                self.lines.append(line)
                log.write(line)
                log.flush()
                if line.startswith('{"managed_session_started"'):
                    try:
                        self.started = json.loads(line)["managed_session_started"]
                    except ValueError:
                        pass

    def alive(self):
        return self.proc is not None and self.proc.poll() is None

    def stop(self, timeout=420) -> dict:
        report = {}
        if self.alive():
            done = hidden([sys.executable, "-B", TOOLS / "vr-headless.py", "stop"], timeout=timeout, cwd=ROOT)
            report["stop"] = dict(code=done.returncode, out=done.stdout[-2000:], err=done.stderr[-2000:])
        if self.proc is not None:
            try:
                report["run_exit"] = self.proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                report["run_exit"] = "still running"
            if self._reader:
                self._reader.join(10)
        status = hidden([sys.executable, "-B", TOOLS / "vr-headless.py", "status"], timeout=120, cwd=ROOT)
        try:
            st = json.loads(status.stdout)
        except ValueError:
            st = {"raw": status.stdout[-1500:], "err": status.stderr[-1500:]}
        report["status"] = {k: st.get(k) for k in ("active", "session_state", "normal_vr", "raw", "err")}
        report["restored"] = st.get("active") is None and bool((st.get("normal_vr") or {}).get("ready"))
        (self.log_dir / "lifecycle-stop.json").write_text(json.dumps(report, indent=1), encoding="utf-8")
        if not report["restored"]:
            raise Refused("headless lifecycle did not report a verified restoration: %s" % json.dumps(report)[:800])
        return report


class GuardedLoad:
    """The pinned guarded named-load route (tools/resaver-native-runtime.py load). Its shared WORK files are backed
    up once and put back at the end, as the gateway smoke run does."""

    def __init__(self, spec, folder: Path):
        self.request = Path(spec["load"]["request"])
        self.receipt = Path(spec["load"]["prepared_receipt"])
        self.ok_notices = spec["load"]["ok_notices"]
        self.keep_history = spec["load"].get("keep_history", False)
        self.accept_missing_content = spec["load"].get("accept_missing_content", False)
        self.folder = Path(folder) / "loader-backup"
        self.present = None

    def preflight(self) -> dict:
        """Read-only: request rules, source pair unchanged, test pair == receipt, pinned inputs unchanged."""
        nr = module_from(NATIVE_RUNTIME, "bench_native_runtime")
        runtime, native, binary = nr.binding()
        data = runtime.parse_request(str(self.request))
        if not Path(data["test"]).stem.startswith(("HeadlessSave_ReSaverPlus_", "ShinsoObserver_Headless_ReSaverPlus_")):
            raise Refused("test pair name is outside the qualified namespace")
        nr.connect(runtime, native, binary, data)
        runtime.validate_profile()
        runtime.verify_source(data)
        receipt = json.loads(self.receipt.read_text(encoding="utf-8"))
        if receipt["source"] != data["source"] or receipt["test"] != data["test"]:
            raise Refused("prepared receipt is for a different pair")
        test = Path(data["test"])
        co = test.with_suffix(".skse")
        if sha(test) != receipt["test_sha256"] or (sha(co) if co.is_file() else None) != receipt["test_skse_sha256"]:
            raise Refused("test pair bytes differ from the prepared receipt")
        current = runtime.inputs()
        changed = runtime.changed_inputs(receipt["inputs"], current)   # equivalent earlier versions do not count
        if changed:
            raise Refused("pinned load inputs changed since the pair was prepared: " + ", ".join(changed))
        return dict(test=str(test), test_sha256=receipt["test_sha256"], receipt=str(self.receipt), inputs_ok=True)

    def backup_files(self):
        self.folder.mkdir(parents=True, exist_ok=True)
        self.present = [n for n in LOADER_NAMES if (LOADER_WORK / n).exists()]
        for n in self.present:
            shutil.copyfile(LOADER_WORK / n, self.folder / n)
            if sha(self.folder / n) != sha(LOADER_WORK / n):
                raise Refused("loader file backup did not verify: " + n)

    def restore_files(self):
        if self.present is None:
            return
        for n in LOADER_NAMES:
            saved, live = self.folder / n, LOADER_WORK / n
            if saved.exists():
                shutil.copyfile(saved, live)
            elif live.exists():  # written by our loads; moved aside, never deleted
                os.replace(live, self.folder / ("after-campaign-" + n))

    def load(self, devbench: DevBench, startup: dict, log_dir: Path) -> dict:
        grl = module_from(ROOT / ".claude/scripts/guarded-runtime-load.py", "bench_grl_proc")
        running = grl.process_info()
        if len(running) != 1 or running[0]["ProcessName"] != "SkyrimVR":
            raise Refused("exactly one game process required for the named load")
        if running[0]["Id"] != (startup.get("health") or {}).get("pid"):
            raise Refused("running game is not the lifecycle's owned game")
        (LOADER_WORK / "prepared-pair.json").write_bytes(self.receipt.read_bytes())
        (LOADER_WORK / "owned-session.json").write_text(json.dumps(dict(
            Id=running[0]["Id"], ProcessName="SkyrimVR", Path=running[0]["Path"], StartTime=running[0]["StartTime"],
            prelaunch_no_game=True, owner=OWNER), indent=2) + "\n", encoding="utf-8")
        done = hidden([sys.executable, "-B", NATIVE_RUNTIME, "load", "--request", self.request], timeout=240, cwd=ROOT)
        (log_dir / "guarded-load.txt").write_text(done.stdout + "\n" + done.stderr, encoding="utf-8")
        try:
            result = json.loads(done.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            raise Refused("guarded load gave no result: " + done.stderr[-800:])
        if result.get("ok") is not True or result.get("post_load_lifecycle_observed") is not True:
            raise Refused("guarded load did not complete (never retried): %s" % json.dumps(result)[:600])
        answered, quiet = [], 0
        for _ in range(30):  # describe every box; answer only the known ones
            time.sleep(3)
            box = devbench.tool("menu", {"action": "describe"})
            action, index, why = decide_menu(box, self.ok_notices, self.accept_missing_content, keep_history=self.keep_history)
            if action == "accept":
                devbench.tool("menu", {"action": "accept", "index": index})
                answered.append(why)
                quiet = 0
            else:
                quiet += 1
                if quiet >= 3:
                    break
        return dict(load=result, prompts_answered=answered)


class SkyrimNetDB:
    """Back up the SkyrimNet database before the first launch; restore it (hash-verified) after every launch.
    The work is tools/skyrimnet_db_guard.py, shared with vr-headless.py (which also restores after each run of its
    own); nothing SkyrimNet installed makes both a no-op."""

    def __init__(self, folder: Path, games=None):
        self.backup = Path(folder) / "skyrimnet-db-backup"
        self.record = None
        self.games = games  # () -> running game/VR image names; default shared_claims.running_games

    def idle(self):
        """Raise while any game or VR process runs (or the list cannot be read): never touch a database then."""
        games = self.games or module_from(TOOLS / "shared_claims.py", "bench_db_shared_claims").running_games
        running = games()
        if running:
            raise RuntimeError("a game or VR process is running: " + ", ".join(running))

    def take(self):
        try:
            self.record = skyrimnet_db_guard.take(ROOT, self.backup, self.idle)
        except Exception as error:  # noqa: BLE001  (shared_claims.Unknown included)
            raise Refused("SkyrimNet DB backup did not verify: %s" % error)
        if self.record:  # names for the content-addressed copies, for a by-hand restore if the campaign dies
            (self.backup / "record.json").write_text(json.dumps(self.record, indent=2), encoding="utf-8")

    def restore(self, tag) -> dict:
        if not self.record:
            return {}
        try:
            result = skyrimnet_db_guard.restore(self.record, self.backup.parent / ("skyrimnet-db-after-" + tag),
                                                self.idle)
        except Exception as error:  # noqa: BLE001
            raise RestoreError("SkyrimNet DB restore did not verify (%s); backup in %s" % (error, self.backup))
        return dict(restored=result.get("restored", False), changed=result.get("changed", []),
                    extra_moved=result.get("moved_aside", []))


def png_size(path: Path):
    """(width, height) from a PNG header, or None."""
    with open(path, "rb") as f:
        head = f.read(24)
    if head[:8] != b"\x89PNG\r\n\x1a\n" or head[12:16] != b"IHDR":
        return None
    return int.from_bytes(head[16:20], "big"), int.from_bytes(head[20:24], "big")


def render_proof(db: DevBench, stem: Path) -> dict:
    """One DevBench native capture: its pixel size shows the eye render size the headless game really used."""
    try:
        reply = db.tool("capture", {"kind": "native", "checkpointId": stem.name}, timeout=30) or {}
        path = Path(reply.get("path", ""))
        size = png_size(path) if path.is_file() else None
        if path.is_file():
            shutil.copyfile(path, str(stem) + ".png")
        return dict(size=size, source=str(path), reply_ok=reply.get("ok"))
    except (OSError, ValueError, urllib.error.URLError) as error:
        return dict(size=None, error=str(error))


def luma_stats(path: Path) -> dict:
    """Rec.709 luma of an sRGB PNG, 8-bit codes: mean, percentiles and the share of near-black pixels
    (< 8 = crushed, < 20 = very dark). A brightness comparison between settings at one viewpoint, not an
    absolute exposure measure."""
    from PIL import Image
    with Image.open(path) as im:
        im = im.convert("RGB")
        im.thumbnail((960, 960))
        r, g, b = im.split()
        lum = [round(0.2126 * x + 0.7152 * y + 0.0722 * z) for x, y, z in zip(r.getdata(), g.getdata(), b.getdata())]
    lum.sort()
    n = len(lum)
    pct = lambda q: lum[min(n - 1, int(q * n))]
    return dict(mean=round(sum(lum) / n, 2), p05=pct(0.05), p25=pct(0.25), p50=pct(0.5), p95=pct(0.95),
                crushed=round(sum(1 for v in lum if v < 8) / n, 4), very_dark=round(sum(1 for v in lum if v < 20) / n, 4))


def look_shot(db: DevBench, stem: Path) -> dict:
    """One DevBench native capture kept as <stem>.png, with its luma stats (None when the capture failed)."""
    shot = render_proof(db, stem)
    png = Path(str(stem) + ".png")
    if png.is_file():
        try:
            shot["luma"] = luma_stats(png)
        except (OSError, ValueError) as error:
            shot["luma_error"] = str(error)
    shot["png"] = str(png) if png.is_file() else None
    return shot


def flicker_stats(paths: list, bands=8) -> dict:
    """Frame-to-frame change between consecutive screenshots of one held view: mean absolute 8-bit luma difference
    per horizontal band (top to bottom), averaged over the pairs. Moving water and clouds always change a little, so
    this only compares settings at ONE viewpoint (2026-11-22: far reflections 'pop every instant', invisible in a still)."""
    from PIL import Image, ImageChops
    frames = []
    for path in paths:
        with Image.open(path) as im:
            frames.append(im.convert("L").resize((480, 512)))
    if len(frames) < 2:
        raise ValueError("flicker needs at least two screenshots")
    sums = [0.0] * bands
    for a, b in zip(frames, frames[1:]):
        diff = ImageChops.difference(a, b)
        step = diff.size[1] // bands
        for i in range(bands):
            data = diff.crop((0, i * step, diff.size[0], (i + 1) * step)).getdata()
            sums[i] += sum(data) / len(data)
    pairs = len(frames) - 1
    per_band = [round(s / pairs, 3) for s in sums]
    return dict(pairs=pairs, bands=per_band, mean=round(sum(per_band) / bands, 3))


def flicker_shots(db: DevBench, stem: Path, count: int, gap_s=0.4) -> dict:
    paths = []
    for i in range(count):
        shot = render_proof(db, Path("%s--fk%d" % (stem, i + 1)))
        png = Path("%s--fk%d.png" % (stem, i + 1))
        if png.is_file():
            paths.append(png)
        elif shot.get("error"):
            return dict(error=shot["error"])
        time.sleep(gap_s)
    try:
        return flicker_stats(paths)
    except (OSError, ValueError) as error:
        return dict(error=str(error))


def capture(devbench: DevBench, spec, path_stem: Path, seconds, warmup) -> dict:
    """One capture window: PresentMon (timed), nvidia-smi at 4 Hz and the DevBench frame counter at 4 Hz, all for
    warmup+seconds; the warm-up part is kept in the raw files and dropped when parsing."""
    total = int(warmup + seconds)
    pm_csv, gpu_csv, frames_csv = (Path(str(path_stem) + s) for s in ("-presentmon.csv", "-gpu.csv", "-frames.csv"))
    pm_args = [PRESENTMON]
    for name in spec["presentmon_processes"]:
        pm_args += ["--process_name", name]
    pm_args += ["--output_file", pm_csv, "--timed", str(total), "--terminate_after_timed", "--no_console_stats",
                "--session_name", "BenchCampaign", "--stop_existing_session"]
    start = time.time()
    pm = subprocess.Popen([str(a) for a in pm_args], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                          stdin=subprocess.DEVNULL, creationflags=NO_WINDOW, text=True)
    with open(gpu_csv, "w", encoding="utf-8") as gfh:
        try:
            gpu = subprocess.Popen(["nvidia-smi", "--query-gpu=timestamp,utilization.gpu,memory.used,power.draw,clocks.gr",
                                    "--format=csv,noheader,nounits", "-lms", "250"], stdout=gfh,
                                   stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, creationflags=NO_WINDOW)
        except OSError:
            gpu = None
        with open(frames_csv, "w", encoding="utf-8") as ffh:
            end = start + total
            while time.time() < end:
                h = devbench.health()
                if h and h.get("frame") is not None:
                    ffh.write("%.3f,%d\n" % (time.time(), h["frame"]))
                time.sleep(0.25)
        try:
            pm_err = pm.communicate(timeout=60)[1]
        except subprocess.TimeoutExpired:
            pm.kill()
            pm_err = "PresentMon did not finish; killed (own process)"
        if gpu:
            gpu.terminate()
            gpu.wait(10)
    pmd = parse_presentmon(pm_csv, spec["presentmon_processes"], warmup * 1000.0) if pm_csv.is_file() else {}
    nvd = parse_nvsmi(gpu_csv, start, warmup)
    fps = frames_to_fps(read_frames_csv(frames_csv), start, warmup)
    samples = dict(gpu_busy_ms=pmd.get("gpu_busy_ms", []), frame_time_ms=pmd.get("frame_time_ms", []),
                   gpu_time_ms=pmd.get("gpu_time_ms", []), cpu_busy_ms=pmd.get("cpu_busy_ms", []),
                   card_load_pct=nvd.get("card_load_pct", []), devbench_fps=fps)
    return dict(record=dict(presentmon_csv=str(pm_csv), gpu_csv=str(gpu_csv), frames_csv=str(frames_csv),
                            start_epoch=start, warmup_s=warmup, seconds=seconds, presentmon_exit=pm.returncode,
                            presentmon_stderr=(pm_err or "")[-600:], presentmon_missing=pmd.get("missing")),
                stats=capture_stats(pmd, nvd, fps), samples=samples)


def resolve_refs(devbench: DevBench, lv: dict) -> dict:
    """Placeholders -> runtime form ids via Game.GetFormFromFile (load-order independent)."""
    values = {}
    for ph, res in (lv.get("resolve") or {}).items():
        local = int(str(res["local_id"]), 16)
        reply = devbench.tool("papyrus", {"action": "call", "script": "Game", "function": "GetFormFromFile",
                                          "args": [local, res["plugin"]]})
        text = json.dumps(reply)
        m = re.search(r"0x([0-9A-Fa-f]{8})", text)
        if not m:
            ints = [v for v in re.findall(r'"(?:formId|formID|id|value)"\s*:\s*(\d+)', text) if int(v) > 0xFFFF]
            if not ints:
                raise Refused("could not resolve %s|%s from %s" % (res["plugin"], res["local_id"], text[:300]))
            values[ph] = "%08X" % int(ints[0])
        else:
            values[ph] = m.group(1).upper()
    return values


def pin_conditions(devbench: DevBench, cond: dict, first=False) -> list:
    out = []
    for cmd in ("set timescale to %s" % cond["timescale"], "set gamehour to %s" % cond["gamehour"],
                "fw %s" % cond["weather"]):
        out += devbench.console(cmd)
    if first and cond.get("god_mode"):
        lines = devbench.console("tgm", check=False)
        if any("disabled" in line.lower() for line in lines[-3:]):
            lines = devbench.console("tgm", check=False)
        out += lines
    return out


def run_launch(spec, variant, folder: Path, desktop, loader: GuardedLoad, errors: list, sink=None) -> list:
    """One headless launch: start, guarded load, pin, viewpoints x live states, orderly stop + restoration."""
    run_dir = folder / "raw" / variant["run_id"]
    run_dir.mkdir(parents=True, exist_ok=True)
    session = HeadlessSession(desktop, run_dir, render=(spec.get("headless") or {}).get("render"))
    db = DevBench()
    points = sink if sink is not None else []
    try:
        startup = session.start(timeout=(spec.get("headless") or {}).get("start_timeout_s", 420))
        loaded = loader.load(db, startup, run_dir)
        if not db.settle_after_load():
            raise Refused("game did not settle within 5 minutes of the load (frames frozen or tasks queued)")
        db.wait_safe(timeout=90, consecutive=2)
        state = db.tool("inspect", {"kind": "state"})
        if not state.get("playerLoaded"):
            raise Refused("player not loaded after the guarded load: %s" % state)
        log = dict(startup=startup, load=loaded, pin=pin_conditions(db, spec["conditions"], first=True))
        cap = spec["capture"]
        previous_cmds = None
        for vp in spec["viewpoints"]:
            cond = dict(spec["conditions"], **({"gamehour": vp["gamehour"]} if "gamehour" in vp else {}))
            db.wait_safe(timeout=60)
            sent = time.monotonic()
            # 2026-11-20: a console `cow` into/near already-loaded exterior cells deadlocked the game (cow runs on a
            # job thread waiting for IO while the main thread waits for that job). The same spot at another hour
            # needs no travel at all: only the conditions change.
            same_spot = previous_cmds == vp["cmds"]
            if not same_spot:
                for cmd in vp["cmds"]:
                    db.run(cmd, settle=1.5)
            previous_cmds = vp["cmds"]
            time.sleep(3)
            db.wait_safe(timeout=cap["arrive_timeout_s"], consecutive=3)
            # Commands sent -> third consecutive safe answer: includes the loading screen; same fixed overheads
            # (1.5 s per command, 3 s pause, the safe streak) in every variant, so differences are comparable.
            arrive_s = round(time.monotonic() - sent, 2)
            pin_conditions(db, cond)
            time.sleep(cap["settle_s"])
            scene = db.tool("inspect", {"kind": "scene"})
            arrived = dict(cell=(scene.get("cell") or {}).get("editorId"),
                           worldspace=(scene.get("worldspace") or {}).get("editorId")
                           if isinstance(scene.get("worldspace"), dict) else scene.get("worldspace"),
                           weather=(scene.get("weather") or {}).get("editorId"), arrive_s=arrive_s,
                           travel="skipped (same spot as previous viewpoint)" if same_spot else "sent",
                           # 2026-11-22: a setpos lost after moveto went unnoticed for five runs; record where we are
                           position=scene.get("position"))
            if vp.get("expect_cell") and arrived["cell"] != vp["expect_cell"]:
                errors.append("%s/%s: arrived in %r, expected %r" % (variant["run_id"], vp["name"], arrived["cell"],
                                                                     vp["expect_cell"]))
            want = (spec.get("headless") or {}).get("render")
            if want and "render_proof" not in log:
                log["render_proof"] = render_proof(db, run_dir / ("%s--render-proof" % vp["name"]))
                got = log["render_proof"].get("size")
                if got and "%dx%d" % tuple(got) != want:
                    (run_dir / "launch-log.json").write_text(json.dumps(log, indent=1, default=str), encoding="utf-8")
                    raise Refused("headless eye render size is %dx%d, spec wants %s; stopping before measuring"
                                  % (got[0], got[1], want))
            states = [("base", None)] + [(lv["name"], lv) for lv in live_for(spec, variant["name"], vp["name"])]
            reloaded_here = False
            for live_name, lv in states:
                applied, subs, live_orig, live_check = False, {}, None, None
                apply_log = []
                try:
                    if lv is not None:
                        # 2026-11-22: a 20-minute sweep of 30 states ran from 19:00 into night (stars out), so later
                        # states measured a different scene. Put the clock and weather back before every state.
                        pin_conditions(db, cond)
                    if lv and lv.get("settings"):
                        try:
                            live_orig, live_check = db.live_settings(lv["settings"], settle=0)
                        except Refused as error:
                            errors.append("%s/%s/%s skipped: %s" % (variant["run_id"], vp["name"], live_name, error))
                            continue
                        if any(r.get("live") is False for r in live_check):
                            errors.append("%s/%s/%s: CSX read-back differs after reload: %s" % (
                                variant["run_id"], vp["name"], live_name,
                                [r for r in live_check if r.get("live") is False]))
                    if lv:
                        try:
                            subs = resolve_refs(db, lv)
                        except Refused as error:
                            errors.append("%s/%s/%s skipped (TODO resolve): %s" % (
                                variant["run_id"], vp["name"], live_name, error))
                            continue
                        try:
                            for cmd in lv["apply"]:
                                # 2026-11-26: F31 disabled 58 refs with no visible effect and no error; keep what
                                # the console answered so a silent no-op can be diagnosed from the results.
                                reply = db.run(cmd.format(**subs))
                                apply_log.append([cmd.format(**subs), reply_tail(reply)])
                        except Refused as error:
                            errors.append("%s/%s/%s skipped: %s" % (variant["run_id"], vp["name"], live_name, error))
                            for cmd in lv["revert"]:
                                try:
                                    db.run(cmd.format(**subs))
                                except Refused:
                                    pass
                            continue
                        applied = True
                        if not lv.get("walk"):
                            time.sleep(cap["settle_s"])
                    caps, walked = [], []
                    if vp.get("stand_m") and not (lv and lv.get("walk")):
                        # 2026-11-22: the null driver's headset pose sits at floor level, so the camera was at the
                        # ground (a flat ground-coloured sheet filled the lower view). Hold the headset at standing
                        # height, no stick input, for the screenshot and every capture of this state.
                        hold = 6 + cap["captures"] * (cap["capture_s"] + cap["warmup_s"] + 3)
                        try:
                            db.walk(hold, forward=0.0, turn=0.0, hmd_height_m=float(vp["stand_m"]))
                            time.sleep(2)
                        except (Refused, urllib.error.HTTPError) as error:
                            # a missing standing hold changes only the camera height; keep measuring, say so
                            errors.append("%s/%s/%s: standing-height hold refused (camera at floor level): %s" % (
                                variant["run_id"], vp["name"], live_name, error))
                    look = (look_shot(db, run_dir / ("%s--%s--look" % (vp["name"], live_name)))
                            if cap.get("screenshot") else None)
                    if look is not None and cap.get("flicker_shots"):
                        look["flicker"] = flicker_shots(db, run_dir / ("%s--%s" % (vp["name"], live_name)),
                                                        int(cap["flicker_shots"]))
                    for k in range(cap["captures"]):
                        stem = run_dir / ("%s--%s--c%d" % (vp["name"], live_name, k + 1))
                        if lv and lv.get("walk"):
                            w = lv["walk"]
                            secs = float(w.get("seconds", 30))
                            before = db.position()
                            db.walk(secs + cap["warmup_s"], float(w.get("forward", 1.0)), float(w.get("turn", 0.0)),
                                    float(w.get("hmd_height_m", 1.7)))
                            caps.append(capture(db, spec, stem, secs, cap["warmup_s"]))
                            after = db.position()
                            dist = (sum((a - b) ** 2 for a, b in zip(after, before)) ** 0.5
                                    if before and after else None)
                            walked.append(dict(before=before, after=after, distance_units=dist))
                            if dist is None or dist < 300:
                                errors.append("%s/%s/%s c%d: the walk moved %s units; movement not driven, point "
                                              "is NOT a moving measurement" % (variant["run_id"], vp["name"],
                                                                              live_name, k + 1, dist))
                            for cmd in vp["cmds"]:
                                db.run(cmd, settle=1.5)
                            db.wait_safe(timeout=cap["arrive_timeout_s"], consecutive=3)
                            pin_conditions(db, cond)
                            time.sleep(cap["settle_s"])
                        else:
                            caps.append(capture(db, spec, stem, cap["capture_s"], cap["warmup_s"]))
                    points.append(dict(run=variant["run_id"], variant=variant["name"], live=live_name,
                                       viewpoint=vp["name"], arrived=arrived, substitutions=subs,
                                       captures=[c["record"] for c in caps], stats=point_stats(caps),
                                       walked=walked or None, look=look, live_settings=live_check,
                                       apply_log=apply_log or None))
                finally:
                    if applied:
                        for cmd in lv["revert"]:
                            db.run(cmd.format(**subs))
                    if live_orig is not None:
                        db.revert_live_settings(live_orig)
                        reloaded_here = True
            if reloaded_here:
                # 2026-11-19 round 1 crashed ~4 s after a settings reload, as the next viewpoint's travel began; let
                # CSX finish any reload work (shader recompiles) before the next cell change.
                time.sleep(RELOAD_TRAVEL_GAP_S)
            if vp.get("csx_feature_costs"):
                try:
                    db.wait_safe(timeout=60)
                    log.setdefault("csx_feature_costs", {})[vp["name"]] = str(
                        run_dir / ("%s--csx-feature-costs.json" % vp["name"]))
                    db.csx_feature_costs(run_dir / ("%s--csx-feature-costs.json" % vp["name"]))
                except (Refused, OSError, ValueError) as error:
                    errors.append("%s/%s: CSX feature-cost batch failed: %s" % (variant["run_id"], vp["name"], error))
        (run_dir / "launch-log.json").write_text(json.dumps(log, indent=1, default=str), encoding="utf-8")
    finally:
        session.stop()
        # Read-only copies of logs the spec names (e.g. a mod's own timing log), taken after the game exited so
        # the file is complete; a missing file is recorded, never an error.
        for src in spec.get("collect_files", []):
            dst = run_dir / "collected" / Path(src).name
            try:
                dst.parent.mkdir(exist_ok=True)
                shutil.copyfile(src, dst)
            except OSError as error:
                errors.append("%s: could not collect %s: %s" % (variant["run_id"], src, error))
    return points


# ------------------------------------------------------------------------------------------ campaign

def provenance(spec_path: Path, spec: dict) -> dict:
    def maybe(p):
        p = Path(p)
        return sha(p) if p.is_file() else None
    head = hidden(["git", "rev-parse", "HEAD"], cwd=ROOT, timeout=30).stdout.strip()
    dirty = hidden(["git", "status", "--porcelain"], cwd=ROOT, timeout=60).stdout.count("\n")
    try:
        nv = hidden(["nvidia-smi", "--query-gpu=name,driver_version", "--format=csv,noheader"], timeout=30).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        nv = None
    targets = sorted({e["path"] for v in spec["variants"] for e in v["edits"]})
    return dict(
        taken=now_stamp(), python=sys.version.split()[0], git_head=head, git_dirty_entries=dirty,
        spec=str(spec_path), spec_sha256=sha(spec_path),
        tools={"bench-campaign.py": sha(__file__), "vr-headless.py": maybe(TOOLS / "vr-headless.py"),
               "resaver-native-runtime.py": maybe(NATIVE_RUNTIME), "shared_claims.py": maybe(TOOLS / "shared_claims.py"),
               "presentmon": dict(path=str(PRESENTMON), sha256=maybe(PRESENTMON)),
               "devbench.dll": maybe(ROOT / "Data/SKSE/Plugins/devbench.dll"), "nvidia": nv},
        community_shaders={"CommunityShaders.dll": maybe(ROOT / "Data/SKSE/Plugins/CommunityShaders.dll"),
                           "SettingsUser.json": maybe(ROOT / "Data/SKSE/Plugins/CommunityShaders/SettingsUser.json")},
        edit_targets={t: maybe(t) for t in targets},
        ini={n: maybe(PROFILE / n) for n in ("Skyrim.ini", "SkyrimVR.ini", "SkyrimPrefs.ini")},
        plugins_txt=dict(path=str(PLUGINS_TXT), sha256=maybe(PLUGINS_TXT)))


def preflight(spec: dict, live: bool) -> dict:
    """Every check that can refuse. live=False (dry run) changes nothing and claims nothing."""
    report, problems = {}, []
    claims = Claims()
    try:
        games = claims.sc.running_games()
    except Exception as error:  # Unknown is never "not running"
        games = ["unknown: %s" % error]
    report["running_game_or_vr"] = games
    if games:
        problems.append("a game/VR process is running (%s); the user may be playing, never stop theirs" % games)
    st = claims.status()
    report["claims"] = st
    if any(s["verdict"] != "free" for s in st):
        problems.append("a shared slot is not free: %s" % [(s["slot"], s["owner"], s["verdict"]) for s in st])
    report["presentmon"] = dict(exists=PRESENTMON.is_file(), sha256=sha(PRESENTMON) if PRESENTMON.is_file() else None)
    if not PRESENTMON.is_file():
        problems.append("PresentMon missing at %s" % PRESENTMON)
    report["git_bash"] = GIT_BASH.is_file()
    if not GIT_BASH.is_file():
        problems.append("Git Bash missing (devbench-cli.sh safe gate)")
    try:
        report["guarded_load"] = GuardedLoad(spec, OUT_ROOT).preflight()
    except Exception as error:
        problems.append("guarded load route not ready: %s" % error)
    targets = {}
    for v in spec["variants"]:
        for e in v["edits"]:
            try:
                data = Path(e["path"]).read_bytes()
                cur = read_value(data, e)
                ok = matches_baseline(data, e)
                edited = apply_edit(data, e)
                back = read_value(edited, e)
                targets["%s: %s" % (v["name"], e.get("key") or e.get("json_path"))] = dict(
                    file=e["path"], current=cur, baseline=e["baseline"], matches=ok, would_set=back)
                if not ok:
                    problems.append("%s: %s is %r, not the declared baseline %r" % (v["name"], e["path"], cur,
                                                                                   e["baseline"]))
            except (OSError, SpecError, ValueError) as error:
                problems.append("%s: %s: %s" % (v["name"], e["path"], error))
    report["edits"] = targets
    report["devbench_port_open"] = DevBench().health() is not None
    if report["devbench_port_open"]:
        problems.append("DevBench is answering on 8921: a game is running")
    report["problems"] = problems
    return report


def plan_text(spec: dict, desktop: str) -> str:
    cap = spec["capture"]
    seq = launch_sequence(spec)
    per_point = cap["captures"] * (cap["capture_s"] + cap["warmup_s"] + 3)
    total = 0
    lines = ["Campaign %s: %d launches on the %s desktop" % (spec["name"], len(seq), desktop)]
    for v in seq:
        pts = sum(1 + len(live_for(spec, v["name"], vp["name"])) for vp in spec["viewpoints"])
        secs = 240 + len(spec["viewpoints"]) * (40 + cap["settle_s"]) + pts * (per_point + cap["settle_s"])
        total += secs
        lines.append("  %-24s edits=%s  points=%d  ~%d min" % (
            v["run_id"], ["%s=%s" % (e.get("key") or "/".join(map(str, e["json_path"])), e["value"]) for e in v["edits"]],
            pts, secs // 60))
    for vp in spec["viewpoints"]:
        lines.append("  viewpoint %-16s %s%s" % (vp["name"], vp["cmds"], "  [UNVERIFIED]" if vp.get("unverified") else ""))
    for lv in spec["live_variants"]:
        lines.append("  live %-20s apply=%s revert=%s at %s" % (lv["name"], lv["apply"], lv["revert"],
                                                                lv.get("viewpoints") or "all"))
    lines.append("Estimated total ~%d min" % (total // 60))
    return "\n".join(lines)


def dry_backup_check(spec: dict, folder: Path) -> dict:
    """Dry run: write each edit target's backup into the campaign folder and verify it, touching no target."""
    out = {}
    for v in spec["variants"]:
        for n, path in enumerate(dict.fromkeys(e["path"] for e in v["edits"])):
            data = Path(path).read_bytes()
            b = folder / "dry-backups" / v["name"] / ("%02d-%s" % (n, Path(path).name))
            b.parent.mkdir(parents=True, exist_ok=True)
            b.write_bytes(data)
            edited = data
            for e in (e for e in v["edits"] if e["path"] == path):
                edited = apply_edit(edited, e)
            changed_bytes = sum(1 for a, c in zip(data, edited) if a != c) + abs(len(data) - len(edited))
            out["%s/%s" % (v["name"], Path(path).name)] = dict(backup_verified=sha(b) == sha_bytes(data),
                                                               edited_sha256=sha_bytes(edited),
                                                               bytes_differing_upper_bound=changed_bytes)
    return out


def run_campaign(spec_path: Path, desktop: str, dry_run: bool, launch_approved: bool) -> int:
    spec = validate_spec(json.loads(Path(spec_path).read_text(encoding="utf-8")))
    folder = OUT_ROOT / ("%s-%s%s" % (datetime.datetime.now().strftime("%Y%m%d-%H%M%S"), spec["name"],
                                      "-dryrun" if dry_run else ""))
    folder.mkdir(parents=True, exist_ok=False)
    receipt = provenance(Path(spec_path), spec)
    report = preflight(spec, live=not dry_run)
    plan = plan_text(spec, desktop)
    print(plan)
    (folder / "plan.txt").write_text(plan + "\n", encoding="utf-8")
    if dry_run:
        report["dry_backups"] = dry_backup_check(spec, folder)
        (folder / "receipt.json").write_text(json.dumps(dict(receipt, preflight=report, dry_run=True), indent=1,
                                                        default=str), encoding="utf-8")
        print(json.dumps(dict(folder=str(folder), problems=report["problems"],
                              edits=report["edits"], dry_backups=report["dry_backups"],
                              guarded_load=report.get("guarded_load")), indent=1, default=str))
        return 1 if report["problems"] else 0
    if not launch_approved:
        raise Refused("--launch-approved is required: ask the user for this campaign's launches first")
    if report["problems"]:
        (folder / "receipt.json").write_text(json.dumps(dict(receipt, preflight=report), indent=1, default=str),
                                             encoding="utf-8")
        raise Refused("preflight refused: " + "; ".join(report["problems"]))

    claims, loader, db = Claims(), GuardedLoad(spec, folder), SkyrimNetDB(folder)
    claims.claim("bench campaign %s" % spec["name"])
    errors, points, restored_all = [], [], False
    baseline_hashes = None
    seq = launch_sequence(spec)
    results = dict(name=spec["name"], baseline_run=seq[0]["run_id"],
                   repeat_run=seq[-1]["run_id"] if spec["repeat_baseline"] else None,
                   presentmon_processes=spec["presentmon_processes"], points=[], errors=errors, restoration=[])
    try:
        loader.backup_files()
        db.take()
        baseline_hashes = {t: h for t, h in receipt["edit_targets"].items()}
        for variant in seq:
            claims.touch()
            if claims.sc.running_games():
                errors.append("a game/VR process appeared before %s; campaign stopped" % variant["run_id"])
                break
            drift = [t for t, h in baseline_hashes.items() if sha(t) != h]
            if drift:
                errors.append("edit targets changed outside the campaign: %s; stopped" % drift)
                break
            record, failed = dict(run=variant["run_id"]), False
            results["restoration"].append(record)
            tx = ConfigTransaction(variant["edits"], folder / "backups" / variant["run_id"])
            launch_points = []
            try:
                with tx:
                    run_launch(spec, variant, folder, desktop, loader, errors, sink=launch_points)
            except (Refused, RestoreError, OSError, ValueError, urllib.error.URLError,
                    subprocess.SubprocessError) as error:
                errors.append("%s failed: %s" % (variant["run_id"], error))
                failed = True
            finally:
                points += launch_points
                record["config"] = tx.report
                try:
                    record["db"] = db.restore(variant["run_id"])
                except RestoreError as error:
                    errors.append(str(error))
                    record["db"] = "FAILED"
                    failed = True
            results["points"] = points
            (folder / "results.json").write_text(json.dumps(results, indent=1, default=str), encoding="utf-8")
            if failed:
                break
        restored_all = all(sha(t) == h for t, h in baseline_hashes.items())
    finally:
        loader.restore_files()
        if not restored_all and baseline_hashes is not None and sys.exc_info()[0] is not None:
            # 2026-11-27: an unexpected exception (a TypeError in a live state) skipped the check above, so the slots
            # stayed claimed for 4 h although every edit target was back. Re-check here; claims are still kept if any
            # target differs.
            errors.append("campaign aborted by %s: %s" % (sys.exc_info()[0].__name__, sys.exc_info()[1]))
            restored_all = all(sha(t) == h for t, h in baseline_hashes.items())
        try:
            db.restore("final")
        except RestoreError as error:
            errors.append(str(error))
            restored_all = False
        results["points"] = points
        (folder / "results.json").write_text(json.dumps(results, indent=1, default=str), encoding="utf-8")
        (folder / "receipt.json").write_text(json.dumps(dict(receipt, preflight=report, finished=now_stamp(),
                                                             restored_all=restored_all), indent=1, default=str),
                                             encoding="utf-8")
        if restored_all:
            claims.release()
        else:
            errors.append("restoration not verified: shared slots stay claimed by %s for inspection" % OWNER)
    if points:
        summarize_folder(folder)
    print(json.dumps(dict(folder=str(folder), points=len(points), errors=errors, restored_all=restored_all), indent=1))
    return 0 if not errors and restored_all else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("spec")
    r.add_argument("--desktop", choices=("background", "current"), required=True,
                   help="ask the user per session; never reuse a previous session's choice")
    r.add_argument("--dry-run", action="store_true")
    r.add_argument("--launch-approved", action="store_true",
                   help="set only after the user approved this campaign's launches")
    s = sub.add_parser("summarize")
    s.add_argument("folder")
    v = sub.add_parser("validate")
    v.add_argument("spec")
    a = ap.parse_args(argv)
    if a.cmd == "summarize":
        print(json.dumps(summarize_folder(Path(a.folder)), indent=1)[:4000])
        return 0
    if a.cmd == "validate":
        spec = validate_spec(json.loads(Path(a.spec).read_text(encoding="utf-8")))
        print(plan_text(spec, "n/a"))
        return 0
    return run_campaign(Path(a.spec), a.desktop, a.dry_run, a.launch_approved)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (Refused, SpecError, RestoreError) as error:
        print("REFUSED: %s" % error, file=sys.stderr)
        sys.exit(3)
