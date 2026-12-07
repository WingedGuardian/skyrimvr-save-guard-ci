"""The staged protect-bash.sh, run as a real process the way Claude Code runs it (payload on stdin), against a fake
game root, so its own location gives INSTALL_ROOT. Decision only: no command in a payload is ever executed."""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
GIT_BASH = Path(r"C:\Program Files\Git\bin\bash.exe")
BASH = str(GIT_BASH) if GIT_BASH.exists() else shutil.which("bash")


@pytest.fixture(scope="module")
def root(tmp_path_factory):
    r = tmp_path_factory.mktemp("pb") / "Fake Skyrim VR"
    hooks = r / ".claude" / "hooks"
    hooks.mkdir(parents=True)
    (r / "Data").mkdir()
    for name in ("protect-bash.sh", "protect-bash-deletes.py"):
        shutil.copy(HERE / name, hooks / name)
    return r


def decide(root, command, cwd=None, tool="Bash", host=()):
    payload = {"tool_name": tool, "tool_input": {"command": command}, "cwd": cwd or str(root.parent),
               "hook_event_name": "PreToolUse"}
    r = subprocess.run([BASH, str(root / ".claude" / "hooks" / "protect-bash.sh"), *host], input=json.dumps(payload),
                       capture_output=True, text=True, timeout=60)
    out = r.stdout.strip()
    if not out:
        return "allow", ""
    o = json.loads(out).get("hookSpecificOutput", {})                 # jq pretty-prints one object
    return o.get("permissionDecision", "allow"), o.get("permissionDecisionReason", "") or o.get("additionalContext", "")


def p(root, *parts):
    return "/".join([str(root).replace("\\", "/")] + list(parts))


def test_deleting_the_root_is_refused(root):
    d, why = decide(root, 'rm -rf "%s"' % p(root))
    assert d == "deny" and "game install" in why


def test_deleting_data_by_relative_path_from_the_root_is_refused(root):
    assert decide(root, "rm -rf Data", cwd=str(root))[0] == "deny"


@pytest.mark.parametrize("spelling", ["/usr/bin/rm", '"rm"', "'rm'", "\\rm", "rm.exe", "command rm"])
def test_every_spelling_of_rm_reaches_the_delete_check(root, spelling):
    assert decide(root, '%s -rf "%s"' % (spelling, p(root)))[0] == "deny"


def test_a_scratch_delete_beside_an_install_path_is_allowed(root):
    d, _ = decide(root, 'ls "%s"; rm -rf "$T"' % p(root, "Data"))
    assert d == "allow"


def test_a_file_inside_data_may_be_deleted(root):
    assert decide(root, 'rm -f "%s"' % p(root, "Data", "old.esp.bak"))[0] == "allow"


def test_git_rm_and_python_del_are_allowed(root):
    assert decide(root, "git rm -q --cached .claude/x.md")[0] == "allow"
    assert decide(root, "python - <<'EOF'\ndel data['x']\nEOF")[0] == "allow"


def test_sed_in_place_without_b_is_still_refused(root):
    assert decide(root, "sed -i 's/a/b/' file.txt")[0] == "deny"


def test_registry_delete_is_still_refused(root):
    assert decide(root, r'reg delete "HKLM\SOFTWARE\WOW6432Node\Bethesda Softworks\Skyrim VR" /f')[0] == "deny"


def test_decoded_text_into_a_shell_is_still_refused(root):
    assert decide(root, "echo cm0gLXJmIC8= | base64 -d | bash")[0] == "deny"


def test_resaver_apply_is_no_longer_asked(root):
    assert decide(root, "bash tools/resaver-cli.sh clean Save1.ess --apply")[0] == "allow"


def test_a_broken_delete_helper_refuses_rather_than_allows(root, tmp_path):
    broken = tmp_path / "broken" / "Fake Skyrim VR"
    hooks = broken / ".claude" / "hooks"
    hooks.mkdir(parents=True)
    shutil.copy(HERE / "protect-bash.sh", hooks / "protect-bash.sh")
    (hooks / "protect-bash-deletes.py").write_text("raise SystemExit(3)\n")
    d, why = decide(broken, "rm -rf /c/Temp/x")
    assert d == "deny" and "could not run" in why


@pytest.mark.skipif(os.name != "nt", reason="Windows path spelling")
def test_the_codex_registration_reads_bash_named_commands_as_powershell(root):
    """Codex on Windows: tool_name "Bash", PowerShell text (MEASURED codex-cli 0.167.1). Its registration passes `codex`."""
    cmd = 'Remove-Item -Path "C:\\Temp\\x","%s\\Data" -Recurse' % str(root)
    assert decide(root, cmd)[0] == "allow"                          # read as Bash, the comma list is one odd word
    d, why = decide(root, cmd, host=("codex",))
    assert d == "deny" and "Data folder" in why


def test_the_codex_registration_file_passes_the_word_codex():
    """MEASURED codex-cli 0.167.1: a hook command whose first token is quoted fails to start, and a hook that fails to
    start is an ALLOW. So Git Bash is named by an unquoted absolute short path, never looked up on PATH."""
    cfg = json.loads((HERE / "codex-hooks.json").read_text(encoding="utf-8"))
    (group,) = cfg["hooks"]["PreToolUse"]
    (hook,) = group["hooks"]
    assert group["matcher"] == "^Bash$"                              # apply_patch text is not a command
    assert hook["command"].startswith("C:/PROGRA~1/Git/bin/bash.exe ")
    assert hook["command"].endswith('/.claude/hooks/protect-bash.sh" codex')
    assert hook["timeout"] == 30


def test_session_start_reports_the_save_vault_watcher_on_both_hosts():
    """The alert when the watcher stops: each host's SessionStart runs the pinned vault's own `status`, which prints
    `save vault: NOT RUNNING (...)` for a missing or stale heartbeat. MEASURED 2026-11-11: the line reaches a Claude
    session and a codex-cli 0.167.1 session. A registration only; no new code."""
    claude = json.loads((HERE / "claude-sessionstart-hook.json").read_text(encoding="utf-8"))
    codex = json.loads((HERE / "codex-hooks.json").read_text(encoding="utf-8"))
    (group,) = codex["hooks"]["SessionStart"]
    (codex_hook,) = group["hooks"]
    # `status` exits 1 exactly when the watcher is down, and a failed SessionStart hook's output is dropped: so each
    # command ends by exiting 0 in its host's shell (Git Bash for Claude, PowerShell for Codex). MEASURED with an
    # empty vault folder: both sessions received the NOT RUNNING line.
    for hook, home, project, tail in ((claude, "$HOME", '"$CLAUDE_PROJECT_DIR"', " || true"),
                                      (codex_hook, "$env:USERPROFILE", '"C:/GOG Games/The Elder Scrolls V Skyrim VR"', "; exit 0")):
        assert hook["type"] == "command" and hook["timeout"] == 30
        assert hook["command"] == ('py -3.10 -I "%s/Projects/save-vault-pinned/tools/save_vault.py" --project %s status%s'
                                   % (home, project, tail))


@pytest.mark.skipif(os.name != "nt", reason="Windows path spelling")
@pytest.mark.parametrize("host,tool", [((), "Bash"), ((), "PowerShell"), (("codex",), "Bash")])
@pytest.mark.parametrize("shape", [
    'cmd /c --%% rd /s /q "%s\\Data"',
    'cmd /k --%% del /f /s /q "%s\\Data"',
    'robocopy C:\\empty "%s\\Data" /MIR',
])
def test_stop_parsing_and_robocopy_are_refused_by_the_hook_process(root, host, tool, shape):
    """2026-12-06: the measured install gaps, through the real hook on every host spelling."""
    d, why = decide(root, shape % str(root), tool=tool, host=host)
    assert d == "deny" and "Data folder" in why, (d, why)
