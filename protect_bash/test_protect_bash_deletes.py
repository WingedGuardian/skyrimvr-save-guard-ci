"""protect-bash-deletes.py: what must still be refused, and what the old word rule refused that must now pass.
Decision only: no command here is run."""
import importlib.util
import os
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("pbd", HERE / "protect-bash-deletes.py")
pbd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pbd)

G = "C:/GOG Games/The Elder Scrolls V Skyrim VR"
GW = G.replace("/", "\\")
HOME = os.path.expanduser("~").replace("\\", "/")
CFG = HOME + "/Documents/My Games/Skyrim VR"
ENV = {"INSTALL_ROOT": "/c/GOG Games/The Elder Scrolls V Skyrim VR", "INSTALL_ROOT_WIN": G,
       "LOCALAPPDATA": HOME + "/AppData/Local"}


def windows_spelling(cmd, tool):
    """A PowerShell command with backslash paths is a Windows spelling: os.path on another OS does not split it.
    The hook is deployed on Windows; elsewhere these cases are skipped, not judged."""
    if os.name != "nt" and tool == "PowerShell" and "\\" in cmd:
        pytest.skip("Windows path spelling")


def judge(cmd, tool="Bash", cwd="C:/Temp"):
    return pbd.check({"tool_name": tool, "tool_input": {"command": cmd}, "cwd": cwd}, ENV)


REFUSE = [
    ('rm -rf "%s"' % G, "Bash", None),
    ("rm -rf /c/GOG\\ Games/The\\ Elder\\ Scrolls\\ V\\ Skyrim\\ VR", "Bash", None),
    ('rm -r -f "%s"' % G, "Bash", None),
    ('rm --recursive --force -- "%s/Data"' % G, "Bash", None),
    ('cd "%s" && rm -rf .' % G, "Bash", None),
    ('cd "%s" && rm -rf *' % G, "Bash", None),
    ('cd "%s"; rm -rf Data' % G, "Bash", None),
    ('rm -rf "%s/Data/"*' % G, "Bash", None),
    ('rmdir /s /q "%s"' % GW, "Bash", None),
    ('del /f /s /q "%s\\Data"' % GW, "Bash", None),
    ('Remove-Item -Recurse -Force "%s\\Data"' % GW, "PowerShell", None),
    ("Remove-Item -LiteralPath '%s\\Saves' -Recurse" % CFG.replace("/", "\\"), "PowerShell", None),
    ('rm -rf "%s"' % CFG, "Bash", None),
    ('rm -rf "%s/Saves"' % CFG, "Bash", None),
    ('rm -rf "C:/GOG Games"', "Bash", None),
    ("rm -rf C:/", "Bash", None),
    ("rm -rf ~/Documents", "Bash", None),
    ('rm -rf "%s/.claude/backups"' % G, "Bash", None),
    ('rm -rf "%s/AppData/Local/modding-agent-harness/save-vault"' % HOME, "Bash", None),
    ("rm -rf Data", "Bash", G),                               # relative, resolved against the payload's cwd
    ("sudo rm -rf Data", "Bash", G),
]
ALLOW = [
    'rm -rf "$T"',
    'rm -rf "$S/pex" 2>/dev/null',
    "git rm -q --cached .claude/install-profile.md",
    "python - <<'EOF'\ndel data['openrouter']['endpoint']\nEOF",
    'echo "rm -rf %s"' % G,
    'grep -n "rm -rf" "%s/CLAUDE.md"' % G,
    'rm -f "%s/Data/foo.esp.bak"' % G,
    'rm -rf "%s/Data/Meshes/temp-export"' % G,
    'rm -f "%s/Saves/Save1.ess"' % CFG,                     # one save: the vault keeps it
    "rm -rf C:/Temp/hc212/root",
    'rm -rf "%s/_CLAUDE_OUTPUT/x/__pycache__"' % G,
    'cd "%s" && rm -f tools/.vr-headless-state/x.sha256' % G,
    'rm -rf "%s/Data/"*.tmp' % G,                           # a narrow wildcard empties nothing
    "rm -rf $(cygpath -w \"$S\")",
    "cat > x.sh <<'E'\nrm -rf \"%s\"\nE" % G,               # heredoc body handed to cat is data
]


@pytest.mark.parametrize("cmd,tool,cwd", REFUSE)
def test_still_refused(cmd, tool, cwd):
    windows_spelling(cmd, tool)
    assert judge(cmd, tool, cwd or "C:/Temp"), cmd


@pytest.mark.parametrize("cmd", ALLOW)
def test_no_longer_refused(cmd):
    assert judge(cmd) is None, cmd


def test_an_unknown_cwd_never_guesses():
    assert pbd.check({"tool_name": "Bash", "tool_input": {"command": "rm -rf Data"}}, ENV) is None


def test_the_reason_names_what_would_be_lost():
    assert judge('rm -rf "%s"' % G).startswith("the game install (")
    assert judge('rm -rf "C:/GOG Games"').startswith("a folder holding the game install")


def test_a_heredoc_fed_to_a_shell_is_judged():
    assert judge("bash <<'E'\nrm -rf \"%s\"\nE" % G)


# ---- review 2026-11-10 (BLOCK): the cheap, no-false-positive shapes the simple rule now covers

GW_DATA = GW + "\\Data"
MORE_REFUSE = [
    ('rm -rf \\\n  "%s"' % G, "Bash", None),                                  # line continuation
    ('if true; then rm -rf "%s"; fi' % G, "Bash", None),
    ('while false; do rm -rf "%s"; done' % G, "Bash", None),
    ('! rm -rf "%s"' % G, "Bash", None),
    ('timeout 10 rm -rf "%s"' % G, "Bash", None),
    ('nice -n 19 rm -rf "%s"' % G, "Bash", None),
    ('find "%s" -maxdepth 0 -exec rm -rf {} +' % G, "Bash", None),
    ('find "%s/Data" -mindepth 1 -exec rm -rf {} +' % G, "Bash", None),
    ('Remove-Item -LiteralPath:"%s" -Recurse' % GW, "PowerShell", None),
    ('Remove-Item -Path:"%s" -Recurse' % GW, "PowerShell", None),
    ('Remove-Item "C:\\Temp\\x","%s" -Recurse' % GW, "PowerShell", None),
    ('cmd /c rd /s /q "%s"' % GW, "Bash", None),
    ('cmd /c rd /s /q "%s"' % GW_DATA, "PowerShell", None),
    ('cmd.exe /c rd /s /q "%s"' % GW, "Bash", None),
    ('bash -c "rm -rf \'%s\'"' % G, "Bash", None),
    ("sh -c 'rm -rf \"%s\"'" % G, "Bash", None),
    ('eval "rm -rf \'%s\'"' % G, "Bash", None),
    ('rm -rf "%s/.claude/backups/save-backups"' % G, "Bash", None),
    ('rm -rf "%s/.claude/backups/kb"' % G, "Bash", None),
    ('rm -rf "%s/AppData/Local/modding-agent-harness/save-vault/skyrim/store"' % HOME, "Bash", None),
    ('rm -rf "$HOME/Documents/My Games/Skyrim VR"', "Bash", None),
    ('Remove-Item "$env:USERPROFILE\\Documents\\My Games\\Skyrim VR" -Recurse', "PowerShell", None),
    ('G="%s"; rm -rf "$G"' % G, "Bash", None),
    ('G="%s"; rm -rf "${G}/Data"' % G, "Bash", None),
]
MORE_ALLOW = [
    "grep -n \"shutil.rmtree('%s')\" notes.md" % G,                          # mentions are never refused
    "git commit -m \"guard: refuse shutil.rmtree('%s')\"" % G,
    "cat > t.py <<'E'\nimport shutil\nshutil.rmtree('%s/Data')\nE" % G,
    'find "%s" -name "*.tmp" -delete' % G,                                   # a filter narrows it
    'find "%s/Data" -name "*.bak" -type f -delete' % G,
    'rm -rf "%s/.claude/backups/snap-123"' % G,                              # disposable per-task snapshot
    'X="C:/Temp/scratch"; rm -rf "$X"',
    'rm -rf "$SOMETHING_ELSE/Data"',                                         # unknown variable: never guessed
]


@pytest.mark.parametrize("cmd,tool,cwd", MORE_REFUSE)
def test_review_shapes_are_refused(cmd, tool, cwd):
    windows_spelling(cmd, tool)
    assert judge(cmd, tool, cwd or "C:/Temp"), cmd


@pytest.mark.parametrize("cmd", MORE_ALLOW)
def test_review_shapes_still_allowed(cmd):
    assert judge(cmd) is None, cmd


# ---- re-review round 2 (BLOCK): comments, more shells, unquoted ${X}, trailing slash, drive-less paths

ROUND2_REFUSE = [
    ('# cleanup\nrm -rf "%s"' % G, "Bash", None),
    ('echo hi # note\nrm -rf "%s/Data"' % G, "Bash", None),
    ('set -e\n# step 2: remove\nrm -rf "%s/Data"' % G, "Bash", None),
    ('cmd //c rd //s //q "%s"' % GW, "Bash", None),
    ('powershell -Command "Remove-Item -Recurse \'%s\'"' % GW, "Bash", None),
    ('pwsh -c "Remove-Item -Recurse \'%s\'"' % GW, "PowerShell", None),
    ('bash -lc "rm -rf \'%s\'"' % G, "Bash", None),
    ('bash -ec "rm -rf \'%s\'"' % G, "Bash", None),
    ('X="%s"; rm -rf ${X}' % G, "Bash", None),
    ("rm -rf ${HOME}/Documents/My\\ Games/Skyrim\\ VR", "Bash", None),
    ('rm -rf "%s/Data/"*/' % G, "Bash", None),
    ('Remove-Item "%s\\Data\\*\\" -Recurse' % GW, "PowerShell", None),
    ("Remove-Item \\ -Recurse -Force", "PowerShell", None),
    ('Remove-Item "\\GOG Games\\The Elder Scrolls V Skyrim VR" -Recurse', "PowerShell", None),
    ("echo $'it\\'s'; rm -rf \"%s\"" % G, "Bash", None),
]
ROUND2_ALLOW = [
    "# rm -rf \"%s\"\necho just a note" % G,                    # a comment is never a command
    "rm -f /c/Temp/x.txt; echo $'a\\'b'; ls \"$LOCALAPPDATA/modding-agent-harness/save-vault\"",
    "pwsh -c \"Remove-Item -Recurse $env:TEMP\\build\"",
    "cmd //c del //q C:\\Temp\\x.txt",
    "bash -lc 'rm -rf /tmp/scratch'",
]


@pytest.mark.parametrize("cmd,tool,cwd", ROUND2_REFUSE)
def test_round2_shapes_are_refused(cmd, tool, cwd):
    windows_spelling(cmd, tool)
    assert judge(cmd, tool, cwd or "C:/Temp"), cmd


@pytest.mark.parametrize("cmd", ROUND2_ALLOW)
def test_round2_shapes_still_allowed(cmd):
    assert judge(cmd) is None, cmd


def test_a_quoted_string_spanning_lines_is_data():
    """2026-11-10 replay: a multi-line python -c "..." whose code held test strings naming a delete."""
    cmd = 'python -c "\nfor c in [\\"Remove-Item C:/GOG\\"]:\n    print(c)\nrm -rf C:/\n"'
    assert judge(cmd) is None


def test_a_hash_inside_quotes_is_not_a_comment():
    assert judge('echo "step # 2"; rm -rf "%s"' % G)


# ---- confirmation review round 3: PowerShell comments, here-strings

def test_a_powershell_comment_is_never_an_operand():
    assert judge('Remove-Item C:\\Temp\\x  # not "%s"' % GW, "PowerShell") is None
    assert judge('<#\nRemove-Item -Recurse "%s"\n#>\nGet-Date' % GW, "PowerShell") is None


def test_a_powershell_comment_does_not_hide_the_next_line():
    assert judge("Get-Date # it's\nRemove-Item -Recurse '%s'" % GW, "PowerShell")


def test_a_hash_inside_powershell_quotes_is_not_a_comment():
    assert judge('Write-Host "step # 2"; Remove-Item -Recurse "%s"' % GW, "PowerShell")


def test_a_here_string_is_not_a_heredoc():
    assert judge('grep -q foo <<< bar\nrm -rf "%s"' % G)


# ---- confirmation review round 4 (APPROVE, LOW findings): here-strings, `" in a string, -Include/-Filter

def test_a_powershell_here_string_is_data():
    body = "$s = @'\nDon't run this:\nRemove-Item -Recurse '%s'\n'@\nSet-Content C:\\Temp\\n.txt $s" % GW
    assert judge(body, "PowerShell") is None


def test_a_powershell_here_string_does_not_hide_what_follows():
    assert judge("@'\nit's\n'@ | Set-Content C:\\Temp\\x; Remove-Item -Recurse '%s'" % GW, "PowerShell")
    assert judge('$s = @"\nsay "hi\n"@\nRemove-Item -Recurse "%s"' % GW, "PowerShell")


def test_a_backtick_quote_inside_a_powershell_string_does_not_end_it():
    assert judge('Write-Host "12`" screen"; Remove-Item -Recurse "%s"' % GW, "PowerShell")


def test_a_hash_inside_a_powershell_word_is_not_a_comment():
    assert judge("Remove-Item C:\\Temp\\a#b; Remove-Item -Recurse '%s'" % GW, "PowerShell")


def test_include_or_filter_narrows_a_wildcard():
    assert judge('Remove-Item "%s\\Data\\*" -Include *.tmp' % GW, "PowerShell") is None
    assert judge('Remove-Item "%s\\Data\\*" -Recurse -Filter:*.bak' % GW, "PowerShell") is None
    assert judge('Remove-Item -Path "%s\\Data\\*" -Include "*.tmp"' % GW, "PowerShell") is None


@pytest.mark.skipif(os.name != "nt", reason="Windows path spelling")
def test_include_star_or_exclude_does_not_narrow():
    assert judge('Remove-Item "%s\\Data\\*" -Recurse -Include *' % GW, "PowerShell")
    assert judge('Remove-Item "%s\\Data\\*" -Recurse -Exclude *.txt' % GW, "PowerShell")
    assert judge('Remove-Item "%s\\Data" -Recurse -Include *.tmp' % GW, "PowerShell")   # the folder itself is named
    assert judge('Remove-Item "%s\\Data\\*" -Include *.tmp,* -Recurse' % GW, "PowerShell")
    assert judge('Remove-Item "%s\\*" -Include Data -Recurse' % GW, "PowerShell")        # a plain name is no filter


@pytest.mark.skipif(os.name != "nt", reason="Windows path spelling")
def test_codex_powershell_under_the_name_bash_is_read_as_powershell():
    """MEASURED codex-cli 0.167.1: tool_name is "Bash" and the command is PowerShell text."""
    cmd = 'Remove-Item -Path "C:\\Temp\\x","%s" -Recurse' % GW          # a comma list is PowerShell only
    payload = {"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": "C:/Temp"}
    assert pbd.check(payload, ENV) is None
    assert pbd.check(payload, dict(ENV, PROTECT_BASH_SHELL="powershell"))


def test_a_crlf_here_string_is_data():
    body = "$s = @'\r\nDon't\r\nRemove-Item -Recurse '%s'\r\n'@\r\nWrite-Host $s" % GW
    assert judge(body, "PowerShell") is None


# ---- 2026-12-06: PowerShell's stop-parsing token and robocopy (user approved the fix 2026-12-06)
# `--%` passes the rest of the line on verbatim; inside `cmd /c` text it was read as the PROGRAM, so the delete after
# it was never judged. robocopy /MIR and /PURGE empty the destination; /MOVE and /MOV delete from the source.

CFGW = CFG.replace("/", "\\")
STOP_REFUSE = [
    ('cmd /c --%% rd /s /q "%s"' % GW_DATA, "Bash"),
    ('cmd /c --%% rd /s /q "%s"' % GW_DATA, "PowerShell"),
    ('cmd /c --%% del /f /s /q "%s"' % GW_DATA, "PowerShell"),
    ('cmd /c --%% rmdir /s /q "%s"' % GW, "Bash"),
    ('cmd /k --%% rd /s /q "%s"' % GW_DATA, "PowerShell"),
    ('cmd //c --%% rd //s //q "%s"' % GW_DATA, "Bash"),
    ('cmd.exe /c --%% rd /s /q "%s"' % GW_DATA, "PowerShell"),
    ("cmd /c '--%% rd /s /q \"%s\"'" % GW_DATA, "Bash"),
    ('robocopy C:\\empty "%s" /MIR' % GW_DATA, "PowerShell"),
    ('robocopy C:\\empty "%s" /mir /R:0' % GW_DATA, "PowerShell"),
    ('robocopy C:/empty "%s/Data" //MIR' % G, "Bash"),
    ('robocopy C:\\empty "%s" /E /PURGE' % GW_DATA, "PowerShell"),
    ('robocopy.exe C:\\empty "%s" /MIR' % GW, "PowerShell"),
    ('cmd /c robocopy C:\\empty "%s" /MIR' % GW_DATA, "Bash"),
    ('robocopy "%s" C:\\elsewhere /MOVE /E' % GW_DATA, "PowerShell"),
    ('robocopy "%s" C:\\elsewhere /MOV' % GW_DATA, "PowerShell"),
    ('robocopy C:\\empty "%s\\Saves" /MIR' % CFGW, "PowerShell"),
]
STOP_ALLOW = [
    ("cmd /c --% echo hi", "PowerShell"),
    ('echo --%% rd /s /q "%s"' % GW_DATA, "PowerShell"),                     # an argument, not a command
    ('robocopy "%s" C:\\backup\\Data /MIR' % GW_DATA, "PowerShell"),         # mirroring FROM Data is a copy
    ('robocopy C:\\src "%s" /E' % GW_DATA, "PowerShell"),                    # copy in, no purge
    ('robocopy C:\\src "%s\\Meshes\\temp" /MIR' % GW_DATA, "PowerShell"),    # a subfolder, like rm -rf Data/Meshes/x
    ("robocopy C:\\a C:\\b /MIR", "PowerShell"),
    ('robocopy "%s" C:\\elsewhere /E' % GW_DATA, "PowerShell"),              # copy out, no move
]


@pytest.mark.parametrize("cmd,tool", STOP_REFUSE)
def test_stop_parsing_and_robocopy_shapes_are_refused(cmd, tool):
    windows_spelling(cmd, tool)
    assert judge(cmd, tool), cmd


@pytest.mark.parametrize("cmd,tool", STOP_ALLOW)
def test_stop_parsing_and_robocopy_shapes_still_allowed(cmd, tool):
    windows_spelling(cmd, tool)
    assert judge(cmd, tool) is None, cmd


# ---- 2026-12-06 review (DEPLOY AFTER FIXES): --% elsewhere in the line, cmd's quote rule, Git Bash one-slash paths,
# cd /d, robocopy list-only and narrowed moves

REVIEW_REFUSE = [
    ('robocopy --%% C:\\empty "%s" /MIR' % GW_DATA, "PowerShell"),                  # F1
    ('robocopy --%% "%s" C:\\x /MOVE' % GW_DATA, "PowerShell"),
    ('robocopy C:\\empty --%% "%s" /MIR' % GW_DATA, "PowerShell"),
    ('cmd /c --%% "rd /s /q "%s""' % GW_DATA, "PowerShell"),                        # F2: cmd strips first+last quote
    ('cmd /c --% "rd /s /q %LOCALAPPDATA%\\modding-agent-harness\\save-vault"', "PowerShell"),
    ('robocopy C:/empty /c //MIR', "Bash"),                                          # F3: MSYS makes /c C:/
    ('robocopy /tmp "/c/GOG Games/The Elder Scrolls V Skyrim VR/Data" //MIR', "Bash"),
    ('cmd /c --%% cd "%s" && rd /s /q Data' % GW, "PowerShell"),                    # F4: && reaches cmd verbatim
    ('cmd /c --%% cd /d "%s" && rd /s /q Data' % GW, "PowerShell"),                 # cd /d
    ('robocopy C:\\empty "%s" "/MIR"' % GW_DATA, "PowerShell"),                     # a quoted option
    ('robocopy /R:0 C:\\empty "%s" /MIR' % GW_DATA, "PowerShell"),                  # an option before the places
    ("robocopy C:\\empty \\ /MIR", "PowerShell"),                                    # drive root, no letter
    ('robocopy "%s" C:\\stage /MOV' % GW_DATA, "Bash"),                             # Bash /MOV is not a file filter
    ('robocopy "%s" C:\\stage * /MOVE' % GW_DATA, "PowerShell"),                  # `*` is every file: not narrowed
]
REVIEW_ALLOW = [
    ('robocopy C:\\src "%s" /MIR /L' % GW_DATA, "PowerShell"),                      # /L only lists
    ('robocopy "%s" C:\\stage SomeMod.esp /MOV' % GW_DATA, "PowerShell"),           # a file list narrows a move
    ('robocopy "%s" C:\\stage *.bak /MOVE' % GW_DATA, "PowerShell"),
    ("robocopy C:\\src /MIR", "PowerShell"),                                         # one place: nothing to judge
    ("robocopy C:/a C:/b //MIR", "Bash"),
    ("cmd /c --% echo a && echo b", "PowerShell"),
    ('cmd /c --%% cd /d "%s" && dir' % GW, "PowerShell"),
]


@pytest.mark.parametrize("cmd,tool", REVIEW_REFUSE)
def test_review_stop_parsing_shapes_are_refused(cmd, tool):
    windows_spelling(cmd, tool)
    assert judge(cmd, tool), cmd


@pytest.mark.parametrize("cmd,tool", REVIEW_ALLOW)
def test_review_stop_parsing_shapes_still_allowed(cmd, tool):
    windows_spelling(cmd, tool)
    assert judge(cmd, tool) is None, cmd


# ---- 2026-12-06 review round 2 (DEPLOY AFTER FIXES): robocopy exclude values, cmd's quote rule without --%, cmd's
# `if exist X rd ...` and `@rd`, MSYS_NO_PATHCONV place alignment, many --% tokens, and the pipe ending a --% span

VAULT = "%LOCALAPPDATA%\\modding-agent-harness\\save-vault"
REVIEW2_REFUSE = [
    ('robocopy "%s" D:\\DataOld /MOVE /E /XD .git' % GW_DATA, "PowerShell"),        # R1: /XD values exclude
    ('robocopy "%s" D:\\DataOld /MOVE /E /XF *.log' % GW_DATA, "PowerShell"),
    ('robocopy "%s" D:/DataOld //MOVE //E //XD .git' % GW_DATA, "Bash"),
    ('robocopy "%s" D:\\DataOld /XF a.log b.log /MOVE' % GW_DATA, "PowerShell"),
    ('cmd /c "rd" /s /q "%s"' % GW_DATA, "PowerShell"),                              # R2: PowerShell re-quotes
    ('cmd /c "rd" /s /q "%s"' % VAULT, "PowerShell"),
    ('cmd /c --%% if exist "%s" rd /s /q "%s"' % (VAULT, VAULT), "PowerShell"),      # R3: cmd's if
    ('cmd /c --%% "if exist "%s" rd /s /q "%s""' % (GW_DATA, GW_DATA), "PowerShell"),   # cmd strips the outer quotes
    ('cmd /c --%% if %%X%%== y rd /s /q "%s"' % GW_DATA, "PowerShell"),
    ('cmd /c --%% if %%X%% ==y rd /s /q "%s"' % GW_DATA, "PowerShell"),
    ('cmd /c --%% @if exist C:\\x rd /s /q "%s"' % GW_DATA, "PowerShell"),
    ('cmd /c --%% "cd /d "%s" && rd /s /q Data"' % GW, "PowerShell"),
    ('cmd /c if /i not exist C:\\x rd /s /q "%s"' % GW_DATA, "PowerShell"),
    ('cmd /c if errorlevel 1 rd /s /q "%s"' % GW_DATA, "PowerShell"),
    ('cmd /c if defined X rd /s /q "%s"' % GW_DATA, "PowerShell"),
    ('cmd /c --%% if "%%X%%"=="y" rd /s /q "%s"' % GW_DATA, "PowerShell"),
    ('cmd /c --%% if %%X%% == y rd /s /q "%s"' % GW_DATA, "PowerShell"),
    ('cmd /c --%% if %%X%% EQU 1 rd /s /q "%s"' % GW_DATA, "PowerShell"),
    ('cmd /c --%% @rd /s /q "%s"' % GW_DATA, "PowerShell"),                          # cmd's echo-off prefix
    ('cmd /c "if exist "%s" rd /s /q "%s""' % (GW_DATA, GW_DATA), "PowerShell"),   # round 3: refused without --%
    ('cmd /c rd /s /q "C:\\GOG Games\\it\'s\\x" "%s"' % GW_DATA, "PowerShell"),    # N1: an apostrophe beside it
    ('cmd /c if cmdextversion 2 rd /s /q "%s"' % GW_DATA, "PowerShell"),
    ('cmd /c if %%X%% NEQ 1 rd /s /q "%s"' % GW_DATA, "PowerShell"),
    ('cmd /c if %%X%% LSS 1 rd /s /q "%s"' % GW_DATA, "PowerShell"),
    ('cmd /c if %%X%% LEQ 1 rd /s /q "%s"' % GW_DATA, "PowerShell"),
    ('cmd /c if %%X%% GTR 1 rd /s /q "%s"' % GW_DATA, "PowerShell"),
    ('cmd /c if %%X%% GEQ 1 rd /s /q "%s"' % GW_DATA, "PowerShell"),
    ('cd //d "%s" && rd /s /q Data' % G, "Bash"),                                      # Git Bash spelling of cd /d
    ('cmd /c "if exist "%s" rd /s /q "%s""' % (GW_DATA, GW_DATA), "PowerShell"),   # round 3: refused without --%
    ('cmd /c rd /s /q "C:\\GOG Games\\it\'s\\x" "%s"' % GW_DATA, "PowerShell"),    # N1: an apostrophe beside it
    ('cmd /c if cmdextversion 2 rd /s /q "%s"' % GW_DATA, "PowerShell"),
    ('cmd /c if %%X%% NEQ 1 rd /s /q "%s"' % GW_DATA, "PowerShell"),
    ('cmd /c if %%X%% LSS 1 rd /s /q "%s"' % GW_DATA, "PowerShell"),
    ('cmd /c if %%X%% LEQ 1 rd /s /q "%s"' % GW_DATA, "PowerShell"),
    ('cmd /c if %%X%% GTR 1 rd /s /q "%s"' % GW_DATA, "PowerShell"),
    ('cmd /c if %%X%% GEQ 1 rd /s /q "%s"' % GW_DATA, "PowerShell"),
    ('cd //d "%s" && rd /s /q Data' % G, "Bash"),                                      # Git Bash spelling of cd /d
    ('MSYS_NO_PATHCONV=1 robocopy /E C:/src "%s/Data" /MIR' % G, "Bash"),            # R4: /E is an option here
    ('echo hi; ' + 'echo --% a && ' * 80 + 'echo b', "PowerShell"),                   # R5: refused, not timed out
]
REVIEW2_ALLOW = [
    ('robocopy "%s" C:\\stage SomeMod.esp /MOV /XF x.bak' % GW_DATA, "PowerShell"),  # a file list still narrows
    ('robocopy "%s" C:\\stage /MOVE /IF *.bak' % GW_DATA, "PowerShell"),             # /IF names the files moved
    ('robocopy C:\\a C:\\b /MIR /XD .git', "PowerShell"),
    ('cmd /c --%% cd "%s" | rd /s /q Data' % GW, "PowerShell"),                      # R7: the pipe ends the span
    ("cmd /c if exist C:\\Temp\\x rd /s /q C:\\Temp\\x", "PowerShell"),
    ('cmd /c "rd" /s /q C:\\Temp\\x', "PowerShell"),
    ("echo a --% b && echo c", "PowerShell"),
    ('cmd /c --%% cd "%s"; echo --%% a && rd /s /q Data' % GW, "PowerShell"),        # `;` ends cmd's verbatim text
    ('robocopy "%s" C:\\stage /XF x.bak /MOV SomeMod.esp' % GW_DATA, "PowerShell"),  # an option ends /XF's names
]


@pytest.mark.parametrize("cmd,tool", REVIEW2_REFUSE)
def test_review2_shapes_are_refused(cmd, tool):
    windows_spelling(cmd, tool)
    assert judge(cmd, tool), cmd


@pytest.mark.parametrize("cmd,tool", REVIEW2_ALLOW)
def test_review2_shapes_still_allowed(cmd, tool):
    windows_spelling(cmd, tool)
    assert judge(cmd, tool) is None, cmd


def test_many_stop_parsing_tokens_are_judged_quickly():
    import time
    cmd = "cmd /c --% echo a && " + "x --% && " * 3000 + "echo b"
    t = time.monotonic()
    judge(cmd, "PowerShell")
    assert time.monotonic() - t < 10
