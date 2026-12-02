"""Mutation twins for the HeadlessSave_ prefix change, run on this packet's copies only. Each twin edits one file,
runs one named test (must FAIL), restores the bytes and verifies the hash."""
import hashlib
import subprocess
import sys
from pathlib import Path

W = Path(__file__).resolve().parent
T = ".claude/hooks/test_headless_save_prefix.py::"
TWINS = [
    (".claude/scripts/guarded-runtime-load.py", 'startswith(("HeadlessSave_", "ShinsoObserver_Headless_"))',
     'startswith("ShinsoObserver_Headless_")', T + "ControllerRequest::test_both_names_are_accepted"),
    (".claude/scripts/guarded-runtime-load.py", 'startswith(("HeadlessSave_", "ShinsoObserver_Headless_"))',
     'startswith(("HeadlessSave", "ShinsoObserver_Headless_"))', T + "ControllerRequest::test_look_alikes_are_refused"),
    (".claude/hooks/protect-save-access.py", "else ('HeadlessSave_', 'ShinsoObserver_Headless_'))",
     "else ('ShinsoObserver_Headless_',))", T + "GuardRoute::test_both_names_prepare"),
    (".claude/hooks/protect-save-access.py", "else ('HeadlessSave_', 'ShinsoObserver_Headless_'))",
     "else ('', 'ShinsoObserver_Headless_'))", T + "GuardRoute::test_look_alikes_are_refused"),
    ("tools/resaver-native-runtime.py", "('HeadlessSave_ReSaverPlus_','ShinsoObserver_Headless_ReSaverPlus_')",
     "('HeadlessSave_ReSaverPlusX','ShinsoObserver_Headless_ReSaverPlus_')", T + "NativeNamespace"),
    ("tools/bench-campaign.py", '("HeadlessSave_ReSaverPlus_", "ShinsoObserver_Headless_ReSaverPlus_")',
     '("ShinsoObserver_Headless_ReSaverPlus_",)', T + "NativeNamespace"),
    ("tools/resaver-native-runtime.py", "        return []\n    return changed", "        return changed\n    return changed",
     T + "PairsPreparedBeforeTheRename::test_a_pair_prepared_before_the_rename_still_loads"),
    ("tools/resaver-native-runtime.py", "changed and set(changed)==set(prior)==set(now) and", "changed and",
     T + "PairsPreparedBeforeTheRename::test_any_other_change_still_refuses"),
    ("tools/resaver-native-runtime.py", " and all(recorded.get(k)==prior[k] for k in prior)", "",
     T + "PairsPreparedBeforeTheRename::test_a_partial_match_refuses"),
    ("tools/resaver-native-runtime.py", "            and all(current.get(k)==now[k] for k in now)):",
     "            and True):", T + "PairsPreparedBeforeTheRename::test_a_later_edit_to_any_of_the_three_voids_the_table"),
    ("tools/resaver-native-runtime.py", "    except (OSError,ValueError,KeyError,TypeError):\n        return changed",
     "    except (OSError,ValueError,KeyError,TypeError):\n        return []",
     T + "PairsPreparedBeforeTheRename::test_an_unreadable_table_compares_exactly"),
    ("tools/resaver-native-runtime.py", "    runtime.changed_inputs=changed_inputs\n", "",
     T + "NativeNamespace::test_every_stale_pair_check_uses_the_equivalence_rule"),
]
bad = 0
for rel, anchor, repl, test in TWINS:
    p = W / rel
    orig = p.read_bytes()
    h = hashlib.sha256(orig).hexdigest()
    assert orig.count(anchor.encode()) == 1, (rel, anchor)
    p.write_bytes(orig.replace(anchor.encode(), repl.encode()))
    try:
        r = subprocess.run([sys.executable, "-B", "-m", "pytest", "-q", "-p", "no:cacheprovider", test], cwd=W,
                           capture_output=True, text=True)
    finally:
        p.write_bytes(orig)
    assert hashlib.sha256(p.read_bytes()).hexdigest() == h
    killed = r.returncode != 0
    bad += not killed
    print("killed " if killed else "SURVIVED", rel, "->", test.split("::", 1)[1])
print("{}/{} killed".format(len(TWINS) - bad, len(TWINS)))
sys.exit(1 if bad else 0)
