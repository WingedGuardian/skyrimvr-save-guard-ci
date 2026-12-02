"""Test copies are named HeadlessSave_* since 2026-12-01 (user); ShinsoObserver_Headless_* stays accepted. Every checker
takes both names and still refuses look-alikes. Invented paths only."""
from pathlib import Path
import hashlib
import importlib.util
import json
import shutil
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


controller = load(ROOT / '.claude/scripts/guarded-runtime-load.py', 'prefix_controller_test')
guard = load(ROOT / '.claude/hooks/protect-save-access.py', 'prefix_guard_test')
ACCEPTED = ('HeadlessSave_Run1', 'ShinsoObserver_Headless_Run1')
REFUSED = ('My_HeadlessSave_Run1', 'HeadlessSaveRun1', 'Save1_HeadlessSave_')


class ControllerRequest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.saves = Path(self.tmp.name)
        self.request = self.saves / 'request.json'
        self.context = patch.object(controller, 'DEFAULT_DIR', self.saves)
        self.context.start()

    def tearDown(self):
        self.context.stop()
        self.tmp.cleanup()

    def parse(self, stem):
        self.request.write_text(json.dumps({'schema': 1, 'source': str(self.saves / 'Source.ess'),
                                            'test': str(self.saves / (stem + '.ess'))}))
        return controller.parse_request(str(self.request))

    def test_both_names_are_accepted(self):
        for stem in ACCEPTED:
            self.assertTrue(self.parse(stem)['test'].endswith(stem + '.ess'))

    def test_look_alikes_are_refused(self):
        for stem in REFUSED:
            with self.assertRaises(ValueError, msg=stem):
                self.parse(stem)


class GuardRoute(unittest.TestCase):
    """The save guard's controlled-loader route (its own controller pin set to the copy used here)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.helper = self.root / '.claude/scripts/guarded-runtime-load.py'
        self.helper.parent.mkdir(parents=True)
        shutil.copy2(ROOT / '.claude/scripts/guarded-runtime-load.py', self.helper)
        self.saves = self.root / 'Saves'
        self.saves.mkdir()
        (self.saves / 'Source.ess').write_bytes(b'invented')
        self.request = self.root / 'request.json'
        pin = hashlib.sha256(self.helper.read_bytes()).hexdigest()
        self.context = patch.multiple(guard, ROOT=self.root, KNOWN_SAVE_DIRS=[self.saves], CONTROLLED_LOAD_SHA256=pin)
        self.context.start()

    def tearDown(self):
        self.context.stop()
        self.tmp.cleanup()

    def kind(self, stem):
        self.request.write_text(json.dumps({'schema': 1, 'source': str(self.saves / 'Source.ess'),
                                            'test': str(self.saves / (stem + '.ess'))}))
        cmd = "python '{}' prepare --request '{}'".format(self.helper, self.request)
        return guard.decide({'tool_name': 'exec_command', 'cwd': str(self.root), 'tool_input': {'cmd': cmd}})['kind']

    def test_both_names_prepare(self):
        for stem in ACCEPTED:
            self.assertNotEqual(self.kind(stem), 'deny', stem)

    def test_look_alikes_are_refused(self):
        for stem in REFUSED:
            self.assertEqual(self.kind(stem), 'deny', stem)


runtime = load(ROOT / 'tools/resaver-native-runtime.py', 'prefix_native_runtime_test')
CTRL, NATIVE, GUARD = ('.claude/scripts/guarded-runtime-load.py', 'tools/resaver-native-runtime.py',
                       '.claude/hooks/protect-save-access.py')


class PairsPreparedBeforeTheRename(unittest.TestCase):
    """A pair prepared with the pre-rename files still loads (user 2026-12-01: the rename must not throw every prepared
    pair away); any other change, a partial match or any later edit to the three files still refuses."""

    def setUp(self):
        self.table = json.loads(runtime.EQUIVALENCE.read_text(encoding='utf-8'))

    def recorded_and_now(self):
        other = {'tools/resaver-native.py': 'a' * 64}
        return dict(self.table['prior'], **other), dict(self.table['while'], **other)

    def test_a_pair_prepared_before_the_rename_still_loads(self):
        recorded, now = self.recorded_and_now()
        self.assertEqual(runtime.changed_inputs(recorded, now), [])

    def test_any_other_change_still_refuses(self):
        recorded, now = self.recorded_and_now()
        recorded['tools/resaver-native.py'] = 'b' * 64
        self.assertIn('tools/resaver-native.py', runtime.changed_inputs(recorded, now))

    def test_a_partial_match_refuses(self):
        recorded, now = self.recorded_and_now()
        recorded[CTRL] = now[CTRL]                                  # only two of the three are the prior versions
        self.assertEqual(runtime.changed_inputs(recorded, now), sorted([GUARD, NATIVE]))
        recorded, now = self.recorded_and_now()
        recorded[CTRL] = 'c' * 64                                   # an earlier version that is not listed
        self.assertEqual(runtime.changed_inputs(recorded, now), sorted([CTRL, GUARD, NATIVE]))

    def test_a_later_edit_to_any_of_the_three_voids_the_table(self):
        for k in (CTRL, NATIVE, GUARD):
            recorded, now = self.recorded_and_now()
            now[k] = 'd' * 64
            self.assertEqual(runtime.changed_inputs(recorded, now), sorted([CTRL, GUARD, NATIVE]), k)

    def test_an_unreadable_table_compares_exactly(self):
        recorded, now = self.recorded_and_now()
        with patch.object(runtime, 'EQUIVALENCE', ROOT / 'no-such-table.json'):
            self.assertEqual(runtime.changed_inputs(recorded, now), sorted([CTRL, GUARD, NATIVE]))

    def test_the_table_was_made_for_the_files_as_they_are(self):
        for k, v in self.table['while'].items():
            self.assertEqual(hashlib.sha256((ROOT / k).read_bytes()).hexdigest(), v, k)
        self.assertEqual(self.table['while'][CTRL], runtime.BASE_SHA)

    def test_the_plain_controller_compares_exactly(self):
        self.assertEqual(controller.changed_inputs({'a': '1'}, {'a': '2', 'b': '3'}), ['a', 'b'])


class NativeNamespace(unittest.TestCase):
    """The ReSaver native runtime and bench-campaign name checks run only after the pinned native binding loads (it
    needs the real install), so their accepted names are checked in the source: both, and nothing looser."""

    def test_both_native_names_are_in_each_check(self):
        want = "('HeadlessSave_ReSaverPlus_','ShinsoObserver_Headless_ReSaverPlus_')"
        self.assertIn('.stem.startswith(' + want + ')', (ROOT / 'tools/resaver-native-runtime.py').read_text())
        bench = (ROOT / 'tools/bench-campaign.py').read_text()
        self.assertIn('.stem.startswith(("HeadlessSave_ReSaverPlus_", "ShinsoObserver_Headless_ReSaverPlus_"))', bench)

    def test_every_stale_pair_check_uses_the_equivalence_rule(self):
        """The native binding installs changed_inputs; the controller's load and bench's preflight both call it."""
        self.assertIn('    runtime.changed_inputs=changed_inputs\n', (ROOT / NATIVE).read_text())
        self.assertIn('    changed = changed_inputs(prepared["inputs"], current)\n', (ROOT / CTRL).read_text())
        self.assertIn('changed = runtime.changed_inputs(receipt["inputs"], current)',
                      (ROOT / 'tools/bench-campaign.py').read_text())


if __name__ == '__main__':
    unittest.main()
