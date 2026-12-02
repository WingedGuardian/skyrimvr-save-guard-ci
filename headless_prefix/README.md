# HeadlessSave_ test-copy name (2026-12-01)

The user retired the agent test-save prefix `ShinsoObserver_Headless_` (it names their own mod). New test copies are
named `HeadlessSave_*` (ReSaver native path: `HeadlessSave_ReSaverPlus_*`). Every checker accepts both names, so copies
made before the rename keep working: the named-load controller, the save guard's controlled-loader route, the ReSaver
native runtime and bench-campaign. Look-alikes (`My_HeadlessSave_x`, `HeadlessSaveX`) are refused.

The controller's bytes changed, so the native runtime re-pins it (BASE_SHA). A prepared test pair records the
fingerprints of the controller, the runtime and the guard; so that the rename does not void every prepared pair,
`tools/resaver-native-equivalence.json` lists the pre-rename and current fingerprints of those three files. A pair
recorded with ALL three pre-rename fingerprints, and nothing else changed, counts as unchanged only while all three
files still hash to the current values; any later edit voids it by itself.

These are copies of the install's files at their deployed paths, so the tests run against exactly what deploys.
`prefix_twins.py` breaks one clause at a time and requires the named test to fail (12/12).
