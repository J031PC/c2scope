"""Synthetic unit and CLI tests for signed 32-bit NColor priority display and `c2ncol.py diff`."""
import glob
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import c2build  # noqa: E402
import c2ncol   # noqa: E402
import ncoldiff # noqa: E402
import ncolsim  # noqa: E402


def _make_export(build, func, state, cands):
    return {"c2": build, "src": "synthetic.cpp", "functions": [{"func": func, "state": state, "given": [], "cands": cands}]}


class NcolDiffTests(unittest.TestCase):
    def setUp(self):
        self.st = dict(ntup=10, blk=[0] * 4 + [1] * 4 + [2] * 3, info=[0] * 39, live=[1, 2, 3], maxlive=4, speed=True)
        self.var = dict(name="a", first=1, last=9, ranges=[[1, 4], [6, 10]], apps=[1, 4, 6, 9], prio=190)

    def test_two_ranges_in_one_block(self):
        # Single-cursor walk matches ncolsim.prio() on main: B0(k=1), B1(k=2), B1(k=0 hole), B2(k=1).
        x = ncoldiff.explain(self.var, self.st)
        self.assertEqual(x["predicted"], 56 + 96 - 2 + 40)
        self.assertEqual(x["predicted"], ncolsim.prio(self.var, self.st))
        self.assertEqual([t[1] for t in x["terms"]], [1, 2, 0, 1])
        self.st["info"][24] = 1
        self.assertEqual(ncoldiff.explain(self.var, self.st)["predicted"], 56 + 4 * (96 - 2) + 40)
        self.assertEqual(ncoldiff.explain(self.var, self.st)["predicted"], ncolsim.prio(self.var, self.st))
        self.st["speed"] = False
        self.assertEqual(ncoldiff.explain(self.var, self.st)["predicted"], 190)

    def test_prio_input_preferred_over_extended_candidate(self):
        extended = dict(
            self.var,
            first=0,
            last=10,
            ranges=[[0, 10]],
            apps=[0, 1, 4, 6, 9, 10],
            prio_input=dict(first=1, last=9, ranges=[[1, 4], [6, 10]], apps=[1, 4, 6, 9]),
        )
        self.assertEqual(ncoldiff.explain(extended, self.st)["predicted"], 190)
        self.assertEqual(ncoldiff.explain(extended, self.st)["predicted"], ncolsim.prio(extended, self.st))

    def test_signed(self):
        self.assertIsNone(ncoldiff.signed(None))
        self.assertEqual(ncoldiff.signed(0xFFFFFFFF), -1)
        self.assertEqual(ncoldiff.signed(1 << 31), -(1 << 31))
        self.assertEqual(ncoldiff.signed(-7), -7)
        for x in (1 << 32, -(1 << 31) - 1, True, 1.5):
            with self.assertRaises(ValueError):
                ncoldiff.signed(x)

    def test_c2ncol_report_displays_and_matches_negative_priority(self):
        # Global candidate spanning B0 (live 1) with no appearances -> predicted priority = -1.
        st = dict(ntup=6, blk=[0, 0, 1, 1, 2, 2, 2], info=[0] * 39, live=[1, 0, 0], maxlive=2, speed=False)
        cand = dict(
            name="neg",
            prio=0xFFFFFFFF,
            first=0,
            last=2,
            apps=[],
            ranges=[[0, 2]],
            choices=["rax"],
            regions=[{"reg": "rax", "first": 0, "last": 2}],
            final=None,
        )
        text = c2ncol.report([cand], [], state=st)
        self.assertIn("prio -1", text)
        self.assertNotIn("4294967295", text)
        self.assertNotIn("model off", text)

        mismatch = dict(cand, prio=0xFFFFFFFE)
        bad_text = c2ncol.report([mismatch], [], state=st)
        self.assertIn("prio -2", bad_text)
        self.assertIn("(traced -2: model off)", bad_text)
        self.assertNotIn("4294967294", bad_text)

        # Missing state/ranges on a global-looking candidate must not print "local:".
        no_ranges = dict(cand, ranges=[])
        unavail_text = c2ncol.report([no_ranges], [], state=st)
        self.assertIn("priority breakdown unavailable", unavail_text)
        self.assertNotIn("local: prio", unavail_text)

    def test_local_and_unknown(self):
        c = dict(self.var, first=1, last=2, ranges=[[1, 2]], apps=[1])
        self.assertEqual(ncoldiff.explain(c, self.st)["predicted"], 9)
        self.assertIsNone(ncoldiff.explain(c, None)["predicted"])
        self.assertIsNone(ncoldiff.overlap(c, dict(ranges=[])))
        self.assertTrue(ncoldiff.overlap(c, dict(ranges=[[2, 4]])))

    def test_input_bounds(self):
        for changes in [
            dict(ranges=[[1, 5], [4, 10]]),
            dict(apps=[11]),
            dict(ranges=[[-1, 4]]),
            dict(last=0),
            dict(ranges=[[9, 11]]),
        ]:
            with self.assertRaises(ValueError):
                ncoldiff.explain(dict(self.var, **changes), self.st)

    def test_ordinals(self):
        later = dict(self.var, first=5)
        index = ncoldiff.byname({"cands": [later, self.var]})
        with self.assertRaises(ValueError):
            ncoldiff.pick(index, "a")
        self.assertEqual(ncoldiff.pick(index, "a@last")[0][0], 0)
        self.assertEqual(ncoldiff.pick(index, "a@1")[0][0], 1)
        with self.assertRaises(ValueError):
            ncoldiff.pick(ncoldiff.byname({"cands": [later, later]}), "a@1")

    def test_region_fallback(self):
        x = dict(final=None, regions=[dict(reg="rax")])
        self.assertEqual(ncoldiff.registers(x), ("regions", ["rax"]))
        self.assertEqual(ncoldiff.registers(dict(x, final=["rbx", "-"])), ("final", ["rbx"]))
        self.assertEqual(ncoldiff.registers(dict(final=[])), ("unavailable", []))

    def test_cli_diff_crossover_json_and_fail_on_change(self):
        st = dict(ntup=6, blk=[0, 0, 1, 1, 2, 2, 2], info=[0] * 39, live=[1, 1, 1], maxlive=2, speed=False)
        # maxlive=2 -> B0 k=1 gives ((2+4)-1)*8 = 40; B1 k=0 gives -1 -> total 39.
        left_a = dict(name="alpha", prio=39, first=0, last=2, ranges=[[0, 2]], apps=[0],
                      choices=["rax"], regions=[{"reg": "rax", "first": 0, "last": 2}], final=["rax"])
        left_b = dict(name="beta", prio=0xFFFFFFFE, first=0, last=2, ranges=[[0, 2]], apps=[],
                      choices=["rdx"], regions=[{"reg": "rdx", "first": 0, "last": 2}], final=["rdx"])
        right_a = dict(left_a, prio=0xFFFFFFFE, apps=[], choices=["rdx"],
                       regions=[{"reg": "rdx", "first": 0, "last": 2}], final=["rdx"])
        right_b = dict(left_b, prio=39, apps=[0], choices=["rax"],
                       regions=[{"reg": "rax", "first": 0, "last": 2}], final=["rax"])

        env = dict(os.environ, C2SCOPE_NO_UPDATE_CHECK="1", C2TRACE_REMOTE="0")
        cli = [sys.executable, "-I", "-B", str(TOOLS / "c2ncol.py"), "diff"]
        with tempfile.TemporaryDirectory() as td:
            p_left = Path(td) / "left.json"
            p_right = Path(td) / "right.json"
            p_other = Path(td) / "other_build.json"
            p_out = Path(td) / "diff.json"
            p_left.write_text(json.dumps(_make_export("19.29.30159-x64", "F", st, [left_a, left_b])), encoding="utf8")
            p_right.write_text(json.dumps(_make_export("19.29.30159-x64", "F", st, [right_b, right_a])), encoding="utf8")
            p_other.write_text(json.dumps(_make_export("17.00.61030-x64", "F", st, [right_b, right_a])), encoding="utf8")

            r_ok = subprocess.run(
                cli + [str(p_left), str(p_right), "--func", "F", "--watch", "alpha", "beta", "--json", str(p_out)],
                capture_output=True, text=True, env=env, timeout=15,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            self.assertIn("crossed=True", r_ok.stdout)
            self.assertIn("order_changed=True", r_ok.stdout)
            self.assertIn("-2", r_ok.stdout)
            self.assertIn("B0  apps 1 -> 0", r_ok.stdout)
            data = json.loads(p_out.read_text(encoding="utf8"))
            self.assertEqual(data["rows"]["alpha"]["after"]["priority"], -2)

            r_chg = subprocess.run(
                cli + [str(p_left), str(p_right), "--func", "F", "--watch", "alpha", "--fail-on-change"],
                capture_output=True, text=True, env=env, timeout=15,
            )
            self.assertEqual(r_chg.returncode, 3, r_chg.stdout + r_chg.stderr)

            r_same = subprocess.run(
                cli + [str(p_left), str(p_left), "--func", "F", "--watch", "alpha", "--fail-on-change"],
                capture_output=True, text=True, env=env, timeout=15,
            )
            self.assertEqual(r_same.returncode, 0, r_same.stdout + r_same.stderr)

            # Refuse overwriting existing --json file or input file.
            r_dup = subprocess.run(
                cli + [str(p_left), str(p_right), "--func", "F", "--json", str(p_out)],
                capture_output=True, text=True, env=env, timeout=15,
            )
            self.assertEqual(r_dup.returncode, 2)
            r_in = subprocess.run(
                cli + [str(p_left), str(p_right), "--func", "F", "--json", str(p_left)],
                capture_output=True, text=True, env=env, timeout=15,
            )
            self.assertEqual(r_in.returncode, 2)

            # Refuse mismatched builds.
            r_bld = subprocess.run(
                cli + [str(p_left), str(p_other), "--func", "F"],
                capture_output=True, text=True, env=env, timeout=15,
            )
            self.assertEqual(r_bld.returncode, 2)

    def test_explain_matches_ncolsim_on_repo_fixtures(self):
        c2build.no_trace()
        paths = sorted(glob.glob(str(ROOT / "tests" / "data" / "ncol" / "*.json")))
        self.assertTrue(paths)
        checked = 0
        for p in paths:
            doc = json.loads(Path(p).read_text(encoding="utf8"))
            for fn in doc.get("functions", []):
                st = fn.get("state")
                for c in fn.get("cands", []):
                    expected = ncolsim.prio(c, st)
                    if expected is None:
                        continue
                    got = ncoldiff.explain(c, st)["predicted"]
                    self.assertEqual(got, expected, f"{p}:{fn.get('func')}:{c.get('name')}")
                    checked += 1
        self.assertGreater(checked, 200)


if __name__ == "__main__":
    unittest.main()
