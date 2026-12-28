import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import c2build
import msvc


class Msvc1916And1929Tests(unittest.TestCase):
    def test_aliases_and_cli_names(self):
        for alias in ("19.16", "19.16-x64", "vs2017", "vc15", "vc141", "27054"):
            self.assertEqual(c2build.ALIASES.get(alias), "19.16.27054-x64")
        for alias in ("19.29", "19.29-x64", "vs2019", "vc16", "vc142", "30159"):
            self.assertEqual(c2build.ALIASES.get(alias), "19.29.30159-x64")
        for alias in ("19.38", "19.38-x64", "33145"):
            self.assertEqual(c2build.ALIASES.get(alias), "19.38.33145-x64")
        with mock.patch.dict(os.environ, {"C2_BUILD": "vs2017"}):
            self.assertEqual(c2build.name(), "19.16.27054-x64")
            self.assertEqual(c2build.cli_name(), "19.16")
        with mock.patch.dict(os.environ, {"C2_BUILD": "vs2019"}):
            self.assertEqual(c2build.name(), "19.29.30159-x64")
            self.assertEqual(c2build.cli_name(), "19.29")
        with mock.patch.dict(os.environ, {"C2_BUILD": "19.38"}):
            self.assertEqual(c2build.name(), "19.38.33145-x64")
            self.assertEqual(c2build.cli_name(), "19.38")

    def test_all_build_tables_pass_check_names(self):
        builds = sorted(f[:-5] for f in os.listdir(ROOT / "tools" / "c2builds") if f.endswith(".json"))
        self.assertIn("17.00.61030-x64", builds)
        self.assertIn("19.16.27054-x64", builds)
        self.assertIn("19.29.30159-x64", builds)
        self.assertIn("19.38.33145-x64", builds)
        for b in builds:
            missing, stale = c2build.check_names(b, full=False)
            self.assertEqual(missing, {}, f"{b} missing hooked functions: {missing}")
            self.assertEqual(stale, [], f"{b} stale absent_functions: {stale}")

    def test_build_tables_schema_and_live_verified_offsets(self):
        expected = {
            "19.16.27054-x64": dict(
                cave="568d80", iat="6ba088", tlsidx="105aab78", curfunctls="e408",
                opcount="6a5", labtup="38", ehop="75a", ulabop="780",
                nregs=634, fcc="634", cfname=None,
            ),
            "19.29.30159-x64": dict(
                cave="61dd40", iat="767130", tlsidx="10630714", curfunctls="e1e4",
                opcount="705", labtup="2a", ehop="7d1", ulabop="7f7",
                nregs=642, fcc="642", cfname="c",
            ),
        }
        static_ncol = (
            "NColProcessCandidate",
            "NColProcessCandidateRegion",
            "NColBestCoverage",
            "NColDeterminePhysregAvail",
            "NColRewriteCandidate",
            "NColSpillAllocatedReg",
            "NColSubsumption",
            "NColBuildInfo",
        )
        for ver, exp in expected.items():
            with open(ROOT / "tools" / "c2builds" / f"{ver}.json", encoding="utf-8") as f:
                t = json.load(f)
            self.assertTrue(t["partial"])
            self.assertTrue(t["gen17"])
            self.assertEqual(t["arch"], "x64")
            self.assertEqual(t["dll_build"], ["17.00-x86", "14.00"])
            self.assertEqual(t["patch"]["cave_rva"], exp["cave"])
            self.assertEqual(t["patch"]["iat_loadlibrarya"], exp["iat"])
            self.assertEqual(t["patch"]["loadlib"], "w")
            self.assertEqual(t["patch"]["nsec"], 5)
            self.assertEqual(t["patch"]["file_delta"], "c00")

            dll = t["dll"]
            self.assertEqual(dll["tlsidx"], exp["tlsidx"])
            self.assertEqual(dll["curfunctls"], exp["curfunctls"])
            self.assertEqual(dll["opcount"], exp["opcount"])
            self.assertEqual((dll["snum"], dll["sname"], dll["skind"]), ("4", "8", "c"))
            self.assertEqual((dll["ext"], dll["extin"], dll["brcc"]), ("3c", "50", "f"))
            self.assertEqual((dll["casen"], dll["casenx"], dll["labsym"]), ("10", "4", "2c"))
            self.assertEqual((dll["fcoff"], dll["fc64"]), ("24", "1"))
            self.assertEqual(dll["labtup"], exp["labtup"])
            self.assertEqual(dll["ehop"], exp["ehop"])
            self.assertEqual(dll["ulabop"], exp["ulabop"])
            if exp["cfname"] is not None:
                self.assertEqual((dll["cfname"], dll["snstr"], dll["ssrn"]), ("c", "c", "c"))
            for force_flag in ("fqtls", "fwl17", "flim"):
                self.assertNotIn(force_flag, dll)

            # Unported 17.00 deep hooks / force / probes must stay absent
            for forbidden_hook in ("ncol", "ncol_state", "ncol_pref", "slots", "symkeys", "constfold"):
                self.assertNotIn(forbidden_hook, t["hooks"])
            self.assertNotIn("force", t)
            self.assertNotIn("probes", t)

            # Internal-linkage NCol* helpers must stay in absent_functions, never guessed in functions
            fn_bases = {c2build.base_name(k) for k in t["functions"]}
            absent = set(t["absent_functions"])
            for sym in static_ncol:
                self.assertNotIn(sym, fn_bases)
                self.assertIn(sym, absent)
            self.assertIn("NColor", fn_bases)
            self.assertIn("NColMdPerFuncInit", fn_bases)

            # AVX-512 expanded register table checks
            rn = t["regnames"]
            self.assertEqual(len(rn), exp["nregs"])
            self.assertEqual(rn["1"], "rax")
            self.assertEqual(rn["200"], "xmm0")
            self.assertEqual(rn["584"], "fxmm0s")
            self.assertEqual(rn[exp["fcc"]], "fcc")

    def test_1938_table(self):
        with open(ROOT / "tools" / "c2builds" / "19.38.33145-x64.json", encoding="utf-8") as f:
            t = json.load(f)
        self.assertTrue(t["partial"])
        self.assertTrue(t["gen17"])
        self.assertEqual(t["arch"], "x64")
        self.assertEqual(t["dll_build"], ["17.00-x86", "14.00"])
        self.assertEqual(t["patch"]["cave_rva"], "6eb660")
        self.assertEqual(t["patch"]["iat_loadlibrarya"], "a770dc")
        self.assertEqual(t["patch"]["loadlib"], "w")
        self.assertEqual(t["patch"]["nsec"], 5)
        dll = t["dll"]
        self.assertEqual(dll["tlsidx"], "106efa48")
        self.assertEqual(dll["curfunctls"], "d3f0")
        self.assertEqual(dll["opcount"], "7a5")
        # tuples and leaves have no leading vtable word (19.29 values minus 4), and an
        # ICONST's value is its first payload word (+0x20), not the second (+0x24)
        self.assertEqual((dll["lnext"], dll["lop"], dll["lkind"], dll["lflg"]), ("0", "4", "8", "9"))
        self.assertEqual((dll["lsrc"], dll["ldst"], dll["ltyw"]), ("2c", "30", "c"))
        self.assertEqual((dll["lpay"], dll["licon"]), ("20", "20"))
        self.assertEqual((dll["mem"], dll["lmd"], dll["lmb"], dll["lmi"], dll["lms"]), ("20", "34", "2c", "30", "18"))
        self.assertEqual((dll["blk"], dll["lline"], dll["len"]), ("24", "1c", "20"))
        self.assertEqual((dll["ext"], dll["brcc"], dll["fcoff"], dll["fc64"]), ("38", "b", "20", "1"))
        self.assertEqual((dll["casen"], dll["casenx"]), ("c", "0"))  # case node: low/high/label at +0xc, next at +0
        self.assertEqual((dll["ehop"], dll["ulabop"]), ("881", "8a7"))
        self.assertEqual((dll["snum"], dll["sname"], dll["skind"]), ("4", "8", "c"))
        self.assertEqual((dll["cfname"], dll["snstr"], dll["ssrn"]), ("c", "c", "c"))
        for required_hook in ("ncol", "ncol_state", "ncol_fn", "ncol_pref", "regs_cand"):
            self.assertIn(required_hook, t["hooks"])
        for forbidden_hook in ("slots", "symkeys", "constfold"):
            self.assertNotIn(forbidden_hook, t["hooks"])
        self.assertNotIn("force", t)
        self.assertNotIn("probes", t)
        # internal NCol* helpers from the PDB module streams (S_LPROC32): in the table by name
        for fn in ("NColProcessCandidate", "NColProcessCandidateRegion", "NColBestCoverage",
                   "NColDeterminePhysregAvail", "NColSpillAllocatedReg", "NColRewriteCandidate"):
            self.assertIn("@" + fn + "@4", t["functions"], fn)
            self.assertNotIn(fn, t["absent_functions"])
        self.assertEqual(t["opnames"].get("80e"), "OPONERROR")
        self.assertEqual(t["opnames"].get("810"), "OPLEAVE")
        # the TileAllocator probes used while porting are not hooks of the port
        for probe in ("@TA_Allocate", "@TA_Color", "@TA_GetReg"):
            self.assertNotIn(probe, t["functions"])
        rn = t["regnames"]
        self.assertEqual(len(rn), 450)
        self.assertEqual(rn["1"], "rax")
        self.assertEqual(rn["200"], "xmm0")
        self.assertEqual(rn["436"], "mxcsr")
        self.assertEqual(rn["439"], "cc")
        self.assertEqual(rn["450"], "fcc")
        self.assertTrue((ROOT / "docs" / "c2" / "port-1938.md").exists())

    def test_1700_baseline_table_untouched(self):
        with open(ROOT / "tools" / "c2builds" / "17.00.61030-x64.json", encoding="utf-8") as f:
            t17 = json.load(f)
        for key in ("ncol", "ncol_state", "slots", "symkeys", "il_spec", "il_default"):
            self.assertIn(key, t17["hooks"])
        self.assertIn("force", t17)
        self.assertEqual(t17["dll"]["curfunctls"], "dccc")

    def test_c2_toolchain_dir_override_and_modern_vc_resolve(self):
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.dict(os.environ, {"C2_TOOLCHAIN_DIR": td, "C2_BUILD": "19.16"}):
                self.assertEqual(c2build.toolchain(), os.path.join(td, "c2-19.16.27054-x64"))
                self.assertEqual(c2build.toolchain(True), os.path.join(td, "c2-19.16.27054-x64-trace"))

            root = Path(td) / "vs2019"
            vdir = root / "VC" / "Tools" / "MSVC" / "14.29.30133"
            (vdir / "bin" / "Hostx86" / "x64").mkdir(parents=True)
            (vdir / "bin" / "Hostx86" / "x64" / "c2.dll").write_bytes(b"")
            (vdir / "include").mkdir(parents=True)
            (vdir / "lib" / "x64").mkdir(parents=True)
            b, inc, lib = c2build._resolve_modern_vc(str(root), "x64")
            self.assertEqual(Path(b), vdir / "bin" / "Hostx86" / "x64")
            self.assertEqual(Path(inc), vdir / "include")
            self.assertEqual(Path(lib), vdir / "lib" / "x64")

    def test_msvc_modern_hostx86_x64_and_win10_sdk_lookup(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            v1 = root / "VC" / "Tools" / "MSVC" / "14.16.27023"
            v2 = root / "VC" / "Tools" / "MSVC" / "14.29.30133"
            for v in (v1, v2):
                (v / "bin" / "Hostx86" / "x64").mkdir(parents=True)
                (v / "include").mkdir(parents=True)
                (v / "lib" / "x64").mkdir(parents=True)
            sdk_inc = root / "SDK" / "Include" / "10.0.26100.0"
            for sub in ("ucrt", "shared", "um"):
                (sdk_inc / sub).mkdir(parents=True)
            sdk_lib = root / "SDK" / "Lib" / "10.0.26100.0"
            for sub in ("ucrt", "um"):
                (sdk_lib / sub / "x64").mkdir(parents=True)

            with mock.patch.object(msvc, "TC", root), mock.patch.dict(os.environ, {"C2_BUILD": "19.29"}):
                self.assertEqual(msvc.vc_bin(), v2 / "bin" / "Hostx86" / "x64")
                self.assertEqual(msvc.vc_include(), v2 / "include")
                self.assertEqual(msvc.vc_lib(), v2 / "lib" / "x64")
                self.assertEqual(msvc.sdk_include(), [sdk_inc / "ucrt", sdk_inc / "shared", sdk_inc / "um"])
                self.assertEqual(msvc.sdk_lib(), [sdk_lib / "ucrt" / "x64", sdk_lib / "um" / "x64"])

            # Legacy VC/Bin takes precedence when cl.exe is present there
            (root / "VC" / "Bin").mkdir(parents=True)
            (root / "VC" / "Bin" / "cl.exe").write_bytes(b"")
            with mock.patch.object(msvc, "TC", root):
                self.assertEqual(msvc.vc_bin(), root / "VC" / "Bin")

    def test_unported_tool_guards_fail_cleanly_without_tracebacks(self):
        dummy_src = str(ROOT / "tests" / "data" / "loadcse.cpp")
        env = dict(os.environ, C2SCOPE_NO_UPDATE_CHECK="1", C2TRACE_REMOTE="0", MSVC_REMOTE="0")
        cases = [
            ("c2ncol.py", ["--func", "f", dummy_src], "ncolor.obj"),
            ("c2sched17.py", ["--func", "f", dummy_src], "not ported"),
            ("c2merges.py", ["--func", "f", dummy_src], "not ported"),
            ("c2slots.py", ["--func", "f", dummy_src], "not ported"),
            ("c2force.py", ["--func", "f", "--force", "reg:a=rbx", dummy_src], "no ported force"),
            ("symkeys.py", ["keys", "--func", "f", dummy_src], "no ported symkeys"),
            ("c2trace.py", ["regs", "--func", "f", dummy_src], "NColor"),
            ("c2trace.py", ["scratch", "--func", "f", dummy_src], "NColor"),
            ("roundtrip.py", [dummy_src], "lift2il64.py"),
        ]
        for ver in ("19.16", "19.29", "19.38"):
            for script, args, needle in cases:
                if ver == "19.38" and script == "c2ncol.py":
                    continue  # c2ncol is ported on 19.38
                with self.subTest(ver=ver, script=script, arg=args[0]):
                    p = subprocess.run(
                        [sys.executable, "-B", str(ROOT / "tools" / script), "--c2", ver] + args,
                        capture_output=True, text=True, env=env, timeout=30,
                    )
                    combined = p.stdout + p.stderr
                    self.assertNotEqual(p.returncode, 0, combined)
                    self.assertNotIn("Traceback", combined)
                    self.assertIn(needle, combined)

    def test_c2ltcg_sanitizes_question_mark_on_windows(self):
        src = (ROOT / "tools" / "c2ltcg.py").read_text(encoding="utf-8")
        self.assertIn('os.name == "nt"', src)
        self.assertIn(r'r"[^\w@$.-]"', src)

    def test_neartriage_avx2_and_partial_x64_hints(self):
        import neartriage
        self.assertEqual(neartriage.fam("ymm7"), "ymm7")
        self.assertEqual(neartriage.width("ymm7"), "ym")
        self.assertEqual(neartriage.width("xmm7"), "xm")
        for mn in ("vaddps", "vmulss", "vminss", "vmaxsd", "minsd", "maxsd"):
            self.assertIn(mn, neartriage.COMMUTATIVE)
        for mn in ("vmovups", "vmovaps", "vmovdqu"):
            self.assertIn(mn, neartriage.LOADS)
        for mn in ("vcomiss", "vucomisd"):
            self.assertIn(mn, neartriage.CMPS)

        ctx = {"src": "s.cpp", "func": "fn", "orig": "o.s", "draft": "d.s", "flags": "/O2"}
        with mock.patch.object(neartriage, "X64", True):
            with mock.patch.dict(os.environ, {"C2_BUILD": "19.29"}):
                h_reg = neartriage.next_step({"class": "registers", "sub": "scratch"}, ctx)
                self.assertIn("--c2 19.29", h_reg)
                self.assertIn("c2trace.py", h_reg)
                self.assertNotIn("c2ncol.py", h_reg)
                h_ord = neartriage.next_step({"class": "operand-order", "sub": "compare"}, ctx)
                self.assertIn("c2trace.py", h_ord)
                self.assertNotIn("symkeys.py", h_ord)
            with mock.patch.dict(os.environ, {"C2_BUILD": "17.00"}):
                h17 = neartriage.next_step({"class": "registers", "sub": "scratch"}, ctx)
                self.assertIn("c2ncol.py", h17)

    def test_x64metrics_normalizes_ymm_registers(self):
        import x64metrics
        s = x64metrics.shape(["vfmadd231ps ymm0, ymm1, ymm2", "vmovups ymmword ptr [rsp + 0x20], ymm3"])
        self.assertEqual(s, ["vfmadd231ps R, R, R", "vmovups ymmword ptr [S], R"])

    def test_x64check_falls_back_to_msvc_for_x64_builds(self):
        import x64check
        with mock.patch.dict(os.environ, {"C2_BUILD": "19.29"}, clear=False):
            os.environ.pop("C2_CL64", None)
            with mock.patch.object(msvc, "run", return_value=(0, "ok")) as mrun:
                rc, out = x64check.run_cl(["/c", "/O2", "candidate.cpp"], "/tmp/w")
                self.assertEqual((rc, out), (0, "ok"))
                mrun.assert_called_once()
                tool, args = mrun.call_args[0]
                self.assertEqual(tool, "cl")
                self.assertEqual(args[-1], os.path.join("/tmp/w", "candidate.cpp"))

    def test_ehinfo64_and_xdata_decode_fh3_and_fh4_offline(self):
        import struct, types
        import ehinfo64
        try:
            import xdata
        except ModuleNotFoundError:
            with mock.patch.dict(sys.modules, {"pefile": types.ModuleType("pefile")}):
                import xdata

        # Build a tiny synthetic in-memory PE image buffer containing UNWIND_INFO + FH4 FuncInfo4:
        # 2 unwind states (entry 0 -> -1 with dtor@0x1000 obj=0x20; entry 1 -> 0 with dtor@0x1000 obj=0x38),
        # 1 try block (0..0, catch_high=1) with 2 catches (adj=8 + adj=0x40), and 2 IP2State entries.
        buf = bytearray(0x400)
        # UNWIND_INFO at 0x100: ver=1, flags=3 (EHANDLER|UHANDLER -> byte0=0x19), prolog=0x10, ncodes=1 (ALLOC_SMALL 0x50), fr=0
        buf[0x100:0x108] = bytes([0x19, 0x10, 0x01, 0x00, 0x04, 0x92, 0x00, 0x00])
        struct.pack_into("<II", buf, 0x108, 0x180, 0x200)  # handler RVA=0x180, FuncInfo4 RVA=0x200
        # FuncInfo4 at 0x200: hdr=0x38 (UnwindMap|TryBlockMap|EHs), um=0x220, tb=0x240, ip=0x280
        buf[0x200] = 0x38
        struct.pack_into("<III", buf, 0x201, 0x220, 0x240, 0x280)
        # UnwindMap4 at 0x220: count=2 (enc 0x04)
        #   entry 0 (pos 1): nxt=(1<<2)|1=5 (enc 0x0a), act=0x100, obj=0x20 (enc 0x40) -> 6 bytes
        #   entry 1 (pos 7): nxt=(6<<2)|1=25 (enc 0x32), act=0x100, obj=0x38 (enc 0x70)
        um = bytearray([0x04, 0x0a]) + struct.pack("<i", 0x100) + bytearray([0x40, 0x32]) + struct.pack("<i", 0x100) + bytearray([0x70])
        buf[0x220:0x220 + len(um)] = um
        # TryBlockMap4 at 0x240: count=1 (enc 0x02), lo=0(0x00), hi=0(0x00), ch=1(0x02), dh=0x260
        tb = bytearray([0x02, 0x00, 0x00, 0x02]) + struct.pack("<I", 0x260)
        buf[0x240:0x240 + len(tb)] = tb
        # HandlerArray at 0x260: count=2 (enc 0x04)
        #   catch 0: hh=0x17 (adj|dt|obj|1 cont), adj=8(0x10), dt=0x300, obj=0x20(0x40), dho=0x150, cont=0x23(0x46)
        #   catch 1: hh=0x11 (adj|1 cont), adj=0x40(0x80? wait: 0x40<<1=0x80 -> 2-byte! 0x40: (0x40<<2)|1 = 0x101 -> 0x01,0x01)
        ha = (bytearray([0x04, 0x17, 0x10]) + struct.pack("<I", 0x300) + bytearray([0x40]) +
              struct.pack("<I", 0x150) + bytearray([0x46, 0x11, 0x01, 0x01]) +
              struct.pack("<I", 0x160) + bytearray([0x46]))
        buf[0x260:0x260 + len(ha)] = ha
        # IP2State4 at 0x280: count=2 (enc 0x04), (+0x10, st=0 -> enc 0x02), (+0x20, st=1 -> enc 0x04)
        buf[0x280:0x285] = bytes([0x04, 0x20, 0x02, 0x40, 0x04])

        # Verify xdata.eh_handler_info detects FH4
        eh = xdata.eh_handler_info(buf, 0x100)
        self.assertEqual(eh, (3, 0x180, 0x200, "FH4"))

        # Verify ehinfo64.eh_info decodes FH4 end-to-end
        class _FakeImg:
            base = 0x180000000
            class _Opt:
                SizeOfImage = 0x400
            class _Pe:
                OPTIONAL_HEADER = None
            def __init__(self, data):
                self._d = bytes(data)
                self.pe = self._Pe()
                self.pe.OPTIONAL_HEADER = self._Opt()
                self._ehinfo_pdata = {self.base + 0x40: (self.base + 0x90, self.base + 0x100)}
            def read(self, va, n):
                off = va - self.base
                return self._d[off:off + n]

        img = _FakeImg(buf)
        info = ehinfo64.eh_info(img, img.base + 0x40)
        self.assertIsNotNone(info)
        self.assertEqual(info["fh"], 4)
        self.assertEqual(info["max_state"], 2)
        self.assertEqual([(s["state"], s["to"], s["action"]) for s in info["states"]],
                         [(0, -1, img.base + 0x100), (1, 0, img.base + 0x100)])
        self.assertEqual(info["states"][0]["cleanup"]["calls"][0]["rcx"], ("frame", 0x20))
        self.assertEqual(info["states"][1]["cleanup"]["calls"][0]["rcx"], ("frame", 0x38))
        self.assertEqual(len(info["tries"]), 1)
        self.assertEqual([(c["adj"], c["obj"], c["handler"]) for c in info["tries"][0]["catches"]],
                         [(8, 0x20, img.base + 0x150), (0x40, 0, img.base + 0x160)])
        self.assertEqual(info["ip2state"], [(img.base + 0x50, 0), (img.base + 0x70, 1)])
        self.assertIn("FH4(hdr=0x38)", ehinfo64.describe(info))

    def test_ncolsim_modern_regname_and_ncolil_helpers(self):
        import ncolil
        import ncolsim

        # 17.00 default regname behavior untouched
        self.assertEqual(ncolsim.regname(1), "rax")
        self.assertEqual(ncolsim.regname(144), "xmm0")
        self.assertEqual(ncolsim.regname(339), "xmm3")
        self.assertEqual(ncolsim.ALIAS.get("zmm7"), "xmm7")

        # 19.16 / 19.29 AVX-512 regname indices
        for ver in ("19.16.27054-x64", "19.29.30159-x64"):
            self.assertEqual(ncolsim.regname(1, build=ver), "rax")
            self.assertEqual(ncolsim.regname(120, build=ver), "xmm0")  # zmm0
            self.assertEqual(ncolsim.regname(152, build=ver), "xmm0")  # ymm0
            self.assertEqual(ncolsim.regname(200, build=ver), "xmm0")  # xmm0
            self.assertEqual(ncolsim.regname(215, build=ver), "xmm15") # xmm15
            self.assertEqual(ncolsim.regname(552, build=ver), "xmm0")  # fxmm0l
            self.assertEqual(ncolsim.regname(584, build=ver), "xmm0")  # fxmm0s
            self.assertEqual(ncolsim.regname(599, build=ver), "xmm15") # fxmm15s

        # Local variable vs register name collision guard
        self.assertFalse(ncolil.reg_matches_type("ax", "5004"))
        self.assertFalse(ncolil.reg_matches_type("bx", "1008"))
        self.assertFalse(ncolil.reg_matches_type("k0", "2008"))
        self.assertFalse(ncolil.reg_matches_type("k0", "2004"))
        self.assertTrue(ncolil.reg_matches_type("ax", "2002"))
        self.assertTrue(ncolil.reg_matches_type("fxmm3s", "5004"))

        # normalize_phys_regs preserves ymmNh / fxmmNs and normalizes zmmN[h] -> ymmN[h]
        norm_lines = ncolil.normalize_phys_regs(
            ["I 10 call 1 0 | ymm6h:e030 zmm7h:e030 fxmm3s=t1:5004 <- zmm0=a:e040"],
            ncolil.canonical_reg_alias(ncolsim._regnames("19.29.30159-x64")),
        )
        self.assertIn("ymm6h:e030", norm_lines[0])
        self.assertIn("ymm7h:e030", norm_lines[0])
        self.assertIn("fxmm3s=t1:5004", norm_lines[0])
        self.assertIn("ymm0=a:e040", norm_lines[0])

        # Raw R/S normalization for 19.16 / 19.29 -> 17.00 layout
        raw_1916 = [
            "I 100 mov 1 0 | k:2008 <- [cur:1008+16]:2008 cur:1008",
            "R 100 7133609c 200 13a 1010c 62008 0 0 0 1 0 0 0 101 102 0",
            "R 102 71336080 0 6aa 10001 62008 0 0 10 0 51243f0 0 0 0 0 0",
            "S 51243f0 62008 b 5167ce4 20804 0 51243f0 5124570 0 0 8 0",
            "R 101 713366b4 103 6ad 10006 62008 0 0 10 0 0 7 0 103 0 10",
            "S 0",
            "R 103 71336080 0 6aa 10001 61008 0 0 30 0 51241b0 0 0 0 0 0",
            "S 51241b0 61008 1 5167c00 20804 0 51241b0 0 0 0 8 0",
        ]
        norm = ncolil.normalize_raw_il(raw_1916, "19.16.27054-x64")
        tups = ncolsim.il_parse(norm)
        self.assertEqual(len(tups), 1)
        t0 = tups[0]
        self.assertEqual(t0["dstk"], [1])
        self.assertEqual(t0["srck"], [6, 1])
        self.assertEqual(t0["dstr"], [0x51243F0])
        self.assertEqual(t0["leafwords"][0][2], 0x4FB)  # OPREG normalized
        self.assertEqual(t0["leafwords"][1][2], 0x4FE)  # OPBASED normalized
        self.assertEqual(t0["leafwords"][2][7] & 0x80, 0x80)  # addr-component bit mapped 0x20 -> 0x80
        self.assertEqual(t0["leafsym"][0][3], 0x20804)  # flags -> x[3]
        self.assertEqual(t0["leafsym"][0][4], 0x51243F0)  # root -> x[4]
        self.assertEqual(t0["leafsym"][0][10], 8)  # size preserved

        # 19.38 raw records have no leading vtable word: normalize puts a 0 back and
        # shifts OPREG (0x7aa) to the 17.00 number (0x4fb)
        raw_1938 = [
            "I 100 mov 1 0 | k:2008 <- [cur:1008+16]:2008 cur:1008",
            "R 100 200 13a 1010c 62008 0 0 0 1 0 0 0 101 102 0",
            "R 102 0 7aa 10001 62008 0 0 10 0 51243f0 0 0 0 0 0",
            "S 51243f0 62008 b 5167ce4 20804 0 51243f0 5124570 0 0 8 0",
        ]
        norm38 = ncolil.normalize_raw_il(raw_1938, "19.38.33145-x64")
        leaf38 = [x for x in norm38 if x.startswith("R 102")][0].split()
        self.assertEqual((leaf38[2], leaf38[4]), ("0", "4fb"))

        # End-to-end offline eval_function parity check on a minimal 19.29 pre/post IL pair
        pre_1929 = [
            "B 10",
            "R 10 0 20 7ea 10019 0 0 0 0 0 0 10 0",
            "I 20 movss 1 1 | ax:5004 <- fxmm0s=t1:5004",
            "R 20 0 30 158 1010c 85004 0 10 0 1 1 0 10",
            "R 21 0 0 70a 10001 85004 0 0 10 0 a001 0 0",
            "S a001 85004 1 1111 20805 0 a001 0 0 0 4 0",
            "R 22 0 0 70a 10001 85004 0 0 10 0 a002 0 0",
            "S a002 85004 2 0 3 0 a002 0 0 0 4 0",
            "I 30 addss 2 2 | ax:5004 <- ax:5004 fxmm1s=t2:5004",
            "R 30 0 40 10 1010c 85004 0 20 0 2 2 0 10",
            "R 31 0 0 70a 10001 85004 0 0 10 0 a001 0 0",
            "S a001 85004 1 1111 20805 0 a001 0 0 0 4 0",
            "R 32 0 0 70a 10001 85004 0 0 10 0 a001 0 0",
            "S a001 85004 1 1111 20805 0 a001 0 0 0 4 0",
            "R 33 0 0 70a 10001 85004 0 0 10 0 a003 0 0",
            "S a003 85004 3 0 3 0 a003 0 0 0 4 0",
            "I 40 movss 3 3 | fxmm0s=t3:5004 <- ax:5004",
            "R 40 0 0 158 1010c 85004 0 30 0 3 3 0 10",
            "R 41 0 0 70a 10001 85004 0 0 10 0 a004 0 0",
            "S a004 85004 4 0 3 0 a004 0 0 0 4 0",
            "R 42 0 0 70a 10001 85004 0 0 10 0 a001 0 0",
            "S a001 85004 1 1111 20805 0 a001 0 0 0 4 0",
        ]
        post_1929 = [ln.replace("ax:5004", "fxmm0s=ax:5004") for ln in pre_1929]
        res = ncolil.eval_function("tiny_float", pre_1929, post_1929, "19.29.30159-x64")
        self.assertEqual((res["int_ok"], res["int_tot"], res["xmm_ok"], res["xmm_tot"]), (0, 0, 1, 1))
        self.assertEqual(res["misses"], [])

        # split_disjoint_webs separates two independent killing defs of root a001
        two_web = [
            "B 10",
            "R 10 0 20 591 10019 0 0 0 0 0 0 10 0",
            "I 20 mov 1 1 | v:1004 <- a:1004",
            "R 20 0 30 13b 1010c 1004 0 10 0 1 1 0 10",
            "R 21 0 0 4fb 10001 1004 0 0 40 0 a001 0 0",
            "S a001 1004 1111 20804 a001 0 0 0 0 1 4 0",
            "R 22 0 0 4fb 10001 1004 0 0 40 0 a002 0 0",
            "S a002 1004 1112 20804 a002 0 0 0 0 2 4 0",
            "I 30 mov 2 2 | out1:1004 <- v:1004",
            "R 30 0 40 13b 1010c 1004 0 20 0 2 2 0 10",
            "R 31 0 0 4fb 10001 1004 0 0 40 0 a003 0 0",
            "S a003 1004 1113 20804 a003 0 0 0 0 3 4 0",
            "R 32 0 0 4fb 10001 1004 0 0 40 0 a001 0 0",
            "S a001 1004 1111 20804 a001 0 0 0 0 1 4 0",
            "I 40 mov 3 3 | v:1004 <- b:1004",
            "R 40 0 50 13b 1010c 1004 0 30 0 3 3 0 10",
            "R 41 0 0 4fb 10001 1004 0 0 40 0 a001 0 0",
            "S a001 1004 1111 20804 a001 0 0 0 0 1 4 0",
            "R 42 0 0 4fb 10001 1004 0 0 40 0 a004 0 0",
            "S a004 1004 1114 20804 a004 0 0 0 0 4 4 0",
            "I 50 mov 4 4 | out2:1004 <- v:1004",
            "R 50 0 0 13b 1010c 1004 0 40 0 4 4 0 10",
            "R 51 0 0 4fb 10001 1004 0 0 40 0 a005 0 0",
            "S a005 1004 1115 20804 a005 0 0 0 0 5 4 0",
            "R 52 0 0 4fb 10001 1004 0 0 40 0 a001 0 0",
            "S a001 1004 1111 20804 a001 0 0 0 0 1 4 0",
        ]
        tw_tups = ncolsim.il_parse(two_web)
        sp_lines = ncolil.split_disjoint_webs(two_web, tw_tups)
        sp_tups = ncolsim.il_parse(sp_lines)
        self.assertEqual(sp_tups[1]["dstr"][0], 0xA001)
        self.assertEqual(sp_tups[2]["srcr"][0], 0xA001)
        self.assertEqual(sp_tups[3]["dstr"][0], sp_tups[4]["srcr"][0])
        self.assertNotEqual(sp_tups[3]["dstr"][0], 0xA001)

    def test_c2sched17_dynamic_k8_meta_for_1700_1916_1929(self):
        import c2sched17
        expected = {
            "17.00": (0x10012788, 0x100226E8, 0x4F6),
            "19.16": (0x1006B330, 0x10069078, 0x6A5),
            "19.29": (0x100E5C70, 0x100E28B8, 0x705),
            "19.38": (0x100FA738, 0x100F63B0, 0x7A5),
        }
        for ver, exp in expected.items():
            with mock.patch.dict(os.environ, {"C2_BUILD": ver}):
                self.assertEqual(c2sched17._opsched_k8_meta(), exp)

    def test_c2ncol_1938_normalization_and_parse(self):
        import c2ncol
        with mock.patch.dict(os.environ, {"C2_BUILD": "19.38"}):
            self.assertTrue(c2ncol.is_1938())
            self.assertEqual(c2ncol.tls(0xF640), 0xEE50)
            self.assertEqual(c2ncol.tls(0xF65C), 0xEE6C)
            self.assertEqual(c2ncol.tls(0xF6A0), 0xEEB0)
            self.assertEqual(c2ncol._norm_1938_reg(1), 1)
            self.assertEqual(c2ncol._norm_1938_reg(120), 112)
            self.assertEqual(c2ncol._norm_1938_reg(152), 112)
            self.assertEqual(c2ncol._norm_1938_reg(200), 144)
            self.assertEqual(c2ncol._norm_1938_reg(360), 320)
            self.assertEqual(c2ncol._norm_1938_reg(392), 336)
            # SparseBitVector node [next, base, lo, hi]: 19.38 fxmm0l (360 = 320+40) -> 17.00 320
            self.assertEqual(c2ncol._norm_1938_bv([0, 320, 0, 1 << 8]), [320, 1, 0, 0])
            # 31-dword blockInfo (depth=2 at +29) packed to 13-dword (depth=2 at +11),
            # 0x88 lifetime stride, and # c2trace base relocated anti-pref globals
            blk_words = ["0"] * 31
            blk_words[29] = "2"
            avail_empty = " ".join("[]" for _ in c2ncol.avail_regs())
            pw_empty = " ".join("[]" for _ in c2ncol.prefwin_regs())
            trace = "\n".join([
                "# c2trace base 6b1c0000 hooks 8",
                'E 0 0 6 0 0 0 0 0 0 0 0 | "?f@@YAHH@Z"',
                f"E 1 0 5 0 0 0 0 0 0 0 0 | 5 10 [0 2] [0 1] [{' '.join(blk_words)}] 1 {avail_empty} {pw_empty}",
                'E 2 0 0 0 0 0 0 0 0 0 0 | "x$1" 3 4 a 1 4 [1 4] [1 4] 1 4 78 6bc1f410 1088 1000 2000',
            ])
            fns = c2ncol.parse_all(trace)
            self.assertEqual(len(fns), 1)
            st = fns[0]["state"]
            self.assertEqual(st["info"][11], 2)
            self.assertEqual(st["anti"], [0x6B1C0000 + 0xA5F3F8, 0x6B1C0000 + 0xA5F404, 0x6B1C0000 + 0xA5F410])
            c = fns[0]["cands"][0]
            self.assertEqual(c["index"], 1)
            self.assertEqual(c["tied"], 112)
            # --il / --cov / --dpa normalization (REGSET, COVBEST, DPA)
            trace2 = "\n".join([
                'E 0 0 6 0 0 0 0 0 0 0 0 | "?g@@YAHH@Z"',
                'E 1 0 9 0 0 0 0 0 0 0 0 | 82ef1a4 11 [0 2 140 0] [0 0 100 100]',
                'E 2 0 0 0 0 0 0 0 0 0 0 | "v$1" 3 4 a 1 4',
                'E 3 0 12 0 0 0 0 0 0 0 0 | 64 168 1 4 64 0',
                'E 4 0 17 0 0 0 0 0 0 0 0 | 168',
            ])
            fns2 = c2ncol.parse_all(trace2)
            self.assertEqual(fns2[0]["regsets"][0]["regs"], [1, 320])
            self.assertEqual(fns2[0]["cands"][0]["covbest"][0]["reg"], 320)
            self.assertEqual(fns2[0]["cands"][0]["dpa"][0], ["cover", 320])

    def test_ncolil_interprocedural_regset_propagation_and_linkage_gate(self):
        import ncolil
        import ncolsim

        # 1. _il_spec_with_func_sym inserts FUNC->sym right after FUNC->sym->name$
        for ver, sym_expr in (
            ("17.00.61030-x64", "tdccc>0>0"),
            ("19.16.27054-x64", "te408>0>0"),
            ("19.29.30159-x64", "te1e4>0>0"),
        ):
            with open(ROOT / "tools" / "c2builds" / f"{ver}.json", encoding="utf-8") as f:
                spec = json.load(f)["hooks"]["il_spec"]
            aug = ncolil._il_spec_with_func_sym(spec)
            parts = aug[1:].split(",")
            self.assertEqual(parts[1], sym_expr)

        # 2. _raw_call_targets distinguishes internal vs external linkage on 19.16 (w[9] & 0x2000) and 19.29 (w[14] & 0x20000000)
        def _call_il(addr, sym_ptr, sym_words):
            sw = " ".join("%x" % w for w in sym_words)
            return [
                f"I {addr} call 1 0 | rax=t0:1008 <- fn:1008",
                f"R {addr} 0 0 100 1010c 1008 0 0 0 1 0 0 0 0 0 0",
                "R 1 0 0 6aa 10001 1008 0 0 10 0 a001 0 0 0 0 0",
                "S a001 1008 1 0 20804 0 a001 0 0 0 8 0",
                "R 2 0 0 6ae 10004 1008 0 0 10 0 %x 0 0 0 0 0" % sym_ptr,
                f"S {sw}",
            ]

        w1916_int = [0xBEEF, 0, 0, 0, 0, 0, 0, 0, 0, 0x20, 0, 0, 0, 0, 0, 0]
        w1916_ext = [0xCAFE, 0, 0, 0, 0, 0, 0, 0, 0, 0x2020, 0, 0, 0, 0, 0, 0]
        t1916 = ncolil._raw_call_targets(_call_il("100", 0xBEEF, w1916_int) + _call_il("200", 0xCAFE, w1916_ext), "19.16.27054-x64")
        self.assertEqual(t1916["100"], (0xBEEF, "fn", True, True))
        self.assertEqual(t1916["200"], (0xCAFE, "fn", True, False))

        w1929_int = [0xBEEF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00200000, 0]
        w1929_ext = [0xCAFE, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x20200000, 0]
        t1929 = ncolil._raw_call_targets(_call_il("100", 0xBEEF, w1929_int) + _call_il("200", 0xCAFE, w1929_ext), "19.29.30159-x64")
        self.assertEqual(t1929["100"], (0xBEEF, "fn", True, True))
        self.assertEqual(t1929["200"], (0xCAFE, "fn", True, False))

        # 3. Transitive internal IPRA propagates only written Win64 volatiles; external & cyclic calls fall back cleanly
        leaf_post = [
            "B 10",
            "I 20 add 1 0 | rax=v:1008 <- rcx=a:1008 1:1008",
            "R 20 0 0 10 1010c 1008 0 10 0 1 0 0 10",
            "R 21 0 0 70a 10001 1008 0 0 10 0 a001 0 0",
            "S a001 1008 1 0 20804 0 a001 0 0 0 8 0",
            "R 22 0 0 70a 10001 1008 0 0 10 0 a002 0 0",
            "S a002 1008 2 0 20804 0 a002 0 0 0 8 0",
            "R 23 0 0 70c 10002 1008 0 0 0 0 0 1 0",
            "S 0",
        ]
        mid_post = ["B 10"] + _call_il("30", 0xBEEF, w1929_int) + [
            "I 40 mov 2 0 | rcx=w:1008 <- rax=v:1008",
            "R 40 0 0 13a 1010c 1008 0 30 0 2 0 0 10",
            "R 41 0 0 70a 10001 1008 0 0 10 0 a003 0 0",
            "S a003 1008 3 0 20804 0 a003 0 0 0 8 0",
            "R 42 0 0 70a 10001 1008 0 0 10 0 a001 0 0",
            "S a001 1008 1 0 20804 0 a001 0 0 0 8 0",
        ]
        w1929_mid = [0xD00D, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00200000, 0]
        w1929_cyc = [0xC1C1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00200000, 0]
        cyc_post = ["B 10"] + _call_il("50", 0xC1C1, w1929_cyc)
        caller_pre = (
            ["B 10"]
            + _call_il("100", 0xD00D, w1929_mid)
            + _call_il("200", 0xCAFE, w1929_ext)
            + _call_il("300", 0xC1C1, w1929_cyc)
        )
        pairs = [
            ("static_leaf", leaf_post, leaf_post, 0xBEEF),
            ("static_mid", mid_post, mid_post, 0xD00D),
            ("ext_callee", leaf_post, leaf_post, 0xCAFE),
            ("static_cyc", cyc_post, cyc_post, 0xC1C1),
            ("caller", caller_pre, caller_pre, 0xF00D),
        ]
        regsets = ncolil.infer_callee_clobbers(pairs, "19.29.30159-x64")
        self.assertIn("caller", regsets)
        self.assertEqual(regsets["caller"]["100"], {"rax", "rcx"})
        full_win64 = set(ncolsim.CALL_CLOBBER) | ncolil._WIN64_XMM_ALL
        self.assertEqual(regsets["caller"]["200"], full_win64)
        self.assertEqual(regsets["caller"]["300"], full_win64)

        # 4. parse_trace_pairs(..., with_sym=True) preserves sym_ptr
        sample_trace = (
            "# thread 1\n"
            "E 0 1 0 | \"fn_a\" 0x123456\n"
            "T B 10\n"
            "E 1 1 1 | \"fn_a\" 0x123456\n"
            "T B 10\n"
        )
        parsed = ncolil.parse_trace_pairs(sample_trace, with_sym=True)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0][0], "fn_a")
        self.assertEqual(parsed[0][3], 0x123456)

    def test_lift2il64_ymm_tables_and_fh4_eh_integration(self):
        import types
        try:
            import lift2il64 as L
        except ModuleNotFoundError:
            fake_cs = types.ModuleType("capstone")
            fake_cs.CS_ARCH_X86 = 0
            fake_cs.CS_MODE_64 = 0
            fake_cs.CS_AC_READ = 1
            fake_cs.CS_AC_WRITE = 2
            fake_cs.Cs = lambda *a, **kw: None
            fake_x86 = types.ModuleType("capstone.x86")
            fake_x86.X86_OP_REG = 1
            fake_x86.X86_OP_IMM = 2
            fake_x86.X86_OP_MEM = 3
            fake_pe = types.ModuleType("pefile")
            with mock.patch.dict(sys.modules, {"capstone": fake_cs, "capstone.x86": fake_x86, "pefile": fake_pe}):
                import lift2il64 as L

        # 1. Architectural ymm->xmm aliasing and 256-bit vector metadata tables
        for k in range(16):
            self.assertEqual(L.CANON[f"ymm{k}"], f"xmm{k}")
        self.assertEqual((L.VT["yf"], L.VT["yi"], L.VT["yd"]), ("a032", "b032", "c032"))
        self.assertEqual(L.VEX_PACKED_256["vaddps"][0], "_mm256_add_ps")
        self.assertEqual(L.VEX_FMA_256["vfmadd231ps"][0], "_mm256_fmadd_ps")
        self.assertEqual(L.VEX_BCAST_256["vbroadcastss"][0], "_mm256_broadcast_ss")
        # Non-existent MSVC _mm256_* intrinsics must be excluded from VEX_PACKED_256 (fail closed)
        for bad_mn in ("vcmpeqps", "vcmpeqpd", "vcmpunordps", "vcmpunordpd", "vmovhlps", "vmovlhps"):
            self.assertNotIn(bad_mn, L.VEX_PACKED_256)
        for _mn, (intr, *_rest) in L.VEX_PACKED_256.items():
            self.assertIsNone(re.match(r"^_mm256_cmp(eq|lt|le|neq|nlt|nle|ord|unord)_p[sd]$", intr))
            self.assertNotIn(intr, ("_mm256_movehl_ps", "_mm256_movelh_ps"))

        # 2. FH4 _EH cache is keyed by (id(img), va), preventing cross-image collisions at identical base VAs
        img_a, img_b = object(), object()
        lf_a = object.__new__(L.Lifter)
        lf_a.img, lf_a.va = img_a, 0x180001000
        lf_b = object.__new__(L.Lifter)
        lf_b.img, lf_b.va = img_b, 0x180001000
        with mock.patch.object(L, "_EH", None):
            with mock.patch("ehinfo64.funcinfo_of", side_effect=lambda im, va: (va, (), va) if im is img_a else None):
                self.assertTrue(lf_a.is_eh())
                self.assertFalse(lf_b.is_eh())

        # 3. variants() generates EH candidates on FH4 functions even when eh_help is None
        class _FakeLf:
            eh_help = None
            ret_reg = None
            frame_region = None
            ins = []
            def byte_webs(self, w=1):
                return False
            def is_eh(self):
                return True

        fake_lf = _FakeLf()
        def _fake_unit(img, va, size, opts=None):
            return ("// opts=%r\nvoid f(){}\n" % (sorted((opts or {}).items()),), fake_lf)

        with mock.patch.object(L, "unit", side_effect=_fake_unit):
            alts = L.variants(img_a, 0x180001000, 16)
        self.assertTrue(any(o.get("eh") == "try" for o, _ in alts))
        self.assertTrue(any(o.get("eh") == "swallow" for o, _ in alts))

        # 4. If real capstone is present, verify 256-bit VEX lifting and fail-closed 512-bit zmm rejection
        try:
            import capstone as real_cs
            if not hasattr(real_cs, "CS_OP_MEM"):
                raise ModuleNotFoundError
        except ModuleNotFoundError:
            return

        # vmovaps ymm0, [rcx]; vbroadcastss ymm1, [rdx]; vfmadd231ps ymm0, ymm1, [r8]; vmovaps [r9], ymm0; vzeroupper; ret
        code_256 = bytes.fromhex("c5fc2801 c4e27d180a c4c275b800 c4c17c2901 c5f877 c3")
        class _TinyImg:
            def __init__(self, raw):
                self._raw = raw
                self.base = 0x180000000
                self.md = real_cs.Cs(real_cs.CS_ARCH_X86, real_cs.CS_MODE_64)
                self.md.detail = True
            def insns(self, va, size):
                return list(self.md.disasm(self._raw[:size], va))
            def read(self, va, n):
                return b"\x00" * n

        img256 = _TinyImg(code_256)
        src, _ = L.unit(img256, 0x180001000, len(code_256))
        self.assertIn("#include <immintrin.h>", src)
        self.assertIn("_mm256_load_ps", src)
        self.assertIn("_mm256_broadcast_ss", src)
        self.assertIn("_mm256_fmadd_ps", src)
        self.assertIn("_mm256_store_ps", src)

        # EVEX 512-bit: vaddps zmm0, zmm1, zmm2; ret -> must fail closed
        code_512 = bytes.fromhex("62f1744858c2 c3")
        lf512 = L.Lifter(_TinyImg(code_512), 0x180001000, len(code_512))
        with self.assertRaisesRegex(L.Unsupported, "512-bit VEX"):
            lf512.run()

        # F1: 256-bit vcmpeqpd (no _mm256_cmpeq_pd in MSVC immintrin.h) must fail closed
        code_cmp256 = bytes.fromhex("c5f5c2c200 c3")
        with self.assertRaisesRegex(L.Unsupported, "256-bit VEX"):
            L.unit(_TinyImg(code_cmp256), 0x180001000, len(code_cmp256))

        # F2: vwrite cross-width + cross-type vector cast join (yf -> f -> i) must not raise KeyError
        # test ecx,ecx; je +6; vmovaps ymm0,[rdx]; jmp +5; vmovdqa xmm0,[r8]; vpxor xmm0,xmm0,xmm2; vmovdqa [r9],xmm0; vzeroupper; ret
        code_join = bytes.fromhex("85c9 7406 c5fc2802 eb05 c4c1796f00 c5f9efc2 c4c1797f01 c5f877 c3")
        src_join, _ = L.unit(_TinyImg(code_join), 0x180001000, len(code_join))
        self.assertIn("_mm256_castps256_ps128", src_join)
        self.assertIn("_mm_castps_si128", src_join)

        # F4: vzeroall must fail closed (never silently dropped as a no-op)
        code_vza = bytes.fromhex("c5fc77 c3")
        with self.assertRaisesRegex(L.Unsupported, "vzeroall"):
            L.unit(_TinyImg(code_vza), 0x180001000, len(code_vza))

        # F5: aligned 32-byte global vmovaps emits align(32), and __m256 return without vzeroupper is preserved
        # vmovaps ymm0, [rip + 0x1ff8] (8 B -> 0x180003000, 32-byte aligned); ret
        code_ret_g32 = bytes.fromhex("c5fc2805f81f0000 c3")
        src_g32, _ = L.unit(_TinyImg(code_ret_g32), 0x180001000, len(code_ret_g32))
        self.assertIn("__declspec(align(32)) unsigned char g_180003000[];", src_g32)
        self.assertIn("__m256 FUN_180001000(", src_g32)
        self.assertIn("void FUN_180001000(", src)  # vzeroupper-terminated void fn stays void

    def test_ehinfo64_ijmp_iscatch_isseparated_and_xdata_fixes(self):
        import io
        import struct
        import types
        import ehinfo64
        try:
            import xdata
        except ModuleNotFoundError:
            with mock.patch.dict(sys.modules, {"pefile": types.ModuleType("pefile")}):
                import xdata

        # 1. ehinfo64.cleanup() decodes indirect RIP-relative tail-jump thunks (jmp qword ptr [rip + disp])
        class _FakeMem:
            def __init__(self, disp):
                self.disp = disp
        class _FakeOp:
            def __init__(self, typ, disp=0):
                self.type = typ
                self.mem = _FakeMem(disp)
        class _FakeInsn:
            def __init__(self, addr, size, mn, op_str, ops=()):
                self.address = addr
                self.size = size
                self.mnemonic = mn
                self.op_str = op_str
                self.operands = list(ops)
        class _FakeThunkImg:
            def insns(self, va, n):
                return [
                    _FakeInsn(va, 4, "lea", "rcx, [rdx + 0x20]"),
                    _FakeInsn(va + 4, 6, "jmp", "qword ptr [rip + 0x100]", [_FakeOp(3, 0x100)]),
                ]

        frame = {"pushes": [], "alloc": 0x40, "saves": {}, "xsaves": {}, "fpreg": None, "total": 0x40}
        cl = ehinfo64.cleanup(_FakeThunkImg(), 0x180002000, frame, names={0x18000210A: "__imp_dtor"})
        self.assertEqual(len(cl["calls"]), 1)
        self.assertEqual(cl["calls"][0]["via"], "ijmp")
        self.assertEqual(cl["calls"][0]["target"], 0x18000210A)
        self.assertEqual(cl["calls"][0]["rcx"], ("frame", 0x20))
        self.assertEqual(cl["calls"][0]["name"], "__imp_dtor")

        # F6: cleanup() guards missing/non-mem operands and rejects out-of-image RIP-relative ijmp/icall targets
        class _FakeBoundedThunkImg:
            base = 0x180000000
            class _Opt:
                SizeOfImage = 0x10000
            class _Pe:
                OPTIONAL_HEADER = None
            def __init__(self, ins_list):
                self._ins = ins_list
                self.pe = self._Pe()
                self.pe.OPTIONAL_HEADER = self._Opt()
            def insns(self, va, n):
                return self._ins

        oob_img = _FakeBoundedThunkImg([
            _FakeInsn(0x180001000, 6, "jmp", "qword ptr [rip + 0x70000000]", [_FakeOp(3, 0x70000000)]),
        ])
        self.assertEqual(ehinfo64.cleanup(oob_img, 0x180001000, frame)["calls"], [])
        malformed_img = _FakeBoundedThunkImg([
            _FakeInsn(0x180001000, 6, "call", "qword ptr [rip + 0x10]", []),
            _FakeInsn(0x180001006, 6, "jmp", "qword ptr [rip + 0x10]", [_FakeOp(1, 0x10)]),
        ])
        self.assertEqual(ehinfo64.cleanup(malformed_img, 0x180001000, frame)["calls"], [])

        # 2. ehinfo64._eh_info_fh4() parses isCatch (hdr & 0x01) dispFrame and isSeparated (hdr & 0x02) SepIPtoStateMap4
        buf = bytearray(0x500)
        buf[0x100:0x108] = bytes([0x19, 0x10, 0x01, 0x00, 0x04, 0x92, 0x00, 0x00])
        struct.pack_into("<II", buf, 0x108, 0x180, 0x200)
        # FuncInfo4 at 0x200: hdr=0x2B (isCatch=1 | isSeparated=2 | UnwindMap=8 | EHs=0x20),
        # dispUnwindMap=0x220, dispIPtoStateMap=0x260, dispFrame=0x50 (2-byte enc: (0x50<<2)|1 = 0x141 -> 0x41, 0x01)
        buf[0x200] = 0x2B
        struct.pack_into("<II", buf, 0x201, 0x220, 0x260)
        buf[0x209:0x20B] = bytes([0x41, 0x01])
        # UnwindMap4 at 0x220: 1 entry (type 0, no action)
        buf[0x220:0x222] = bytes([0x02, 0x00])
        # SepIPtoStateMap4 at 0x260: count=2 (0x04), chunk0=(0x40, 0x280), chunk1=(0x300, 0x290)
        buf[0x260] = 0x04
        struct.pack_into("<IIII", buf, 0x261, 0x40, 0x280, 0x300, 0x290)
        # Chunk 0 IP2State at 0x280: 1 entry (+0x08 -> state 0)
        buf[0x280:0x283] = bytes([0x02, 0x10, 0x02])
        # Chunk 1 IP2State at 0x290: 1 entry (+0x10 -> state -1)
        buf[0x290:0x293] = bytes([0x02, 0x20, 0x00])

        class _FakeFh4Img:
            base = 0x180000000
            class _Opt:
                SizeOfImage = 0x500
            class _Pe:
                OPTIONAL_HEADER = None
            def __init__(self, data):
                self._d = bytes(data)
                self.pe = self._Pe()
                self.pe.OPTIONAL_HEADER = self._Opt()
                self._ehinfo_pdata = {self.base + 0x40: (self.base + 0x90, self.base + 0x100)}
            def read(self, va, n):
                off = va - self.base
                return self._d[off:off + n]

        fimg = _FakeFh4Img(buf)
        finfo = ehinfo64.eh_info(fimg, fimg.base + 0x40)
        self.assertIsNotNone(finfo)
        self.assertTrue(finfo["is_catch"])
        self.assertTrue(finfo["is_separated"])
        self.assertEqual(finfo["disp_frame"], 0x50)
        self.assertEqual(finfo["ip2state"], [(fimg.base + 0x48, 0), (fimg.base + 0x310, -1)])
        self.assertIn("dispFrame=0x50", ehinfo64.describe(finfo))

        # F3: Truncated/empty FH4 buffers never crash _fh4_u, _is_fh4, or _eh_info_fh4
        with self.assertRaises(ValueError):
            ehinfo64._fh4_u(b"\x0f\x01", 0)
        # 3a. Truncated BBTFlags varint at EOF
        tbuf_bbt = bytearray(0x120)
        tbuf_bbt[0x11A:] = bytes([0x2C, 0x0F, 0x01, 0x02, 0x03, 0x04])  # hdr=BBT|Unwind|EHs, 5-byte BBT truncated
        class _ShortImg(_FakeFh4Img):
            def __init__(self, data, sz=None):
                super().__init__(data)
                self.pe.OPTIONAL_HEADER = type("_O", (), {"SizeOfImage": sz or len(data)})()
        self.assertFalse(ehinfo64._is_fh4(_ShortImg(tbuf_bbt), 0x18000011E))
        # 3b. Truncated isCatch dispFrame varint at EOF
        tbuf_catch = bytearray(0x10A)
        tbuf_catch[0x100] = 0x29  # isCatch|UnwindMap|EHs
        struct.pack_into("<II", tbuf_catch, 0x101, 0x40, 0x50)
        tbuf_catch[0x109] = 0x0F  # needs 5 bytes, only 1 byte left
        self.assertFalse(ehinfo64._is_fh4(_ShortImg(tbuf_catch), 0x180000100))
        # 3c/3d/3e. Empty/truncated UnwindMap4, TryBlockMap4, IPtoStateMap4, and SepIPtoStateMap4
        trunc_buf = bytearray(0x300)
        trunc_buf[0x100:0x108] = bytes([0x19, 0x10, 0x01, 0x00, 0x04, 0x92, 0x00, 0x00])
        struct.pack_into("<II", trunc_buf, 0x108, 0x180, 0x200)
        # FuncInfo4: UnwindMap(0x220) + TryBlockMap(0x240) + SepIPtoState(0x260)
        trunc_buf[0x200] = 0x3A
        struct.pack_into("<III", trunc_buf, 0x201, 0x220, 0x240, 0x260)
        # Map each table to truncated/empty bytes via custom reader
        class _TruncTableImg(_ShortImg):
            def __init__(self, data, overrides):
                super().__init__(data)
                self._ov = overrides
            def read(self, va, n):
                rva = va - self.base
                if rva in self._ov:
                    return self._ov[rva]
                return super().read(va, n)

        timg = _TruncTableImg(trunc_buf, {
            0x220: bytes([0x04, 0x0A, 0x10]),  # truncated UnwindMap4 typ=2 entry
            0x240: bytes([0x02, 0x0F]),        # truncated TryBlockMap4 varint
            0x260: b"",                         # empty SepIPtoStateMap4
        })
        tinfo = ehinfo64.eh_info(timg, timg.base + 0x40)
        self.assertIsNotNone(tinfo)
        self.assertEqual((tinfo["states"], tinfo["tries"], tinfo["ip2state"]), ([], [], []))
        # Flat IPtoStateMap4 truncated mid-entry
        trunc_buf[0x200] = 0x28  # UnwindMap + flat IPtoStateMap4
        struct.pack_into("<II", trunc_buf, 0x201, 0x220, 0x260)
        timg2 = _TruncTableImg(trunc_buf, {0x220: b"", 0x260: bytes([0x04, 0x0F])})
        tinfo2 = ehinfo64.eh_info(timg2, timg2.base + 0x40)
        self.assertIsNotNone(tinfo2)
        self.assertEqual((tinfo2["states"], tinfo2["ip2state"]), ([], []))

        # 3. xdata.eh_handler_info() rejects __GSHandlerCheck GSData pointing into PE header or .text
        pe_mm = bytearray(0x3000)
        pe_mm[0:2] = b"MZ"
        struct.pack_into("<I", pe_mm, 0x3C, 0x80)
        pe_mm[0x80:0x84] = b"PE\0\0"
        struct.pack_into("<H", pe_mm, 0x80 + 6, 2)     # NumberOfSections = 2
        struct.pack_into("<H", pe_mm, 0x80 + 20, 0xF0) # SizeOfOptionalHeader
        sh0 = 0x80 + 24 + 0xF0
        # Section 0: .text at 0x1000..0x2000 (executable: 0x60000020)
        pe_mm[sh0:sh0 + 5] = b".text"
        struct.pack_into("<III", pe_mm, sh0 + 8, 0x1000, 0x1000, 0x1000)
        struct.pack_into("<I", pe_mm, sh0 + 36, 0x60000020)
        # Section 1: .rdata at 0x2000..0x3000 (non-executable: 0x40000040)
        sh1 = sh0 + 40
        pe_mm[sh1:sh1 + 6] = b".rdata"
        struct.pack_into("<III", pe_mm, sh1 + 8, 0x1000, 0x2000, 0x1000)
        struct.pack_into("<I", pe_mm, sh1 + 36, 0x40000040)
        # Put FH4-looking bytes inside .text at 0x1200 (simulating __GSHandlerCheck GSData=0x1200)
        pe_mm[0x1200] = 0x28
        struct.pack_into("<II", pe_mm, 0x1201, 0x2200, 0x2240)
        # Put valid FH4 bytes inside .rdata at 0x2100
        pe_mm[0x2100] = 0x28
        struct.pack_into("<II", pe_mm, 0x2101, 0x2200, 0x2240)
        # UNWIND_INFO at 0x2020 pointing to .text 0x1200 -> must classify as "other", NOT "FH4"
        pe_mm[0x2020:0x2024] = bytes([0x19, 0x08, 0x00, 0x00])
        struct.pack_into("<II", pe_mm, 0x2024, 0x1010, 0x1200)
        self.assertEqual(xdata.eh_handler_info(pe_mm, 0x2020), (3, 0x1010, 0x1200, "other"))
        # UNWIND_INFO at 0x2040 pointing to .rdata 0x2100 -> must classify as "FH4"
        pe_mm[0x2040:0x2044] = bytes([0x19, 0x08, 0x00, 0x00])
        struct.pack_into("<II", pe_mm, 0x2044, 0x1010, 0x2100)
        self.assertEqual(xdata.eh_handler_info(pe_mm, 0x2040), (3, 0x1010, 0x2100, "FH4"))

        # 4. xdata.entries() skips trailing zero-padding entries
        pd_bytes = xdata.RT.pack(0x1000, 0x1040, 0x2000) + xdata.RT.pack(0, 0, 0) + xdata.RT.pack(0x1040, 0x1040, 0x2010)
        self.assertEqual(xdata.entries(pd_bytes), [(0x1000, 0x1040, 0x2000)])

        # 5. xdata.main(argv) honors argv and escapes '%' in __doc__ under Python 3.14 argparse
        buf_out = io.StringIO()
        with mock.patch("sys.stdout", buf_out):
            with self.assertRaises(SystemExit) as cm:
                xdata.main(["--help"])
        self.assertEqual(cm.exception.code, 0)
        self.assertIn("9.2%", buf_out.getvalue())


if __name__ == "__main__":
    unittest.main()
