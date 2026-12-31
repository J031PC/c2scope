# tools/c2rs: the Rust side of the c2 tools

One Cargo workspace, one binary `c2scope` with subcommands, plus the old `rasim` name and a Python extension.

```sh
cargo build --release --manifest-path tools/c2rs/Cargo.toml     # once (and after pulling Rust changes)
```

| crate | builds | what |
|---|---|---|
| `crates/core` (package `c2core`: `core` is Rust's own crate name) | lib | shared: repository root, the build tables `tools/c2builds/*.json` (`--c2` / `C2_BUILD`, c2build.py's aliases), `--func` matching (c2trace.func_match), JSON input |
| `crates/rasim` | lib | the register-allocation simulator (docs/c2/tracer.md, regalloc.md), moved here unchanged |
| `crates/symkeys` | lib | the symbol-key model of tools/symkeys.py: allocator replay, edits, OptHashNode weights, pass-2 sort prediction, `keys`, `whatif` (`--batch`), `levers` (`--var`, `--match`, `--site`), `compare` |
| `crates/metrics` | lib | tools/x64metrics.py's hot loops: Levenshtein distance, difflib `SequenceMatcher(autojunk=False)` opcodes |
| `crates/slots` | lib | tools/c2slots.py's packer replay (Model, what-if edits): `what`, the `## search` loop of c2slots.py search, slotwant.py's model search (`wantsearch`) |
| `crates/sched` | lib | the scheduler replays: c2sched_x64.py's `simulate` / `check` (K8, Atom), schedwant.py's `analyse` (x86 Region with the P6 / P5 / shortcut replay, x64 Region17 with replay17), c2sched.py on a kept log (parse, `--verify`, report) |
| `crates/trace` | lib | reading c2trace.dll's logs: c2trace._split (the event-line tokenizer), c2regs.parse + export (`c2scope trace regs LOG --export PATH`), a JSON value with Python's key order and `json.dumps` text |
| `crates/ncolsim` | lib | tools/ncolsim.py's NColor model (cl 17.00 x64): `prio`, `replay`, `sim`, `ilin` over c2ncol exports, with every WALK_FULL rule |
| `crates/inlinefind` | lib | the engine of tools/inlinefind.py: machine code as values (codeflow.py), the image index, the search for inlined functions, the project library: `c2scope inlinefind index`, `lib`, `scan` |
| `crates/c2scope` | bins `c2scope`, `rasim` | the command line |
| `crates/pyext` (package `c2scope-py`) | cdylib `c2scope_py` | the in-process fast paths tools/x64metrics.py and tools/c2trace.py load (pyo3, abi3) |

```sh
tools/c2rs/target/release/c2scope rasim check SNAP              # = tools/c2rs/target/release/rasim check SNAP
tools/c2rs/target/release/c2scope symkeys whatif --from a.json --func F add:frame@r:3   # = symkeys.py whatif ...
tools/c2rs/target/release/c2scope metrics lev A.txt B.txt       # one element per line
```

## Python and the fallback

- `tools/symkeys.py keys (--imm) | sites | events | tmps | whatif | levers | compare` run `c2scope symkeys` with the parsed arguments when the binary
  exists (a traced source is exported to a temporary file first; stdin and stdout are inherited, so
  `whatif --batch -` stays a persistent process that ends each answer with `## end`). The trace parser runs in the
  binary too: `symkeys.parse()` hands the log and the build's parameters (hook roles, the image's function table,
  the build table's `symkeys_*` keys) to `c2scope symkeys parse CFG.json` (crates/symkeys/src/parse.rs) and reads the
  export records back; `parse_py` is the same in Python (the fallback and the reference:
  tests/symkeys_parse_diff.py compares the two on saved logs of ten builds, whole and per `--func`). `name:` edits
  are Python only.
- `tools/opsites.py` (`symkeys.py sites | levers --asm-vs`, c2force's swap derive): `opsites.analyse()` hands the
  function's export record, its bundle (listing, final / codegen / lowered IL) and the original's rows to
  `c2scope opsites -` (crates/opsites: a value graph over both listings, one typed record per site kind) and reads
  the records, `--site` specs, tally and report back; `analyse_py` is the same in Python (the fallback, and the
  reference: tests/opsites_rs_diff.py compares records with their value ids, specs, tally and report text on saved
  bundles of cl 13.10, 14.00, 15.00 and 17.00 x64; tests/run_tests.py runs it in `symkeys17_rs_tests`).
- `tools/c2force.py`: the analyses that need no compile run in crates/c2force, in the Python process through the
  extension module (`c2scope_py.c2force(cmd, text)`; no process per question) or as `c2scope c2force CMD IN|-`; the
  compiles and the searches around them stay in Python. `review`: the return-value and the register-argument review of a
  forced compile (review.rs). `log`: every `# c2force` line of a trace log in one pass, all eleven tables
  (`force_log` .. `scratch_log`; log.rs), once per log. `frame`: the slot, colour and colour-membership derives from
  a slots snapshot and the original's offsets (frame.rs). `regs`: what the derive reads off a regs report (rows of a
  name, the DLL's ordinals, a prio line's number, the holder of a register, fpreg candidates; regs.rs). `sched`: the
  order derive's chain arithmetic (sched.rs). `flow`: the flow derive's candidates (flow.rs). `text`: directive lines,
  a --target's limits, the inline derive's call census (text.rs). `report`: the report's rows, one per directive
  from its events (report.rs; the reg, spill, fpreg, prio, riscify, dest and swap rows in regs.rs).
  `c2scope_py.c2force_minimize(lines, passes, ok, log, kept)`: the --minimize loop, each trial a call back into Python
  (search.rs). The swap
  derive's lines come with the opsites answer (`swaps`, `swap_counts`). The Python code is kept under `*_py` names
  (the fallback and the reference): tests/c2force_rs_diff.py compares both on saved cases and their variants
  (`--asm` on any listings, `--logs` on any logs; `C2FORCE_RS_RECORD=FILE` records a run's questions).
- `tools/x64metrics.py` loads `target/release/libc2scope_py.{dylib,so}` (`c2scope_py.dll`) for `lev` and the
  difflib opcodes `metrics()` uses; sequences that are not lists of str take the Python code.
- `tools/c2slots.py what` runs `c2scope slots what`; c2slots.search() (the `search` command and `--search`) runs
  `c2scope slots search` with the snapshot and the original's offsets in temporary files; slotwant.search() hands
  its replay / score loop to `c2scope slots wantsearch` (JSON on stdin and stdout; the candidate edits are still
  slotwant.model_edits'). docs/c2/slots.md section 7.
- `tools/c2sched_x64.py EXPORT.json` runs `c2scope sched17 check` (exit 3, silently, when the export lacks the decoder /
  Atom classes: then Python computes them from c2.dll); `tools/c2sched.py` runs `c2scope sched log` on the traced
  log (a compile's, or a kept one with the new `--log LOG`), with the build's OpSchedInfo rows in a parameter file;
  schedwant.analyse() writes the region to `c2scope sched want -` (the x64 statement moves are still computed in
  Python: each is a DAG predicted from moved IL). docs/c2/sched.md "The Rust engine", sched17.md section 8.
- `tools/c2trace.py` loads the same module for `split` / `split_sval` (c2trace._split, every parser's tokenizer;
  c2regs' values); `c2trace.py regs --log LOG --export PATH --export-only` runs `c2scope trace regs`.
  `tools/ncolsim.py prio | replay | sim | ilin` run `c2scope ncolsim` (whatif and the il* commands are Python only).
  tests/trace_rs_diff.py and tests/ncolsim_rs_diff.py diff them (`trace_ncolsim_rs_tests` runs their `--quick`
  subsets); docs/c2/tracer.md "Rust: the trace reader", docs/c2/ncolor.md section 14.
- `c2scope inlinefind-dump` prints what `crates/inlinefind` computes; tests/inlinefind_rs_diff.py holds it against
  tools/codeflow.py and judge.py: random expressions, opcodes, cases, objects, an image and its index (`image EXE LIST`
  takes any image; Mount & Blade's 4,080 functions in about 20 s). A change to codeflow.py or to judge.py's
  constructors has to be made in the crate too.
- Without a build, or with `C2SCOPE_PY=1`, both use their Python code. The outputs are the same:
  `tests/symkeys_rs_diff.py` (every command, fixtures or `--export FILE --c2 BUILD`) and
  `tests/x64metrics_rs_diff.py` diff the two; tests/run_tests.py runs both (`symkeys17_rs_tests`).
  `tests/slots_rs_diff.py` and `tests/sched_rs_diff.py` do the same for the slots and scheduler engines on every
  snapshot, export and kept trace on disk (`slots_sched_rs_tests` runs their `--smoke` subsets).
- A change to those symkeys commands in symkeys.py has to be made in `crates/symkeys` too (the diff test fails
  otherwise). Text constants are in `crates/symkeys/src/text.rs`, generated from symkeys.py's tables.
- If pyo3 cannot build (no Python on the machine), `cargo build --release --workspace --exclude c2scope-py` builds
  the rest; setup.py does that by itself.

docs/c2/symkeys.md section 12 has the measured speedups.
