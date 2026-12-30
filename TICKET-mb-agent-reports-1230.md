# Tool reports from the Mount & Blade agents, 2026-12-30 (queue: after PR #45 and the NColor misses)

From GameData::remove_troops 0x48f9f0 (13.10.3052; files under mountandblade-decomp/work/match/w48f9f0_*):
1. neartriage: for a retargeted branch, print where it lands on each side, and add a class "return-shape" (an exit
   returns a register in the original, a constant in the draft: one result variable and a single return).
2. icount's lift compare said "no difference the rules can see" although the first branch's successor differs:
   compare branch targets and the value each return block returns.
3. c2inline output: by default one line per site of the function itself; --sites for c2force names, --depth N for
   nested decisions; a summary "would inline at w >= X (at most N nested ifs)".
4. lifter: one variable per live range (webs) instead of one per register; mark or undo branches that exist only by
   jump threading.
Earlier the same day: c2force cannot keep a load out of a predecessor block (0x5284a0); schedwant --dagdiff should
say "this edge exists only because symbol X has external linkage".
From MissionBlocker::update_view 0x5284a0 (solved by `headmerge L188#3 off` + one reg line, verdict REVIEW):
5. c2force: clear the two REVIEW kinds from the image when given one (every direct caller overwrites eax before a
   read and the function's address is not taken; the callee writes ecx/edx before reading them), or accept a recorded
   answer in the directive file that c2force re-verifies. Name the forced line that caused each review.
6. `# left: order` should say when flow sites differ ("retry with --derive ...,flow: N sites").
From CampaignScreen::init_screen 0x4ec4d0 (solved: the callee taking &local must have NO body in the unit; files
mountandblade-decomp/work/match/w4ec4d0_*, vg_4ec4d0_*):
7. schedwant: add perturbation `escape:X` (a store to an address-taken local gets memory edges to every dereference)
   and answer with the callee whose summary removes it (declare only / other unit / #pragma optimize("g", off));
   sched.md needs the inverse of "give every callee a visible body", pointing to ipa.md.
8. schedwant reports a byte-identical function as "1 region differs": a load folded into a cmp after scheduling is an
   unmatched node put last in "wanted".
9. icount: a load whose displacement MdmSuperHack rebased across `add reg, imm` shows as EXTRA + MISSING; it is one
   moved instruction (disp difference = the add's immediate).
10. neartriage: the same pair classed `count`; should be issue-order with that rule, and name ipa.md when the crossed
   store is to a local whose address is passed to a call.
11. docs: ipa.md: optimize("g", off) around the callee is enough; ("y"/"t", off) keep the summary; an inline callee
   under ("g", off) stays a call.
From MissionUi::get_xy 0x49b4f0 (solved: the original has a head merge; the source has the call in BOTH arms through
an inline by-value helper; files mountandblade-decomp/work/match/w49b4f0_*, vg_49b4f0_*):
12. neartriage motion: an instruction above the jcc in the original and at the join's head in the draft, first used
   after the join = FgTryHeadMerge in the original: say "write the statements after the if into both arms"; the
   printed --diff @Globregs,@Color shows nothing (the merge is after Color). Reverse direction: headmerge:..=off.
13. rwsweep cflow: print the neartriage class per variant (v0005 removed the motion but scored no gain); more
   members: all statements to the block's end into both arms, selector -> if/else calls, per-arm locals, the helper.
14. rwsweep unit trials ate the whole --budget (pch trials 76 s against a 2.4 s full unit): abandon a trial once it
   is slower than the full unit, skip under ~5 s or under ~10 variants, do not count trial time in the budget.
15. lifter: a register copy just above a jcc, dead in the short arm, first read by the call at the join: emit the
   two-arm form (or a comment).
From Agent::ai_idle_tick 0x44df30 (solved: +9 value-numbering temps before two folded OPADD sorts, by 3 redundant
parenthesis pairs in an inline helper expanded 3 times; files mountandblade-decomp/work/match/w44df30_*, vg_44df30_*;
closes TICKET-store-schedule-before-call-setup-0044df30.md):
16. symkeys levers --asm-vs: a two-register address whose original has base and index exchanged IS the wanted order
   of its folded OPADD (addrwhy already says [swap]); read it as WRONG and search, instead of "nothing to search for".
17. addrwhy / sites: on 13.10.3052 pass-2 sorts and every hash-class temp are logged under the function's LAST line;
   pair by the operands' temps, and fix the line of HshInsertEntry temps.
18. symkeys levers --site: hash anchors before the first hash temp are one insertion point (listed 7 times); use
   the hash temps as insertion points; a 0-other-flip set must outrank a 1-flip set; add an inline-helper level for
   hash edits ("helper xN: k parenthesis pairs = +Nk").
19. opsites paired an OPOR with an unrelated mov, so its right order was not kept as a constraint.
20. symkeys.md 8.2 (13.10.3052): parentheses around (float)(__int64 expr) +1 per pair; a double local +3; parentheses
   around (float)(rand() % K) are NOT code-neutral.
(addendum to 20: a named float local in the helper +1 per expansion; (float) of a float expression adds 0 on 13.10.3052, the 8.2 table says +1. Full reports: mountandblade-decomp/work/match/c2scope_reports.md)
From MissionBlocker::update_view 0x5284a0, second agent (stock MATCH: Slot::is_ready and GameKeys::is_down need a
body in the unit; files work/match/w5284a0_*):
21. NEW TOOL wish `calleevis`: list direct callees without a body in the unit, give all of them bodies at once
   (calleebody), compile, bisect. Static trigger: the original has both `call X` and open-coded copies of X.
22. icount / neartriage: name a head merge and the callee cause (a call before one arc kills more globals).
23. Print Globregs' airlocks per join (needed set per arc, who killed each member).
24. regback said "0 in another register" although a Color pick differed (t1211 eax vs esi).
25. regs --pressure (names counted in P per block) and regs --diff A.cpp B.cpp V,W.
26. `il --at` should list valid names on error (`--at list`); rwsweep `touch` variants (7198) should be ranked by
   blocks where the wanted webs are referenced; rwsweep wrote variants that do not compile (C2118, C2065);
   inlinefind leads row 005284a0 named wrong helpers.
From PartyScreen::refresh_selection 0x5063e0 (solved: a block-scope local for a scratch pick that is a web in the
original; volatile read of g_game for a reload):
27. regback: test the reverse ("a rotation pick that is a web in the original"); realize constructs `local:EXPR`
   (innermost block, single use) and `accessor:EXPR`.
28. icount blamed GlobalOptimize for a reload that is a Globregs web piece question (regs --why G).
29. Open question: what besides volatile cuts a global's Globregs web between two adjacent blocks on 13.10
   (GrgKillerTuple's tuples); wish `regs --cut SYM --between A,B`; negative results for loadcse.md 4 / 9.
Done 12-30: C2_NO_LOCAL=1 (msvc.run: never wine), /Yu refused or declined -> the whole unit on the server.
Open: rwsweep should skip pch trials when they cannot pay; banner should count local/remote compiles.
30. rwsweep 'siblings' step: sites whose statement text is equal up to a literal/index get the rewrite as a group too (0x5063e0: hs_id at site [0] alone 24, [1] alone 10, both 1); 'combined' only joins variants that each improve.
From Party::update_nav 0x4b7460 (stock MATCH in a copy: a flag set in both arms and tested after the join decides
which epilogue is the real exit; PartyMgr::get with a clean summary decides an x87 issue order):
31. schedwant: `unalias:X` on a CALL node needs its own text ("the call defines no memory: a clean callee summary");
   --dagdiff said "priority only" although the edge changes when the load is ready.
32. Callee-summary probe (with 21): per direct callee compile with a clean stub and with one writing through each
   pointer parameter; report this function AND the unit's other callers. sched/regs: print per call "summary: clean /
   writes pasN / none".
33. schedwant / neartriage: exit-epilogue identity ("all exits land on the epilogue after the last call in the
   original, on the last one in the draft": layout, not scheduling); no `registers` line for a shifted pop sequence;
   rwsweep cflow: flag-after-join form.
34. neartriage --func: a substring silently picked another function (update_nav -> update_nav_anim): prefer the
   exact member name, else stop with the candidates.
35. rwsweep wrap wrapped a declarator (v0000); a killed run prints no CUT OFF line.
36. Question: what besides a clean summary removes the call -> float-load memory edge on 13.10.3052
   (DagChkMemrefDefs)? Docs notes for sched.md rule 9 (epilogue copies) and layout.md (loop-free twin of d17).
From Agent::line_of_sight 0x440e30 (stock MATCH: one result variable and ONE return; FgEarlyTailDup copies the
`mov al, r` block into 6 predecessors; files work/match/w440e30_*, vg_440e30_s1.cpp):
37. DOC CORRECTION il_fg.md 7.4 / c2force.md "M&B F18": FgEarlyTailDup does fire on M&B; a second return statement
   stops it (its [label; OPEPILOGSTART] block sits before the exit). OPSIDEEFFECT is not counted; each copy's
   definition is coloured on its own. Other positives: 0x472650, 0x49d430.
38. neartriage / icount class "exit shape": a callee-saved register defined once (entry constant), read only by
   `mov al, reg` in epilogues beside epilogues loading al from a constant / setcc = single return of one variable.
39. LIFTER BUG (lift of 12-19, 00440e30): a dword move between float slots lifted as numeric conversion
   ((float)(*(int*)&x) is fild) - computes something else; and one return per epilogue instead of r = X; return r.
40. New tool "idiom siblings": the image's other functions with the same rare pattern, matched rows first.
41. symkeys levers: classes "route the access through an inline member/helper" and "write the helper out".
42. c2trace: a flowlog-style line for FgEarlyTailDup (candidate, count, predecessors, copied or why not).
From Agent::update_controls 0x4556d0 (stock MATCH: bodies for is_night -> is_daytime -> time_of_day add one global
web, which flips Color's split mode from the single-web walk to the region pass; files work/match/w4556d0_*):
43. calleevis requirements: transitive bodies; each callee GROUP alone as well as all at once (all nine at once
   scored worse: two callees must stay without a summary).
44. regs: print the split mode per round (|E|, single-web walk or region pass, a web's split points with reasons);
   `--whatif-webs N`. Export: a stable web number in every decision record (GLOBREG addresses are reused).
45. regmap / regback: compare the block range a value holds its register (first load site), not only the register.
46. icount lift compare decoded a switch jump table as instructions (3 false differences): stop at the table.
47. c2force: `splitmode FUNC after:<pop> multi|single` or `nosplit FUNC VAR B<n> bottom`.
48. regalloc.md 3.6.x: the "fewer than 3 webs -> single-web walk" threshold confirmed by a source experiment.
