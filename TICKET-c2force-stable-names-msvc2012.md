# c2force: names that survive a header change (asked by the MSVC-2012-DECOMP session, 2026-12-30)

Moving struct definitions into shared headers renumbers the front end's local names (`_old$1$3617` -> `$3639`,
`$T4779`, `tv1801`, `t307` -> `t339`, `s3453`); the bytes stay the same but 28 of 380 forced markers broke for one
small header, and about 5,871 markers are exposed. cl 17.00-x86.
Wanted, most useful first:
1. Stable spellings: a stack variable by stem and order among same-stem elements in frame order (`_old$1#0`); a
   temporary by its web, the tuple range of its first definition, or its order among candidates. Old spellings stay.
2. Or `names:` directive: for the build made with the marker's own lines, every frame element (name, offset, size)
   and every register candidate (name, web, first/last tuple), parseable, also when nothing was refused.
3. Or `rename_forced.py --repo R --base REV ADDR..`: pair the names of two builds and rewrite the marker.
Also: `layout: no such block` after such a change in 0x100dd320 (src/ssapeepscommon/savant_b58.cpp), bytes equal.
Repro: MSVC-2012-Decomp src/lg/subq_10072360.cpp, replace its own tagBV with src/include/bitvector.h.
