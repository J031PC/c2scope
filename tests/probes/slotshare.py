# docs/c2/slots.md 1a: when the packer gives every address-taken local and class temporary a slot of its own.
# tests/data/rules/RX_slotshare.cpp, untraced compiles: the frame is 16 bytes when four 16-byte objects of four switch
# arms share one slot, 64 when they do not (a volatile local adds its own 4).
import re as _re


def slotshare_tests():
    if lacking("rules"):
        skip("slotshare: one slot per temporary", lacking("rules"))
        return
    if not RKEY.startswith(("13.10", "14.00", "15.00")):
        skip("slotshare: one slot per temporary", "measured on 13.10, 14.00 and 15.00 (slots.md 1a), not on " + RKEY)
        return
    asm = rule_compile("RX_slotshare.cpp")

    def frame(f):
        m = _re.search(r"\bsub\s+esp, (\d+)", rule_proc(asm, "?%s@@" % f))
        return int(m.group(1)) if m else None
    check("slotshare: class temporaries written in the function itself get one slot each, whatever braces are around "
          "them; named block locals, reference-bound temporaries and an inline function's temporaries share",
          [frame(f) for f in ("ss_temp", "ss_named", "ss_ref", "ss_inline")], [64, 16, 16, 16])
    v = [frame(f) for f in ("ss_vread", "ss_vwrite", "ss_vlocal", "ss_vmember", "ss_vptr")]
    check("slotshare: one access to a volatile object anywhere in the function (a global read or written, a local "
          "with an initialiser, a member in an inline function, through a pointer) gives every address-taken local "
          "its own slot on 14.00 and 15.00; 13.10 keeps sharing",
          v, [16, 16, 20, 16, 16] if RKEY.startswith("13.10") else [64, 64, 68, 64, 64])
    check("slotshare: a plain global write, or a volatile local that is never accessed, changes nothing",
          [frame(f) for f in ("ss_plain", "ss_vunused")], [16, 16])


slotshare_tests()
