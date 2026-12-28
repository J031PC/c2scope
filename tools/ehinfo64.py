#!/usr/bin/env python3
"""The C++ exception tables of one x64 function (x64 __CxxFrameHandler3 FuncInfo and VS2019+ __CxxFrameHandler4
FuncInfo4), decoded so the lifter can rebuild the objects whose destructors run on unwind instead of wrapping the
body in try/catch.

    from ehinfo64 import eh_info
    info = eh_info(img, va)     # None when the function has no C++ frame handler

info = {
  "funcinfo": RVA, "max_state": n, "unwind_help": frame offset of the UnwindHelp slot,
  "frame": {"pushes": [...], "alloc": n, "total": bytes from entry rsp to the establisher frame, "fpreg": ...},
  "states": [{"state": i, "to": parent state, "action": funclet VA or 0, "cleanup": decoded funclet}],
  "tries": [{"low", "high", "catch_high", "catches": [{"adj", "type", "obj", "handler"}]}],
  "ip2state": [(VA, state), ...],
}

A decoded cleanup funclet is {"calls": [{"target": VA, "via": "call"|"jmp"|"icall"|"ijmp", "rcx": where}], "raw": [asm]}; rcx is
where the object is, as seen from the parent function:
  ("frame", off)        lea rcx, [rdx+off]           a local at parent rsp+off (after the prologue)
  ("framep", off)       mov rcx, [rdx+off]           a pointer held in a parent slot (this, a new'd block)
  ("argval", n)         lea rcx, [home slot n]       a by-value argument of 8 bytes or less, in its home slot
  ("home", n, add)      the slot is the parent's home slot of argument n, plus `add` (this+add: a member)
  ("framep+", off, add) mov rcx,[rdx+off]; add/lea +add: a member of an object held in a slot
Anything else is kept as the funclet text in "raw".

usage: ehinfo64.py VA [VA ...]        print the decoded tables
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

MAGICS = (0x19930520, 0x19930521, 0x19930522)
UWOP_PUSH_NONVOL, UWOP_ALLOC_LARGE, UWOP_ALLOC_SMALL, UWOP_SET_FPREG = 0, 1, 2, 3
UWOP_SAVE_NONVOL, UWOP_SAVE_NONVOL_FAR, UWOP_SAVE_XMM128, UWOP_SAVE_XMM128_FAR, UWOP_PUSH_MACHFRAME = 4, 5, 8, 9, 10
REG = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi") + tuple("r%d" % n for n in range(8, 16))

def _u32(img, va):
    return struct.unpack("<I", img.read(va, 4))[0]


def _i32(img, va):
    return struct.unpack("<i", img.read(va, 4))[0]


def pdata(img):
    """{begin VA: (end VA, unwind VA)} from .pdata (kept on the image)."""
    got = getattr(img, "_ehinfo_pdata", None)
    if got is None:
        d = img.pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
        raw = img.read(img.base + d.VirtualAddress, d.Size)
        got = {}
        for k in range(0, len(raw) - 11, 12):
            b, e, u = struct.unpack_from("<III", raw, k)
            if b:
                got[img.base + b] = (img.base + e, img.base + u)
        img._ehinfo_pdata = got
    return got


def unwind(img, uva):
    """UNWIND_INFO at uva: (flags, prolog size, codes, frame reg, frame off, handler VA, handler data VA, chain)."""
    b = img.read(uva, 4)
    flags, plen, n, fr = b[0] >> 3, b[1], b[2], b[3]
    raw = img.read(uva + 4, 2 * n)
    codes = []
    k = 0
    while k < n:
        off, op = raw[2 * k], raw[2 * k + 1]
        uop, info = op & 15, op >> 4
        ext = None
        if uop == UWOP_ALLOC_LARGE:
            if info == 0:
                ext = struct.unpack_from("<H", raw, 2 * k + 2)[0] * 8
                k += 1
            else:
                ext = struct.unpack_from("<I", raw, 2 * k + 2)[0]
                k += 2
        elif uop in (UWOP_SAVE_NONVOL, UWOP_SAVE_XMM128):
            ext = struct.unpack_from("<H", raw, 2 * k + 2)[0] * (8 if uop == UWOP_SAVE_NONVOL else 16)
            k += 1
        elif uop in (UWOP_SAVE_NONVOL_FAR, UWOP_SAVE_XMM128_FAR):
            ext = struct.unpack_from("<I", raw, 2 * k + 2)[0]
            k += 2
        codes.append((off, uop, info, ext))
        k += 1
    tail = uva + 4 + 2 * ((n + 1) & ~1)
    hva = hdata = chain = None
    if flags & 0x4:
        cb = struct.unpack("<III", img.read(tail, 12))
        chain = (img.base + cb[0], img.base + cb[2])
    elif flags & 0x3:
        hva = img.base + _u32(img, tail)
        hdata = tail + 4
    return flags, plen, codes, fr & 15, (fr >> 4) * 16, hva, hdata, chain


def frame_of(codes, freg, foff):
    """Pushes, allocation and the distance from the entry rsp (after the return address) to the parent's frame
    pointer as cl's funclets receive it in rdx (the establisher frame: rsp after the prologue, or the frame
    register minus its offset)."""
    pushes, alloc, saves, xsaves, fp = [], 0, {}, {}, None
    for off, uop, info, ext in codes:
        if uop == UWOP_PUSH_NONVOL:
            pushes.append(REG[info])
        elif uop in (UWOP_ALLOC_LARGE,):
            alloc += ext
        elif uop == UWOP_ALLOC_SMALL:
            alloc += info * 8 + 8
        elif uop == UWOP_SET_FPREG:
            fp = (REG[freg], foff)
        elif uop in (UWOP_SAVE_NONVOL, UWOP_SAVE_NONVOL_FAR):
            saves[REG[info]] = ext
        elif uop in (UWOP_SAVE_XMM128, UWOP_SAVE_XMM128_FAR):
            xsaves["xmm%d" % info] = ext
    pushes.reverse()                       # codes are listed last-first
    total = 8 * len(pushes) + alloc        # entry rsp (return address at [rsp]) minus the frame base
    return {"pushes": pushes, "alloc": alloc, "saves": saves, "xsaves": xsaves, "fpreg": fp, "total": total}


def _fh4_u_len(buf, pos):
    """Byte length of one FH4 compressed unsigned integer at buf[pos], or 0 if out of bounds/truncated."""
    if pos < 0 or pos >= len(buf):
        return 0
    b0 = buf[pos]
    n = 1 if (b0 & 1) == 0 else (2 if (b0 & 3) == 1 else (3 if (b0 & 7) == 3 else (4 if (b0 & 15) == 7 else 5)))
    return n if pos + n <= len(buf) else 0


def _fh4_u(buf, pos):
    """Read one FH4 compressed unsigned integer from buf[pos:] -> (value, next_pos)."""
    n = _fh4_u_len(buf, pos)
    if not n:
        raise ValueError("truncated FH4 compressed uint at %d (len %d)" % (pos, len(buf)))
    b0 = buf[pos]
    if n == 1:
        return b0 >> 1, pos + 1
    if n == 2:
        return (b0 >> 2) | (buf[pos + 1] << 6), pos + 2
    if n == 3:
        return (b0 >> 3) | (buf[pos + 1] << 5) | (buf[pos + 2] << 13), pos + 3
    if n == 4:
        return (b0 >> 4) | (buf[pos + 1] << 4) | (buf[pos + 2] << 12) | (buf[pos + 3] << 20), pos + 4
    return struct.unpack_from("<I", buf, pos + 1)[0], pos + 5


def _fh4_u_safe(buf, pos):
    """Read one FH4 compressed uint, returning (None, pos) instead of raising on truncated input."""
    if not _fh4_u_len(buf, pos):
        return None, pos
    return _fh4_u(buf, pos)


def _in_img(img, rva):
    if not rva:
        return False
    size = getattr(img.pe.OPTIONAL_HEADER, "SizeOfImage", 0)
    return 0 < rva < size


def _in_data_section(img, rva):
    if not _in_img(img, rva):
        return False
    secs = getattr(img.pe, "sections", None)
    if not secs:
        return True
    for s in secs:
        va = getattr(s, "VirtualAddress", 0)
        span = max(getattr(s, "Misc_VirtualSize", 0), getattr(s, "SizeOfRawData", 0))
        chars = getattr(s, "Characteristics", 0)
        if va and not (chars & 0x20000000) and va <= rva < va + span:
            return True
    return False


def _is_fh4(img, fi):
    """True when fi points to a plausible VS2019+ __CxxFrameHandler4 FuncInfo4 header."""
    if not _in_data_section(img, fi - img.base):
        return False
    try:
        raw = img.read(fi, 24)
    except Exception:
        return False
    if len(raw) < 5:
        return False
    hdr = raw[0]
    if hdr & 0x80 or (hdr & 0x7F) == 0:
        return False
    p = 1
    if hdr & 0x04:                         # BBTFlags (compressed uint)
        step = _fh4_u_len(raw, p)
        if not step:
            return False
        p += step
    if hdr & 0x08:                         # dispUnwindMap
        if p + 4 > len(raw) or not _in_data_section(img, struct.unpack_from("<I", raw, p)[0]):
            return False
        p += 4
    if hdr & 0x10:                         # dispTryBlockMap
        if p + 4 > len(raw) or not _in_data_section(img, struct.unpack_from("<I", raw, p)[0]):
            return False
        p += 4
    if p + 4 > len(raw):                   # dispIPtoStateMap
        return False
    ip_rva = struct.unpack_from("<I", raw, p)[0]
    p += 4
    if ip_rva and not _in_data_section(img, ip_rva):
        return False
    if hdr & 0x01:                         # isCatch: trailing compressed dispFrame
        if not _fh4_u_len(raw, p):
            return False
    return bool((hdr & 0x18) or ip_rva)


def funcinfo_of(img, va):
    """(primary begin VA, UNWIND fields, FuncInfo VA) for the function at va (FH3 or FH4), or None."""
    pd = pdata(img)
    if va not in pd:
        return None
    end, uva = pd[va]
    u = unwind(img, uva)
    seen = 0
    while u[7] and seen < 16:              # a chained fragment: the handler is on the primary
        va, uva = u[7]
        u = unwind(img, uva)
        seen += 1
    if u[5] is None or not (u[0] & 0x3):
        return None
    fi = img.base + _u32(img, u[6])
    try:
        magic = _u32(img, fi)
    except Exception:
        return None
    if magic in MAGICS or _is_fh4(img, fi):
        return va, u, fi
    return None


def _rcx_from(insns, k, frame):
    """Where rcx points before the call at index k of a funclet, as seen from the parent's frame (rdx at entry,
    kept in rbp by cl's funclet prologue)."""
    base = {"rdx": ("frame", 0)}               # register -> ("frame", off) meaning parent-frame + off
    val = {}
    for i in insns[:k]:
        m, ops = i.mnemonic, [o.strip() for o in i.op_str.split(",")]
        if m == "mov" and len(ops) == 2 and ops[1] in base and ops[0] in REG:
            base[ops[0]] = base[ops[1]]
            val.pop(ops[0], None)
        elif m in ("mov", "lea") and len(ops) == 2 and ops[0] in REG and ops[1].startswith("qword ptr [") or \
                m == "lea" and len(ops) == 2 and ops[0] in REG:
            inner = ops[1][ops[1].index("[") + 1:-1].replace(" ", "")
            r, _, d = inner.partition("+")
            neg = False
            if not d and "-" in inner:
                r, d = inner.split("-", 1)
                neg = True
            try:
                d = int(d, 16) if d else 0
            except ValueError:
                base.pop(ops[0], None)
                val.pop(ops[0], None)
                continue
            d = -d if neg else d
            if r in base and base[r][0] == "frame":
                off = base[r][1] + d
                if m == "lea":
                    base[ops[0]] = ("frame", off)
                    val.pop(ops[0], None)
                else:
                    val[ops[0]] = ("framep", off, 0)
                    base.pop(ops[0], None)
            elif r in val and m == "lea":
                v = val[r]
                val[ops[0]] = (v[0], v[1], v[2] + d)
                base.pop(ops[0], None)
            else:
                base.pop(ops[0], None)
                val.pop(ops[0], None)
        elif m == "add" and len(ops) == 2 and ops[0] in val:
            try:
                v = val[ops[0]]
                val[ops[0]] = (v[0], v[1], v[2] + int(ops[1], 16))
            except ValueError:
                val.pop(ops[0])
    if "rcx" in val:
        kind, off, add = val["rcx"]
        return _home(("framep", off, add), frame)
    if "rcx" in base:
        off = base["rcx"][1]
        h = off - frame["total"] - 8
        if h >= 0 and h % 8 == 0 and h // 8 < 4:
            return ("argval", h // 8)          # a by-value argument kept in its home slot (8 bytes or less)
        return ("frame", off)
    return None


def _home(v, frame):
    """A parent slot above the frame is an argument home slot: entry rsp + 8 * (n + 1)."""
    kind, off, add = v
    h = off - frame["total"] - 8
    if h >= 0 and h % 8 == 0 and h // 8 < 4:
        return ("home", h // 8, add)
    return ("framep", off, add) if add == 0 else ("framep+", off, add)


def cleanup(img, va, frame, names=None):
    """Decode a cleanup funclet: the calls it makes and what rcx is at each."""
    out = {"calls": [], "raw": []}
    ins = img.insns(va, 0x80)
    body = []
    for i in ins:
        body.append(i)
        if i.mnemonic in ("ret", "jmp") or i.mnemonic == "int3":
            break
    out["raw"] = ["%s %s" % (i.mnemonic, i.op_str) for i in body]
    for k, i in enumerate(body):
        if i.mnemonic in ("call", "jmp") and i.operands and i.operands[0].type == 2:   # imm target
            t = i.operands[0].imm
            if i.mnemonic == "jmp" and va <= t < va + 0x80:
                continue
            c = {"target": t, "via": i.mnemonic, "rcx": _rcx_from(body, k, frame)}
            if names:
                c["name"] = names.get(t)
            out["calls"].append(c)
        elif i.mnemonic in ("call", "jmp") and "qword ptr [rip" in i.op_str:
            if not i.operands or i.operands[0].type != 3:
                continue
            t = i.address + i.size + i.operands[0].mem.disp
            if hasattr(img, "pe") and not _in_img(img, t - getattr(img, "base", 0)):
                continue
            out["calls"].append({"target": t, "via": "icall" if i.mnemonic == "call" else "ijmp",
                                 "rcx": _rcx_from(body, k, frame),
                                 "name": (names or {}).get(t)})
    return out


def _eh_info_fh4(img, va, pva, u, fi, names=None):
    """Decode a VS2019+ __CxxFrameHandler4 FuncInfo4 into the same schema as FH3 eh_info()."""
    flags, plen, codes, freg, foff, hva, hdata, chain = u
    frame = frame_of(codes, freg, foff)
    try:
        raw = img.read(fi, 32)
    except Exception:
        return None
    if not raw:
        return None
    hdr, p = raw[0], 1
    if hdr & 0x04:
        val, p = _fh4_u_safe(raw, p)
        if val is None:
            return None
    d_um = 0
    if hdr & 0x08:
        if p + 4 > len(raw):
            return None
        d_um = struct.unpack_from("<I", raw, p)[0]
        p += 4
    d_try = 0
    if hdr & 0x10:
        if p + 4 > len(raw):
            return None
        d_try = struct.unpack_from("<I", raw, p)[0]
        p += 4
    if p + 4 > len(raw):
        return None
    d_ip = struct.unpack_from("<I", raw, p)[0]
    p += 4
    disp_frame = 0
    if hdr & 0x01:                         # isCatch: trailing compressed dispFrame
        val, p = _fh4_u_safe(raw, p)
        if val is not None:
            disp_frame = val
    states = []
    if d_um:
        try:
            ub = img.read(img.base + d_um, 4096)
        except Exception:
            ub = b""
        n_um, up = _fh4_u_safe(ub, 0)
        pos_to_idx = {}
        for s in range(n_um or 0):
            start_pos = up
            nxt, up = _fh4_u_safe(ub, up)
            if nxt is None:
                break
            pos_to_idx[start_pos] = s
            typ, off = nxt & 3, nxt >> 2
            to = pos_to_idx.get(start_pos - off, -1) if off else -1
            act = 0
            st = {"state": s, "to": to, "action": 0}
            if typ in (1, 2):
                if up + 4 > len(ub):
                    break
                act_rva = struct.unpack_from("<i", ub, up)[0]
                up += 4
                obj, up = _fh4_u_safe(ub, up)
                if obj is None:
                    break
                act = img.base + act_rva if act_rva else 0
                st["action"] = act
                if act:
                    rcx = _home(("framep", obj, 0), frame) if typ == 2 else (
                        ("argval", (obj - frame["total"] - 8) // 8)
                        if (obj - frame["total"] - 8) >= 0 and (obj - frame["total"] - 8) % 8 == 0
                        and (obj - frame["total"] - 8) // 8 < 4 else ("frame", obj))
                    call = {"target": act, "via": "fh4-dtor", "rcx": rcx}
                    if names:
                        call["name"] = names.get(act)
                    st["cleanup"] = {"calls": [call], "raw": []}
            elif typ == 3:
                if up + 4 > len(ub):
                    break
                act_rva = struct.unpack_from("<i", ub, up)[0]
                up += 4
                act = img.base + act_rva if act_rva else 0
                st["action"] = act
                if act:
                    st["cleanup"] = cleanup(img, act, frame, names)
            states.append(st)
    tries = []
    if d_try:
        try:
            tbuf = img.read(img.base + d_try, 4096)
        except Exception:
            tbuf = b""
        nt, tp = _fh4_u_safe(tbuf, 0)
        for _ in range(nt or 0):
            lo, tp = _fh4_u_safe(tbuf, tp)
            hi, tp = _fh4_u_safe(tbuf, tp)
            ch, tp = _fh4_u_safe(tbuf, tp)
            if lo is None or hi is None or ch is None or tp + 4 > len(tbuf):
                break
            dh = struct.unpack_from("<I", tbuf, tp)[0]
            tp += 4
            cs = []
            if dh:
                try:
                    hbuf = img.read(img.base + dh, 4096)
                except Exception:
                    hbuf = b""
                nh, hp = _fh4_u_safe(hbuf, 0)
                for _ in range(nh or 0):
                    if hp >= len(hbuf):
                        break
                    hh = hbuf[hp]
                    hp += 1
                    adj = 0
                    if hh & 0x01:
                        adj, hp = _fh4_u_safe(hbuf, hp)
                        if adj is None:
                            break
                    dt = 0
                    if hh & 0x02:
                        if hp + 4 > len(hbuf):
                            break
                        dt = struct.unpack_from("<I", hbuf, hp)[0]
                        hp += 4
                    obj = 0
                    if hh & 0x04:
                        obj, hp = _fh4_u_safe(hbuf, hp)
                        if obj is None:
                            break
                    if hp + 4 > len(hbuf):
                        break
                    dho = struct.unpack_from("<I", hbuf, hp)[0]
                    hp += 4
                    nc = (hh >> 4) & 3
                    ok_c = True
                    for _c in range(nc):
                        if hh & 0x08:
                            if hp + 4 > len(hbuf):
                                ok_c = False
                                break
                            hp += 4
                        else:
                            cv, hp = _fh4_u_safe(hbuf, hp)
                            if cv is None:
                                ok_c = False
                                break
                    if not ok_c:
                        break
                    cs.append({"adj": adj, "type": img.base + dt if dt else 0, "obj": obj,
                               "handler": img.base + dho, "frame": 0})
            tries.append({"low": lo, "high": hi, "catch_high": ch, "catches": cs})
    ip = []
    if d_ip:
        if hdr & 0x02:                     # SepIPtoStateMap4: count + (addrStartRVA, dispOfIPMap) pairs
            try:
                sb = img.read(img.base + d_ip, 4096)
            except Exception:
                sb = b""
            nsep, spos = _fh4_u_safe(sb, 0)
            for _ in range(nsep or 0):
                if spos + 8 > len(sb):
                    break
                chunk_rva, map_rva = struct.unpack_from("<II", sb, spos)
                spos += 8
                if not (_in_img(img, chunk_rva) and _in_img(img, map_rva)):
                    continue
                try:
                    ib = img.read(img.base + map_rva, 4096)
                except Exception:
                    continue
                nip, ipos = _fh4_u_safe(ib, 0)
                cur_ip = img.base + chunk_rva
                for _ in range(nip or 0):
                    delta, ipos = _fh4_u_safe(ib, ipos)
                    st_enc, ipos = _fh4_u_safe(ib, ipos)
                    if delta is None or st_enc is None:
                        break
                    cur_ip += delta
                    ip.append((cur_ip, st_enc - 1))
        else:                              # non-separated IPtoStateMap4
            try:
                ib = img.read(img.base + d_ip, 4096)
            except Exception:
                ib = b""
            nip, ipos = _fh4_u_safe(ib, 0)
            cur_ip = pva
            for _ in range(nip or 0):
                delta, ipos = _fh4_u_safe(ib, ipos)
                st_enc, ipos = _fh4_u_safe(ib, ipos)
                if delta is None or st_enc is None:
                    break
                cur_ip += delta
                ip.append((cur_ip, st_enc - 1))
    return {"va": va, "primary": pva, "funcinfo": fi, "magic": hdr, "fh": 4, "max_state": len(states),
            "unwind_help": 0, "disp_frame": disp_frame, "is_catch": bool(hdr & 0x01),
            "is_separated": bool(hdr & 0x02), "frame": frame, "prolog": plen,
            "states": states, "tries": tries, "ip2state": ip}


def eh_info(img, va, names=None):
    got = funcinfo_of(img, va)
    if not got:
        return None
    pva, u, fi = got
    if _u32(img, fi) not in MAGICS:
        return _eh_info_fh4(img, va, pva, u, fi, names)
    flags, plen, codes, freg, foff, hva, hdata, chain = u
    frame = frame_of(codes, freg, foff)
    magic, maxst, d_um, ntry, d_try, nip, d_ip, uhelp = struct.unpack("<IiIIIIIi", img.read(fi, 32))
    states = []
    for s in range(maxst):
        e = img.base + d_um + 8 * s
        to, act = _i32(img, e), _u32(img, e + 4)
        st = {"state": s, "to": to, "action": img.base + act if act else 0}
        if act:
            st["cleanup"] = cleanup(img, img.base + act, frame, names)
        states.append(st)
    tries = []
    for t in range(ntry):
        e = img.base + d_try + 20 * t
        lo, hi, ch, nc, dh = struct.unpack("<iiiII", img.read(e, 20))
        cs = []
        for c in range(nc):
            adj, dt, obj, dho, dfr = struct.unpack("<IIiII", img.read(img.base + dh + 20 * c, 20))
            cs.append({"adj": adj, "type": img.base + dt if dt else 0, "obj": obj,
                       "handler": img.base + dho, "frame": dfr})
        tries.append({"low": lo, "high": hi, "catch_high": ch, "catches": cs})
    ip = []
    for k in range(nip):
        e = img.base + d_ip + 8 * k
        ip.append((img.base + _u32(img, e), _i32(img, e + 4)))
    return {"va": va, "primary": pva, "funcinfo": fi, "magic": magic, "fh": 3, "max_state": maxst,
            "unwind_help": uhelp, "frame": frame, "prolog": plen, "states": states, "tries": tries, "ip2state": ip}


def describe(info):
    f = info["frame"]
    fh_tag = ("FH4(hdr=%#x)%s" % (info["magic"], " dispFrame=%#x" % info["disp_frame"] if info.get("disp_frame") else "")
              if info.get("fh") == 4 else "UnwindHelp [rsp+%#x]" % info["unwind_help"])
    out = ["0x%x  FuncInfo 0x%x  states %d  tries %d  %s  frame: push %s alloc %#x total %#x%s"
           % (info["va"], info["funcinfo"], info["max_state"], len(info["tries"]), fh_tag,
              ",".join(f["pushes"]) or "-", f["alloc"], f["total"],
              "  saves " + ",".join("%s@%#x" % kv for kv in f["saves"].items()) if f["saves"] else "")]
    for s in info["states"]:
        c = s.get("cleanup")
        calls = "; ".join("%s %s(%s)" % (x["via"], x.get("name") or "0x%x" % x["target"], x["rcx"])
                          for x in (c or {}).get("calls", []))
        out.append("  state %d -> %d  %s" % (s["state"], s["to"], calls or ("(no action)" if not c else
                                                                             " | ".join(c["raw"]))))
    for t in info["tries"]:
        out.append("  try %d..%d catch..%d  %s" % (t["low"], t["high"], t["catch_high"],
                                                    ["0x%x adj %x obj %#x" % (c["handler"], c["adj"], c["obj"])
                                                     for c in t["catches"]]))
    out.append("  ip2state " + " ".join("%x:%d" % (a - info["va"], s) for a, s in info["ip2state"]))
    return "\n".join(out)


def load_names():
    import json
    import lift2il64 as L
    p = os.environ.get("LIFT64_SYMBOLS")         # {"symbols": {name: "0x..."}}: names for the funclets' callees
    if not p:
        return {}
    try:
        d = json.load(open(p))
    except Exception:
        return {}
    out = {}
    for k, v in (d.get("symbols") or {}).items():           # name -> "0x..." address
        try:
            out.setdefault(int(v, 16), k)
        except (ValueError, TypeError):
            pass
    return out


if __name__ == "__main__":
    import lift2il64 as L
    img = L.Image()
    names = load_names()
    for a in sys.argv[1:]:
        va = int(a, 16)
        info = eh_info(img, va, names)
        print(describe(info) if info else "0x%x: no C++ frame handler" % va)
