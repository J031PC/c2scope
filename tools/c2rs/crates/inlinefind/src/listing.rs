//! A /FAsc listing's function as a draft: its code bytes, the relocated fields by the symbols in the text.
use crate::code::{decode, Insns};
use crate::expr::{Arena, Key};
use crate::slim::Arch;
use crate::sym::{s, Sym};
use c2core::{anon_ns, func_pat};
use iced_x86::{Decoder, DecoderOptions, Mnemonic};
use regex::Regex;
use std::collections::HashMap;

/// The text of the PROC..ENDP of the function `func` selects (c2trace.listing_proc): a PROC named exactly that wins,
/// else the first whose name contains it.
fn proc_text<'a>(text: &'a str, func: &str) -> Option<&'a str> {
    let pat = anon_ns(&func_pat(func));
    let procs = Regex::new(r"(?m)^(\S+)[ \t]+PROC\b").ok()?;
    let mut first = None;
    let mut chosen = None;
    for m in procs.captures_iter(text) {
        let (all, name) = (m.get(0)?, anon_ns(&m[1]));
        if name == pat {
            chosen = Some((all.start(), all.end()));
            break;
        }
        if first.is_none() && name.contains(&pat) {
            first = Some((all.start(), all.end()));
        }
    }
    let (start, after) = chosen.or(first)?;
    let end = after + text[after..].find("ENDP")?;
    Some(&text[start..end])
}

/// The first symbol in an operand string that is no register and no frame variable: the relocation's target.
fn symbol(ops: &str) -> Option<String> {
    let size = Regex::new(r"^(?:BYTE|WORD|DWORD|QWORD|TBYTE|FWORD|XMMWORD)\s+PTR\s+").ok()?;
    let segment = Regex::new(r"^(?:FLAT:|[cdefgs]s:)").ok()?;
    let name = Regex::new(r"^(?:OFFSET\s+(?:FLAT:)?)?([?@$_A-Za-z][\w?@$.]*)\s*(\[[^\]]*\])?").ok()?;
    let not = Regex::new(r"(?i)^(?:eax|ax|al|ah|ecx|cx|cl|ch|edx|dx|dl|dh|ebx|bx|bl|bh|esi|si|edi|di|ebp|bp|esp|sp)$|^(?:st|xmm\d|SHORT|NEAR|\$LN\w*|\$L\w*)$").ok()?;
    for o in opsites::column::split_ops(ops) {
        let o = size.replace(o.trim(), "");
        let o = segment.replace(&o, "");
        let Some(m) = name.captures(&o) else { continue };
        let n = &m[1];
        // a register, a keyword, a frame variable
        if not.is_match(n) || n.ends_with('$') && m.get(2).is_some() {
            continue;
        }
        return Some(n.to_string());
    }
    None
}

/// Where in an instruction's bytes the field lies that a symbol of its operands fills, 0 for none.
fn field(raw: &[u8], arch: Arch, mnemonic: &str, ops: &str) -> usize {
    let bits = if arch == Arch::X64 { 64 } else { 32 };
    let mut d = Decoder::new(bits, raw, DecoderOptions::NONE);
    let i = d.decode();
    if i.mnemonic() == Mnemonic::INVALID {
        return 0;
    }
    let k = d.get_constant_offsets(&i);
    let branch = matches!(mnemonic, "call" | "jmp");
    let offset = Regex::new(r"\bOFFSET\b").is_ok_and(|r| r.is_match(ops));
    if branch || offset && k.immediate_size() == 4 || k.displacement_size() != 4 {
        k.immediate_offset()
    } else {
        k.displacement_offset()
    }
}

/// The instructions of `func` in a listing, at 0, and the name its PROC line has.
pub fn insns(ar: &mut Arena, path: &str, func: &str, arch: Arch) -> Result<(Insns, Sym), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let text = String::from_utf8_lossy(&bytes);
    let proc_ = proc_text(&text, func).ok_or_else(|| format!("{path}: {func} PROC not in the listing"))?;
    let line = Regex::new(r"^(?:\s+([0-9a-f]{5}))?\t([0-9a-f]{2}(?: [0-9a-f]{2})*) *(?:\t+ (\w+)\s*(.*))?$").map_err(|e| e.to_string())?;
    let comment = Regex::new(r"\s*;.*").map_err(|e| e.to_string())?;
    let (mut code, mut buf, mut off) = (Vec::<u8>::new(), Vec::<u8>::new(), 0usize);
    let mut rel = HashMap::new();
    for (n, ln) in proc_.lines().enumerate() {
        let Some(m) = line.captures(ln) else { continue };
        if let Some(at) = m.get(1) {
            buf.clear();
            off = usize::from_str_radix(at.as_str(), 16).map_err(|e| format!("{path}: line {n} of the function: {e}"))?;
            if off < code.len() {
                break; // funclets start again from 0
            }
        }
        buf.extend(m[2].split_whitespace().filter_map(|b| u8::from_str_radix(b, 16).ok()));
        let Some(mn) = m.get(3) else { continue };
        if off > code.len() {
            code.resize(off, 0xcc);
        }
        code.extend_from_slice(&buf);
        let ops = comment.replace_all(m.get(4).map_or("", |x| x.as_str()), "");
        match symbol(&ops) {
            Some(sym) if !sym.starts_with('$') && buf.len() >= 5 => {
                let at = field(&buf, arch, mn.as_str(), &ops);
                if let (true, Some(f)) = (at != 0, buf.get(at..at + 4)) {
                    let add = u32::from_le_bytes([f[0], f[1], f[2], f[3]]);
                    let e = ar.atom(s::SYM, Key::Str(Sym::new(&sym)));
                    rel.insert((off + at) as u32, ar.add_c(e, add));
                }
            }
            _ => {}
        }
    }
    if code.is_empty() {
        return Err(format!("{path}: no code bytes for {func} (a /FAsc listing or an object is needed)"));
    }
    let name = Sym::new(proc_.split_whitespace().next().unwrap_or(""));
    Ok((decode(ar, &code, 0, arch, &rel), name))
}
