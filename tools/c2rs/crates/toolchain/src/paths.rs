//! Paths as the tools and cl spell them. The text of a path goes into cache keys, configurations and command lines, so
//! these work on text: `abspath` does not look at links, `resolve` follows them.
use std::path::Path;

pub const NATIVE: bool = cfg!(windows);
pub const SEP: char = std::path::MAIN_SEPARATOR;

fn cwd() -> String {
    std::env::current_dir().map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|_| "/".into())
}

pub fn is_abs(p: &str) -> bool {
    Path::new(p).is_absolute()
}

/// `a/b`; b alone when it is absolute.
pub fn join(a: &str, b: &str) -> String {
    if is_abs(b) || a.is_empty() || (NATIVE && b.starts_with(['/', '\\'])) {
        b.to_string()
    } else if a.ends_with('/') || a.ends_with(SEP) {
        format!("{}{}", a, b)
    } else {
        format!("{}{}{}", a, SEP, b)
    }
}

/// The path without `.`, `..` and doubled slashes, by its text alone.
pub fn normpath(p: &str) -> String {
    let (lead, rest) = if NATIVE {
        let p = p.replace('/', "\\");
        let drive = if p.as_bytes().get(1) == Some(&b':') { 2 } else { 0 };
        let root = drive + usize::from(p[drive..].starts_with('\\'));
        (p[..root].to_string(), p[root..].to_string())
    } else {
        let n = p.len() - p.trim_start_matches('/').len();
        ("/".repeat(if n == 2 { 2 } else { n.min(1) }), p[n..].to_string())
    };
    let mut out: Vec<&str> = vec![];
    for c in rest.split(SEP) {
        match c {
            "" | "." => {}
            ".." if out.last().is_some_and(|l| *l != "..") => {
                out.pop();
            }
            ".." if !lead.is_empty() => {}
            _ => out.push(c),
        }
    }
    let s = format!("{}{}", lead, out.join(&SEP.to_string()));
    if s.is_empty() { ".".into() } else { s }
}

/// Absolute, by its text and the working directory; links are left alone.
pub fn abspath(p: &str) -> String {
    normpath(&if is_abs(p) { p.to_string() } else { join(&cwd(), p) })
}

/// Absolute with every link followed; parts that do not exist are kept as written.
pub fn resolve(p: &str) -> String {
    if NATIVE {
        return match std::fs::canonicalize(p) {
            Ok(q) => q.to_string_lossy().trim_start_matches(r"\\?\").to_string(),
            Err(_) => abspath(p),
        };
    }
    let mut todo: Vec<String> = abs_parts(&if is_abs(p) { p.to_string() } else { join(&cwd(), p) });
    let (mut out, mut links) = (String::new(), 0);
    while let Some(c) = todo.pop() {
        if c == ".." {
            out.truncate(out.rfind('/').unwrap_or(0));
            continue;
        }
        let q = format!("{}/{}", out, c);
        match std::fs::read_link(&q) {
            Ok(to) if links < 40 => {
                links += 1;
                let to = to.to_string_lossy();
                if to.starts_with('/') {
                    out.clear();
                }
                todo.extend(abs_parts(&to));
            }
            _ => out = q,
        }
    }
    if out.is_empty() { "/".into() } else { out }
}

fn abs_parts(p: &str) -> Vec<String> {
    p.split('/').rev().filter(|c| !c.is_empty() && *c != ".").map(String::from).collect()
}

/// The path as a Windows program reads it: under Wine drive Z: is /.
pub fn winpath(p: &str) -> String {
    if NATIVE { resolve(p) } else { z_drive(&resolve(p)) }
}

/// `/dir/x` as Wine's `Z:\dir\x`, by its text.
pub fn z_drive(p: &str) -> String {
    format!("Z:{}", p.replace('/', "\\"))
}

/// A cl argument's path as this machine reads it: a Wine `Z:\dir\x` as `/dir/x`, others as given.
pub fn host_path(p: &str) -> String {
    let b = p.as_bytes();
    if b.len() >= 3 && matches!(b[0], b'z' | b'Z') && b[1] == b':' && matches!(b[2], b'/' | b'\\') {
        format!("/{}", p[3..].replace('\\', "/"))
    } else {
        p.to_string()
    }
}

/// `base/parts..`, each part looked up without regard to case when the exact spelling is missing: a toolchain unpacked
/// in lower case on a case-sensitive disk. A part found in no spelling is kept as written.
pub fn tcpath(base: &str, rel: &str) -> String {
    let mut p = base.to_string();
    for part in rel.split(['/', '\\']).filter(|x| !x.is_empty()) {
        let mut q = join(&p, part);
        if !Path::new(&q).exists() {
            let mut hit: Vec<String> = list(&p).into_iter().filter(|n| n.to_lowercase() == part.to_lowercase()).collect();
            hit.sort();
            if let Some(n) = hit.first() {
                q = join(&p, n);
            }
        }
        p = q;
    }
    p
}

/// The names in a directory (none when it cannot be read).
pub fn list(dir: &str) -> Vec<String> {
    let Ok(d) = std::fs::read_dir(dir) else { return vec![] };
    d.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect()
}

pub fn is_file(p: &str) -> bool {
    Path::new(p).is_file()
}
pub fn is_dir(p: &str) -> bool {
    Path::new(p).is_dir()
}
pub fn exists(p: &str) -> bool {
    Path::new(p).exists()
}

pub fn basename(p: &str) -> &str {
    p.rsplit(if NATIVE { &['/', '\\'][..] } else { &['/'][..] }).next().unwrap_or(p)
}
pub fn dirname(p: &str) -> &str {
    let d = &p[..p.len() - basename(p).len()];
    let t = d.trim_end_matches(['/', SEP]);
    if t.is_empty() { d } else { t }
}
/// (`a/b`, `.ext`) of `a/b.ext`; a name that only starts with dots has no extension.
pub fn splitext(p: &str) -> (&str, &str) {
    let b = basename(p);
    let lead = b.len() - b.trim_start_matches('.').len();
    match b[lead..].rfind('.') {
        Some(k) => p.split_at(p.len() - b.len() + lead + k),
        None => (p, ""),
    }
}

/// `~/x` in the user's home directory.
pub fn expanduser(p: &str, home: Option<&str>) -> String {
    match (p.strip_prefix('~'), home) {
        (Some(r), Some(h)) if r.is_empty() || r.starts_with(['/', SEP]) => format!("{}{}", h.trim_end_matches(['/', SEP]), r),
        _ => p.to_string(),
    }
}

/// p from `start`, for messages.
pub fn relpath(p: &str, start: &str) -> String {
    let (a, b) = (abspath(p), abspath(start));
    let (x, y): (Vec<&str>, Vec<&str>) = (a.split(SEP).filter(|c| !c.is_empty()).collect(), b.split(SEP).filter(|c| !c.is_empty()).collect());
    let n = x.iter().zip(&y).take_while(|(i, j)| i == j).count();
    if NATIVE && n == 0 {
        return a;
    }
    let mut v = vec![".."; y.len() - n];
    v.extend(&x[n..]);
    if v.is_empty() { ".".into() } else { v.join(&SEP.to_string()) }
}

/// Text with every line end written `\n`, as Python reads a text file.
pub fn newlines(s: String) -> String {
    if s.contains('\r') { s.replace("\r\n", "\n").replace('\r', "\n") } else { s }
}

/// A file as text: what is not UTF-8 becomes U+FFFD, line ends `\n`.
pub fn read_text(p: &str) -> std::io::Result<String> {
    std::fs::read(p).map(|b| newlines(lossy(b)))
}

pub fn lossy(b: Vec<u8>) -> String {
    String::from_utf8(b).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// A new, empty directory in the temporary directory, removed with everything in it when this is dropped.
pub struct TempDir {
    pub path: String,
    keep: bool,
}

impl TempDir {
    pub fn new(prefix: &str) -> std::io::Result<TempDir> {
        for _ in 0..1000 {
            let path = temp_name(prefix);
            match std::fs::create_dir(&path) {
                Ok(()) => return Ok(TempDir { path, keep: false }),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        Err(std::io::Error::other("no free name in the temporary directory"))
    }
    pub fn file(&self, name: &str) -> String {
        join(&self.path, name)
    }
    /// Leave the directory there.
    pub fn keep(mut self) -> String {
        self.keep = true;
        self.path.clone()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if !self.keep {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

/// A name in the temporary directory that no other call of this machine gives.
pub fn temp_name(prefix: &str) -> String {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let name = format!("{}{:x}_{:x}_{:x}", prefix, std::process::id(), t & 0xff_ffff_ffff, N.fetch_add(1, Ordering::Relaxed));
    join(&std::env::temp_dir().to_string_lossy(), &name)
}

/// Write a file by rename, so a program that has the old one open or mapped keeps it.
pub fn replace_file(path: &str, data: &[u8]) -> std::io::Result<()> {
    let tmp = format!("{}.new{}", path, std::process::id());
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, path)
}

/// Give a file, directory or socket today's date.
pub fn touch(path: &str) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let c = std::ffi::CString::new(path).map_err(std::io::Error::other)?;
        // SAFETY: c is a NUL-terminated string; a null `times` means the current time
        if unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), std::ptr::null(), 0) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000; // a directory can be opened with it
        std::fs::OpenOptions::new().write(true).custom_flags(FILE_FLAG_BACKUP_SEMANTICS).open(path)?.set_modified(std::time::SystemTime::now())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn as_python_does() {
        for (p, w) in [("/a/../b//./c/", "/b/c"), ("//a", "//a"), ("///a", "/a"), ("a/../..", ".."), ("", "."), ("/..", "/")] {
            assert_eq!(normpath(p), w);
        }
        for (p, w) in [("/a.b/c", ("/a.b/c", "")), ("a/.x", ("a/.x", "")), ("x.tar.gz", ("x.tar", ".gz")), ("..a.b", ("..a", ".b"))] {
            assert_eq!(splitext(p), w);
        }
        assert_eq!((dirname("/a"), dirname("a"), dirname("/a/b"), basename("a/")), ("/", "", "/a", ""));
        assert_eq!(host_path(r"Z:\a\b"), "/a/b");
        assert_eq!(relpath("/a/b", "/a/c/d"), "../../b");
        let d = TempDir::new("tc_").unwrap();
        let real = resolve(&d.path);
        std::fs::create_dir(d.file("x")).unwrap();
        std::os::unix::fs::symlink("x", d.file("l")).unwrap();
        assert_eq!(resolve(&d.file("l/no/../y")), format!("{}/x/y", real));
        assert_eq!(resolve(&d.file("l/..")), real);
    }

    #[test]
    fn a_lower_case_toolchain_is_found() {
        let d = TempDir::new("tc_").unwrap();
        std::fs::create_dir_all(d.file("vc/bin")).unwrap();
        let p = tcpath(&d.path, "VC/Bin");
        assert!(is_dir(&p));
        assert_eq!(tcpath(&d.path, "SDK/Lib"), join(&join(&d.path, "SDK"), "Lib"));
    }
}
