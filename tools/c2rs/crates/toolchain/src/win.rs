//! Windows only: starting a tool without UAC file virtualisation, and free disk space.
use std::os::windows::io::AsRawHandle;
use std::process::{Child, Command};

type Handle = *mut std::ffi::c_void;

const CREATE_SUSPENDED: u32 = 0x4;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const TOKEN_ADJUST_DEFAULT: u32 = 0x80;
const TOKEN_VIRTUALIZATION_ENABLED: i32 = 24;

#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
    fn SetTokenInformation(token: Handle, class: i32, info: *const u32, len: u32) -> i32;
}
#[link(name = "kernel32")]
extern "system" {
    fn CloseHandle(h: Handle) -> i32;
    fn GetDiskFreeSpaceExW(dir: *const u16, free: *mut u64, total: *mut u64, all: *mut u64) -> i32;
}
#[link(name = "ntdll")]
extern "system" {
    fn NtResumeProcess(process: Handle) -> i32;
}

/// Start a tool with TokenVirtualizationEnabled=0: a 32-bit program without a manifest (cl.exe) otherwise makes
/// luafv.sys leak kernel handles and memory.
pub fn spawn(cmd: &mut Command) -> std::io::Result<Child> {
    use std::os::windows::process::CommandExt;
    let mut p = cmd.creation_flags(CREATE_SUSPENDED | CREATE_NO_WINDOW).spawn()?;
    let h = p.as_raw_handle() as Handle;
    // SAFETY: h is the child's handle, open while p lives; the token handle is closed once; `off` outlives the call
    let status = unsafe {
        let mut token: Handle = std::ptr::null_mut();
        if OpenProcessToken(h, TOKEN_ADJUST_DEFAULT, &mut token) != 0 {
            let off = 0u32;
            SetTokenInformation(token, TOKEN_VIRTUALIZATION_ENABLED, &off, 4);
            CloseHandle(token);
        }
        NtResumeProcess(h)
    };
    if status < 0 {
        let _ = p.kill();
        let _ = p.wait();
        return Err(std::io::Error::other(format!("NtResumeProcess failed (NTSTATUS 0x{:08x})", status)));
    }
    Ok(p)
}

pub fn free_bytes(dir: &str) -> Option<u64> {
    let w: Vec<u16> = dir.encode_utf16().chain([0]).collect();
    let mut free = 0;
    // SAFETY: w is NUL-terminated, `free` is a u64, and the other two may be null
    (unsafe { GetDiskFreeSpaceExW(w.as_ptr(), &mut free, std::ptr::null_mut(), std::ptr::null_mut()) } != 0).then_some(free)
}
