//! Where Windows keeps what both programs need: WinFsp and the service's log.

use std::path::PathBuf;
use windows::Win32::Foundation::HMODULE;
use windows::Win32::System::LibraryLoader::LoadLibraryW;
use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
use windows::core::{HSTRING, w};

/// The path of one of WinFsp's own files, such as `launchctl-x64.exe`, or `None`
/// if WinFsp is not installed.
pub fn winfsp_file(name: &str) -> Option<PathBuf> {
    let mut dir = [0u16; 260];
    let mut size = size_of_val(&dir) as u32;
    // SAFETY: `size` is the size of `dir` in bytes.
    let found = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!(r"SOFTWARE\WOW6432Node\WinFsp"),
            w!("InstallDir"),
            RRF_RT_REG_SZ,
            None,
            Some(dir.as_mut_ptr().cast()),
            Some(&mut size),
        )
    };
    found.ok().ok()?;
    let len = dir.iter().position(|c| *c == 0).unwrap_or(dir.len());
    Some(PathBuf::from(String::from_utf16_lossy(&dir[..len])).join("bin").join(name))
}

/// Loads the WinFsp DLL by its full path, so that no other copy can take its
/// place. It stays loaded for good.
pub fn load_winfsp() -> Option<HMODULE> {
    let dll = winfsp_file("winfsp-x64.dll")?;
    // SAFETY: loading WinFsp has no preconditions.
    unsafe { LoadLibraryW(&HSTRING::from(dll.as_path())) }.ok()
}

/// The log of the mounting service, which is also how the window learns why a
/// mount failed.
pub fn service_log() -> PathBuf {
    let dir = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
    PathBuf::from(dir).join("luks2-winfsp-service.log")
}
