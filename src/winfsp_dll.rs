//! Loads the installed WinFsp DLL. Shared by both programs.

use windows::Win32::Foundation::HMODULE;
use windows::Win32::System::LibraryLoader::LoadLibraryW;
use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
use windows::core::{HSTRING, w};

/// Loads the DLL by its full path, so that no other copy can take its place. It
/// stays loaded for good.
pub fn load() -> Option<HMODULE> {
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
    if found.is_err() {
        return None;
    }
    let len = dir.iter().position(|c| *c == 0).unwrap_or(dir.len());
    let dll = format!(r"{}\bin\winfsp-x64.dll", String::from_utf16_lossy(&dir[..len]).trim_end_matches('\\'));
    // SAFETY: loading WinFsp has no preconditions.
    unsafe { LoadLibraryW(&HSTRING::from(dll)) }.ok()
}
