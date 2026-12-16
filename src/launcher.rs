//! Starts a service through the WinFsp launcher without a helper process, so that
//! the passphrase never appears on a command line.

use crate::winfsp_dll;
use windows::Win32::System::LibraryLoader::GetProcAddress;
use windows::core::s;

/// `FspLaunchStart` from WinFsp's `launch.h`.
type LaunchStart = unsafe extern "C" fn(
    class: *const u16,
    instance: *const u16,
    argc: u32,
    argv: *const *const u16,
    has_secret: u8,
    launcher_error: *mut u32,
) -> i32;

/// The launcher hands `secret` to the service on its standard input.
pub fn start_with_secret(class: &str, instance: &str, args: &[&str], secret: &str) -> Result<(), String> {
    let class = wide(class)?;
    let instance = wide(instance)?;
    let strings = args.iter().chain([&secret]).map(|s| wide(s)).collect::<Result<Vec<_>, _>>()?;
    let argv: Vec<*const u16> = strings.iter().map(|s| s.as_ptr()).collect();

    let dll = winfsp_dll::load().ok_or("WinFsp is not installed")?;
    // SAFETY: `dll` stays loaded for good.
    let start = unsafe { GetProcAddress(dll, s!("FspLaunchStart")) }.ok_or("this WinFsp version is not supported")?;
    // SAFETY: the type repeats the declaration in `launch.h`. x64 has only one
    // calling convention.
    let start: LaunchStart = unsafe { std::mem::transmute(start) };

    let mut error = 0;
    // SAFETY: all strings end with a zero and outlive the call, which only reads
    // them; `argv` holds as many pointers as stated.
    let status =
        unsafe { start(class.as_ptr(), instance.as_ptr(), argv.len() as u32, argv.as_ptr(), 1, &mut error) };
    if status < 0 {
        return Err(format!("the WinFsp launcher is not available (0x{status:08X})"));
    }
    if error != 0 {
        return Err(std::io::Error::from_raw_os_error(error as i32).to_string());
    }
    Ok(())
}

fn wide(text: &str) -> Result<Vec<u16>, String> {
    if text.contains('\0') {
        return Err("unexpected zero character".to_string());
    }
    Ok(text.encode_utf16().chain([0]).collect())
}
