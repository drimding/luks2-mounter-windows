//! The language of the window: the user's own choice, else the one picked in
//! Setup, else that of Windows.

use windows::Win32::Globalization::GetUserDefaultUILanguage;
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, REG_SZ, RRF_RT_REG_SZ, RegGetValueW, RegSetKeyValueW,
};
use windows::core::{HSTRING, PCWSTR, w};

const USER_KEY: PCWSTR = w!(r"Software\LUKS2 Mounter for Windows");
/// Setup is a 32-bit program. See `installer/setup.iss`.
const SETUP_KEY: PCWSTR = w!(r"SOFTWARE\WOW6432Node\LUKS2 Mounter for Windows");
const VALUE: PCWSTR = w!("Language");

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Language {
    English,
    Ukrainian,
}

impl Language {
    pub fn detect() -> Self {
        read(HKEY_CURRENT_USER, USER_KEY).or_else(|| read(HKEY_LOCAL_MACHINE, SETUP_KEY)).unwrap_or_else(|| {
            // The low 10 bits are the language, the rest is the region.
            // SAFETY: no preconditions.
            let windows = unsafe { GetUserDefaultUILanguage() } & 0x3ff;
            if windows == 0x22 { Language::Ukrainian } else { Language::English }
        })
    }

    /// Remembers the choice for the next start. If that fails, it only lasts until
    /// the window is closed.
    pub fn save(self) {
        let code = HSTRING::from(self.pick("en", "uk"));
        let size = (code.len() as u32 + 1) * 2;
        // SAFETY: `code` is a zero-terminated string of `size` bytes.
        let _ = unsafe {
            RegSetKeyValueW(HKEY_CURRENT_USER, USER_KEY, VALUE, REG_SZ.0, Some(code.as_ptr().cast()), size)
        };
    }

    pub fn other(self) -> Self {
        match self {
            Language::English => Language::Ukrainian,
            Language::Ukrainian => Language::English,
        }
    }

    pub fn name(self) -> &'static str {
        self.pick("English", "Українська")
    }

    pub fn pick<T>(self, english: T, ukrainian: T) -> T {
        match self {
            Language::English => english,
            Language::Ukrainian => ukrainian,
        }
    }

    fn from_code(code: &str) -> Option<Self> {
        match code {
            "en" => Some(Language::English),
            "uk" => Some(Language::Ukrainian),
            _ => None,
        }
    }
}

fn read(root: HKEY, key: PCWSTR) -> Option<Language> {
    let mut code = [0u16; 8];
    let mut size = size_of_val(&code) as u32;
    // SAFETY: `size` is the size of `code` in bytes.
    let found =
        unsafe { RegGetValueW(root, key, VALUE, RRF_RT_REG_SZ, None, Some(code.as_mut_ptr().cast()), Some(&mut size)) };
    found.ok().ok()?;
    let len = code.iter().position(|c| *c == 0).unwrap_or(code.len());
    Language::from_code(&String::from_utf16_lossy(&code[..len]))
}
