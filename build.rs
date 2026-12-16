fn main() {
    // Only the service links to the WinFsp DLL, whose place is known at run time.
    println!("cargo:rustc-link-lib=dylib=delayimp");
    println!("cargo:rustc-link-arg-bin=luks2-winfsp=/DELAYLOAD:winfsp-x64.dll");
    // The icon, and the version details in the properties of both programs.
    winresource::WindowsResource::new()
        .set_icon("assets/icon.ico")
        .set("ProductName", "LUKS2 Mounter for Windows")
        .set("CompanyName", "Serhii Viontsek")
        .set("LegalCopyright", "Copyright (C) 2026 Serhii Viontsek, GPL-3.0-or-later")
        .compile()
        .expect("version resource");
    #[cfg(feature = "write")]
    build_lwext4();
}

#[cfg(feature = "write")]
fn build_lwext4() {
    let sources = std::fs::read_dir("vendor/lwext4/src")
        .expect("vendor/lwext4/src")
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|e| e == "c"));
    cc::Build::new()
        .files(sources)
        .file("src/lwext4_shim.c")
        .include("vendor/lwext4/include")
        .define("CONFIG_USE_DEFAULT_CFG", "1")
        .define("CONFIG_HAVE_OWN_ERRNO", "1")
        .define("CONFIG_HAVE_OWN_OFLAGS", "1")
        // The built-in assert loops forever; the standard one aborts.
        .define("CONFIG_HAVE_OWN_ASSERT", "0")
        .define("CONFIG_DEBUG_PRINTF", "0")
        .define("CONFIG_BLOCK_DEV_CACHE_SIZE", "256")
        .warnings(false)
        .compile("lwext4");
    println!("cargo:rerun-if-changed=vendor/lwext4");
    println!("cargo:rerun-if-changed=src/lwext4_shim.c");
}
