mod ext4;
mod fs;
mod luks2;
#[cfg(feature = "write")]
#[allow(dead_code)]
mod rwfs;
#[cfg(feature = "write")]
#[allow(dead_code)]
mod rwhost;
mod testfs;
mod winfsp_dll;

use winfsp::host::{FileSystemHost, FineGuard, VolumeParams};

/// Service-launched instances have no visible console, so this is the only
/// way to see what actually happened — appends to a fixed path since we don't
/// control the launcher's working directory.
const LOG_PATH: &str = r"C:\ProgramData\luks2-winfsp-service.log";

fn log_line(msg: &str) {
    use std::io::Write;
    match std::fs::OpenOptions::new().create(true).append(true).open(LOG_PATH) {
        Ok(mut f) => {
            let _ = writeln!(f, "{msg}");
        }
        Err(e) => {
            // Surface write failures too (e.g. Controlled Folder Access) instead
            // of silently producing no log at all.
            let _ = std::fs::write(
                format!("{LOG_PATH}.write-failed-{}", std::process::id()),
                format!("could not open {LOG_PATH}: {e}\nmessage: {msg}"),
            );
        }
    }
}

/// Loads the DLL of the installed WinFsp by its full path, so that the one in
/// use always matches the installed driver. `winfsp_init` on its own searches
/// only the usual DLL directories, which do not include WinFsp's.
fn init_winfsp() -> winfsp::Result<winfsp::FspInit> {
    // A failure shows up in `winfsp_init`.
    let _ = winfsp_dll::load();
    winfsp::winfsp_init()
}

fn filetime_now() -> u64 {
    let unix_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock is before 1970")
        .as_secs();
    (unix_secs + 11_644_473_600) * 10_000_000
}

fn parse_offset(args: &[String]) -> u64 {
    args.iter()
        .position(|a| a == "--offset")
        .and_then(|i| args.get(i + 1))
        .map(|v| v.parse().expect("--offset must be a number"))
        .unwrap_or(0)
}

/// Reads the byte offset and size of partition 1 on `\\.\PhysicalDriveN` via
/// PowerShell, so callers (the GUI, launcher CommandLine) don't need to know
/// or pass it separately — one fewer placeholder to get wrong.
fn auto_detect_partition(device: &str) -> Result<(u64, u64), String> {
    if !device.starts_with(r"\\.\") {
        // An image file holds the LUKS volume itself.
        return std::fs::metadata(device).map(|m| (0, m.len())).map_err(|e| e.to_string());
    }
    let disk_number: String = device.chars().filter(|c| c.is_ascii_digit()).collect();
    if disk_number.is_empty() {
        return Err(format!("could not extract the disk number from '{device}'"));
    }
    let script = format!(
        "Get-Partition -DiskNumber {disk_number} -PartitionNumber 1 | ForEach-Object {{ \"$($_.Offset) $($_.Size)\" }}"
    );
    let output = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-Command", &script])
        .output()
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).to_string());
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let numbers: Vec<u64> = text.split_whitespace().filter_map(|n| n.parse().ok()).collect();
    match numbers[..] {
        [offset, size] => Ok((offset, size)),
        _ => Err(format!("could not parse the partition: {text:?}")),
    }
}

fn unlock(device: &str, offset: u64) -> (luks2::Header, Vec<u8>) {
    let header = luks2::read_header(device, offset).unwrap_or_else(|e| {
        eprintln!("Could not read the header: {e}");
        std::process::exit(1);
    });

    let passphrase = rpassword::prompt_password("LUKS passphrase: ").expect("could not read the passphrase");

    let master_key = match luks2::try_recover_master_key(device, &header, &passphrase, offset) {
        Ok(Some(key)) => key,
        Ok(None) => {
            eprintln!("The passphrase does NOT match any keyslot: digest mismatch.");
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
    };
    (header, master_key)
}

fn cmd_verify(device: &str, offset: u64) {
    let (_header, key) = unlock(device, offset);
    println!("OK: master key recovered and confirmed by its digest ({} bytes).", key.len());
}

fn cmd_list(device: &str, offset: u64) {
    let (header, master_key) = unlock(device, offset);
    let segment = header.segments.first().unwrap_or_else(|| {
        eprintln!("The header has no data segment");
        std::process::exit(1);
    });

    let sb_raw = luks2::read_data(device, segment, &master_key, 1024, 1024, offset)
        .unwrap_or_else(|e| fail(&format!("could not read the superblock: {e}")));
    let sb = ext4::parse_superblock(&sb_raw).unwrap_or_else(|e| fail(&e.to_string()));

    let gdt_block = ext4::group_desc_table_block(&sb);
    let gdt_size = ext4::group_desc_table_size(&sb);
    let gdt_len_aligned = (gdt_size as usize).div_ceil(segment.sector_size) * segment.sector_size;
    let gdt_raw = luks2::read_data(
        device,
        segment,
        &master_key,
        gdt_block * sb.block_size,
        gdt_len_aligned,
        offset,
    )
    .unwrap_or_else(|e| fail(&format!("could not read the group descriptor table: {e}")));

    let block_size = sb.block_size;
    let mut read_block = |n: u64| -> Result<Vec<u8>, ext4::Ext4Error> {
        luks2::read_data(device, segment, &master_key, n * block_size, block_size as usize, offset)
            .map_err(|e| ext4::Ext4Error::Format(e.to_string()))
    };

    let root_inode = ext4::read_inode(&sb, &mut read_block, &gdt_raw, 2)
        .unwrap_or_else(|e| fail(&format!("could not read the root inode: {e}")));

    let mut files = Vec::new();
    if let Err(e) = ext4::walk_files(&sb, &mut read_block, &gdt_raw, &root_inode, "", &mut files) {
        fail::<()>(&format!("error while walking directories: {e}"));
    }

    println!("Files found: {}", files.len());
    for (path, _inode) in &files {
        println!("{path}");
    }
}

fn fail<T>(msg: &str) -> T {
    eprintln!("{msg}");
    std::process::exit(1);
}

fn cmd_mount(device: &str, offset: u64, mountpoint: &str) {
    println!("Initializing WinFsp...");
    let _init = init_winfsp().unwrap_or_else(|e| fail(&format!("winfsp_init failed: {e:?}")));
    println!("WinFsp initialized.");

    let passphrase = rpassword::prompt_password("LUKS passphrase: ").expect("could not read the passphrase");
    let filesystem = fs::Luks2Fs::mount(device.to_string(), offset, &passphrase)
        .unwrap_or_else(|e| fail(&format!("Could not prepare the file system: {e}")));
    println!("File system ready, {} inodes indexed.", filesystem.node_count());

    let creation_time = filetime_now();
    let mut params = VolumeParams::new();
    params
        .sector_size(512)
        .sectors_per_allocation_unit(1)
        .volume_creation_time(creation_time)
        .volume_serial_number((creation_time / (10_000 * 1000)) as u32)
        .filesystem_name("LUKS2-ext4")
        .case_sensitive_search(false)
        .case_preserved_names(true)
        .unicode_on_disk(true)
        .read_only_volume(true)
        .persistent_acls(true)
        .reparse_points(true)
        .named_streams(true)
        .device_control(true)
        .extended_attributes(true)
        .wsl_features(true)
        .pass_query_directory_filename(true)
        // u32::MAX enables the Windows cache manager (read-ahead for small reads);
        // safe because nothing changes on a read-only volume.
        .file_info_timeout(u32::MAX);

    let mut host: FileSystemHost<fs::Luks2Fs, FineGuard> = FileSystemHost::new(params, filesystem)
        .unwrap_or_else(|e| fail(&format!("Could not create FileSystemHost: {e:?}")));

    println!("Calling host.mount({mountpoint:?})...");
    host.mount(mountpoint).unwrap_or_else(|e| fail(&format!("Could not mount ({mountpoint}): {e:?}")));
    println!("host.mount() returned Ok. Calling host.start()...");
    host.start().unwrap_or_else(|e| fail(&format!("Could not start the dispatcher: {e:?}")));
    println!("host.start() returned Ok.");

    println!("Mounted on {mountpoint}. Press Ctrl+C to unmount.");
    let (tx, rx) = std::sync::mpsc::channel();
    ctrlc::set_handler(move || {
        let _ = tx.send(());
    })
    .expect("could not set the Ctrl+C handler");
    rx.recv().ok();

    println!("Unmounting...");
    host.stop();
    println!("Unmounted.");
}

#[cfg(not(feature = "write"))]
fn serve_writable(_: &str, _: u64, _: Option<u64>, _: &str, _: &str) -> Result<(), String> {
    Err("this build has no write support".into())
}

/// Tells the WinFsp launcher that the mount succeeded. Without this answer it
/// keeps the caller waiting for 15 seconds and then reports a timeout.
fn report_ready() {
    use std::io::Write;
    let mut stdout = std::io::stdout();
    // Nobody may be listening any more if mounting took long. The disk works anyway.
    let _ = stdout.write_all(b"OK").and_then(|()| stdout.flush());
}

/// Mounts for reading and writing, and serves until told to stop.
#[cfg(feature = "write")]
fn serve_writable(
    device: &str,
    offset: u64,
    partition_size: Option<u64>,
    mountpoint: &str,
    passphrase: &str,
) -> Result<(), String> {
    // First of all, so that a stop request can never skip the unmount below.
    let (tx, rx) = std::sync::mpsc::channel();
    ctrlc::set_handler(move || {
        let _ = tx.send(());
    })
    .map_err(|e| e.to_string())?;

    let header = luks2::read_header(device, offset).map_err(|e| e.to_string())?;
    let [segment] = &header.segments[..] else {
        return Err("writing is supported only with a single data segment".into());
    };
    if segment.encryption != "aes-xts-plain64" || ![512, 4096].contains(&segment.sector_size) {
        return Err(format!("writing is not supported for {} / {}", segment.encryption, segment.sector_size));
    }
    log_line(&format!("write mode: segment offset={} sector={}", segment.offset, segment.sector_size));
    let master_key = luks2::try_recover_master_key(device, &header, passphrase, offset)
        .map_err(|e| e.to_string())?
        .ok_or("wrong passphrase")?;

    let storage = rwfs::FileStorage::open(std::path::Path::new(device))
        .map_err(|e| format!("could not open the disk for writing: {e}"))?;
    let mut volume = rwfs::LuksVolume::new(storage, segment.clone(), master_key, offset);
    let size = volume.filesystem_size().map_err(|e| e.to_string())?;
    let room = partition_size.ok_or("unknown partition size")?.saturating_sub(segment.offset);
    if size > room {
        return Err(format!("the file system ({size} bytes) is larger than the partition ({room} bytes)"));
    }

    let fs = rwfs::RwFs::mount(volume, size).map_err(|e| match e.0 {
        117 => "the disk has errors, run e2fsck in Linux first".to_string(),
        _ => e.to_string(),
    })?;
    let (context, state) = rwhost::RwHost::new(fs);
    let mut host: FileSystemHost<rwhost::RwHost<rwfs::FileStorage>, FineGuard> =
        FileSystemHost::new(rwhost::volume_params(), context).map_err(|e| format!("FileSystemHost::new: {e:?}"))?;
    host.mount(mountpoint).map_err(|e| format!("host.mount: {e:?}"))?;
    host.start().map_err(|e| format!("host.start: {e:?}"))?;
    log_line(&format!("Mounted for writing on {mountpoint}."));
    report_ready();

    rx.recv().ok();
    log_line("stop signal received (write mode)");
    host.stop();
    host.unmount();
    drop(host);
    let state = std::sync::Arc::into_inner(state).ok_or("the volume is still in use")?;
    let fs = state.into_inner().unwrap_or_else(|e| e.into_inner()).into_fs();
    let storage = fs.unmount().map_err(|e| format!("unmount: {e}"))?;
    storage.sync().map_err(|e| format!("flushing the disk cache: {e}"))?;
    log_line("Unmounted cleanly.");
    Ok(())
}

/// Entry point when launched by WinFsp.Launcher (on behalf of `gui.exe`)
/// instead of directly from a console. The passphrase arrives on stdin — piped
/// there by the launcher from the Secret argument — never as a CLI argument to
/// this process, so it never shows up in *this* process's command line.
///
/// `mountpoint` may carry the option `,rw` (as in `Z:,rw`) to allow writing: the
/// registered launcher command line has no separate argument for it.
fn cmd_mount_service(device: &str, offset: u64, partition_size: Option<u64>, mountpoint: &str) {
    log_line(&format!("cmd_mount_service: device={device:?} offset={offset} mountpoint={mountpoint:?}"));

    let _init = match init_winfsp() {
        Ok(i) => i,
        Err(e) => {
            log_line(&format!("ERROR: winfsp_init failed: {e:?}"));
            std::process::exit(1);
        }
    };
    log_line("winfsp_init OK");

    let mut passphrase = String::new();
    if std::io::stdin().read_line(&mut passphrase).is_err() {
        log_line("ERROR: could not read the passphrase from stdin");
        std::process::exit(1);
    }
    log_line("stdin read OK");
    let passphrase = passphrase.trim_end_matches(['\r', '\n']);

    if let Some(mountpoint) = mountpoint.strip_suffix(",rw") {
        if let Err(e) = serve_writable(device, offset, partition_size, mountpoint, passphrase) {
            log_line(&format!("ERROR: {e}"));
            std::process::exit(1);
        }
        return;
    }

    let filesystem = match fs::Luks2Fs::mount(device.to_string(), offset, passphrase) {
        Ok(fs) => {
            log_line(&format!("Luks2Fs::mount OK, {} nodes", fs.node_count()));
            log_line(&format!("ext4: {}", fs.superblock_summary));
            fs
        }
        Err(e) => {
            log_line(&format!("Luks2Fs::mount ERROR: {e}"));
            std::process::exit(1);
        }
    };

    let creation_time = filetime_now();
    let mut params = VolumeParams::new();
    params
        .sector_size(512)
        .sectors_per_allocation_unit(1)
        .volume_creation_time(creation_time)
        .volume_serial_number((creation_time / (10_000 * 1000)) as u32)
        .filesystem_name("LUKS2-ext4")
        .case_sensitive_search(false)
        .case_preserved_names(true)
        .unicode_on_disk(true)
        .read_only_volume(true)
        .persistent_acls(true)
        .reparse_points(true)
        .named_streams(true)
        .device_control(true)
        .extended_attributes(true)
        .wsl_features(true)
        .pass_query_directory_filename(true)
        // u32::MAX enables the Windows cache manager (read-ahead for small reads);
        // safe because nothing changes on a read-only volume.
        .file_info_timeout(u32::MAX);

    let mut host: FileSystemHost<fs::Luks2Fs, FineGuard> = match FileSystemHost::new(params, filesystem) {
        Ok(h) => h,
        Err(e) => {
            log_line(&format!("FileSystemHost::new ERROR: {e:?}"));
            std::process::exit(1);
        }
    };
    log_line("FileSystemHost::new OK");

    if let Err(e) = host.mount(mountpoint) {
        log_line(&format!("host.mount ERROR: {e:?}"));
        std::process::exit(1);
    }
    log_line("host.mount OK");
    if let Err(e) = host.start() {
        log_line(&format!("host.start ERROR: {e:?}"));
        std::process::exit(1);
    }
    log_line(&format!("host.start OK, mounted on {mountpoint}."));
    report_ready();

    // WinFsp launcher services are expected to exit on CTRL-BREAK; ctrlc handles
    // that alongside CTRL-C. `launchctl stop` is the normal way this is signaled.
    let (tx, rx) = std::sync::mpsc::channel();
    if let Err(e) = ctrlc::set_handler(move || {
        let _ = tx.send(());
    }) {
        log_line(&format!("ctrlc::set_handler ERROR: {e}"));
    }
    rx.recv().ok();
    log_line("stop signal received, host.stop()");
    host.stop();
}

fn cmd_test_mount(mountpoint: &str) {
    println!("Initializing WinFsp...");
    let _init = init_winfsp().unwrap_or_else(|e| fail(&format!("winfsp_init failed: {e:?}")));

    let creation_time = filetime_now();
    let mut params = VolumeParams::new();
    params
        .sector_size(512)
        .sectors_per_allocation_unit(1)
        .volume_creation_time(creation_time)
        .volume_serial_number((creation_time / (10_000 * 1000)) as u32)
        .filesystem_name("TESTFS")
        .case_sensitive_search(false)
        .case_preserved_names(true)
        .unicode_on_disk(true)
        .read_only_volume(true)
        .persistent_acls(true)
        .reparse_points(true)
        .named_streams(true)
        .device_control(true)
        .extended_attributes(true)
        .wsl_features(true)
        .pass_query_directory_filename(true);

    let mut host: FileSystemHost<testfs::TestFs, FineGuard> = FileSystemHost::new(params, testfs::TestFs)
        .unwrap_or_else(|e| fail(&format!("Could not create FileSystemHost: {e:?}")));

    println!("Calling host.mount({mountpoint:?})...");
    host.mount(mountpoint).unwrap_or_else(|e| fail(&format!("Could not mount ({mountpoint}): {e:?}")));
    println!("host.mount() returned Ok. Calling host.start()...");
    host.start().unwrap_or_else(|e| fail(&format!("Could not start the dispatcher: {e:?}")));
    println!("host.start() returned Ok. Mounted on {mountpoint}. Press Ctrl+C to unmount.");

    let (tx, rx) = std::sync::mpsc::channel();
    ctrlc::set_handler(move || {
        let _ = tx.send(());
    })
    .expect("could not set the Ctrl+C handler");
    rx.recv().ok();
    host.stop();
    println!("Unmounted.");
}

fn cmd_test_mount_luks(mountpoint: &str) {
    println!("Initializing WinFsp...");
    let _init = init_winfsp().unwrap_or_else(|e| fail(&format!("winfsp_init failed: {e:?}")));

    let filesystem = fs::Luks2Fs::mount_fake();

    let creation_time = filetime_now();
    let mut params = VolumeParams::new();
    params
        .sector_size(512)
        .sectors_per_allocation_unit(1)
        .volume_creation_time(creation_time)
        .volume_serial_number((creation_time / (10_000 * 1000)) as u32)
        .filesystem_name("LUKS2-ext4")
        .case_sensitive_search(false)
        .case_preserved_names(true)
        .unicode_on_disk(true)
        .read_only_volume(true)
        .persistent_acls(true)
        .reparse_points(true)
        .named_streams(true)
        .device_control(true)
        .extended_attributes(true)
        .wsl_features(true)
        .pass_query_directory_filename(true)
        // u32::MAX enables the Windows cache manager (read-ahead for small reads);
        // safe because nothing changes on a read-only volume.
        .file_info_timeout(u32::MAX);

    let mut host: FileSystemHost<fs::Luks2Fs, FineGuard> = FileSystemHost::new(params, filesystem)
        .unwrap_or_else(|e| fail(&format!("Could not create FileSystemHost: {e:?}")));

    println!("Calling host.mount({mountpoint:?})...");
    host.mount(mountpoint).unwrap_or_else(|e| fail(&format!("Could not mount ({mountpoint}): {e:?}")));
    println!("host.mount() returned Ok. Calling host.start()...");
    host.start().unwrap_or_else(|e| fail(&format!("Could not start the dispatcher: {e:?}")));
    println!("host.start() returned Ok. Mounted on {mountpoint}. Press Ctrl+C to unmount.");

    let (tx, rx) = std::sync::mpsc::channel();
    ctrlc::set_handler(move || {
        let _ = tx.send(());
    })
    .expect("could not set the Ctrl+C handler");
    rx.recv().ok();
    host.stop();
    println!("Unmounted.");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    log_line(&format!("main() args = {args:?}"));

    if args.len() >= 2 && args[1] == "test-mount-luks" {
        let mountpoint = args.get(2).map(|s| s.as_str()).unwrap_or("W:");
        cmd_test_mount_luks(mountpoint);
        return;
    }

    if args.len() >= 2 && args[1] == "test-mount" {
        let mountpoint = args.get(2).map(|s| s.as_str()).unwrap_or("W:");
        cmd_test_mount(mountpoint);
        return;
    }

    if args.len() < 3 {
        eprintln!("usage: luks2-winfsp <verify|list|mount> <device> [--offset N] [--mountpoint X:]");
        std::process::exit(2);
    }
    let device = &args[2];
    let offset = parse_offset(&args);

    match args[1].as_str() {
        "verify" => cmd_verify(device, offset),
        "list" => cmd_list(device, offset),
        "mount" => {
            let mountpoint = args
                .iter()
                .position(|a| a == "--mountpoint")
                .and_then(|i| args.get(i + 1))
                .map(|s| s.as_str())
                .unwrap_or("X:");
            cmd_mount(device, offset, mountpoint);
        }
        "mount-service" => {
            let mountpoint = args
                .iter()
                .position(|a| a == "--mountpoint")
                .and_then(|i| args.get(i + 1))
                .map(|s| s.as_str())
                .unwrap_or("X:");
            let has_explicit_offset = args.iter().any(|a| a == "--offset");
            let (offset, size) = if has_explicit_offset {
                (offset, None)
            } else {
                let (offset, size) = auto_detect_partition(device).unwrap_or_else(|e| {
                    log_line(&format!("ERROR: could not determine the partition: {e}"));
                    std::process::exit(1);
                });
                (offset, Some(size))
            };
            cmd_mount_service(device, offset, size, mountpoint);
        }
        other => {
            eprintln!("unknown command '{other}'; available: verify, list, mount, mount-service");
            std::process::exit(2);
        }
    }
}
