//! Drives a test image through a real drive letter. Same requirements as the
//! rwfs tests, plus an installed WinFsp. DRIVE=<letter>: picks the letter.

use super::*;
use crate::luks2;
use crate::rwfs::tests::{DATA_OFFSET, IMAGE_SIZE, Rng, fresh, fsck, key, luks_sector, temp};
use crate::rwfs::{FileStorage, LuksVolume};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::process::Command;
use winfsp::host::{FileSystemHost, FineGuard};

fn drive() -> String {
    std::env::var("DRIVE").unwrap_or_else(|_| "W:".into())
}

fn at(path: &str) -> PathBuf {
    PathBuf::from(format!(r"{}\{path}", drive()))
}

/// Mounts the image, runs `work` against the drive letter, unmounts, checks.
fn on_drive(image: &PathBuf, work: impl FnOnce()) {
    on_drive_unchecked(image, IMAGE_SIZE as u64, work);
    fsck("host-check.img", &fs::read(image).unwrap()).unwrap();
}

fn on_drive_unchecked(image: &PathBuf, size: u64, work: impl FnOnce()) {
    let _init = crate::init_winfsp().expect("winfsp_init");
    let segment = luks2::Segment { offset: DATA_OFFSET, encryption: "aes-xts-plain64".into(), sector_size: luks_sector() };
    let volume = LuksVolume::new(FileStorage::open(image).unwrap(), segment, key(), 0);
    let (context, state) = RwHost::new(RwFs::mount(volume, size).unwrap());
    let mut host: FileSystemHost<RwHost<FileStorage>, FineGuard> =
        FileSystemHost::new(volume_params(), context).expect("host");
    assert!(!at("").exists(), "{} is in use", drive());
    host.mount(&drive()).expect("mount");
    host.start().expect("start");
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
    host.stop();
    host.unmount();
    drop(host);
    let state = Arc::into_inner(state).expect("still shared").into_inner().unwrap();
    let unmounted = state.into_fs().unmount().map(drop);
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
    unmounted.expect("unmount");
}

fn new_image(name: &str) -> PathBuf {
    let path = temp(name);
    fs::write(&path, fresh("host-fresh.img")).unwrap();
    path
}

fn run(program: &str, args: &[&str]) -> (i32, String) {
    let out = Command::new(program).args(args).output().unwrap();
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    (out.status.code().unwrap_or(-1), text)
}

#[test]
fn everyday_file_operations() {
    let image = new_image("host-ops.img");
    let big = Rng(11).bytes(9_000_001);
    on_drive(&image, || {
        fs::create_dir_all(at(r"Документи\Звіти")).unwrap();
        fs::write(at(r"Документи\Звіти\Лист.txt"), "привіт").unwrap();
        // Names are found regardless of case, also in Cyrillic.
        assert_eq!(fs::read_to_string(at(r"документи\ЗВІТИ\лист.TXT")).unwrap(), "привіт");
        fs::write(at("big.bin"), &big).unwrap();
        assert!(fs::read(at("big.bin")).unwrap() == big);

        // Appending, writing in the middle, shrinking and growing.
        let mut f = fs::OpenOptions::new().read(true).write(true).open(at("big.bin")).unwrap();
        f.seek(SeekFrom::Start(4090)).unwrap();
        f.write_all(b"0123456789").unwrap();
        f.seek(SeekFrom::End(0)).unwrap();
        f.write_all(b"tail").unwrap();
        f.set_len(9_000_100).unwrap();
        f.sync_all().unwrap();
        let mut end = Vec::new();
        f.seek(SeekFrom::Start(9_000_001)).unwrap();
        f.read_to_end(&mut end).unwrap();
        assert_eq!(end, [&b"tail"[..], &[0; 95]].concat());
        f.set_len(5000).unwrap();
        drop(f);
        assert_eq!(fs::metadata(at("big.bin")).unwrap().len(), 5000);
        assert_eq!(&fs::read(at("big.bin")).unwrap()[4090..4100], b"0123456789");

        // A size set in advance and never written reads as zeros.
        fs::File::create(at("reserved")).unwrap().set_len(70_000).unwrap();
        assert!(fs::read(at("reserved")).unwrap() == vec![0; 70_000]);

        // Renames: change of case, over an existing file, of a whole folder.
        fs::rename(at("big.bin"), at("BIG.bin")).unwrap();
        assert!(fs::read_dir(at("")).unwrap().any(|e| e.unwrap().file_name() == "BIG.bin"));
        fs::write(at("new"), "new").unwrap();
        fs::rename(at("new"), at("BIG.bin")).unwrap();
        assert_eq!(fs::read_to_string(at("BIG.bin")).unwrap(), "new");
        fs::rename(at("Документи"), at("Архів")).unwrap();
        assert!(at(r"Архів\Звіти\Лист.txt").exists() && !at("Документи").exists());

        // Refusals.
        assert!(fs::remove_dir(at("Архів")).is_err());
        assert!(fs::create_dir(at("АРХІВ")).is_err());
        assert!(fs::File::open(at("немає")).is_err());

        // Attributes and times.
        let mut permissions = fs::metadata(at("BIG.bin")).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(at("BIG.bin"), permissions.clone()).unwrap();
        assert!(fs::write(at("BIG.bin"), "x").is_err());
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        fs::set_permissions(at("BIG.bin"), permissions).unwrap();
        let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
        fs::OpenOptions::new().write(true).open(at("BIG.bin")).unwrap().set_modified(time).unwrap();
        assert_eq!(fs::metadata(at("BIG.bin")).unwrap().modified().unwrap(), time);

        fs::remove_file(at("reserved")).unwrap();
        assert!(!at("reserved").exists());
    });
    // Everything is still there after a remount.
    on_drive(&image, || {
        assert_eq!(fs::read_to_string(at(r"Архів\Звіти\Лист.txt")).unwrap(), "привіт");
        assert_eq!(fs::read_to_string(at("BIG.bin")).unwrap(), "new");
        fs::remove_dir_all(at("Архів")).unwrap();
        assert!(!at("Архів").exists());
    });
}

#[test]
fn windows_tools_copy_a_tree_both_ways() {
    let image = new_image("host-tools.img");
    let (source, back) = (temp("tree"), temp("back"));
    let _ = (fs::remove_dir_all(&source), fs::remove_dir_all(&back));
    let mut rng = Rng(21);
    for i in 0..120 {
        let dir = source.join(format!("папка {}", i % 7)).join(format!("sub{}", i % 3));
        fs::create_dir_all(&dir).unwrap();
        let len = rng.below(60_000);
        fs::write(dir.join(format!("файл {i}.dat")), rng.bytes(len)).unwrap();
    }
    let (source, back) = (source.to_str().unwrap(), back.to_str().unwrap());
    on_drive(&image, || {
        let target = at("tree");
        let target = target.to_str().unwrap();
        // robocopy: 0..=7 is success; the second run must find nothing to do.
        let (code, out) = run("robocopy", &[source, target, "/E", "/R:0", "/W:0", "/MT:8", "/NP"]);
        assert!(code < 8, "{out}");
        let (code, out) = run("robocopy", &[source, target, "/E", "/R:0", "/W:0", "/FFT"]);
        assert_eq!(code, 0, "{out}");
        let (code, out) = run("robocopy", &[target, back, "/E", "/R:0", "/W:0", "/NP"]);
        assert!(code < 8, "{out}");
        let script = format!("Copy-Item -Recurse '{target}' '{target}2'; Remove-Item -Recurse '{target}' -ErrorAction Stop");
        let (code, out) = run("powershell", &["-NoProfile", "-Command", &script]);
        assert_eq!(code, 0, "{out}");
        assert!(!at("tree").exists());
        let copy = format!("{target}2");
        let (code, out) = run("robocopy", &[source, &copy, "/E", "/L", "/R:0", "/W:0", "/FFT"]);
        assert_eq!(code, 0, "{out}");
    });
    fn same(a: &std::path::Path, b: &std::path::Path) {
        for entry in fs::read_dir(a).unwrap() {
            let entry = entry.unwrap();
            let other = b.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                same(&entry.path(), &other);
            } else {
                assert!(fs::read(entry.path()).unwrap() == fs::read(&other).unwrap(), "{other:?}");
            }
        }
    }
    same(source.as_ref(), back.as_ref());
}

#[test]
fn many_threads_at_once() {
    let image = new_image("host-threads.img");
    on_drive(&image, || {
        std::thread::scope(|scope| {
            for t in 0..8u64 {
                scope.spawn(move || {
                    let mut rng = Rng(t * 77 + 1);
                    let dir = at(&format!("t{t}"));
                    fs::create_dir(&dir).unwrap();
                    for i in 0..40 {
                        let len = 1 + rng.below(50_000);
                        let data = rng.bytes(len);
                        let (first, second) = (dir.join(format!("a{i}")), dir.join(format!("b{i}")));
                        fs::write(&first, &data).unwrap();
                        fs::rename(&first, &second).unwrap();
                        assert!(fs::read(&second).unwrap() == data);
                        if i % 3 == 0 {
                            fs::remove_file(&second).unwrap();
                        }
                    }
                    assert_eq!(fs::read_dir(&dir).unwrap().count(), 26);
                });
            }
        });
    });
}

#[test]
fn full_drive_is_reported_to_the_program() {
    let image = new_image("host-full.img");
    on_drive(&image, || {
        let chunk = vec![3u8; 1 << 20];
        let error = (0..80).find_map(|i| fs::write(at(&format!("f{i}")), &chunk).err()).expect("never full");
        assert_eq!(error.raw_os_error(), Some(112), "{error}"); // ERROR_DISK_FULL
        fs::remove_file(at("f0")).unwrap();
        fs::write(at("small"), "fits").unwrap();
        assert_eq!(fs::read_to_string(at("small")).unwrap(), "fits");
    });
}

#[test]
fn one_file_shared_by_many_handles() {
    let image = new_image("host-shared.img");
    on_drive(&image, || {
        const PART: usize = 300_000;
        let parts: Vec<Vec<u8>> = (0..6).map(|i| Rng(i * 5 + 3).bytes(PART)).collect();
        fs::write(at("shared"), vec![0u8; PART * 6]).unwrap();
        std::thread::scope(|scope| {
            for (i, part) in parts.iter().enumerate() {
                scope.spawn(move || {
                    let mut f = fs::OpenOptions::new().read(true).write(true).open(at("shared")).unwrap();
                    for (j, chunk) in part.chunks(7001).enumerate() {
                        let offset = SeekFrom::Start((i * PART + j * 7001) as u64);
                        f.seek(offset).unwrap();
                        f.write_all(chunk).unwrap();
                        f.seek(offset).unwrap();
                        let mut back = vec![0; chunk.len()];
                        f.read_exact(&mut back).unwrap();
                        assert!(back == chunk);
                    }
                });
            }
            scope.spawn(|| {
                for _ in 0..30 {
                    assert_eq!(fs::read(at("shared")).unwrap().len(), PART * 6);
                }
            });
        });
        assert!(fs::read(at("shared")).unwrap() == parts.concat());

        // Replacing or deleting a file that someone is reading: allowed or
        // refused, but never a mix of the two contents.
        let mut reader = fs::File::open(at("shared")).unwrap();
        fs::write(at("other"), "other").unwrap();
        let replaced = fs::rename(at("other"), at("shared")).is_ok();
        println!("replacing an open file allowed: {replaced}");
        let mut start = vec![0; 1000];
        if reader.read_exact(&mut start).is_ok() {
            assert!(start == parts[0][..1000]);
        }
        drop(reader);
        assert_eq!(fs::read(at("shared")).unwrap().len(), if replaced { 5 } else { PART * 6 });
        let reader = fs::File::open(at("shared")).unwrap();
        fs::remove_file(at("shared")).unwrap();
        drop(reader);
        assert!(!at("shared").exists());
    });
}

/// Reads whole 4 KB pages past the Windows cache.
fn read_uncached(path: &PathBuf, offset: usize, len: usize) -> Vec<u8> {
    use std::os::windows::fs::{FileExt, OpenOptionsExt};
    const FILE_FLAG_NO_BUFFERING: u32 = 0x2000_0000;
    let f = fs::OpenOptions::new().read(true).custom_flags(FILE_FLAG_NO_BUFFERING).open(path).unwrap();
    let mut buf = vec![0u8; len + 4096];
    let align = buf.as_ptr().align_offset(4096);
    let n = f.seek_read(&mut buf[align..align + len], offset as u64).unwrap_or(0);
    buf[align..align + n].to_vec()
}

/// Reads go past the Windows cache, so stale block locations show up at once.
#[test]
fn reads_follow_every_change() {
    let image = new_image("host-fresh-reads.img");
    on_drive(&image, || {
        let mut rng = Rng(77);
        let mut models: Vec<Vec<u8>> = vec![Vec::new(); 3];
        let keep: Vec<_> = (0..3).map(|i| {
            fs::write(at(&format!("m{i}")), b"").unwrap();
            // Keeps the open-file record, and so its block locations, alive.
            fs::File::open(at(&format!("m{i}"))).unwrap()
        }).collect();
        for step in 0..600 {
            let i = rng.below(3);
            let (path, model) = (at(&format!("m{i}")), &mut models[i]);
            let mut f = fs::OpenOptions::new().write(true).open(&path).unwrap();
            if rng.below(4) == 0 {
                let len = rng.below(2_000_000);
                f.set_len(len as u64).unwrap();
                model.resize(len, 0);
            } else {
                let (offset, len) = (rng.below(model.len() + 50_000), 1 + rng.below(200_000));
                let data = rng.bytes(len);
                f.seek(SeekFrom::Start(offset as u64)).unwrap();
                f.write_all(&data).unwrap();
                model.resize(model.len().max(offset + len), 0);
                model[offset..offset + len].copy_from_slice(&data);
            }
            f.sync_all().unwrap();
            drop(f);
            let i = rng.below(3);
            let model = &models[i];
            let offset = rng.below(model.len() / 4096 + 1) * 4096;
            let got = read_uncached(&at(&format!("m{i}")), offset, (1 + rng.below(70)) * 4096);
            let len = got.len();
            assert!(len > 0 || offset >= model.len(), "step {step}: nothing read");
            assert!(got == model[offset..offset + len], "step {step}, file {i}");
        }
        drop(keep);
        for (i, model) in models.iter().enumerate() {
            assert!(fs::read(at(&format!("m{i}"))).unwrap() == *model);
        }
    });
}

/// lwext4 never leaves holes in a file, but Linux does.
#[test]
fn holes_made_by_linux_read_as_zeros() {
    let image = new_image("host-holes.img");
    let mut data = vec![0u8; 3_000_000];
    data[500_000..600_000].copy_from_slice(&Rng(5).bytes(100_000));
    data[2_500_000..].copy_from_slice(&Rng(6).bytes(500_000));
    let (local, plain) = (temp("sparse.bin"), temp("holes-plain.img"));
    fs::write(&local, &data).unwrap();
    let mut volume = fs::read(&image).unwrap();
    luks2::xts_decrypt(&key(), luks_sector(), 0, &mut volume[DATA_OFFSET as usize..]);
    fs::write(&plain, &volume[DATA_OFFSET as usize..]).unwrap();
    let unix = |p: &PathBuf| p.to_str().unwrap().replace('\\', "/");
    let debugfs = PathBuf::from(std::env::var("E2FS_DIR").unwrap()).join("debugfs.exe");
    let (code, out) = run(debugfs.to_str().unwrap(), &["-w", "-R", &format!("write {} sparse", unix(&local)), &unix(&plain)]);
    assert_eq!(code, 0, "{out}");
    volume.truncate(DATA_OFFSET as usize);
    volume.extend(fs::read(&plain).unwrap());
    luks2::xts_encrypt(&key(), luks_sector(), 0, &mut volume[DATA_OFFSET as usize..]);
    fs::write(&image, volume).unwrap();
    on_drive_unchecked(&image, IMAGE_SIZE as u64, || {
        assert!(fs::read(at("sparse")).unwrap() == data);
    });
}

/// Copy, replace and recycle through the shell, the code behind Explorer.
#[test]
fn explorer_copies_replaces_and_recycles() {
    let image = new_image("host-shell.img");
    let source = temp("Фото");
    let _ = fs::remove_dir_all(&source);
    fs::create_dir_all(source.join("літо")).unwrap();
    fs::create_dir_all(source.join("порожня")).unwrap();
    let write = |seed: u64| {
        for i in 0..10u64 {
            let len = 100_000 + (seed * 1000 + i) as usize;
            fs::write(source.join(format!("літо/IMG {i}.jpg")), Rng(seed + i + 1).bytes(len)).unwrap();
        }
    };
    let drive_root = format!(r"{}\", drive());
    let from = source.to_str().unwrap().to_string();
    // 0x614: no progress window, yes to all, no new-folder prompt, no error window.
    let copy = format!(
        "$s = New-Object -ComObject Shell.Application; $s.NameSpace('{drive_root}').CopyHere('{from}', 0x614); \
         $want = (Get-ChildItem -Recurse -File '{from}' | Measure-Object Length -Sum).Sum; \
         foreach ($i in 1..100) {{ Start-Sleep -Milliseconds 200; \
         $have = (Get-ChildItem -Recurse -File '{drive_root}Фото' | Measure-Object Length -Sum).Sum; \
         if ($have -eq $want) {{ exit 0 }} }}; \"have $have want $want\"; exit 1"
    );
    let shell = |script: &str| {
        let (code, out) = run("powershell", &["-NoProfile", "-STA", "-Command", script]);
        assert_eq!(code, 0, "{out}");
    };
    on_drive(&image, || {
        for seed in [100, 200] {
            write(seed);
            shell(&copy);
            for i in 0..10 {
                let name = format!("літо/IMG {i}.jpg");
                assert!(fs::read(source.join(&name)).unwrap() == fs::read(at("Фото").join(&name)).unwrap());
            }
        }
        assert!(at(r"Фото\порожня").is_dir());
        shell(&format!(
            "Add-Type -AssemblyName Microsoft.VisualBasic; $f = [Microsoft.VisualBasic.FileIO.FileSystem]; \
             $f::DeleteFile('{drive_root}Фото\\літо\\IMG 1.jpg', 'OnlyErrorDialogs', 'SendToRecycleBin'); \
             $f::DeleteDirectory('{drive_root}Фото', 'OnlyErrorDialogs', 'SendToRecycleBin')"
        ));
        assert!(!at("Фото").exists());
        let root: Vec<_> = fs::read_dir(at("")).unwrap().map(|e| e.unwrap().file_name()).collect();
        println!("root after recycling: {root:?}");
    });
}

/// Needs 12 GB of free space in TEMP and a few minutes.
#[test]
#[ignore = "large"]
fn file_over_four_gigabytes() {
    const SIZE: u64 = 6 << 30;
    const FILE: u64 = (4 << 30) + (300 << 20) + 123;
    const MB: usize = 1 << 20;
    let (image, plain) = (temp("large.img"), temp("large-plain.img"));
    let tool = |name: &str, args: &[&str]| {
        let path = PathBuf::from(std::env::var("E2FS_DIR").unwrap()).join(name);
        let file = plain.to_str().unwrap().replace('\\', "/");
        run(path.to_str().unwrap(), &[args, &[file.as_str()]].concat())
    };
    // Each megabyte differs, so data at a wrong offset is noticed.
    let pattern = Rng(9).bytes(MB);
    let expected = |i: u64| {
        let mut block = pattern.clone();
        block[..8].copy_from_slice(&i.to_le_bytes());
        block.truncate((FILE - i * MB as u64).min(MB as u64) as usize);
        block
    };

    fs::File::create(&plain).unwrap().set_len(SIZE).unwrap();
    let (code, out) = tool("mke2fs.exe", &["-q", "-F", "-t", "ext4", "-b", "4096", "-I", "256", "-O", "metadata_csum,64bit"]);
    assert_eq!(code, 0, "{out}");
    let (mut from, mut to) = (fs::File::open(&plain).unwrap(), fs::File::create(&image).unwrap());
    to.seek(SeekFrom::Start(DATA_OFFSET)).unwrap();
    let mut block = vec![0; MB];
    for i in 0..SIZE / MB as u64 {
        from.read_exact(&mut block).unwrap();
        luks2::xts_encrypt(&key(), luks_sector(), i as u128 * (MB / luks_sector()) as u128, &mut block);
        to.write_all(&block).unwrap();
    }
    drop((from, to));

    on_drive_unchecked(&image, SIZE, || {
        let start = std::time::Instant::now();
        let mut f = fs::File::create(at("movie.mkv")).unwrap();
        for i in 0..FILE.div_ceil(MB as u64) {
            f.write_all(&expected(i)).unwrap();
        }
        drop(f);
        println!("written at {:.0} MB/s", FILE as f64 / 1e6 / start.elapsed().as_secs_f64());
        assert!(fs::copy(at("movie.mkv"), at("second")).is_err(), "there is no room for a second one");
        let _ = fs::remove_file(at("second"));
    });
    on_drive_unchecked(&image, SIZE, || {
        assert_eq!(fs::metadata(at("movie.mkv")).unwrap().len(), FILE);
        let mut f = fs::File::open(at("movie.mkv")).unwrap();
        for i in 0..FILE.div_ceil(MB as u64) {
            let want = expected(i);
            let mut got = vec![0; want.len()];
            f.read_exact(&mut got).unwrap();
            assert!(got == want, "megabyte {i}");
        }
    });

    let (mut from, mut to) = (fs::File::open(&image).unwrap(), fs::File::create(&plain).unwrap());
    from.seek(SeekFrom::Start(DATA_OFFSET)).unwrap();
    for i in 0..SIZE / MB as u64 {
        from.read_exact(&mut block).unwrap();
        luks2::xts_decrypt(&key(), luks_sector(), i as u128 * (MB / luks_sector()) as u128, &mut block);
        to.write_all(&block).unwrap();
    }
    drop((from, to));
    let (code, out) = tool("e2fsck.exe", &["-fn"]);
    let _ = (fs::remove_file(&image), fs::remove_file(&plain));
    assert_eq!(code, 0, "{out}");
}

/// Not a check but a measurement: cargo test ... -- --ignored --nocapture speed
#[test]
#[ignore = "benchmark"]
fn speed() {
    let image = new_image("host-speed.img");
    on_drive(&image, || {
        let data = vec![5u8; 24 << 20];
        let start = std::time::Instant::now();
        fs::write(at("big"), &data).unwrap();
        println!("one 24 MB file: {:.1} MB/s", 24.0 / start.elapsed().as_secs_f64());
        let start = std::time::Instant::now();
        for i in 0..200 {
            fs::write(at(&format!("s{i}")), &data[..4096]).unwrap();
        }
        let written = start.elapsed().as_secs_f64();
        println!("4 KB files: {:.0} per second", 200.0 / written);
    });
    for size in [4096, 65536, 1 << 20] {
        // A new mount each time, so nothing is cached yet.
        on_drive_unchecked(&image, IMAGE_SIZE as u64, || {
            let (mut f, mut buf) = (fs::File::open(at("big")).unwrap(), vec![0; size]);
            let start = std::time::Instant::now();
            while f.read(&mut buf).unwrap() > 0 {}
            println!("read by {size}: {:.0} MB/s", 24.0 / start.elapsed().as_secs_f64());
        });
    }
}
