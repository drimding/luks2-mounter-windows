//! These need native builds of mke2fs and e2fsck (for example from Cygwin):
//!   E2FS_DIR=<folder with mke2fs.exe and e2fsck.exe> cargo test --release --features write rwfs
//! with Cygwin's own DLLs on PATH. CUTS=<n> sets the power cuts tried per seed.

use super::*;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const IMAGE_SIZE: usize = 48 << 20;
/// Ciphertext starts here, as after a real LUKS2 header.
pub const DATA_OFFSET: u64 = 1 << 20;

/// In-memory ciphertext that remembers every write, so that a power cut can be
/// replayed at any point.
#[derive(Default)]
struct Recorder {
    data: Vec<u8>,
    log: Vec<(usize, Vec<u8>)>,
    fail_after: Option<usize>,
}

impl Storage for Recorder {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        buf.copy_from_slice(&self.data[offset as usize..][..buf.len()]);
        Ok(())
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> std::io::Result<()> {
        if self.fail_after.is_some_and(|n| self.log.len() >= n) {
            return Err(std::io::Error::other("disk unplugged"));
        }
        self.data[offset as usize..][..data.len()].copy_from_slice(data);
        self.log.push((offset as usize, data.to_vec()));
        Ok(())
    }
}

/// LUKS_SECTOR=4096 repeats the tests with large encryption sectors.
pub fn luks_sector() -> usize {
    std::env::var("LUKS_SECTOR").map_or(512, |s| s.parse().unwrap())
}

pub fn key() -> Vec<u8> {
    (0..64).map(|i| i * 3 + 1).collect()
}

fn try_mount(data: Vec<u8>) -> Result<RwFs<Recorder>> {
    let segment = luks2::Segment { offset: DATA_OFFSET, encryption: "aes-xts-plain64".into(), sector_size: luks_sector() };
    let recorder = Recorder { data, ..Default::default() };
    RwFs::mount(LuksVolume::new(recorder, segment, key(), 0), IMAGE_SIZE as u64)
}

fn mount(data: Vec<u8>) -> RwFs<Recorder> {
    try_mount(data).expect("mount")
}

fn tool(name: &str) -> Command {
    let dir = std::env::var("E2FS_DIR").expect("E2FS_DIR is not set");
    Command::new(Path::new(&dir).join(name))
}

pub fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rwfs-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

fn unix(path: &Path) -> String {
    path.to_str().unwrap().replace('\\', "/")
}

/// A fresh encrypted volume with the ext4 features of the disk this is for.
pub fn fresh(name: &str) -> Vec<u8> {
    let path = temp(name);
    std::fs::write(&path, vec![0u8; IMAGE_SIZE]).unwrap();
    let out = tool("mke2fs.exe")
        .args(["-q", "-F", "-t", "ext4", "-b", "4096", "-I", "256", "-O", "metadata_csum,64bit"])
        .arg(unix(&path))
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let mut plain = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    luks2::xts_encrypt(&key(), luks_sector(), 0, &mut plain);
    let mut data = vec![0u8; DATA_OFFSET as usize];
    data.append(&mut plain);
    data
}

/// Full read-only check: any inconsistency at all is an error.
pub fn fsck(name: &str, data: &[u8]) -> std::result::Result<(), String> {
    let mut plain = data[DATA_OFFSET as usize..].to_vec();
    luks2::xts_decrypt(&key(), luks_sector(), 0, &mut plain);
    let path = temp(name);
    std::fs::write(&path, plain).unwrap();
    let out = tool("e2fsck.exe").arg("-fn").arg(unix(&path)).output().unwrap();
    std::fs::remove_file(&path).unwrap();
    if out.status.code() == Some(0) { Ok(()) } else { Err(String::from_utf8_lossy(&out.stdout).into_owned()) }
}

/// Small deterministic generator, so that a failure can be reproduced.
pub struct Rng(pub u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

/// What the volume must contain: `None` is a directory.
type Model = BTreeMap<String, Option<Vec<u8>>>;

/// One random operation on both the volume and the model.
fn step(fs: &mut RwFs<Recorder>, model: &mut Model, rng: &mut Rng, id: usize) -> String {
    let files: Vec<String> = model.iter().filter(|(_, v)| v.is_some()).map(|(k, _)| k.clone()).collect();
    let mut dirs: Vec<String> = model.iter().filter(|(_, v)| v.is_none()).map(|(k, _)| k.clone()).collect();
    dirs.push(String::new());
    let dir = dirs[rng.below(dirs.len())].clone();
    let file = (!files.is_empty()).then(|| files[rng.below(files.len())].clone());
    match (rng.below(12), file) {
        (0, _) => {
            let path = format!("{dir}/тека {id}");
            fs.mkdir(&path).unwrap();
            model.insert(path.clone(), None);
            format!("mkdir {path}")
        }
        (1..=3, Some(path)) => {
            let content = model.get_mut(&path).unwrap().as_mut().unwrap();
            let offset = rng.below(content.len() + 9000);
            let len = 1 + rng.below(60_000);
            let data = rng.bytes(len);
            fs.write(&path, offset as u64, &data).unwrap();
            if content.len() < offset + len {
                content.resize(offset + len, 0);
            }
            content[offset..offset + len].copy_from_slice(&data);
            format!("write {path} {offset}+{len}")
        }
        (4, Some(path)) => {
            let content = model.get_mut(&path).unwrap().as_mut().unwrap();
            let size = rng.below(content.len() + 20_000);
            fs.set_len(&path, size as u64).unwrap();
            content.resize(size, 0);
            format!("set_len {path} {size}")
        }
        (5, Some(path)) => {
            let to = format!("{dir}/перейменовано {id}");
            fs.rename(&path, &to).unwrap();
            let content = model.remove(&path).unwrap();
            model.insert(to.clone(), content);
            format!("rename {path} -> {to}")
        }
        (6 | 7, Some(path)) => {
            fs.remove_file(&path).unwrap();
            model.remove(&path);
            format!("remove {path}")
        }
        _ => {
            let path = format!("{dir}/файл {id}.bin");
            let len = rng.below(90_000);
            let data = rng.bytes(len);
            fs.create(&path).unwrap();
            fs.write(&path, 0, &data).unwrap();
            model.insert(path.clone(), Some(data));
            format!("create {path}")
        }
    }
}

fn walk(fs: &mut RwFs<Recorder>, dir: &str, out: &mut Model) -> Result<()> {
    for name in fs.list(&format!("{dir}/"))? {
        let path = format!("{dir}/{name}");
        if path == "/lost+found" {
            continue;
        }
        let stat = fs.stat(&path)?;
        if stat.is_dir() {
            out.insert(path.clone(), None);
            walk(fs, &path, out)?;
        } else {
            let mut content = vec![0u8; stat.size as usize];
            let read = fs.read(&path, 0, &mut content)?;
            content.truncate(read);
            out.insert(path, Some(content));
        }
    }
    Ok(())
}

fn assert_contents(fs: &mut RwFs<Recorder>, model: &Model, context: &str) {
    let mut found = Model::new();
    walk(fs, "", &mut found).unwrap();
    assert!(found.keys().eq(model.keys()), "{context}: {:?} != {:?}", found.keys(), model.keys());
    for (path, content) in model {
        assert!(found[path] == *content, "{context}: wrong contents of {path}");
    }
}

#[test]
fn random_operations_leave_a_clean_volume() {
    for seed in 1..=8 {
        let mut fs = mount(fresh("ops.img"));
        let (mut model, mut rng) = (Model::new(), Rng(seed * 0x9E37_79B9));
        for id in 0..150 {
            step(&mut fs, &mut model, &mut rng, id);
        }
        assert_contents(&mut fs, &model, "before unmount");
        let data = fs.unmount().unwrap().data;
        fsck("ops.img", &data).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
        assert_contents(&mut mount(data), &model, "after remount");
    }
}

#[test]
fn big_directory_and_big_file_are_consistent() {
    let mut fs = mount(fresh("big.img"));
    fs.mkdir("/багато").unwrap();
    for i in 0..1500 {
        fs.create(&format!("/багато/досить довга назва файлу номер {i}")).unwrap();
    }
    for i in (0..1500).step_by(3) {
        fs.remove_file(&format!("/багато/досить довга назва файлу номер {i}")).unwrap();
    }
    assert_eq!(fs.list("/багато").unwrap().len(), 1000);
    let content = Rng(5).bytes(20 << 20);
    fs.create("/big").unwrap();
    fs.write("/big", 0, &content).unwrap();
    let mut back = vec![0u8; content.len()];
    assert_eq!(fs.read("/big", 0, &mut back).unwrap(), content.len());
    assert!(back == content);
    let data = fs.unmount().unwrap().data;
    fsck("big.img", &data).unwrap();
}

#[test]
fn full_disk_is_reported_and_stays_clean() {
    let mut fs = mount(fresh("full.img"));
    fs.create("/fill").unwrap();
    let chunk = vec![7u8; 1 << 20];
    let error = (0..64).find_map(|i| fs.write("/fill", i << 20, &chunk).err());
    assert_eq!(error, Some(Errno(28)));
    fs.remove_file("/fill").unwrap();
    fs.create("/after").unwrap();
    fs.write("/after", 0, b"ok").unwrap();
    let data = fs.unmount().unwrap().data;
    fsck("full.img", &data).unwrap();
}

#[test]
fn unplugged_disk_stops_writes_and_recovers_after_remount() {
    let image = fresh("fail.img");
    for writes_left in 0..30 {
        let mut fs = mount(image.clone());
        fs.create("/a").unwrap();
        fs.write("/a", 0, b"finished").unwrap();
        let written = fs.storage().log.len();
        fs.storage().fail_after = Some(written + writes_left);
        let error = (0..100).find_map(|i| {
            let path = format!("/b{i}");
            fs.create(&path).and_then(|()| fs.write(&path, 0, &[1; 50_000])).err()
        });
        assert_eq!(error, Some(Errno(EIO)));
        fs.storage().fail_after = None;
        assert_eq!(fs.create("/c"), Err(Errno(EIO)));
        let on_disk = fs.storage().data.clone();
        assert!(fs.unmount().is_err());

        let mut fs = mount(on_disk);
        let mut back = [0; 8];
        assert_eq!(fs.read("/a", 0, &mut back), Ok(8));
        assert_eq!(&back, b"finished");
        fsck("fail.img", &fs.unmount().unwrap().data).unwrap_or_else(|e| panic!("{writes_left}: {e}"));
    }
}

#[test]
fn damaged_or_foreign_superblock_is_refused() {
    let image = fresh("refuse.img");
    let patched = |offset: u64, bytes: &[u8], fix_checksum: bool| {
        let mut plain = image[DATA_OFFSET as usize..][..4096].to_vec();
        luks2::xts_decrypt(&key(), luks_sector(), 0, &mut plain);
        plain[offset as usize..][..bytes.len()].copy_from_slice(bytes);
        if fix_checksum {
            let checksum = crc32c(&plain[1024..2044]).to_le_bytes();
            plain[2044..2048].copy_from_slice(&checksum);
        }
        luks2::xts_encrypt(&key(), luks_sector(), 0, &mut plain);
        let mut data = image.clone();
        data[DATA_OFFSET as usize..][..4096].copy_from_slice(&plain);
        try_mount(data).map(drop)
    };
    assert_eq!(patched(0, &[], true), Ok(()));
    assert_eq!(patched(1024 + 600, &[1], false), Err(Errno(EUCLEAN)));
    assert_eq!(patched(1024 + 404, &[1], true), Err(Errno(EUCLEAN)), "errors recorded by Linux");
    assert_eq!(patched(0, b"boot loader", false), Err(Errno(ENOTSUP)));
}

/// Cuts the power during many different writes, some of them torn, and demands
/// that the volume then recovers with every finished operation intact.
#[test]
fn power_cut_never_corrupts_or_loses_finished_operations() {
    let cuts: usize = std::env::var("CUTS").ok().and_then(|v| v.parse().ok()).unwrap_or(60);
    let (mut bad, mut total) = (Vec::new(), 0);
    for seed in 1..=4u64 {
        let mut rng = Rng(seed * 0xD1B5_4A32);
        let mut model = Model::new();
        let mut fs = mount(fresh("cut.img"));
        // Age the volume first, so that old journal contents are around.
        for id in 0..40 {
            step(&mut fs, &mut model, &mut rng, id);
        }
        let base = fs.unmount().unwrap().data;
        let mut fs = mount(base.clone());
        let mut done = vec![(0, "start".to_string(), model.clone())];
        for id in 40..100 {
            let name = step(&mut fs, &mut model, &mut rng, id);
            done.push((fs.storage().log.len(), name, model.clone()));
        }
        let log = fs.unmount().unwrap().log;

        // Mounting and unmounting are short, so random cuts would miss them.
        let ends = (0..12).chain(log.len() - 12..log.len()).flat_map(|cut| (0..3).map(move |torn| (cut, torn)));
        let random: Vec<_> = (0..cuts).map(|_| (rng.below(log.len()), rng.below(9))).collect();
        for (cut, torn) in ends.chain(random) {
            total += 1;
            let mut data = base.clone();
            for (offset, bytes) in &log[..cut] {
                data[*offset..][..bytes.len()].copy_from_slice(bytes);
            }
            // The write in progress reaches the disk only in part.
            let (offset, bytes) = &log[cut];
            let torn = (torn * SECTOR).min(bytes.len());
            data[*offset..][..torn].copy_from_slice(&bytes[..torn]);

            let finished = done.iter().rposition(|(end, ..)| *end <= cut).unwrap();
            let next = done.get(finished + 1);
            let context = format!(
                "seed {seed}, write {cut}/{}, during [{}]",
                log.len(),
                next.map_or("unmount", |d| d.1.as_str())
            );

            let mut fs = match try_mount(data) {
                Ok(fs) => fs,
                Err(e) => {
                    bad.push(format!("{context}: mount failed: {e}"));
                    continue;
                }
            };
            let mut found = Model::new();
            let walked = walk(&mut fs, "", &mut found);
            // Whatever the interrupted operation did not touch must be intact.
            let lost: Vec<_> = done[finished]
                .2
                .iter()
                .filter(|(path, content)| next.is_none_or(|n| n.2.get(*path) == Some(content)))
                .filter(|(path, content)| found.get(*path) != Some(content))
                .map(|(path, _)| path.clone())
                .collect();
            if walked.is_err() || !lost.is_empty() {
                bad.push(format!("{context}: walk {walked:?}, lost or changed {lost:?}"));
            }
            match fs.unmount() {
                Ok(storage) => {
                    if let Err(report) = fsck("cut.img", &storage.data) {
                        bad.push(format!("{context}: fsck\n{report}"));
                    }
                }
                Err(e) => bad.push(format!("{context}: unmount failed: {e}")),
            }
        }
    }
    assert!(bad.is_empty(), "{} problems in {total} cuts:\n{}", bad.len(), bad[..bad.len().min(8)].join("\n"));
}

fn luks_image_data() -> Vec<u8> {
    let mut data = fresh("luks-fresh.img");
    let header = luks2::tests::format("test", &key(), DATA_OFFSET, luks_sector());
    data[..header.len()].copy_from_slice(&header);
    data
}

/// The read-only mode has its own ext4 code, which must cope with whatever
/// lwext4 writes: above all, indexed directories.
#[test]
fn read_only_mode_opens_what_was_written() {
    let mut fs = mount(luks_image_data());
    fs.mkdir("/small").unwrap();
    fs.mkdir("/big").unwrap();
    for i in 0..1500 {
        fs.create(&format!("/big/a rather long file name number {i}")).unwrap();
    }
    let path = temp("read-only.img");
    std::fs::write(&path, fs.unmount().unwrap().data).unwrap();
    let volume = crate::fs::Luks2Fs::mount(unix(&path), 0, "test").unwrap();
    // The files, both directories, lost+found and the root.
    assert_eq!(volume.node_count(), 1504);
}

/// Writes a complete LUKS2 image (passphrase "test") to the path in LUKS_IMAGE,
/// or, if it exists, checks the file system inside it.
#[test]
#[ignore = "tool"]
fn luks_image() {
    let path = std::env::var("LUKS_IMAGE").expect("LUKS_IMAGE is not set");
    if let Ok(data) = std::fs::read(&path) {
        return fsck("luks-check.img", &data).unwrap();
    }
    std::fs::write(path, luks_image_data()).unwrap();
}
