//! Experimental read-write ext4 on top of lwext4, behind the `write` cargo
//! feature. Used only when a mount explicitly asks for write access.

use std::ffi::{CString, c_char, c_int, c_void};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};

use crate::luks2;

pub const SECTOR: usize = 512;
/// Upper bound for one lwext4 write, so a transaction always fits the journal.
const WRITE_CHUNK: usize = 1 << 20;

const EIO: c_int = 5;
const EEXIST: c_int = 17;
const ENOTEMPTY: c_int = 39;
const ENOTSUP: c_int = 95;
/// Linux has recorded errors on the volume: it needs e2fsck, not more writes.
const EUCLEAN: c_int = 117;

/// The superblock, and the same amount of space before it that ext4 leaves to
/// boot loaders. An encrypted data volume has nothing there.
const SUPERBLOCK: usize = 1024;

/// Raw bytes of the device or image, as stored (that is, encrypted).
/// Writes must reach the medium in call order: the journal relies on it.
pub trait Storage: Send {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> std::io::Result<()>;
    fn write_at(&mut self, offset: u64, data: &[u8]) -> std::io::Result<()>;
    /// Extra handles for reading in parallel, if the storage has such a thing.
    fn read_handles(&self) -> Vec<std::fs::File> {
        Vec::new()
    }
}

/// Reads and decrypts the volume without going through lwext4, from any number
/// of threads. Only for file data: lwext4 writes that straight to the storage,
/// but may still hold newer metadata in memory.
pub struct DataReader {
    files: Vec<std::fs::File>,
    next: AtomicUsize,
    segment: luks2::Segment,
    master_key: Vec<u8>,
    base_offset: u64,
}

impl DataReader {
    pub fn read(&self, offset: u64, out: &mut [u8]) -> std::io::Result<()> {
        let size = self.segment.sector_size as u64;
        let skip = (offset % size) as usize;
        if skip != 0 || out.len() as u64 % size != 0 {
            let mut whole = vec![0u8; (skip + out.len()).next_multiple_of(size as usize)];
            self.read(offset - skip as u64, &mut whole)?;
            out.copy_from_slice(&whole[skip..skip + out.len()]);
            return Ok(());
        }
        // Windows runs the requests of one handle one after another.
        let file = &self.files[self.next.fetch_add(1, Ordering::Relaxed) % self.files.len()];
        read_full(file, self.base_offset + self.segment.offset + offset, out)?;
        luks2::xts_decrypt(&self.master_key, size as usize, (offset / size) as u128, out);
        Ok(())
    }
}

fn read_full(file: &std::fs::File, mut offset: u64, mut buf: &mut [u8]) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = file.seek_read(buf, offset)?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        (offset, buf) = (offset + n as u64, &mut buf[n..]);
    }
    Ok(())
}

/// Decrypted view of a LUKS2 data segment.
pub struct LuksVolume<S: Storage> {
    storage: S,
    segment: luks2::Segment,
    master_key: Vec<u8>,
    base_offset: u64,
    /// Set by the first failed write. lwext4 ignores some journal errors, so
    /// later writes must not go on as if the failed one had reached the disk.
    failed: bool,
    /// Unmounting after a failure: lwext4 only frees its state if its writes
    /// succeed, so they are dropped. The journal on disk repairs the volume.
    discard: bool,
    /// Writes past this many bytes are refused. Set when mounting.
    size: u64,
}

impl<S: Storage> LuksVolume<S> {
    pub fn new(storage: S, segment: luks2::Segment, master_key: Vec<u8>, base_offset: u64) -> Self {
        LuksVolume { storage, segment, master_key, base_offset, failed: false, discard: false, size: 0 }
    }

    /// The whole encryption sectors that cover `[offset, offset + len)`.
    fn covering(&self, offset: u64, len: usize) -> (u64, usize) {
        let size = self.segment.sector_size as u64;
        let start = offset / size * size;
        let end = (offset + len as u64).div_ceil(size) * size;
        (start, (end - start) as usize)
    }

    fn read(&mut self, offset: u64, out: &mut [u8]) -> std::io::Result<()> {
        let (start, len) = self.covering(offset, out.len());
        let mut buf = vec![0u8; len];
        self.storage.read_at(self.base_offset + self.segment.offset + start, &mut buf)?;
        let first_sector = (start / self.segment.sector_size as u64) as u128;
        luks2::xts_decrypt(&self.master_key, self.segment.sector_size, first_sector, &mut buf);
        let skip = (offset - start) as usize;
        out.copy_from_slice(&buf[skip..skip + out.len()]);
        Ok(())
    }

    /// A superblock torn between its two sectors fails its checksum, and the
    /// journal does not cover it. So a copy goes into the boot area first, and
    /// is wiped once the real one is complete; `repair_superblock` uses it.
    fn write(&mut self, offset: u64, data: &[u8]) -> std::io::Result<()> {
        let sb = SUPERBLOCK as u64;
        if offset > sb || offset + (data.len() as u64) < 2 * sb {
            return self.write_plain(offset, data);
        }
        let data = &data[(sb - offset) as usize..];
        self.write_plain(0, &data[..SUPERBLOCK])?;
        self.write_plain(sb, data)?;
        self.write_plain(0, &[0; SUPERBLOCK])
    }

    /// Size in bytes of the ext4 volume, from its superblock.
    pub fn filesystem_size(&mut self) -> Result<u64> {
        let mut area = [0u8; 2 * SUPERBLOCK];
        self.read(0, &mut area).map_err(|_| Errno(EIO))?;
        let (boot, sb) = area.split_at(SUPERBLOCK);
        let sb = [sb, boot].into_iter().find(|sb| superblock_is_intact(sb)).ok_or(Errno(EUCLEAN))?;
        let field = |at: usize| u32::from_le_bytes(sb[at..at + 4].try_into().unwrap()) as u64;
        let is_64bit = field(96) & 0x80 != 0;
        let blocks = field(4) | if is_64bit { field(336) << 32 } else { 0 };
        blocks.checked_mul(1024 << field(24).min(6)).ok_or(Errno(EUCLEAN))
    }

    /// Finishes a superblock update that was cut short, and refuses volumes
    /// that must not be written to.
    fn repair_superblock(&mut self) -> Result<()> {
        let io = |_| Errno(EIO);
        let mut area = [0u8; 2 * SUPERBLOCK];
        self.read(0, &mut area).map_err(io)?;
        let (boot, sb) = area.split_at_mut(SUPERBLOCK);
        let uuid = 104..120;
        if !superblock_is_intact(sb) {
            if !superblock_is_intact(boot) || boot[uuid.clone()] != sb[uuid.clone()] {
                return Err(Errno(EUCLEAN));
            }
            self.write_plain(SUPERBLOCK as u64, boot).map_err(io)?;
            sb.copy_from_slice(boot);
        }
        let error_count = &sb[404..408];
        if error_count != [0; 4] {
            return Err(Errno(EUCLEAN));
        }
        if boot.iter().any(|b| *b != 0) {
            // Our copy, possibly cut short while being written or wiped.
            let written = boot[56..58] == sb[56..58] && boot[uuid.clone()] == sb[uuid];
            let half_wiped = boot[..512] == [0; 512] && boot[512..] == sb[512..];
            if !written && !half_wiped {
                return Err(Errno(ENOTSUP));
            }
            self.write_plain(0, &[0; SUPERBLOCK]).map_err(io)?;
        }
        Ok(())
    }

    fn write_plain(&mut self, offset: u64, data: &[u8]) -> std::io::Result<()> {
        if self.discard {
            return Ok(());
        }
        if self.failed {
            return Err(std::io::Error::other("an earlier write failed"));
        }
        let (start, len) = self.covering(offset, data.len());
        if start + len as u64 > self.size {
            self.failed = true;
            return Err(std::io::Error::other("write outside the file system"));
        }
        let mut buf = vec![0u8; len];
        if len != data.len() {
            self.read(start, &mut buf)?;
        }
        let skip = (offset - start) as usize;
        buf[skip..skip + data.len()].copy_from_slice(data);
        let first_sector = (start / self.segment.sector_size as u64) as u128;
        luks2::xts_encrypt(&self.master_key, self.segment.sector_size, first_sector, &mut buf);
        let result = self.storage.write_at(self.base_offset + self.segment.offset + start, &buf);
        self.failed = result.is_err();
        result
    }
}

fn superblock_is_intact(sb: &[u8]) -> bool {
    let has_checksum = u32::from_le_bytes(sb[100..104].try_into().unwrap()) & 0x400 != 0;
    sb[56..58] == [0x53, 0xEF] && (!has_checksum || sb[1020..] == crc32c(&sb[..1020]).to_le_bytes())
}

/// CRC-32C without the final inversion, as ext4 uses it.
fn crc32c(data: &[u8]) -> u32 {
    data.iter().fold(!0, |crc, byte| {
        (0..8).fold(crc ^ *byte as u32, |crc, _| (crc >> 1) ^ if crc & 1 != 0 { 0x82F6_3B78 } else { 0 })
    })
}

/// An image file or a raw disk. Write-through keeps the order of writes that
/// the journal needs, whatever cache the disk has.
pub struct FileStorage {
    file: std::fs::File,
    readers: Vec<std::fs::File>,
}

const PARALLEL_READS: usize = 4;

impl FileStorage {
    pub fn open(path: &std::path::Path) -> std::io::Result<Self> {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_WRITE_THROUGH: u32 = 0x8000_0000;
        let file = std::fs::OpenOptions::new().read(true).write(true).custom_flags(FILE_FLAG_WRITE_THROUGH).open(path)?;
        let readers = (0..PARALLEL_READS).map(|_| std::fs::File::open(path)).collect::<std::io::Result<_>>()?;
        Ok(FileStorage { file, readers })
    }

    /// Empties the disk's own cache.
    pub fn sync(&self) -> std::io::Result<()> {
        self.file.sync_all()
    }
}

impl Storage for FileStorage {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        read_full(&self.file, offset, buf)
    }

    fn read_handles(&self) -> Vec<std::fs::File> {
        self.readers.iter().filter_map(|f| f.try_clone().ok()).collect()
    }

    fn write_at(&mut self, mut offset: u64, mut data: &[u8]) -> std::io::Result<()> {
        use std::os::windows::fs::FileExt;
        while !data.is_empty() {
            let n = self.file.seek_write(data, offset)?;
            if n == 0 {
                return Err(std::io::ErrorKind::WriteZero.into());
            }
            (offset, data) = (offset + n as u64, &data[n..]);
        }
        Ok(())
    }
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Stat {
    pub size: u64,
    pub inode: u32,
    pub mode: u32,
    pub mtime: u32,
    pub links: u32,
}

impl Stat {
    pub fn is_dir(&self) -> bool {
        self.mode & 0xF000 == 0x4000
    }
}

type ReadFn = extern "C" fn(*mut c_void, *mut c_void, u64, u32) -> c_int;
type WriteFn = extern "C" fn(*mut c_void, *const c_void, u64, u32) -> c_int;
type EntryFn = extern "C" fn(*mut c_void, *const u8, u32);

unsafe extern "C" {
    fn rw_mount(read: ReadFn, write: WriteFn, user: *mut c_void, sectors: u64) -> c_int;
    fn rw_unmount() -> c_int;
    fn rw_stat(path: *const c_char, out: *mut Stat) -> c_int;
    fn rw_space(total: *mut u64, available: *mut u64) -> c_int;
    fn rw_list(path: *const c_char, entry: EntryFn, user: *mut c_void) -> c_int;
    fn rw_create(path: *const c_char, parent: *const c_char, now: u32) -> c_int;
    fn rw_mkdir(path: *const c_char, parent: *const c_char, now: u32) -> c_int;
    fn rw_read(path: *const c_char, offset: u64, buf: *mut c_void, len: usize, done: *mut usize) -> c_int;
    fn rw_write(path: *const c_char, offset: u64, buf: *const c_void, len: usize, done: *mut usize) -> c_int;
    fn rw_block_size(size: *mut u32) -> c_int;
    fn rw_map(inode: u32, block: u32, max: u32, start: *mut u64, count: *mut u32) -> c_int;
    fn rw_shrink(path: *const c_char, size: u64) -> c_int;
    fn rw_set_mtime(path: *const c_char, mtime: u32) -> c_int;
    fn rw_set_mode(path: *const c_char, mode: u32) -> c_int;
    fn rw_rename(from: *const c_char, to: *const c_char) -> c_int;
    fn rw_remove_file(path: *const c_char) -> c_int;
    fn rw_remove_dir(path: *const c_char) -> c_int;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Errno(pub c_int);

impl std::fmt::Display for Errno {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ext4 error (errno {})", self.0)
    }
}
impl std::error::Error for Errno {}

pub type Result<T> = std::result::Result<T, Errno>;

fn check(code: c_int) -> Result<()> {
    if code == 0 { Ok(()) } else { Err(Errno(code)) }
}

extern "C" fn read_cb<S: Storage>(user: *mut c_void, buf: *mut c_void, sector: u64, count: u32) -> c_int {
    // SAFETY: `user` is the volume boxed in RwFs, alive until rw_unmount, and
    // lwext4 passes a buffer of `count` sectors.
    let (volume, out) = unsafe {
        (&mut *user.cast::<LuksVolume<S>>(), std::slice::from_raw_parts_mut(buf.cast::<u8>(), count as usize * SECTOR))
    };
    volume.read(sector * SECTOR as u64, out).map_or(EIO, |()| 0)
}

extern "C" fn write_cb<S: Storage>(user: *mut c_void, buf: *const c_void, sector: u64, count: u32) -> c_int {
    // SAFETY: as in read_cb.
    let (volume, data) = unsafe {
        (&mut *user.cast::<LuksVolume<S>>(), std::slice::from_raw_parts(buf.cast::<u8>(), count as usize * SECTOR))
    };
    volume.write(sector * SECTOR as u64, data).map_or(EIO, |()| 0)
}

extern "C" fn entry_cb(user: *mut c_void, name: *const u8, len: u32) {
    // SAFETY: `user` is the Vec in RwFs::list; lwext4 passes `len` name bytes.
    let (names, name) =
        unsafe { (&mut *user.cast::<Vec<String>>(), std::slice::from_raw_parts(name, len as usize)) };
    if name != b"." && name != b".." {
        names.push(String::from_utf8_lossy(name).into_owned());
    }
}

/// lwext4 keeps its mounts in C globals: this allows a single one at a time.
static MOUNTED: Mutex<bool> = Mutex::new(false);
static FREED: Condvar = Condvar::new();

struct MountSlot;

impl MountSlot {
    fn acquire() -> Self {
        let mounted = MOUNTED.lock().unwrap();
        *FREED.wait_while(mounted, |mounted| *mounted).unwrap() = true;
        MountSlot
    }
}

impl Drop for MountSlot {
    fn drop(&mut self) {
        *MOUNTED.lock().unwrap() = false;
        FREED.notify_one();
    }
}

/// A mounted read-write volume. Paths are absolute with `/` separators.
pub struct RwFs<S: Storage> {
    volume: *mut LuksVolume<S>,
    _mount: MountSlot,
}

// SAFETY: lwext4 is not tied to a thread, and `&mut self` serialises its use.
unsafe impl<S: Storage> Send for RwFs<S> {}

impl<S: Storage> RwFs<S> {
    /// Mounts, replaying the journal first if the last session was cut short.
    pub fn mount(mut volume: LuksVolume<S>, size: u64) -> Result<Self> {
        let slot = MountSlot::acquire();
        volume.size = size;
        volume.repair_superblock()?;
        let volume = Box::into_raw(Box::new(volume));
        // SAFETY: the callbacks match the type behind `volume`, which outlives the mount.
        let code = unsafe { rw_mount(read_cb::<S>, write_cb::<S>, volume.cast(), size / SECTOR as u64) };
        if let Err(e) = check(code) {
            // SAFETY: the failed mount has dropped its use of the pointer.
            drop(unsafe { Box::from_raw(volume) });
            return Err(e);
        }
        Ok(RwFs { volume, _mount: slot })
    }

    pub fn unmount(self) -> Result<S> {
        let this = std::mem::ManuallyDrop::new(self);
        // SAFETY: `this` is never dropped, so the slot and volume are each taken
        // once. The slot is released only after lwext4 is done.
        unsafe {
            let volume = this.volume;
            (*volume).discard = (*volume).failed;
            let code = rw_unmount();
            let volume = Box::from_raw(this.volume);
            drop(std::ptr::read(&this._mount));
            check(if volume.failed { EIO } else { code })?;
            Ok(volume.storage)
        }
    }

    /// Runs one lwext4 call, reporting failed writes that it swallowed itself.
    fn call(&mut self, f: impl FnOnce() -> c_int) -> Result<()> {
        // SAFETY: no callback is running, so nothing else refers to the volume.
        if unsafe { (*self.volume).failed } {
            return Err(Errno(EIO));
        }
        let code = f();
        // SAFETY: as above.
        check(if unsafe { (*self.volume).failed } { EIO } else { code })
    }

    pub fn storage(&mut self) -> &mut S {
        // SAFETY: no callback runs while `self` is borrowed here.
        unsafe { &mut (*self.volume).storage }
    }

    pub fn stat(&mut self, path: &str) -> Result<Stat> {
        let (path, mut out) = (c_path(path), Stat::default());
        self.call(|| unsafe { rw_stat(path.as_ptr(), &mut out) })?;
        Ok(out)
    }

    /// Total and free bytes.
    pub fn space(&mut self) -> Result<(u64, u64)> {
        let (mut total, mut available) = (0, 0);
        self.call(|| unsafe { rw_space(&mut total, &mut available) })?;
        Ok((total, available))
    }

    pub fn list(&mut self, path: &str) -> Result<Vec<String>> {
        let (path, mut names) = (c_path(path), Vec::<String>::new());
        self.call(|| unsafe { rw_list(path.as_ptr(), entry_cb, (&raw mut names).cast()) })?;
        Ok(names)
    }

    pub fn create(&mut self, path: &str) -> Result<()> {
        let (parent, path) = (c_path(parent(path)), c_path(path));
        self.call(|| unsafe { rw_create(path.as_ptr(), parent.as_ptr(), now()) })
    }

    pub fn mkdir(&mut self, path: &str) -> Result<()> {
        if self.stat(path).is_ok() {
            return Err(Errno(EEXIST));
        }
        let (parent, path) = (c_path(parent(path)), c_path(path));
        self.call(|| unsafe { rw_mkdir(path.as_ptr(), parent.as_ptr(), now()) })
    }

    pub fn read(&mut self, path: &str, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let (path, mut done) = (c_path(path), 0);
        self.call(|| unsafe { rw_read(path.as_ptr(), offset, buf.as_mut_ptr().cast(), buf.len(), &mut done) })?;
        Ok(done)
    }

    /// `None` if the storage cannot be read in parallel.
    pub fn data_reader(&self) -> Option<DataReader> {
        // SAFETY: no callback runs while `self` is borrowed here.
        let volume = unsafe { &*self.volume };
        let files = volume.storage.read_handles();
        (!files.is_empty()).then(|| DataReader {
            files,
            next: AtomicUsize::new(0),
            segment: volume.segment.clone(),
            master_key: volume.master_key.clone(),
            base_offset: volume.base_offset,
        })
    }

    /// Where `count` blocks of a file are, as (blocks, first block on the volume
    /// or 0 for zeros). Valid until that file is written to or truncated.
    pub fn map(&mut self, inode: u32, mut block: u32, mut count: u32) -> Result<Vec<(u32, u64)>> {
        let mut runs: Vec<(u32, u64)> = Vec::new();
        while count > 0 {
            let (mut start, mut len) = (0, 0);
            self.call(|| unsafe { rw_map(inode, block, count, &mut start, &mut len) })?;
            let len = len.min(count);
            match runs.last_mut() {
                Some((n, first)) if (*first == 0 && start == 0) || (*first != 0 && *first + *n as u64 == start) => {
                    *n += len;
                }
                _ => runs.push((len, start)),
            }
            (block, count) = (block + len, count - len);
        }
        Ok(runs)
    }

    /// Bytes per block of the mounted volume.
    pub fn block_size(&mut self) -> Result<u64> {
        let mut size = 0;
        self.call(|| unsafe { rw_block_size(&mut size) })?;
        Ok(size as u64)
    }

    /// Writes all of `data`; a gap between the old end and `offset` becomes zeros.
    pub fn write(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<()> {
        self.grow(path, offset)?;
        self.write_existing(path, offset, data)
    }

    pub fn set_mtime(&mut self, path: &str, mtime: u32) -> Result<()> {
        let path = c_path(path);
        self.call(|| unsafe { rw_set_mtime(path.as_ptr(), mtime) })
    }

    /// Permission bits only; the file type stays.
    pub fn set_mode(&mut self, path: &str, mode: u32) -> Result<()> {
        let path = c_path(path);
        self.call(|| unsafe { rw_set_mode(path.as_ptr(), mode) })
    }

    pub fn set_len(&mut self, path: &str, size: u64) -> Result<()> {
        self.grow(path, size)?;
        let path = c_path(path);
        self.call(|| unsafe { rw_shrink(path.as_ptr(), size) })
    }

    fn grow(&mut self, path: &str, size: u64) -> Result<()> {
        let mut end = self.stat(path)?.size;
        while end < size {
            let len = (size - end).min(WRITE_CHUNK as u64);
            self.write_existing(path, end, &vec![0u8; len as usize])?;
            end += len;
        }
        Ok(())
    }

    fn write_existing(&mut self, path: &str, mut offset: u64, data: &[u8]) -> Result<()> {
        let path = c_path(path);
        for chunk in data.chunks(WRITE_CHUNK) {
            let mut done = 0;
            self.call(|| unsafe { rw_write(path.as_ptr(), offset, chunk.as_ptr().cast(), chunk.len(), &mut done) })?;
            if done != chunk.len() {
                return Err(Errno(EIO));
            }
            offset += done as u64;
        }
        Ok(())
    }

    /// Fails if `to` exists.
    pub fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        if self.stat(to).is_ok() {
            return Err(Errno(EEXIST));
        }
        let (from, to) = (c_path(from), c_path(to));
        self.call(|| unsafe { rw_rename(from.as_ptr(), to.as_ptr()) })
    }

    pub fn remove_file(&mut self, path: &str) -> Result<()> {
        let path = c_path(path);
        self.call(|| unsafe { rw_remove_file(path.as_ptr()) })
    }

    pub fn remove_dir(&mut self, path: &str) -> Result<()> {
        if !self.list(path)?.is_empty() {
            return Err(Errno(ENOTEMPTY));
        }
        let path = c_path(path);
        self.call(|| unsafe { rw_remove_dir(path.as_ptr()) })
    }
}

impl<S: Storage> Drop for RwFs<S> {
    fn drop(&mut self) {
        // SAFETY: the mount is ours (slot held) and ends here, before the volume.
        unsafe {
            (*self.volume).discard = (*self.volume).failed;
            rw_unmount();
            drop(Box::from_raw(self.volume));
        }
    }
}

/// `/a/b` as lwext4 sees it, below its mount point.
fn c_path(path: &str) -> CString {
    CString::new(format!("/m{path}")).expect("path contains a null byte")
}

fn parent(path: &str) -> &str {
    &path[..path.rfind('/').map_or(0, |i| i + 1)]
}

pub fn now() -> u32 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as u32)
}

#[cfg(test)]
pub mod tests;
