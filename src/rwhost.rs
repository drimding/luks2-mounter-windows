//! Read-write WinFsp front end for `RwFs`, behind the `write` cargo feature.
//!
//! Callbacks run under one lock, because lwext4 is single-threaded. Reading file
//! data is the exception: once lwext4 has said where the data is, threads read
//! it in parallel (see `Node::window`).
//! Windows names are matched without regard to case, as Explorer expects;
//! ext4 keeps the case they were created with.

use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockWriteGuard, Weak};

use widestring::U16CStr;
use windows::Win32::Foundation::*;
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY, INVALID_FILE_ATTRIBUTES,
};
use winfsp::constants::FspCleanupFlags;
use winfsp::filesystem::{
    DirInfo, DirMarker, FileInfo, FileSecurity, FileSystemContext, OpenFileInfo, VolumeInfo, WideNameInfo,
};
use winfsp::host::VolumeParams;
use winfsp::{FspError, U16CString};

use crate::rwfs::{DataReader, Errno, RwFs, Stat, Storage};

const FILE_DIRECTORY_FILE: u32 = 1;
/// How much of a file is located at once.
const WINDOW: u64 = 64 << 20;
const EXT4_NAME_MAX: usize = 255;
const UNIX_EPOCH_AS_FILETIME: u64 = 11_644_473_600;
const TICKS_PER_SECOND: u64 = 10_000_000;

type FspResult<T> = winfsp::Result<T>;

fn status(code: NTSTATUS) -> FspError {
    FspError::NTSTATUS(code.0)
}

impl From<Errno> for FspError {
    fn from(e: Errno) -> Self {
        status(match e.0 {
            2 => STATUS_OBJECT_NAME_NOT_FOUND,
            13 => STATUS_ACCESS_DENIED,
            17 => STATUS_OBJECT_NAME_COLLISION,
            20 => STATUS_NOT_A_DIRECTORY,
            21 => STATUS_FILE_IS_A_DIRECTORY,
            28 => STATUS_DISK_FULL,
            30 => STATUS_MEDIA_WRITE_PROTECTED,
            39 => STATUS_DIRECTORY_NOT_EMPTY,
            _ => STATUS_IO_DEVICE_ERROR,
        })
    }
}

/// An open file or directory, shared by all of its handles.
struct Node {
    state: Mutex<NodeState>,
    /// Where a part of the file is on the volume. Readers hold the lock while
    /// they read; whoever changes the file or frees its blocks takes it through
    /// `change`, which also forgets the window. Always locked after `State`.
    window: RwLock<Option<Window>>,
}

struct Window {
    /// Size as Windows sees it, and the part of it that is really on the disk.
    size: u64,
    stored: u64,
    start: u64,
    end: u64,
    block_size: u64,
    runs: Vec<(u32, u64)>,
}

impl Window {
    fn covers(&self, offset: u64, len: usize) -> bool {
        offset >= self.start && (offset + len as u64).min(self.stored) <= self.end
    }

    /// Returns the length read: shorter than `buffer` only at the end of the file.
    fn read(&self, reader: &DataReader, offset: u64, buffer: &mut [u8]) -> FspResult<u32> {
        if offset >= self.size {
            return Err(status(STATUS_END_OF_FILE));
        }
        let len = buffer.len().min((self.size - offset) as usize);
        let on_disk = len.min(self.stored.saturating_sub(offset) as usize);
        let (mut rest, zeros) = buffer[..len].split_at_mut(on_disk);
        zeros.fill(0);
        let (mut position, mut run_start) = (offset, self.start);
        for &(blocks, first) in &self.runs {
            let run_end = run_start + blocks as u64 * self.block_size;
            if position < run_end && !rest.is_empty() {
                let (part, tail) = rest.split_at_mut(rest.len().min((run_end - position) as usize));
                if first == 0 {
                    part.fill(0);
                } else {
                    let at = first * self.block_size + (position - run_start);
                    reader.read(at, part).map_err(|_| status(STATUS_IO_DEVICE_ERROR))?;
                }
                position += part.len() as u64;
                rest = tail;
            }
            run_start = run_end;
        }
        if rest.is_empty() { Ok(len as u32) } else { Err(status(STATUS_IO_DEVICE_ERROR)) }
    }
}

impl Node {
    /// Waits for readers of this file and keeps new ones out until dropped.
    fn change(&self) -> RwLockWriteGuard<'_, Option<Window>> {
        let mut window = self.window.write().unwrap_or_else(|e| e.into_inner());
        *window = None;
        window
    }
}

struct NodeState {
    /// ext4 path without a trailing slash, so the root is empty. `None` once deleted.
    path: Option<String>,
    /// Size set by Windows ahead of the data, as a copy does. The missing part
    /// is written as zeros only if nothing else fills it before the file is closed.
    reserved: u64,
}

pub struct Handle {
    node: Arc<Node>,
}

impl Handle {
    fn path(&self) -> FspResult<String> {
        self.node.state.lock().unwrap().path.clone().ok_or_else(|| status(STATUS_FILE_DELETED))
    }
    fn reserved(&self) -> u64 {
        self.node.state.lock().unwrap().reserved
    }
    fn set_reserved(&self, size: u64) {
        self.node.state.lock().unwrap().reserved = size;
    }
}

pub struct State<S: Storage> {
    fs: RwFs<S>,
    /// Per directory: case-folded name to the real one.
    names: HashMap<String, HashMap<String, String>>,
    open: HashMap<u32, Weak<Node>>,
}

impl<S: Storage> State<S> {
    pub fn into_fs(self) -> RwFs<S> {
        self.fs
    }

    fn names(&mut self, dir: &str) -> FspResult<&mut HashMap<String, String>> {
        if !self.names.contains_key(dir) {
            let names = self.fs.list(real(dir))?.into_iter().map(|n| (n.to_lowercase(), n)).collect();
            self.names.insert(dir.to_string(), names);
        }
        Ok(self.names.get_mut(dir).unwrap())
    }

    /// Existing ext4 path for a Windows path.
    fn resolve(&mut self, windows_path: &str) -> FspResult<Option<String>> {
        let mut path = String::new();
        for part in windows_path.split('\\').filter(|p| !p.is_empty()) {
            if !self.fs.stat(real(&path))?.is_dir() {
                return Ok(None);
            }
            // A name that differs only in case from another one is hidden in the
            // folded map, so an exact match has to be tried on the volume first.
            let Some(found) = self.names(&path)?.get(&part.to_lowercase()).cloned() else {
                return Ok(None);
            };
            let exact = format!("{path}/{part}");
            path = if found != part && self.fs.stat(&exact).is_ok() { exact } else { format!("{path}/{found}") };
        }
        Ok(Some(path))
    }

    /// Splits a Windows path into an existing parent directory and a valid new name.
    fn resolve_new(&mut self, windows_path: &str) -> FspResult<(String, String)> {
        let (parent, name) = windows_path.rsplit_once('\\').ok_or_else(|| status(STATUS_OBJECT_NAME_INVALID))?;
        if name.is_empty() || name.contains('/') || name.len() > EXT4_NAME_MAX {
            return Err(status(STATUS_OBJECT_NAME_INVALID));
        }
        let parent = self.resolve(parent)?.ok_or_else(|| status(STATUS_OBJECT_PATH_NOT_FOUND))?;
        Ok((parent, name.to_string()))
    }

    fn handle(&mut self, path: String, inode: u32) -> Handle {
        if let Some(node) = self.open.get(&inode).and_then(Weak::upgrade) {
            return Handle { node };
        }
        let node = Arc::new(Node { state: Mutex::new(NodeState { path: Some(path), reserved: 0 }), window: RwLock::new(None) });
        self.open.retain(|_, n| n.strong_count() > 0);
        self.open.insert(inode, Arc::downgrade(&node));
        Handle { node }
    }

    fn info(&mut self, handle: &Handle, info: &mut FileInfo) -> FspResult<()> {
        let stat = self.fs.stat(real(&handle.path()?))?;
        fill_info(&stat, handle.reserved(), info);
        Ok(())
    }

    /// Fills the window of an open file with the part around `offset`.
    fn locate(&mut self, handle: &Handle, offset: u64, len: usize) -> FspResult<()> {
        let stat = self.fs.stat(real(&handle.path()?))?;
        if !is_regular(&stat) {
            return Err(status(STATUS_ACCESS_DENIED));
        }
        let block_size = self.fs.block_size()?;
        let start = offset.min(stat.size) / block_size * block_size;
        let end = (offset + len as u64).max(start + WINDOW).min(stat.size).next_multiple_of(block_size);
        let first = u32::try_from(start / block_size).map_err(|_| status(STATUS_IO_DEVICE_ERROR))?;
        let runs = self.fs.map(stat.inode, first, (end.saturating_sub(start) / block_size) as u32)?;
        let mut window = handle.node.change();
        *window = Some(Window {
            size: stat.size.max(handle.reserved()),
            stored: stat.size,
            start,
            end: end.max(start),
            block_size,
            runs,
        });
        Ok(())
    }

    /// Writes the zeros that a size set in advance still lacks.
    fn fill_reserved(&mut self, handle: &Handle) -> FspResult<()> {
        let (path, reserved) = (handle.path()?, handle.reserved());
        if reserved > 0 {
            let _change = handle.node.change();
            if self.fs.stat(real(&path))?.size < reserved {
                self.fs.set_len(&path, reserved)?;
            }
            handle.set_reserved(0);
        }
        Ok(())
    }

    fn touch(&mut self, path: &str) -> FspResult<()> {
        Ok(self.fs.set_mtime(real(path), crate::rwfs::now())?)
    }

    fn added(&mut self, dir: &str, name: &str) -> FspResult<()> {
        self.names(dir)?.insert(name.to_lowercase(), name.to_string());
        self.touch(dir)
    }

    fn removed(&mut self, dir: &str) -> FspResult<()> {
        // Not just the one name: another that differs in case may reappear.
        self.names.remove(dir);
        self.touch(dir)
    }

    fn remove(&mut self, path: &str) -> FspResult<()> {
        let stat = self.fs.stat(path)?;
        let node = self.open.get(&stat.inode).and_then(Weak::upgrade);
        let _change = node.as_ref().map(|n| n.change());
        if stat.is_dir() {
            self.fs.remove_dir(path)?;
            self.names.remove(path);
        } else {
            self.fs.remove_file(path)?;
        }
        // The inode number can be reused at once, so the node must go now.
        if stat.is_dir() || stat.links <= 1 {
            if let Some(node) = self.open.remove(&stat.inode).and_then(|n| n.upgrade()) {
                node.state.lock().unwrap().path = None;
            }
        }
        self.removed(split(path).0)
    }

    fn move_entry(&mut self, from: &str, to: &str) -> FspResult<()> {
        self.fs.rename(from, to)?;
        let below = format!("{from}/");
        for node in self.open.values().filter_map(Weak::upgrade) {
            let mut state = node.state.lock().unwrap();
            let Some(path) = &state.path else { continue };
            if path == from {
                state.path = Some(to.to_string());
            } else if let Some(rest) = path.strip_prefix(&below) {
                state.path = Some(format!("{to}/{rest}"));
            }
        }
        self.names.retain(|dir, _| dir != from && !dir.starts_with(&below));
        let ((from_dir, _), (to_dir, name)) = (split(from), split(to));
        self.removed(from_dir)?;
        self.added(to_dir, name)
    }
}

/// The root is the empty path here, but `/` for `RwFs`.
fn real(path: &str) -> &str {
    if path.is_empty() { "/" } else { path }
}

fn split(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

fn is_regular(stat: &Stat) -> bool {
    stat.mode & 0xF000 == 0x8000
}

fn attributes(stat: &Stat) -> u32 {
    if stat.is_dir() {
        FILE_ATTRIBUTE_DIRECTORY.0
    } else if stat.mode & 0o200 == 0 || !is_regular(stat) {
        FILE_ATTRIBUTE_READONLY.0
    } else {
        FILE_ATTRIBUTE_NORMAL.0
    }
}

fn fill_info(stat: &Stat, reserved: u64, info: &mut FileInfo) {
    let time = (stat.mtime as u64 + UNIX_EPOCH_AS_FILETIME) * TICKS_PER_SECOND;
    info.file_attributes = attributes(stat);
    info.file_size = if stat.is_dir() { 0 } else { stat.size.max(reserved) };
    info.allocation_size = info.file_size.next_multiple_of(4096);
    info.creation_time = time;
    info.last_access_time = time;
    info.last_write_time = time;
    info.change_time = time;
    info.index_number = stat.inode as u64;
    info.hard_links = 0;
    info.ea_size = 0;
    info.reparse_tag = 0;
}

fn text(name: &U16CStr) -> FspResult<String> {
    name.to_string().map_err(|_| status(STATUS_OBJECT_NAME_INVALID))
}

pub struct RwHost<S: Storage> {
    state: Arc<Mutex<State<S>>>,
    reader: Option<DataReader>,
}

impl<S: Storage> RwHost<S> {
    /// Also returns the shared state, from which the caller can take the volume
    /// back and unmount it once the WinFsp host is gone.
    pub fn new(fs: RwFs<S>) -> (Self, Arc<Mutex<State<S>>>) {
        let reader = fs.data_reader();
        let state = Arc::new(Mutex::new(State { fs, names: HashMap::new(), open: HashMap::new() }));
        (RwHost { state: state.clone(), reader }, state)
    }

    fn lock(&self) -> MutexGuard<'_, State<S>> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

pub fn volume_params() -> VolumeParams {
    let created = (crate::rwfs::now() as u64 + UNIX_EPOCH_AS_FILETIME) * TICKS_PER_SECOND;
    let mut params = VolumeParams::new();
    params
        .sector_size(512)
        .sectors_per_allocation_unit(8)
        .max_component_length(255)
        .volume_creation_time(created)
        .volume_serial_number((created / TICKS_PER_SECOND) as u32)
        .filesystem_name("LUKS2-ext4")
        .case_sensitive_search(false)
        .case_preserved_names(true)
        .unicode_on_disk(true)
        // Cache in Windows, but write everything out when a file is closed.
        .file_info_timeout(u32::MAX)
        .flush_and_purge_on_cleanup(true)
        .post_cleanup_when_modified_only(true);
    params
}

impl<S: Storage> FileSystemContext for RwHost<S> {
    type FileContext = Handle;

    fn get_security_by_name(
        &self,
        file_name: &U16CStr,
        _security_descriptor: Option<&mut [c_void]>,
        _reparse_point_resolver: impl FnOnce(&U16CStr) -> Option<FileSecurity>,
    ) -> FspResult<FileSecurity> {
        let mut state = self.lock();
        let path = state.resolve(&text(file_name)?)?.ok_or_else(|| status(STATUS_OBJECT_NAME_NOT_FOUND))?;
        let stat = state.fs.stat(real(&path))?;
        Ok(FileSecurity { reparse: false, sz_security_descriptor: 0, attributes: attributes(&stat) })
    }

    fn open(
        &self,
        file_name: &U16CStr,
        _create_options: u32,
        _granted_access: u32,
        file_info: &mut OpenFileInfo,
    ) -> FspResult<Handle> {
        let mut state = self.lock();
        let path = state.resolve(&text(file_name)?)?.ok_or_else(|| status(STATUS_OBJECT_NAME_NOT_FOUND))?;
        let stat = state.fs.stat(real(&path))?;
        let handle = state.handle(path, stat.inode);
        fill_info(&stat, handle.reserved(), file_info.as_mut());
        Ok(handle)
    }

    fn close(&self, _context: Handle) {}

    fn create(
        &self,
        file_name: &U16CStr,
        create_options: u32,
        _granted_access: u32,
        _file_attributes: u32,
        _security_descriptor: Option<&[c_void]>,
        _allocation_size: u64,
        _extra_buffer: Option<&[u8]>,
        _extra_buffer_is_reparse_point: bool,
        file_info: &mut OpenFileInfo,
    ) -> FspResult<Handle> {
        let mut state = self.lock();
        let windows_path = text(file_name)?;
        let (dir, name) = state.resolve_new(&windows_path)?;
        if state.resolve(&windows_path)?.is_some() {
            return Err(status(STATUS_OBJECT_NAME_COLLISION));
        }
        let path = format!("{dir}/{name}");
        if create_options & FILE_DIRECTORY_FILE != 0 {
            state.fs.mkdir(&path)?;
        } else {
            state.fs.create(&path)?;
        }
        state.added(&dir, &name)?;
        let stat = state.fs.stat(&path)?;
        fill_info(&stat, 0, file_info.as_mut());
        Ok(state.handle(path, stat.inode))
    }

    fn cleanup(&self, context: &Handle, _file_name: Option<&U16CStr>, flags: u32) {
        let mut state = self.lock();
        // There is no way to report an error from here; a failed write also
        // makes every later operation fail.
        let Ok(path) = context.path() else { return };
        if FspCleanupFlags::FspCleanupDelete.is_flagged(flags) {
            let _ = state.remove(&path);
            return;
        }
        let _ = state.fill_reserved(context);
        if FspCleanupFlags::FspCleanupSetLastWriteTime.is_flagged(flags) {
            let _ = state.touch(&path);
        }
    }

    fn flush(&self, context: Option<&Handle>, file_info: &mut FileInfo) -> FspResult<()> {
        // Writes go straight to the disk, so only a reserved size can be pending.
        let Some(context) = context else { return Ok(()) };
        let mut state = self.lock();
        state.fill_reserved(context)?;
        state.info(context, file_info)
    }

    fn get_file_info(&self, context: &Handle, file_info: &mut FileInfo) -> FspResult<()> {
        self.lock().info(context, file_info)
    }

    fn overwrite(
        &self,
        context: &Handle,
        _file_attributes: u32,
        _replace_file_attributes: bool,
        _allocation_size: u64,
        _extra_buffer: Option<&[u8]>,
        file_info: &mut FileInfo,
    ) -> FspResult<()> {
        let mut state = self.lock();
        let path = context.path()?;
        if !is_regular(&state.fs.stat(&path)?) {
            return Err(status(STATUS_ACCESS_DENIED));
        }
        let _change = context.node.change();
        context.set_reserved(0);
        state.fs.set_len(&path, 0)?;
        state.info(context, file_info)
    }

    fn read_directory(
        &self,
        context: &Handle,
        _pattern: Option<&U16CStr>,
        marker: DirMarker,
        buffer: &mut [u8],
    ) -> FspResult<u32> {
        let mut state = self.lock();
        let dir = context.path()?;
        let mut names: Vec<(String, String)> =
            state.fs.list(real(&dir))?.into_iter().map(|n| (n.to_lowercase(), n)).collect();
        // Windows reports an empty directory without these two as an error.
        if !dir.is_empty() {
            names.extend([".", ".."].map(|n| (n.to_string(), n.to_string())));
        }
        names.sort();
        // Ordered rather than exact, as the marker may have been deleted meanwhile.
        let start = marker.inner_as_cstr().map_or(0, |m| {
            let marker = m.to_string_lossy();
            let marker = (marker.to_lowercase(), marker);
            names.partition_point(|n| *n <= marker)
        });

        let mut cursor = 0u32;
        let mut dir_info: DirInfo<255> = DirInfo::new();
        for (_, name) in &names[start..] {
            let path = match name.as_str() {
                "." => dir.clone(),
                ".." => split(&dir).0.to_string(),
                _ => format!("{dir}/{name}"),
            };
            let stat = state.fs.stat(real(&path))?;
            let reserved = match state.open.get(&stat.inode).and_then(Weak::upgrade) {
                Some(node) => node.state.lock().unwrap().reserved,
                None => 0,
            };
            dir_info.reset();
            fill_info(&stat, reserved, dir_info.file_info_mut());
            let wide = U16CString::from_str(name).map_err(|_| status(STATUS_OBJECT_NAME_INVALID))?;
            dir_info.set_name_raw(wide.as_slice())?;
            if !dir_info.append_to_buffer(buffer, &mut cursor) {
                return Ok(cursor);
            }
        }
        DirInfo::<255>::finalize_buffer(buffer, &mut cursor);
        Ok(cursor)
    }

    fn rename(
        &self,
        context: &Handle,
        _file_name: &U16CStr,
        new_file_name: &U16CStr,
        replace_if_exists: bool,
    ) -> FspResult<()> {
        let mut state = self.lock();
        let from = context.path()?;
        let windows_to = text(new_file_name)?;
        let (dir, name) = state.resolve_new(&windows_to)?;
        let to = format!("{dir}/{name}");
        if from == to {
            return Ok(());
        }
        let Some(existing) = state.resolve(&windows_to)?.filter(|path| *path != from) else {
            return state.move_entry(&from, &to);
        };
        if !replace_if_exists {
            return Err(status(STATUS_OBJECT_NAME_COLLISION));
        }
        if state.fs.stat(&existing)?.is_dir() || state.fs.stat(&from)?.is_dir() {
            return Err(status(STATUS_ACCESS_DENIED));
        }
        // Set the old file aside instead of deleting it first: whenever the
        // power goes, both the old and the new contents are still on the disk.
        let aside = (0..)
            .map(|i| format!("{dir}/.replaced-{}-{i}", crate::rwfs::now()))
            .find(|path| state.fs.stat(path).is_err())
            .unwrap();
        state.move_entry(&existing, &aside)?;
        if let Err(e) = state.move_entry(&from, &to) {
            state.move_entry(&aside, &existing)?;
            return Err(e);
        }
        state.remove(&aside)
    }

    fn set_basic_info(
        &self,
        context: &Handle,
        file_attributes: u32,
        _creation_time: u64,
        _last_access_time: u64,
        last_write_time: u64,
        _last_change_time: u64,
        file_info: &mut FileInfo,
    ) -> FspResult<()> {
        let mut state = self.lock();
        let path = context.path()?;
        let stat = state.fs.stat(real(&path))?;
        // Zero is an ordinary file here: WinFsp strips FILE_ATTRIBUTE_NORMAL.
        if file_attributes != INVALID_FILE_ATTRIBUTES && is_regular(&stat) {
            let read_only = file_attributes & FILE_ATTRIBUTE_READONLY.0 != 0;
            let mode = if read_only { stat.mode & !0o222 } else { stat.mode | 0o200 };
            if mode != stat.mode {
                state.fs.set_mode(&path, mode & 0o7777)?;
            }
        }
        if last_write_time != 0 {
            let seconds = (last_write_time / TICKS_PER_SECOND).saturating_sub(UNIX_EPOCH_AS_FILETIME);
            state.fs.set_mtime(real(&path), seconds.min(i32::MAX as u64) as u32)?;
        }
        state.info(context, file_info)
    }

    fn set_delete(&self, context: &Handle, _file_name: &U16CStr, delete_file: bool) -> FspResult<()> {
        let mut state = self.lock();
        let path = context.path()?;
        if path.is_empty() {
            return Err(status(STATUS_ACCESS_DENIED));
        }
        if delete_file && state.fs.stat(&path)?.is_dir() && !state.fs.list(&path)?.is_empty() {
            return Err(status(STATUS_DIRECTORY_NOT_EMPTY));
        }
        Ok(())
    }

    fn set_file_size(
        &self,
        context: &Handle,
        new_size: u64,
        set_allocation_size: bool,
        file_info: &mut FileInfo,
    ) -> FspResult<()> {
        let mut state = self.lock();
        let path = context.path()?;
        let stat = state.fs.stat(&path)?;
        if !is_regular(&stat) {
            return Err(status(STATUS_ACCESS_DENIED));
        }
        let _change = context.node.change();
        let size = stat.size.max(context.reserved());
        if new_size > size {
            if new_size - stat.size > state.fs.space()?.1 {
                return Err(status(STATUS_DISK_FULL));
            }
            // A larger allocation alone does not change the size of the file.
            if !set_allocation_size {
                context.set_reserved(new_size);
            }
        } else if new_size < size {
            context.set_reserved(if new_size > stat.size { new_size } else { 0 });
            if new_size < stat.size {
                state.fs.set_len(&path, new_size)?;
            }
        }
        state.info(context, file_info)
    }

    fn read(&self, context: &Handle, buffer: &mut [u8], offset: u64) -> FspResult<u32> {
        if let Some(reader) = &self.reader {
            for _ in 0..2 {
                if let Some(window) = &*context.node.window.read().unwrap_or_else(|e| e.into_inner())
                    && window.covers(offset, buffer.len())
                {
                    return window.read(reader, offset, buffer);
                }
                if self.lock().locate(context, offset, buffer.len()).is_err() {
                    break;
                }
            }
        }
        // Files without extents, and whatever else went wrong above.
        let mut state = self.lock();
        let path = context.path()?;
        let stat = state.fs.stat(&path)?;
        if !is_regular(&stat) {
            return Err(status(STATUS_ACCESS_DENIED));
        }
        let size = stat.size.max(context.reserved());
        if offset >= size {
            return Err(status(STATUS_END_OF_FILE));
        }
        let len = buffer.len().min((size - offset) as usize);
        let read = state.fs.read(&path, offset, &mut buffer[..len])?;
        buffer[read..len].fill(0);
        Ok(len as u32)
    }

    fn write(
        &self,
        context: &Handle,
        buffer: &[u8],
        offset: u64,
        write_to_eof: bool,
        constrained_io: bool,
        file_info: &mut FileInfo,
    ) -> FspResult<u32> {
        let mut state = self.lock();
        let path = context.path()?;
        let stat = state.fs.stat(&path)?;
        if !is_regular(&stat) {
            return Err(status(STATUS_ACCESS_DENIED));
        }
        let size = stat.size.max(context.reserved());
        let _change = context.node.change();
        let offset = if write_to_eof { size } else { offset };
        // Written back from the Windows cache: this must not extend the file.
        let len = if constrained_io { buffer.len().min(size.saturating_sub(offset) as usize) } else { buffer.len() };
        if len > 0 {
            state.fs.write(&path, offset, &buffer[..len])?;
        }
        state.info(context, file_info)?;
        Ok(len as u32)
    }

    fn get_volume_info(&self, out_volume_info: &mut VolumeInfo) -> FspResult<()> {
        let (total, free) = self.lock().fs.space()?;
        out_volume_info.total_size = total;
        out_volume_info.free_size = free;
        out_volume_info.set_volume_label("LUKS2");
        Ok(())
    }
}

#[cfg(test)]
mod tests;
