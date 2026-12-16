//! Trivial one-file filesystem used only to isolate whether mount failures
//! are caused by Luks2Fs-specific logic or something more fundamental in how
//! this project calls FileSystemHost.

use widestring::U16CStr;
use winfsp::filesystem::{DirInfo, DirMarker, FileInfo, FileSecurity, FileSystemContext, OpenFileInfo, VolumeInfo, WideNameInfo};
use winfsp::{FspError, U16CString};
use windows::Win32::Foundation::STATUS_OBJECT_NAME_NOT_FOUND;
use windows::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_READONLY};

const CONTENT: &[u8] = b"Hello, World!";

pub struct TestFs;

pub struct TestCtx {
    is_root: bool,
}

fn fill_root(info: &mut FileInfo) {
    info.file_attributes = FILE_ATTRIBUTE_DIRECTORY.0;
    info.file_size = 0;
    info.allocation_size = 0;
    info.index_number = 1;
}

fn fill_file(info: &mut FileInfo) {
    info.file_attributes = FILE_ATTRIBUTE_READONLY.0;
    info.file_size = CONTENT.len() as u64;
    info.allocation_size = 512;
    info.index_number = 2;
}

impl FileSystemContext for TestFs {
    type FileContext = TestCtx;

    fn get_security_by_name(
        &self,
        file_name: &U16CStr,
        _security_descriptor: Option<&mut [std::ffi::c_void]>,
        _reparse_point_resolver: impl FnOnce(&U16CStr) -> Option<FileSecurity>,
    ) -> winfsp::Result<FileSecurity> {
        let path = file_name.to_string_lossy();
        eprintln!("[testfs get_security_by_name] {path:?}");
        let trimmed = path.trim_start_matches('\\').trim_end_matches('\\');
        if trimmed.is_empty() {
            return Ok(FileSecurity { reparse: false, sz_security_descriptor: 0, attributes: FILE_ATTRIBUTE_DIRECTORY.0 });
        }
        if trimmed.eq_ignore_ascii_case("hello.txt") {
            return Ok(FileSecurity { reparse: false, sz_security_descriptor: 0, attributes: FILE_ATTRIBUTE_READONLY.0 });
        }
        Err(FspError::NTSTATUS(STATUS_OBJECT_NAME_NOT_FOUND.0))
    }

    fn open(
        &self,
        file_name: &U16CStr,
        _create_options: u32,
        _granted_access: u32,
        file_info: &mut OpenFileInfo,
    ) -> winfsp::Result<Self::FileContext> {
        let path = file_name.to_string_lossy();
        eprintln!("[testfs open] {path:?}");
        let trimmed = path.trim_start_matches('\\').trim_end_matches('\\');
        if trimmed.is_empty() {
            fill_root(file_info.as_mut());
            return Ok(TestCtx { is_root: true });
        }
        if trimmed.eq_ignore_ascii_case("hello.txt") {
            fill_file(file_info.as_mut());
            return Ok(TestCtx { is_root: false });
        }
        Err(FspError::NTSTATUS(STATUS_OBJECT_NAME_NOT_FOUND.0))
    }

    fn close(&self, _context: Self::FileContext) {
        eprintln!("[testfs close]");
    }

    fn get_file_info(&self, context: &Self::FileContext, file_info: &mut FileInfo) -> winfsp::Result<()> {
        eprintln!("[testfs get_file_info] is_root={}", context.is_root);
        if context.is_root {
            fill_root(file_info);
        } else {
            fill_file(file_info);
        }
        Ok(())
    }

    fn read(&self, _context: &Self::FileContext, buffer: &mut [u8], offset: u64) -> winfsp::Result<u32> {
        eprintln!("[testfs read] offset={offset}");
        let offset = offset as usize;
        if offset >= CONTENT.len() {
            return Ok(0);
        }
        let end = (offset + buffer.len()).min(CONTENT.len());
        let len = end - offset;
        buffer[..len].copy_from_slice(&CONTENT[offset..end]);
        Ok(len as u32)
    }

    fn read_directory(
        &self,
        _context: &Self::FileContext,
        _pattern: Option<&U16CStr>,
        marker: DirMarker,
        buffer: &mut [u8],
    ) -> winfsp::Result<u32> {
        eprintln!("[testfs read_directory]");
        let mut cursor = 0u32;
        if marker.is_none() {
            let mut dir_info: DirInfo<255> = DirInfo::new();
            fill_file(dir_info.file_info_mut());
            let wide = U16CString::from_str("hello.txt").unwrap();
            dir_info.set_name_raw(wide.as_slice())?;
            dir_info.append_to_buffer(buffer, &mut cursor);
        }
        DirInfo::<255>::finalize_buffer(buffer, &mut cursor);
        Ok(cursor)
    }

    fn get_volume_info(&self, out_volume_info: &mut VolumeInfo) -> winfsp::Result<()> {
        eprintln!("[testfs get_volume_info]");
        out_volume_info.total_size = 1024 * 1024;
        out_volume_info.free_size = 0;
        out_volume_info.set_volume_label("TESTFS");
        Ok(())
    }
}
