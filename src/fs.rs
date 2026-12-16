use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use widestring::U16CStr;
use winfsp::filesystem::{
    DirInfo, DirMarker, FileInfo, FileSecurity, FileSystemContext, OpenFileInfo, VolumeInfo, WideNameInfo,
};
use winfsp::{FspError, U16CString};
use windows::Win32::Foundation::{STATUS_OBJECT_NAME_NOT_FOUND, STATUS_NOT_A_DIRECTORY};
use windows::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_READONLY};

use crate::{ext4, luks2};

const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;

struct Node {
    inode: u64,
    is_dir: bool,
    size: u64,
    i_block: [u8; 60],
    children: Vec<(String, u64)>,
}

pub struct FileCtx {
    inode: u64,
}

pub struct Luks2Fs {
    device_file: std::fs::File,
    base_offset: u64,
    segment: luks2::Segment,
    master_key: Vec<u8>,
    sb: ext4::Superblock,
    nodes: HashMap<u64, Node>,
    /// Sorted extents per inode, filled on first read: the mount is read-only,
    /// so they never change.
    extents: Mutex<HashMap<u64, Arc<Vec<ext4::Extent>>>>,
    pub volume_label: String,
    pub superblock_summary: String,
}

impl Luks2Fs {
    pub fn mount(device_path: String, base_offset: u64, passphrase: &str) -> Result<Self, String> {
        let header = luks2::read_header(&device_path, base_offset).map_err(|e| e.to_string())?;
        let segment = header.segments.first().ok_or("the header has no data segment")?.clone();
        let master_key = luks2::try_recover_master_key(&device_path, &header, passphrase, base_offset)
            .map_err(|e| e.to_string())?
            .ok_or("the passphrase does not match any keyslot")?;

        let device_file = std::fs::File::open(&device_path).map_err(|e| e.to_string())?;

        let sb_raw = luks2::read_data_from(&device_file, &segment, &master_key, 0, 4096, base_offset)
            .map_err(|e| e.to_string())?;
        let sb_raw = &sb_raw[1024..2048];
        let sb = ext4::parse_superblock(sb_raw).map_err(|e| e.to_string())?;

        let gdt_block = ext4::group_desc_table_block(&sb);
        let gdt_size = ext4::group_desc_table_size(&sb);
        let gdt_len_aligned = (gdt_size as usize).div_ceil(segment.sector_size) * segment.sector_size;
        let gdt = luks2::read_data_from(
            &device_file,
            &segment,
            &master_key,
            gdt_block * sb.block_size,
            gdt_len_aligned,
            base_offset,
        )
        .map_err(|e| e.to_string())?;

        let mut fs = Luks2Fs {
            device_file,
            base_offset,
            segment,
            master_key,
            sb,
            nodes: HashMap::new(),
            extents: Mutex::default(),
            volume_label: "LUKS2".to_string(),
            superblock_summary: ext4::superblock_summary(sb_raw),
        };

        let mut nodes = HashMap::new();
        let root_inode = {
            let mut rb = fs.read_block_fn();
            ext4::read_inode(&fs.sb, &mut rb, &gdt, 2).map_err(|e| e.to_string())?
        };
        {
            let mut rb = fs.read_block_fn();
            build_tree(&fs.sb, &mut rb, &gdt, 2, &root_inode, &mut nodes).map_err(|e| e.to_string())?;
        }
        fs.nodes = nodes;
        Ok(fs)
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Bisection helper: same field types/shape as a real mount, but zero disk
    /// I/O — used to isolate whether callback failures come from the
    /// FileSystemContext logic itself or from doing real reads inside a callback.
    pub fn mount_fake() -> Self {
        let mut nodes = HashMap::new();
        nodes.insert(3u64, Node { inode: 3, is_dir: false, size: 13, i_block: [0; 60], children: vec![] });
        nodes.insert(4u64, Node { inode: 4, is_dir: true, size: 0, i_block: [0; 60], children: vec![] });
        nodes.insert(
            2u64,
            Node {
                inode: 2,
                is_dir: true,
                size: 0,
                i_block: [0; 60],
                children: vec![
                    ("hello.txt".to_string(), 3),
                    ("Phone video.mp4".to_string(), 3),
                    ("folder".to_string(), 4),
                ],
            },
        );
        Luks2Fs {
            device_file: std::fs::File::open("NUL").expect("the NUL device must be available"),
            base_offset: 0,
            segment: luks2::Segment { offset: 0, encryption: "aes-xts-plain64".to_string(), sector_size: 512 },
            master_key: vec![0u8; 64],
            sb: ext4::Superblock {
                block_size: 4096,
                first_data_block: 0,
                inodes_per_group: 8192,
                blocks_per_group: 32768,
                blocks_count: 244_190_000, // mimic the real ~931GB disk's block count
                inode_size: 256,
                desc_size: 64,
            },
            nodes,
            extents: Mutex::default(),
            volume_label: "LUKS2FAKE".to_string(),
            superblock_summary: String::new(),
        }
    }

    fn read_block_fn(&self) -> impl FnMut(u64) -> Result<Vec<u8>, ext4::Ext4Error> + '_ {
        move |n: u64| self.read_run(n, 1)
    }

    fn read_run(&self, first_block: u64, count: u64) -> Result<Vec<u8>, ext4::Ext4Error> {
        luks2::read_data_from(
            &self.device_file,
            &self.segment,
            &self.master_key,
            first_block * self.sb.block_size,
            (count * self.sb.block_size) as usize,
            self.base_offset,
        )
        .map_err(|e| ext4::Ext4Error::Format(e.to_string()))
    }

    fn extents(&self, node: &Node) -> Result<Arc<Vec<ext4::Extent>>, ext4::Ext4Error> {
        if let Some(extents) = self.extents.lock().unwrap().get(&node.inode) {
            return Ok(extents.clone());
        }
        let mut extents = ext4::parse_extents(&node.i_block, &mut self.read_block_fn())?;
        extents.sort_by_key(|e| e.logical_block);
        let extents = Arc::new(extents);
        self.extents.lock().unwrap().insert(node.inode, extents.clone());
        Ok(extents)
    }

    fn resolve_path(&self, path: &str) -> Option<u64> {
        let trimmed = path.trim_start_matches('\\').trim_end_matches('\\');
        let mut current = 2u64;
        if trimmed.is_empty() {
            return Some(current);
        }
        for part in trimmed.split('\\') {
            let node = self.nodes.get(&current)?;
            let (_, next) = node.children.iter().find(|(name, _)| name.eq_ignore_ascii_case(part))?;
            current = *next;
        }
        Some(current)
    }

    fn fill_file_info(&self, node: &Node, info: &mut FileInfo) {
        info.file_attributes =
            if node.is_dir { FILE_ATTRIBUTE_DIRECTORY.0 } else { FILE_ATTRIBUTE_READONLY.0 | FILE_ATTRIBUTE_NORMAL };
        info.file_size = node.size;
        info.allocation_size = node.size.div_ceil(self.sb.block_size) * self.sb.block_size;
        info.creation_time = 0;
        info.last_access_time = 0;
        info.last_write_time = 0;
        info.change_time = 0;
        info.index_number = node.inode;
        info.hard_links = 0;
        info.ea_size = 0;
        info.reparse_tag = 0;
    }
}

fn build_tree(
    sb: &ext4::Superblock,
    read_block: &mut ext4::ReadBlock,
    gdt: &[u8],
    inode_num: u64,
    inode: &ext4::Inode,
    nodes: &mut HashMap<u64, Node>,
) -> Result<(), ext4::Ext4Error> {
    let mut children = Vec::new();
    if inode.is_dir() {
        for entry in ext4::list_dir(read_block, inode)? {
            children.push((entry.name.clone(), entry.inode as u64));
            let child_inode = ext4::read_inode(sb, read_block, gdt, entry.inode as u64)?;
            if entry.file_type == ext4::FT_DIR {
                build_tree(sb, read_block, gdt, entry.inode as u64, &child_inode, nodes)?;
            } else {
                nodes.insert(
                    entry.inode as u64,
                    Node {
                        inode: entry.inode as u64,
                        is_dir: false,
                        size: child_inode.size,
                        i_block: child_inode.i_block,
                        children: vec![],
                    },
                );
            }
        }
    }
    nodes.insert(
        inode_num,
        Node { inode: inode_num, is_dir: inode.is_dir(), size: inode.size, i_block: inode.i_block, children },
    );
    Ok(())
}

impl FileSystemContext for Luks2Fs {
    type FileContext = FileCtx;

    fn get_security_by_name(
        &self,
        file_name: &U16CStr,
        _security_descriptor: Option<&mut [std::ffi::c_void]>,
        _reparse_point_resolver: impl FnOnce(&U16CStr) -> Option<FileSecurity>,
    ) -> winfsp::Result<FileSecurity> {
        let path = file_name.to_string_lossy();
        eprintln!("[get_security_by_name] {path:?}");
        let inode = self.resolve_path(&path).ok_or_else(|| {
            eprintln!("[get_security_by_name] NOT FOUND: {path:?}");
            FspError::NTSTATUS(STATUS_OBJECT_NAME_NOT_FOUND.0)
        })?;
        let node = &self.nodes[&inode];
        Ok(FileSecurity {
            reparse: false,
            sz_security_descriptor: 0,
            attributes: if node.is_dir {
                FILE_ATTRIBUTE_DIRECTORY.0
            } else {
                FILE_ATTRIBUTE_READONLY.0 | FILE_ATTRIBUTE_NORMAL
            },
        })
    }

    fn open(
        &self,
        file_name: &U16CStr,
        _create_options: u32,
        _granted_access: u32,
        file_info: &mut OpenFileInfo,
    ) -> winfsp::Result<Self::FileContext> {
        let path = file_name.to_string_lossy();
        eprintln!("[open] {path:?}");
        let inode = self.resolve_path(&path).ok_or_else(|| {
            eprintln!("[open] NOT FOUND: {path:?}");
            FspError::NTSTATUS(STATUS_OBJECT_NAME_NOT_FOUND.0)
        })?;
        let node = &self.nodes[&inode];
        self.fill_file_info(node, file_info.as_mut());
        Ok(FileCtx { inode })
    }

    fn close(&self, _context: Self::FileContext) {}

    fn get_file_info(&self, context: &Self::FileContext, file_info: &mut FileInfo) -> winfsp::Result<()> {
        let node = &self.nodes[&context.inode];
        self.fill_file_info(node, file_info);
        Ok(())
    }

    fn read(&self, context: &Self::FileContext, buffer: &mut [u8], offset: u64) -> winfsp::Result<u32> {
        let node = &self.nodes[&context.inode];
        if node.is_dir {
            return Err(FspError::NTSTATUS(STATUS_NOT_A_DIRECTORY.0));
        }
        let to_fsp = |e: ext4::Ext4Error| FspError::from(std::io::Error::other(e.to_string()));
        let extents = self.extents(node).map_err(to_fsp)?;
        let mut read_run = |first, count| self.read_run(first, count);
        let data =
            ext4::read_file_range(&extents, node.size, &mut read_run, self.sb.block_size, offset, buffer.len())
                .map_err(to_fsp)?;
        buffer[..data.len()].copy_from_slice(&data);
        Ok(data.len() as u32)
    }

    fn read_directory(
        &self,
        context: &Self::FileContext,
        _pattern: Option<&U16CStr>,
        marker: DirMarker,
        buffer: &mut [u8],
    ) -> winfsp::Result<u32> {
        let node = &self.nodes[&context.inode];
        let mut cursor = 0u32;
        let mut dir_info: DirInfo<255> = DirInfo::new();

        let mut sorted_children: Vec<&(String, u64)> = node.children.iter().collect();
        sorted_children.sort_by(|a, b| a.0.to_lowercase().cmp(&b.0.to_lowercase()));

        let marker_name = marker.inner_as_cstr().map(|m| m.to_string_lossy());
        let start_index = match &marker_name {
            None => 0,
            Some(m) => sorted_children.iter().position(|(name, _)| name == m).map(|i| i + 1).unwrap_or(0),
        };

        for (name, inode_num) in &sorted_children[start_index..] {
            let child = &self.nodes[inode_num];
            dir_info.reset();
            self.fill_file_info(child, dir_info.file_info_mut());
            let wide = U16CString::from_str(name).map_err(|_| FspError::NTSTATUS(STATUS_OBJECT_NAME_NOT_FOUND.0))?;
            dir_info.set_name_raw(wide.as_slice())?;
            if !dir_info.append_to_buffer(buffer, &mut cursor) {
                return Ok(cursor);
            }
        }
        DirInfo::<255>::finalize_buffer(buffer, &mut cursor);
        Ok(cursor)
    }

    fn get_volume_info(&self, out_volume_info: &mut VolumeInfo) -> winfsp::Result<()> {
        eprintln!("[get_volume_info]");
        out_volume_info.total_size = self.sb.blocks_count * self.sb.block_size;
        out_volume_info.free_size = 0; // read-only mount
        out_volume_info.set_volume_label(&self.volume_label);
        Ok(())
    }
}
