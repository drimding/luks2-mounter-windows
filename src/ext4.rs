//! Minimal read-only ext4 parser: just enough to walk directories and pull
//! one file's extents. No writes, no journal replay.

pub const EXT4_MAGIC: u16 = 0xEF53;
pub const EXTENT_MAGIC: u16 = 0xF30A;

pub const S_IFDIR: u16 = 0x4000;
pub const S_IFREG: u16 = 0x8000;
pub const S_IFMT: u16 = 0xF000;

pub const EXT4_EXTENTS_FL: u32 = 0x80000;

pub const INCOMPAT_FILETYPE: u32 = 0x2;
pub const INCOMPAT_EXTENTS: u32 = 0x40;
pub const INCOMPAT_64BIT: u32 = 0x80;

pub const FT_REG: u8 = 1;
pub const FT_DIR: u8 = 2;

#[derive(Debug)]
pub enum Ext4Error {
    Io(std::io::Error),
    Format(String),
}
impl std::fmt::Display for Ext4Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Ext4Error::Io(e) => write!(f, "IO error: {e}"),
            Ext4Error::Format(s) => write!(f, "ext4 format error: {s}"),
        }
    }
}
impl std::error::Error for Ext4Error {}
impl From<std::io::Error> for Ext4Error {
    fn from(e: std::io::Error) -> Self {
        Ext4Error::Io(e)
    }
}

pub type ReadBlock<'a> = dyn FnMut(u64) -> Result<Vec<u8>, Ext4Error> + 'a;

#[derive(Debug, Clone, Copy)]
pub struct Superblock {
    pub block_size: u64,
    pub first_data_block: u32,
    pub inodes_per_group: u32,
    pub blocks_per_group: u32,
    pub blocks_count: u64,
    pub inode_size: u16,
    pub desc_size: u16,
}

fn u16le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
}
fn u32le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

pub fn parse_superblock(raw: &[u8]) -> Result<Superblock, Ext4Error> {
    if raw.len() < 264 {
        return Err(Ext4Error::Format("superblock buffer is too short".into()));
    }
    let magic = u16le(raw, 56);
    if magic != EXT4_MAGIC {
        return Err(Ext4Error::Format(format!(
            "not an ext4 superblock: magic=0x{magic:04x}, expected 0x{EXT4_MAGIC:04x}"
        )));
    }

    let blocks_lo = u32le(raw, 4) as u64;
    let first_data_block = u32le(raw, 20);
    let log_block_size = u32le(raw, 24);
    let blocks_per_group = u32le(raw, 32);
    let inodes_per_group = u32le(raw, 40);
    let inode_size = u16le(raw, 88);
    let feature_incompat = u32le(raw, 96);
    let desc_size_raw = u16le(raw, 254);
    let blocks_hi = if raw.len() >= 340 { u32le(raw, 336) as u64 } else { 0 };

    if feature_incompat & INCOMPAT_EXTENTS == 0 {
        return Err(Ext4Error::Format("file systems without extents are not supported".into()));
    }
    if feature_incompat & INCOMPAT_FILETYPE == 0 {
        return Err(Ext4Error::Format("file systems without filetype in directories are not supported".into()));
    }
    let is_64bit = feature_incompat & INCOMPAT_64BIT != 0;

    Ok(Superblock {
        block_size: 1024u64 << log_block_size,
        first_data_block,
        inodes_per_group,
        blocks_per_group,
        blocks_count: (blocks_hi << 32) | blocks_lo,
        inode_size: if inode_size == 0 { 128 } else { inode_size },
        desc_size: if is_64bit && desc_size_raw != 0 { desc_size_raw } else { 32 },
    })
}

/// Feature flags and health fields of a superblock, for the service log: they
/// decide whether a write-capable ext4 library could handle this volume.
pub fn superblock_summary(raw: &[u8]) -> String {
    format!(
        "compat=0x{:x} incompat=0x{:x} ro_compat=0x{:x} state=0x{:x} errors={}",
        u32le(raw, 92),
        u32le(raw, 96),
        u32le(raw, 100),
        u16le(raw, 58),
        u32le(raw, 404),
    )
}

pub fn group_desc_table_block(sb: &Superblock) -> u64 {
    sb.first_data_block as u64 + 1
}

pub fn group_desc_table_size(sb: &Superblock) -> u64 {
    let num_groups = sb.blocks_count.div_ceil(sb.blocks_per_group as u64);
    num_groups * sb.desc_size as u64
}

pub fn inode_table_block(sb: &Superblock, group_desc: &[u8]) -> u64 {
    let lo = u32le(group_desc, 8) as u64;
    let hi = if sb.desc_size >= 64 { u32le(group_desc, 40) as u64 } else { 0 };
    (hi << 32) | lo
}

#[derive(Debug, Clone)]
pub struct Inode {
    pub mode: u16,
    pub size: u64,
    pub i_block: [u8; 60],
}

impl Inode {
    pub fn is_dir(&self) -> bool {
        (self.mode & S_IFMT) == S_IFDIR
    }
    pub fn is_regular(&self) -> bool {
        (self.mode & S_IFMT) == S_IFREG
    }
}

pub fn parse_inode(raw: &[u8]) -> Inode {
    let mode = u16le(raw, 0);
    let size_lo = u32le(raw, 4) as u64;
    let size_hi = u32le(raw, 108) as u64;
    let mut i_block = [0u8; 60];
    i_block.copy_from_slice(&raw[40..100]);
    Inode { mode, size: (size_hi << 32) | size_lo, i_block }
}

pub fn read_inode(
    sb: &Superblock,
    read_block: &mut ReadBlock,
    group_desc_table: &[u8],
    inode_num: u64,
) -> Result<Inode, Ext4Error> {
    let index = inode_num - 1;
    let group = index / sb.inodes_per_group as u64;
    let index_in_group = index % sb.inodes_per_group as u64;

    let desc_offset = (group * sb.desc_size as u64) as usize;
    let group_desc = &group_desc_table[desc_offset..desc_offset + sb.desc_size as usize];
    let table_block = inode_table_block(sb, group_desc);

    let byte_offset = index_in_group * sb.inode_size as u64;
    let block = read_block(table_block + byte_offset / sb.block_size)?;
    let offset_in_block = (byte_offset % sb.block_size) as usize;
    Ok(parse_inode(&block[offset_in_block..offset_in_block + sb.inode_size as usize]))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extent {
    pub logical_block: u32,
    pub physical_block: u64,
    pub length: u32,
}

pub fn parse_extents(i_block: &[u8], read_block: &mut ReadBlock) -> Result<Vec<Extent>, Ext4Error> {
    parse_extent_node(i_block, read_block)
}

fn parse_extent_node(node: &[u8], read_block: &mut ReadBlock) -> Result<Vec<Extent>, Ext4Error> {
    let magic = u16le(node, 0);
    let entries = u16le(node, 2) as usize;
    let depth = u16le(node, 6);
    if magic != EXTENT_MAGIC {
        return Err(Ext4Error::Format(format!(
            "not an extent tree: magic=0x{magic:04x}, expected 0x{EXTENT_MAGIC:04x}"
        )));
    }

    let mut result = Vec::new();
    if depth == 0 {
        for i in 0..entries {
            let off = 12 + i * 12;
            let block = u32le(node, off);
            let mut length = u32le(node, off + 4) & 0xFFFF; // ee_len is u16
            let start_hi = (u32le(node, off + 4) >> 16) as u64; // ee_start_hi is u16
            let start_lo = u32le(node, off + 8) as u64;
            if length > 32768 {
                length -= 32768; // uninitialized-extent marker bit
            }
            result.push(Extent {
                logical_block: block,
                physical_block: (start_hi << 32) | start_lo,
                length,
            });
        }
    } else {
        for i in 0..entries {
            let off = 12 + i * 12;
            let leaf_lo = u32le(node, off + 4) as u64;
            let leaf_hi = (u32le(node, off + 8) & 0xFFFF) as u64; // ei_leaf_hi is u16
            let child = read_block((leaf_hi << 32) | leaf_lo)?;
            result.extend(parse_extent_node(&child, read_block)?);
        }
    }
    Ok(result)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    pub inode: u32,
    pub name: String,
    pub file_type: u8,
}

pub fn parse_directory_block(block: &[u8]) -> Vec<DirEntry> {
    let mut entries = Vec::new();
    let mut pos = 0usize;
    while pos + 8 <= block.len() {
        let inode = u32le(block, pos);
        let rec_len = u16le(block, pos + 4) as usize;
        let name_len = block[pos + 6] as usize;
        let file_type = block[pos + 7];
        if rec_len == 0 {
            break;
        }
        if inode != 0 && name_len > 0 && pos + 8 + name_len <= block.len() {
            let name = String::from_utf8_lossy(&block[pos + 8..pos + 8 + name_len]).to_string();
            if name != "." && name != ".." {
                entries.push(DirEntry { inode, name, file_type });
            }
        }
        pos += rec_len;
    }
    entries
}

/// Reads `count` physically contiguous blocks starting at the given block.
pub type ReadRun<'a> = dyn FnMut(u64, u64) -> Result<Vec<u8>, Ext4Error> + 'a;

/// Reads an arbitrary byte range [offset, offset+length) of a regular file's
/// content, decrypting only the blocks that range actually touches. Physically
/// contiguous blocks are fetched with a single `read_run` call: one device
/// request per block is what limits throughput on USB disks. Blocks with no
/// covering extent are sparse holes and read back as zeros.
///
/// `extents` must be sorted by logical block (see `parse_extents`).
pub fn read_file_range(
    extents: &[Extent],
    file_size: u64,
    read_run: &mut ReadRun,
    block_size: u64,
    offset: u64,
    length: usize,
) -> Result<Vec<u8>, Ext4Error> {
    let end = offset.saturating_add(length as u64).min(file_size);
    if offset >= end {
        return Ok(Vec::new());
    }

    let end_block = (end - 1) / block_size + 1; // exclusive
    let mut block = offset / block_size;
    let mut out = Vec::with_capacity((end - offset) as usize);
    while block < end_block {
        // First extent ending after `block`: it either covers it or follows a hole.
        let next = extents.partition_point(|e| e.logical_block as u64 + e.length as u64 <= block);
        let (physical, run_end) = match extents.get(next) {
            Some(e) if e.logical_block as u64 <= block => (
                Some(e.physical_block + (block - e.logical_block as u64)),
                end_block.min(e.logical_block as u64 + e.length as u64),
            ),
            Some(e) => (None, end_block.min(e.logical_block as u64)),
            None => (None, end_block),
        };

        let run_start_byte = block * block_size;
        let slice_start = offset.saturating_sub(run_start_byte) as usize;
        let slice_end = (end.min(run_end * block_size) - run_start_byte) as usize;
        match physical {
            Some(physical) => {
                let data = read_run(physical, run_end - block)?;
                out.extend_from_slice(&data[slice_start..slice_end]);
            }
            None => out.resize(out.len() + slice_end - slice_start, 0), // sparse hole
        }
        block = run_end;
    }
    Ok(out)
}

/// Reads every block belonging to an inode's extents, in logical order, one
/// block at a time — mirrors the Python generator. Directory entries never
/// span block boundaries, so callers that need that (list_dir) must parse
/// each block independently rather than a concatenated buffer.
pub fn read_inode_blocks(inode: &Inode, read_block: &mut ReadBlock) -> Result<Vec<Vec<u8>>, Ext4Error> {
    let mut extents = parse_extents(&inode.i_block, read_block)?;
    extents.sort_by_key(|e| e.logical_block);
    let mut out = Vec::new();
    for extent in extents {
        for i in 0..extent.length as u64 {
            out.push(read_block(extent.physical_block + i)?);
        }
    }
    Ok(out)
}

pub fn list_dir(
    read_block: &mut ReadBlock,
    dir_inode: &Inode,
) -> Result<Vec<DirEntry>, Ext4Error> {
    if !dir_inode.is_dir() {
        return Err(Ext4Error::Format("inode is not a directory".into()));
    }
    // An indexed (htree) directory reads the same way: its index blocks are
    // laid out as unused entries, for readers that know nothing of the index.
    let mut entries = Vec::new();
    for block in read_inode_blocks(dir_inode, read_block)? {
        entries.extend(parse_directory_block(&block));
    }
    Ok(entries)
}

pub fn walk_files(
    sb: &Superblock,
    read_block: &mut ReadBlock,
    group_desc_table: &[u8],
    dir_inode: &Inode,
    prefix: &str,
    out: &mut Vec<(String, u64)>,
) -> Result<(), Ext4Error> {
    for entry in list_dir(read_block, dir_inode)? {
        let path = format!("{prefix}/{}", entry.name);
        if entry.file_type == FT_DIR {
            let child = read_inode(sb, read_block, group_desc_table, entry.inode as u64)?;
            walk_files(sb, read_block, group_desc_table, &child, &path, out)?;
        } else if entry.file_type == FT_REG {
            out.push((path, entry.inode as u64));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_superblock_bytes(log_block_size: u32, desc_size: u16, feature_incompat: u32) -> Vec<u8> {
        let mut buf = vec![0u8; 1024];
        buf[4..8].copy_from_slice(&1000u32.to_le_bytes()); // blocks_count_lo
        buf[20..24].copy_from_slice(&0u32.to_le_bytes()); // first_data_block
        buf[24..28].copy_from_slice(&log_block_size.to_le_bytes());
        buf[32..36].copy_from_slice(&32768u32.to_le_bytes()); // blocks_per_group
        buf[40..44].copy_from_slice(&8192u32.to_le_bytes()); // inodes_per_group
        buf[56..58].copy_from_slice(&EXT4_MAGIC.to_le_bytes());
        buf[88..90].copy_from_slice(&256u16.to_le_bytes()); // inode_size
        buf[96..100].copy_from_slice(&feature_incompat.to_le_bytes());
        buf[254..256].copy_from_slice(&desc_size.to_le_bytes());
        buf
    }

    #[test]
    fn parse_superblock_basic() {
        let raw = make_superblock_bytes(2, 64, INCOMPAT_EXTENTS | INCOMPAT_FILETYPE | INCOMPAT_64BIT);
        let sb = parse_superblock(&raw).unwrap();
        assert_eq!(sb.block_size, 4096);
        assert_eq!(sb.inode_size, 256);
        assert_eq!(sb.desc_size, 64);
        assert_eq!(sb.blocks_per_group, 32768);
        assert_eq!(sb.inodes_per_group, 8192);
        assert_eq!(sb.blocks_count, 1000);
    }

    #[test]
    fn parse_superblock_rejects_bad_magic() {
        let raw = vec![0u8; 1024];
        assert!(parse_superblock(&raw).is_err());
    }

    #[test]
    fn parse_superblock_desc_size_ignored_when_not_64bit() {
        let raw = make_superblock_bytes(2, 64, INCOMPAT_EXTENTS | INCOMPAT_FILETYPE);
        assert_eq!(parse_superblock(&raw).unwrap().desc_size, 32);
    }

    #[test]
    fn inode_table_block_64byte_descriptor() {
        let mut desc = vec![0u8; 64];
        desc[8..12].copy_from_slice(&0x1234u32.to_le_bytes());
        desc[40..44].copy_from_slice(&0x1u32.to_le_bytes());
        let sb = Superblock {
            block_size: 4096,
            first_data_block: 0,
            inodes_per_group: 8192,
            blocks_per_group: 32768,
            blocks_count: 1000,
            inode_size: 256,
            desc_size: 64,
        };
        assert_eq!(inode_table_block(&sb, &desc), (0x1u64 << 32) | 0x1234);
    }

    #[test]
    fn inode_table_block_32byte_descriptor() {
        let mut desc = vec![0u8; 32];
        desc[8..12].copy_from_slice(&0x99u32.to_le_bytes());
        let sb = Superblock {
            block_size: 4096,
            first_data_block: 0,
            inodes_per_group: 8192,
            blocks_per_group: 32768,
            blocks_count: 1000,
            inode_size: 256,
            desc_size: 32,
        };
        assert_eq!(inode_table_block(&sb, &desc), 0x99);
    }

    #[test]
    fn parse_inode_regular_file() {
        let mut raw = vec![0u8; 256];
        raw[0..2].copy_from_slice(&(S_IFREG | 0o644).to_le_bytes());
        raw[4..8].copy_from_slice(&0xAABBCCDDu32.to_le_bytes());
        raw[32..36].copy_from_slice(&EXT4_EXTENTS_FL.to_le_bytes());
        raw[108..112].copy_from_slice(&0x1u32.to_le_bytes());
        let inode = parse_inode(&raw);
        assert!(inode.is_regular());
        assert!(!inode.is_dir());
        assert_eq!(inode.size, (0x1u64 << 32) | 0xAABBCCDD);
    }

    #[test]
    fn parse_extents_leaf_entries() {
        let mut node = vec![0u8; 60];
        node[0..2].copy_from_slice(&EXTENT_MAGIC.to_le_bytes());
        node[2..4].copy_from_slice(&2u16.to_le_bytes()); // entries
        node[6..8].copy_from_slice(&0u16.to_le_bytes()); // depth
        // entry 0: logical=0, len=10, start=500
        node[12..16].copy_from_slice(&0u32.to_le_bytes());
        node[16..18].copy_from_slice(&10u16.to_le_bytes());
        node[18..20].copy_from_slice(&0u16.to_le_bytes());
        node[20..24].copy_from_slice(&500u32.to_le_bytes());
        // entry 1: logical=10, len=5, start=700
        node[24..28].copy_from_slice(&10u32.to_le_bytes());
        node[28..30].copy_from_slice(&5u16.to_le_bytes());
        node[30..32].copy_from_slice(&0u16.to_le_bytes());
        node[32..36].copy_from_slice(&700u32.to_le_bytes());

        let mut read_block = |_n: u64| -> Result<Vec<u8>, Ext4Error> { Ok(vec![]) };
        let extents = parse_extents(&node, &mut read_block).unwrap();
        assert_eq!(
            extents,
            vec![
                Extent { logical_block: 0, physical_block: 500, length: 10 },
                Extent { logical_block: 10, physical_block: 700, length: 5 },
            ]
        );
    }

    #[test]
    fn parse_extents_index_node_recurses_into_child_block() {
        let mut leaf = vec![0u8; 60];
        leaf[0..2].copy_from_slice(&EXTENT_MAGIC.to_le_bytes());
        leaf[2..4].copy_from_slice(&1u16.to_le_bytes());
        leaf[6..8].copy_from_slice(&0u16.to_le_bytes());
        leaf[12..16].copy_from_slice(&0u32.to_le_bytes());
        leaf[16..18].copy_from_slice(&3u16.to_le_bytes());
        leaf[18..20].copy_from_slice(&0u16.to_le_bytes());
        leaf[20..24].copy_from_slice(&900u32.to_le_bytes());

        let mut root = vec![0u8; 60];
        root[0..2].copy_from_slice(&EXTENT_MAGIC.to_le_bytes());
        root[2..4].copy_from_slice(&1u16.to_le_bytes());
        root[6..8].copy_from_slice(&1u16.to_le_bytes()); // depth=1
        root[12..16].copy_from_slice(&0u32.to_le_bytes()); // ei_block
        root[16..20].copy_from_slice(&42u32.to_le_bytes()); // ei_leaf_lo
        root[20..22].copy_from_slice(&0u16.to_le_bytes()); // ei_leaf_hi

        let leaf_clone = leaf.clone();
        let mut read_block = move |n: u64| -> Result<Vec<u8>, Ext4Error> {
            assert_eq!(n, 42);
            Ok(leaf_clone.clone())
        };
        let extents = parse_extents(&root, &mut read_block).unwrap();
        assert_eq!(extents, vec![Extent { logical_block: 0, physical_block: 900, length: 3 }]);
    }

    #[test]
    fn parse_extents_rejects_bad_magic() {
        let node = vec![0u8; 60];
        let mut read_block = |_n: u64| -> Result<Vec<u8>, Ext4Error> { Ok(vec![]) };
        assert!(parse_extents(&node, &mut read_block).is_err());
    }

    #[test]
    fn parse_directory_block_skips_dot_entries() {
        let mut block = vec![0u8; 64];
        block[0..4].copy_from_slice(&2u32.to_le_bytes());
        block[4..6].copy_from_slice(&12u16.to_le_bytes());
        block[6] = 1;
        block[7] = FT_DIR;
        block[8] = b'.';

        block[12..16].copy_from_slice(&5u32.to_le_bytes());
        block[16..18].copy_from_slice(&52u16.to_le_bytes());
        block[18] = 5;
        block[19] = FT_REG;
        block[20..25].copy_from_slice(b"a.mp4");

        let entries = parse_directory_block(&block);
        assert_eq!(entries, vec![DirEntry { inode: 5, name: "a.mp4".to_string(), file_type: FT_REG }]);
    }

    fn extent(logical_block: u32, physical_block: u64, length: u32) -> Extent {
        Extent { logical_block, physical_block, length }
    }

    #[test]
    fn read_file_range_reads_contiguous_blocks_in_one_call() {
        let mut calls = Vec::new();
        let mut read_run = |n: u64, count: u64| -> Result<Vec<u8>, Ext4Error> {
            calls.push((n, count));
            Ok([[b'A'; 16], [b'B'; 16]].concat())
        };
        // Offset 12, length 8 -> last 4 bytes of block 0, first 4 of block 1.
        let data = read_file_range(&[extent(0, 100, 2)], 32, &mut read_run, 16, 12, 8).unwrap();
        assert_eq!(data, b"AAAABBBB");
        assert_eq!(calls, vec![(100, 2)]);
    }

    #[test]
    fn read_file_range_clamps_to_inode_size() {
        let mut read_run = |_n: u64, count: u64| Ok(vec![b'X'; 16 * count as usize]);
        let data = read_file_range(&[extent(0, 200, 1)], 10, &mut read_run, 16, 5, 100).unwrap();
        assert_eq!(data.len(), 5); // only bytes 5..10 exist
    }

    #[test]
    fn read_file_range_matches_naive_across_extents_and_holes() {
        // Holes at blocks 0, 4 and 7; each physical block is filled with its own number.
        let extents = [extent(1, 50, 2), extent(3, 90, 1), extent(5, 20, 2)];
        let physical = [0u8, 50, 51, 90, 0, 20, 21, 0];
        let size = 8 * 16 - 3;
        let expected: Vec<u8> = (0..size).map(|i| physical[i / 16]).collect();
        let mut read_run =
            |n: u64, count: u64| Ok((n..n + count).flat_map(|b| [b as u8; 16]).collect::<Vec<u8>>());
        for offset in 0..size + 2 {
            for length in 0..size + 2 {
                let data =
                    read_file_range(&extents, size as u64, &mut read_run, 16, offset as u64, length).unwrap();
                let end = (offset + length).min(size);
                assert_eq!(data, expected[offset.min(end)..end], "offset={offset} length={length}");
            }
        }
    }
}
