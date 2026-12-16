use aes::cipher::KeyInit;
use aes::Aes256;
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::windows::fs::FileExt;
use xts_mode::{get_tweak_default, Xts128};

const LUKS2_MAGIC: &[u8; 6] = b"LUKS\xba\xbe";
const BINARY_HEADER_SIZE: u64 = 4096;
const AREA_SECTOR_SIZE: usize = 512;

#[derive(Debug, Clone)]
pub struct Keyslot {
    pub key_size: usize,
    pub salt: Vec<u8>,
    pub time_cost: u32,
    pub memory_kib: u32,
    pub threads: u32,
    pub af_stripes: usize,
    pub af_hash: String,
    pub area_offset: u64,
    pub area_length: u64,
    pub digest_id: String,
}

#[derive(Debug, Clone)]
pub struct Digest {
    pub hash_alg: String,
    pub iterations: u32,
    pub salt: Vec<u8>,
    pub digest: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct Segment {
    pub offset: u64,
    pub encryption: String,
    pub sector_size: usize,
}

#[derive(Debug, Clone)]
pub struct Header {
    pub keyslots: Vec<Keyslot>,
    pub digests: HashMap<String, Digest>,
    pub segments: Vec<Segment>,
}

#[derive(Debug)]
pub enum Luks2Error {
    Io(std::io::Error),
    BadMagic(Vec<u8>),
    Json(serde_json::Error),
    Format(String),
}

impl std::fmt::Display for Luks2Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Luks2Error::Io(e) => write!(f, "IO error: {e}"),
            Luks2Error::BadMagic(m) => write!(f, "not a LUKS2 header, magic={m:02x?}"),
            Luks2Error::Json(e) => write!(f, "JSON error: {e}"),
            Luks2Error::Format(s) => write!(f, "format error: {s}"),
        }
    }
}
impl std::error::Error for Luks2Error {}
impl From<std::io::Error> for Luks2Error {
    fn from(e: std::io::Error) -> Self {
        Luks2Error::Io(e)
    }
}
impl From<serde_json::Error> for Luks2Error {
    fn from(e: serde_json::Error) -> Self {
        Luks2Error::Json(e)
    }
}

fn s(v: &serde_json::Value, key: &str) -> Result<String, Luks2Error> {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(|x| x.to_string())
        .ok_or_else(|| Luks2Error::Format(format!("missing string field '{key}'")))
}

fn u(v: &serde_json::Value, key: &str) -> Result<u64, Luks2Error> {
    v.get(key)
        .and_then(|x| x.as_u64())
        .ok_or_else(|| Luks2Error::Format(format!("missing numeric field '{key}'")))
}

fn u_str(v: &serde_json::Value, key: &str) -> Result<u64, Luks2Error> {
    s(v, key)?
        .parse::<u64>()
        .map_err(|e| Luks2Error::Format(format!("field '{key}' is not a number: {e}")))
}

fn b64(v: &serde_json::Value, key: &str) -> Result<Vec<u8>, Luks2Error> {
    STANDARD
        .decode(s(v, key)?)
        .map_err(|e| Luks2Error::Format(format!("field '{key}' is not base64: {e}")))
}

pub fn parse_header_json(raw: &[u8]) -> Result<serde_json::Value, Luks2Error> {
    if raw.len() < 16 || &raw[0..6] != LUKS2_MAGIC {
        return Err(Luks2Error::BadMagic(raw.get(0..6).unwrap_or(&[]).to_vec()));
    }
    let hdr_size = u64::from_be_bytes(raw[8..16].try_into().unwrap());
    if hdr_size as usize > raw.len() {
        return Err(Luks2Error::Format(format!(
            "hdr_size={hdr_size} is larger than the buffer read ({} bytes)",
            raw.len()
        )));
    }
    let json_area = &raw[BINARY_HEADER_SIZE as usize..hdr_size as usize];
    let end = json_area.iter().position(|&b| b == 0).unwrap_or(json_area.len());
    Ok(serde_json::from_slice(&json_area[..end])?)
}

pub fn parse_header(doc: &serde_json::Value) -> Result<Header, Luks2Error> {
    let keyslots_obj = doc
        .get("keyslots")
        .and_then(|v| v.as_object())
        .ok_or_else(|| Luks2Error::Format("missing section 'keyslots'".into()))?;
    let digests_obj = doc
        .get("digests")
        .and_then(|v| v.as_object())
        .ok_or_else(|| Luks2Error::Format("missing section 'digests'".into()))?;
    let segments_obj = doc
        .get("segments")
        .and_then(|v| v.as_object())
        .ok_or_else(|| Luks2Error::Format("missing section 'segments'".into()))?;

    let mut digest_for_keyslot: HashMap<String, String> = HashMap::new();
    for (digest_id, dg) in digests_obj {
        if let Some(ids) = dg.get("keyslots").and_then(|v| v.as_array()) {
            for id in ids {
                if let Some(id) = id.as_str() {
                    digest_for_keyslot.insert(id.to_string(), digest_id.clone());
                }
            }
        }
    }

    let mut keyslots = Vec::new();
    for (idx, ks) in keyslots_obj {
        let area = ks
            .get("area")
            .ok_or_else(|| Luks2Error::Format("keyslot without 'area'".into()))?;
        let kdf = ks
            .get("kdf")
            .ok_or_else(|| Luks2Error::Format("keyslot without 'kdf'".into()))?;
        let af = ks
            .get("af")
            .ok_or_else(|| Luks2Error::Format("keyslot without 'af'".into()))?;
        let digest_id = digest_for_keyslot
            .get(idx)
            .cloned()
            .ok_or_else(|| Luks2Error::Format(format!("no digest for keyslot {idx}")))?;

        keyslots.push(Keyslot {
            key_size: u(ks, "key_size")? as usize,
            salt: b64(kdf, "salt")?,
            time_cost: u(kdf, "time")? as u32,
            memory_kib: u(kdf, "memory")? as u32,
            threads: u(kdf, "cpus")? as u32,
            af_stripes: u(af, "stripes")? as usize,
            af_hash: s(af, "hash")?,
            area_offset: u_str(area, "offset")?,
            area_length: u_str(area, "size")?,
            digest_id,
        });
    }

    let mut digests = HashMap::new();
    for (idx, dg) in digests_obj {
        digests.insert(
            idx.clone(),
            Digest {
                hash_alg: s(dg, "hash")?,
                iterations: u(dg, "iterations")? as u32,
                salt: b64(dg, "salt")?,
                digest: b64(dg, "digest")?,
            },
        );
    }

    let mut segments = Vec::new();
    for (_idx, seg) in segments_obj {
        segments.push(Segment {
            offset: u_str(seg, "offset")?,
            encryption: s(seg, "encryption")?,
            sector_size: u(seg, "sector_size")? as usize,
        });
    }

    Ok(Header { keyslots, digests, segments })
}

pub fn read_header(device_path: &str, base_offset: u64) -> Result<Header, Luks2Error> {
    let mut f = File::open(device_path)?;
    f.seek(SeekFrom::Start(base_offset))?;
    let mut preamble = vec![0u8; BINARY_HEADER_SIZE as usize];
    f.read_exact(&mut preamble)?;
    let hdr_size = u64::from_be_bytes(preamble[8..16].try_into().unwrap());

    // Raw physical-drive handles on Windows require sector-aligned read lengths,
    // so round up to a full sector even though hdr_size itself is usually aligned.
    let aligned_len = (hdr_size as usize).div_ceil(AREA_SECTOR_SIZE) * AREA_SECTOR_SIZE;
    f.seek(SeekFrom::Start(base_offset))?;
    let mut raw = vec![0u8; aligned_len];
    f.read_exact(&mut raw)?;
    raw.truncate(hdr_size as usize);

    parse_header(&parse_header_json(&raw)?)
}

pub fn xts_decrypt(key: &[u8], sector_size: usize, first_sector: u128, ciphertext: &mut [u8]) {
    assert_eq!(key.len(), 64, "aes-xts-plain64 needs a 64-byte (512-bit) key");
    let cipher_1 = Aes256::new_from_slice(&key[0..32]).unwrap();
    let cipher_2 = Aes256::new_from_slice(&key[32..64]).unwrap();
    let xts = Xts128::<Aes256>::new(cipher_1, cipher_2);
    xts.decrypt_area(ciphertext, sector_size, first_sector, get_tweak_default);
}

#[cfg(feature = "write")]
pub fn xts_encrypt(key: &[u8], sector_size: usize, first_sector: u128, plaintext: &mut [u8]) {
    assert_eq!(key.len(), 64, "aes-xts-plain64 needs a 64-byte (512-bit) key");
    let cipher_1 = Aes256::new_from_slice(&key[0..32]).unwrap();
    let cipher_2 = Aes256::new_from_slice(&key[32..64]).unwrap();
    let xts = Xts128::<Aes256>::new(cipher_1, cipher_2);
    xts.encrypt_area(plaintext, sector_size, first_sector, get_tweak_default);
}

fn diffuse(data: &[u8], hash_name: &str) -> Result<Vec<u8>, Luks2Error> {
    if hash_name != "sha256" {
        return Err(Luks2Error::Format(format!("unsupported af_hash '{hash_name}'")));
    }
    use sha2::Digest as _;
    let digest_size = 32usize;
    let mut out = Vec::with_capacity(data.len());
    let full_blocks = data.len() / digest_size;
    for i in 0..full_blocks {
        let chunk = &data[i * digest_size..(i + 1) * digest_size];
        let mut hasher = Sha256::new();
        hasher.update((i as u32).to_be_bytes());
        hasher.update(chunk);
        out.extend_from_slice(&hasher.finalize());
    }
    let remainder = data.len() - full_blocks * digest_size;
    if remainder > 0 {
        let chunk = &data[full_blocks * digest_size..];
        let mut hasher = Sha256::new();
        hasher.update((full_blocks as u32).to_be_bytes());
        hasher.update(chunk);
        let digest = hasher.finalize();
        out.extend_from_slice(&digest[..remainder]);
    }
    Ok(out)
}

fn af_merge(af_data: &[u8], block_size: usize, stripes: usize, hash_name: &str) -> Result<Vec<u8>, Luks2Error> {
    if af_data.len() != block_size * stripes {
        return Err(Luks2Error::Format(format!(
            "expected {} bytes of AF data, got {}",
            block_size * stripes,
            af_data.len()
        )));
    }
    let mut acc = vec![0u8; block_size];
    for i in 0..stripes.saturating_sub(1) {
        let chunk = &af_data[i * block_size..(i + 1) * block_size];
        for (a, b) in acc.iter_mut().zip(chunk) {
            *a ^= b;
        }
        acc = diffuse(&acc, hash_name)?;
    }
    let last = &af_data[(stripes - 1) * block_size..stripes * block_size];
    for (a, b) in acc.iter_mut().zip(last) {
        *a ^= b;
    }
    Ok(acc)
}

pub fn try_recover_master_key(
    device_path: &str,
    header: &Header,
    passphrase: &str,
    base_offset: u64,
) -> Result<Option<Vec<u8>>, Luks2Error> {
    for keyslot in &header.keyslots {
        let params = Params::new(keyslot.memory_kib, keyslot.time_cost, keyslot.threads, Some(keyslot.key_size))
            .map_err(|e| Luks2Error::Format(format!("invalid Argon2id parameters: {e}")))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut area_key = vec![0u8; keyslot.key_size];
        argon2
            .hash_password_into(passphrase.as_bytes(), &keyslot.salt, &mut area_key)
            .map_err(|e| Luks2Error::Format(format!("Argon2id failed: {e}")))?;

        let af_needed = keyslot.key_size * keyslot.af_stripes;
        let sectors_needed = af_needed.div_ceil(AREA_SECTOR_SIZE);
        let read_len = sectors_needed * AREA_SECTOR_SIZE;

        let mut f = File::open(device_path)?;
        f.seek(SeekFrom::Start(base_offset + keyslot.area_offset))?;
        let mut area_ciphertext = vec![0u8; read_len];
        f.read_exact(&mut area_ciphertext)?;

        xts_decrypt(&area_key, AREA_SECTOR_SIZE, 0, &mut area_ciphertext);
        let candidate_key = af_merge(
            &area_ciphertext[..af_needed],
            keyslot.key_size,
            keyslot.af_stripes,
            &keyslot.af_hash,
        )?;

        let digest = header
            .digests
            .get(&keyslot.digest_id)
            .ok_or_else(|| Luks2Error::Format(format!("digest '{}' not found", keyslot.digest_id)))?;
        if digest.hash_alg != "sha256" {
            return Err(Luks2Error::Format(format!("unsupported digest hash '{}'", digest.hash_alg)));
        }
        let mut check = vec![0u8; digest.digest.len()];
        pbkdf2_hmac::<Sha256>(&candidate_key, &digest.salt, digest.iterations, &mut check);
        if check == digest.digest {
            return Ok(Some(candidate_key));
        }
    }
    Ok(None)
}

/// Same as `read_data` but reuses an already-open handle via positioned reads
/// (`seek_read`, safe to call concurrently from multiple threads on one `File`
/// since it never mutates a shared seek position) instead of opening a fresh
/// handle per call — opening `\\.\PhysicalDriveN` is expensive, and a naive
/// open-per-block design made every file read absurdly slow.
pub fn read_data_from(
    file: &File,
    segment: &Segment,
    master_key: &[u8],
    byte_offset: u64,
    length: usize,
    base_offset: u64,
) -> Result<Vec<u8>, Luks2Error> {
    if byte_offset as usize % segment.sector_size != 0 || length % segment.sector_size != 0 {
        return Err(Luks2Error::Format(
            "byte_offset and length must be multiples of the sector size".into(),
        ));
    }
    let first_sector = (byte_offset / segment.sector_size as u64) as u128;
    let mut buf = vec![0u8; length];
    let mut filled = 0;
    while filled < length {
        let n = file.seek_read(&mut buf[filled..], base_offset + segment.offset + byte_offset + filled as u64)?;
        if n == 0 {
            return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
        }
        filled += n;
    }
    xts_decrypt(master_key, segment.sector_size, first_sector, &mut buf);
    Ok(buf)
}

pub fn read_data(
    device_path: &str,
    segment: &Segment,
    master_key: &[u8],
    byte_offset: u64,
    length: usize,
    base_offset: u64,
) -> Result<Vec<u8>, Luks2Error> {
    let f = File::open(device_path)?;
    read_data_from(&f, segment, master_key, byte_offset, length, base_offset)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A LUKS2 header with one keyslot: what `try_recover_master_key` undoes.
    #[cfg(feature = "write")]
    pub fn format(passphrase: &str, master_key: &[u8], data_offset: u64, sector_size: usize) -> Vec<u8> {
        const HEADER: usize = 16384;
        const AREA: usize = 32768;
        const STRIPES: usize = 4000;
        let size = master_key.len();
        let salt = [7u8; 32];
        let mut digest = [0u8; 32];
        pbkdf2_hmac::<Sha256>(master_key, &salt, 1000, &mut digest);
        let json = serde_json::json!({
            "keyslots": {"0": {"type": "luks2", "key_size": size,
                "af": {"type": "luks1", "stripes": STRIPES, "hash": "sha256"},
                "area": {"type": "raw", "offset": AREA.to_string(), "size": "258048",
                    "encryption": "aes-xts-plain64", "key_size": 64},
                "kdf": {"type": "argon2id", "time": 4, "memory": 65536, "cpus": 1, "salt": STANDARD.encode(salt)}}},
            "segments": {"0": {"type": "crypt", "offset": data_offset.to_string(), "size": "dynamic",
                "iv_tweak": "0", "encryption": "aes-xts-plain64", "sector_size": sector_size}},
            "digests": {"0": {"type": "pbkdf2", "keyslots": ["0"], "segments": ["0"], "hash": "sha256",
                "iterations": 1000, "salt": STANDARD.encode(salt), "digest": STANDARD.encode(digest)}},
        });

        let mut area: Vec<u8> = (0..size * (STRIPES - 1)).map(|i| (i * 31 % 251) as u8).collect();
        area.extend(vec![0; size]);
        let last = af_merge(&area, size, STRIPES, "sha256").unwrap();
        let at = size * (STRIPES - 1);
        for i in 0..size {
            area[at + i] = last[i] ^ master_key[i];
        }
        let mut area_key = vec![0u8; size];
        Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(65536, 4, 1, Some(size)).unwrap())
            .hash_password_into(passphrase.as_bytes(), &salt, &mut area_key)
            .unwrap();
        xts_encrypt(&area_key, AREA_SECTOR_SIZE, 0, &mut area);

        let mut out = vec![0u8; AREA + area.len()];
        out[..6].copy_from_slice(LUKS2_MAGIC);
        out[6..8].copy_from_slice(&2u16.to_be_bytes());
        out[8..16].copy_from_slice(&(HEADER as u64).to_be_bytes());
        let json = json.to_string();
        out[BINARY_HEADER_SIZE as usize..][..json.len()].copy_from_slice(json.as_bytes());
        out[AREA..].copy_from_slice(&area);
        out
    }

    /// Run with: cargo test --release -- --ignored --nocapture xts_throughput
    #[test]
    #[ignore = "benchmark"]
    fn xts_throughput() {
        let key: Vec<u8> = (0..64).collect();
        let mut buf = vec![0u8; 1 << 20];
        let start = std::time::Instant::now();
        for _ in 0..256 {
            xts_decrypt(&key, 512, 0, &mut buf);
        }
        println!("{:.0} MB/s", 256.0 / start.elapsed().as_secs_f64());
    }
}
