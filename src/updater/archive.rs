use std::fs::{self, File};
use std::io::{BufReader, Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};

use crc32fast::Hasher as Crc32Hasher;
use flate2::read::{DeflateDecoder, GzDecoder};

use crate::core::error::{Result, ShuddhiError};

/// Maximum total uncompressed bytes accepted when extracting a verified update archive (256 MiB).
pub const MAX_ARCHIVE_EXTRACT_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
struct ZipEntryMeta {
    name: String,
    method: u16,
    crc32: u32,
    compressed_size: u64,
    uncompressed_size: u64,
    local_header_offset: u64,
}

/// Validates and normalizes an archive-relative path, rejecting any absolute path or `..` traversal.
///
/// Time Complexity:  O(|raw_name|)
/// Space Complexity: O(|raw_name|)
fn sanitize_archive_rel_path(raw_name: &str) -> Result<PathBuf> {
    let trimmed = raw_name.trim_matches('\0').trim();
    let normalized = trimmed.replace('\\', "/");
    let stripped = normalized.trim_start_matches("./").trim_start_matches('/');
    if stripped.is_empty() {
        return Err(ShuddhiError::StorageCorruption {
            path: raw_name.to_owned(),
            reason: "empty archive entry path".to_owned(),
        });
    }
    let mut out = PathBuf::new();
    for comp in Path::new(stripped).components() {
        match comp {
            Component::Normal(seg) => out.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ShuddhiError::StorageCorruption {
                    path: raw_name.to_owned(),
                    reason: "unsafe path traversal in update archive".to_owned(),
                });
            }
        }
    }
    if out.as_os_str().is_empty() {
        return Err(ShuddhiError::StorageCorruption {
            path: raw_name.to_owned(),
            reason: "empty normalized archive path".to_owned(),
        });
    }
    Ok(out)
}

/// Extracts a single named file (matched by exact normalized path or basename) from a `.zip` archive.
///
/// Parses the ZIP Central Directory so archives written with streaming data descriptors
/// (such as `Compress-Archive` or `zip`) decode reliably, and verifies uncompressed length + CRC-32.
///
/// Time Complexity:  O(E + U) where E is central-directory entry count and U is extracted file bytes
/// Space Complexity: O(C + U) bounded strictly by `MAX_ARCHIVE_EXTRACT_BYTES`
pub fn extract_single_file_from_zip(
    zip_path: &Path,
    target_filename: &str,
    dest_path: &Path,
) -> Result<()> {
    let bytes = fs::read(zip_path).map_err(|source| ShuddhiError::StorageIo {
        path: zip_path.display().to_string(),
        source,
    })?;
    let extracted = extract_single_file_from_zip_bytes(&bytes, target_filename)?;
    if let Some(parent) = dest_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|source| ShuddhiError::StorageIo {
            path: parent.display().to_string(),
            source,
        })?;
    }
    fs::write(dest_path, &extracted).map_err(|source| ShuddhiError::StorageIo {
        path: dest_path.display().to_string(),
        source,
    })?;
    Ok(())
}

/// Extracts a single named file from in-memory `.zip` archive bytes and verifies CRC-32.
pub fn extract_single_file_from_zip_bytes(
    zip_bytes: &[u8],
    target_filename: &str,
) -> Result<Vec<u8>> {
    let entries = parse_zip_central_directory(zip_bytes)?;
    let needle = target_filename.trim_start_matches("./").replace('\\', "/");
    let entry = entries
        .into_iter()
        .find(|e| {
            let norm = e.name.trim_start_matches("./").replace('\\', "/");
            norm.eq_ignore_ascii_case(&needle)
                || norm
                    .rsplit('/')
                    .next()
                    .is_some_and(|base| base.eq_ignore_ascii_case(&needle))
        })
        .ok_or_else(|| ShuddhiError::StorageCorruption {
            path: target_filename.to_owned(),
            reason: format!("archive does not contain '{target_filename}'"),
        })?;

    if entry.uncompressed_size > MAX_ARCHIVE_EXTRACT_BYTES {
        return Err(ShuddhiError::StorageCorruption {
            path: entry.name,
            reason: "zip entry exceeds maximum allowed uncompressed size".to_owned(),
        });
    }

    let _ = sanitize_archive_rel_path(&entry.name)?;

    let lh_off = entry.local_header_offset as usize;
    if lh_off + 30 > zip_bytes.len() || &zip_bytes[lh_off..lh_off + 4] != b"PK\x03\x04" {
        return Err(ShuddhiError::StorageCorruption {
            path: entry.name,
            reason: "invalid ZIP local file header".to_owned(),
        });
    }
    let name_len = u16::from_le_bytes([zip_bytes[lh_off + 26], zip_bytes[lh_off + 27]]) as usize;
    let extra_len = u16::from_le_bytes([zip_bytes[lh_off + 28], zip_bytes[lh_off + 29]]) as usize;
    let data_start = lh_off
        .checked_add(30)
        .and_then(|v| v.checked_add(name_len))
        .and_then(|v| v.checked_add(extra_len))
        .ok_or_else(|| ShuddhiError::StorageCorruption {
            path: entry.name.clone(),
            reason: "ZIP data offset overflow".to_owned(),
        })?;
    let data_end = data_start
        .checked_add(entry.compressed_size as usize)
        .ok_or_else(|| ShuddhiError::StorageCorruption {
            path: entry.name.clone(),
            reason: "ZIP compressed slice overflow".to_owned(),
        })?;
    if data_end > zip_bytes.len() {
        return Err(ShuddhiError::StorageCorruption {
            path: entry.name,
            reason: "truncated ZIP compressed entry payload".to_owned(),
        });
    }
    let compressed_slice = &zip_bytes[data_start..data_end];

    let mut out = Vec::with_capacity(entry.uncompressed_size as usize);
    match entry.method {
        0 => {
            out.extend_from_slice(compressed_slice);
        }
        8 => {
            let mut decoder = DeflateDecoder::new(Cursor::new(compressed_slice));
            let mut limited = (&mut decoder).take(MAX_ARCHIVE_EXTRACT_BYTES + 1);
            limited
                .read_to_end(&mut out)
                .map_err(|err| ShuddhiError::StorageCorruption {
                    path: entry.name.clone(),
                    reason: format!("deflate decompression failed: {err}"),
                })?;
        }
        other => {
            return Err(ShuddhiError::StorageCorruption {
                path: entry.name,
                reason: format!("unsupported ZIP compression method {other}"),
            });
        }
    }

    if out.len() as u64 != entry.uncompressed_size {
        return Err(ShuddhiError::StorageCorruption {
            path: entry.name,
            reason: format!(
                "ZIP uncompressed size mismatch (expected {}, got {})",
                entry.uncompressed_size,
                out.len()
            ),
        });
    }

    let mut crc = Crc32Hasher::new();
    crc.update(&out);
    let actual_crc = crc.finalize();
    if actual_crc != entry.crc32 {
        return Err(ShuddhiError::StorageCorruption {
            path: entry.name,
            reason: format!(
                "ZIP CRC-32 mismatch (expected {:08x}, got {:08x})",
                entry.crc32, actual_crc
            ),
        });
    }

    Ok(out)
}

fn parse_zip_central_directory(zip_bytes: &[u8]) -> Result<Vec<ZipEntryMeta>> {
    if zip_bytes.len() < 22 {
        return Err(ShuddhiError::StorageCorruption {
            path: "archive.zip".to_owned(),
            reason: "file too small to be a valid ZIP archive".to_owned(),
        });
    }
    let min_eocd = zip_bytes.len().saturating_sub(22 + 65_535);
    let mut eocd_off = None;
    for pos in (min_eocd..=zip_bytes.len() - 22).rev() {
        if &zip_bytes[pos..pos + 4] == b"PK\x05\x06" {
            let comment_len =
                u16::from_le_bytes([zip_bytes[pos + 20], zip_bytes[pos + 21]]) as usize;
            if pos + 22 + comment_len == zip_bytes.len() {
                eocd_off = Some(pos);
                break;
            }
        }
    }
    let eocd = eocd_off.ok_or_else(|| ShuddhiError::StorageCorruption {
        path: "archive.zip".to_owned(),
        reason: "ZIP end-of-central-directory signature not found".to_owned(),
    })?;

    let entry_count = u16::from_le_bytes([zip_bytes[eocd + 10], zip_bytes[eocd + 11]]) as usize;
    let cd_size = u32::from_le_bytes([
        zip_bytes[eocd + 12],
        zip_bytes[eocd + 13],
        zip_bytes[eocd + 14],
        zip_bytes[eocd + 15],
    ]) as usize;
    let cd_offset = u32::from_le_bytes([
        zip_bytes[eocd + 16],
        zip_bytes[eocd + 17],
        zip_bytes[eocd + 18],
        zip_bytes[eocd + 19],
    ]) as usize;

    let cd_end = cd_offset
        .checked_add(cd_size)
        .ok_or_else(|| ShuddhiError::StorageCorruption {
            path: "archive.zip".to_owned(),
            reason: "ZIP central directory overflow".to_owned(),
        })?;
    if cd_end > eocd {
        return Err(ShuddhiError::StorageCorruption {
            path: "archive.zip".to_owned(),
            reason: "ZIP central directory extends past EOCD".to_owned(),
        });
    }

    let mut entries = Vec::with_capacity(entry_count.min(4096));
    let mut cursor = cd_offset;
    for _ in 0..entry_count {
        if cursor + 46 > cd_end || &zip_bytes[cursor..cursor + 4] != b"PK\x01\x02" {
            return Err(ShuddhiError::StorageCorruption {
                path: "archive.zip".to_owned(),
                reason: "corrupt ZIP central directory header".to_owned(),
            });
        }
        let method = u16::from_le_bytes([zip_bytes[cursor + 10], zip_bytes[cursor + 11]]);
        let crc32 = u32::from_le_bytes([
            zip_bytes[cursor + 16],
            zip_bytes[cursor + 17],
            zip_bytes[cursor + 18],
            zip_bytes[cursor + 19],
        ]);
        let compressed_size = u32::from_le_bytes([
            zip_bytes[cursor + 20],
            zip_bytes[cursor + 21],
            zip_bytes[cursor + 22],
            zip_bytes[cursor + 23],
        ]) as u64;
        let uncompressed_size = u32::from_le_bytes([
            zip_bytes[cursor + 24],
            zip_bytes[cursor + 25],
            zip_bytes[cursor + 26],
            zip_bytes[cursor + 27],
        ]) as u64;
        let name_len =
            u16::from_le_bytes([zip_bytes[cursor + 28], zip_bytes[cursor + 29]]) as usize;
        let extra_len =
            u16::from_le_bytes([zip_bytes[cursor + 30], zip_bytes[cursor + 31]]) as usize;
        let comment_len =
            u16::from_le_bytes([zip_bytes[cursor + 32], zip_bytes[cursor + 33]]) as usize;
        let local_header_offset = u32::from_le_bytes([
            zip_bytes[cursor + 42],
            zip_bytes[cursor + 43],
            zip_bytes[cursor + 44],
            zip_bytes[cursor + 45],
        ]) as u64;

        let name_start = cursor + 46;
        let next_cursor = name_start
            .checked_add(name_len)
            .and_then(|v| v.checked_add(extra_len))
            .and_then(|v| v.checked_add(comment_len))
            .ok_or_else(|| ShuddhiError::StorageCorruption {
                path: "archive.zip".to_owned(),
                reason: "ZIP entry offset overflow".to_owned(),
            })?;
        if next_cursor > cd_end {
            return Err(ShuddhiError::StorageCorruption {
                path: "archive.zip".to_owned(),
                reason: "truncated ZIP central directory entry".to_owned(),
            });
        }
        let name =
            String::from_utf8_lossy(&zip_bytes[name_start..name_start + name_len]).into_owned();
        entries.push(ZipEntryMeta {
            name,
            method,
            crc32,
            compressed_size,
            uncompressed_size,
            local_header_offset,
        });
        cursor = next_cursor;
    }

    Ok(entries)
}

/// Extracts a `.tar.gz` archive cleanly into `dest_dir`, validating USTAR header checksums,
/// preventing path traversal, and enforcing `MAX_ARCHIVE_EXTRACT_BYTES`.
///
/// Time Complexity:  O(U) sequential streaming pass over decompressed tar blocks
/// Space Complexity: O(1) bounded 64 KiB stream buffers
pub fn extract_tar_gz_to_dir(tar_gz_path: &Path, dest_dir: &Path) -> Result<Vec<PathBuf>> {
    let file = File::open(tar_gz_path).map_err(|source| ShuddhiError::StorageIo {
        path: tar_gz_path.display().to_string(),
        source,
    })?;
    let mut decoder = GzDecoder::new(BufReader::new(file));
    extract_tar_stream_to_dir(&mut decoder, dest_dir)
}

/// Extracts a raw `.tar` stream into `dest_dir` with USTAR checksum + traversal guards.
pub fn extract_tar_stream_to_dir<R: Read>(reader: &mut R, dest_dir: &Path) -> Result<Vec<PathBuf>> {
    fs::create_dir_all(dest_dir).map_err(|source| ShuddhiError::StorageIo {
        path: dest_dir.display().to_string(),
        source,
    })?;

    let mut extracted_paths = Vec::new();
    let mut total_bytes: u64 = 0;
    let mut header = [0u8; 512];
    let mut gnu_long_name: Option<String> = None;

    loop {
        if !read_exact_or_eof(reader, &mut header)? {
            break;
        }

        if header.iter().all(|&b| b == 0) {
            break;
        }

        verify_tar_checksum(&header)?;

        let size = parse_tar_octal(&header[124..136])?;
        let typeflag = header[156];

        if total_bytes.saturating_add(size) > MAX_ARCHIVE_EXTRACT_BYTES {
            return Err(ShuddhiError::StorageCorruption {
                path: dest_dir.display().to_string(),
                reason: "tar archive exceeds maximum extracted byte cap".to_owned(),
            });
        }

        let raw_name = if let Some(long) = gnu_long_name.take() {
            long
        } else {
            let name_part = trim_nul_ascii(&header[0..100]);
            let prefix_part = trim_nul_ascii(&header[345..500]);
            if prefix_part.is_empty() {
                name_part
            } else {
                format!("{prefix_part}/{name_part}")
            }
        };

        let padded_blocks = size.div_ceil(512) * 512;

        // GNU long name metadata block ('L') or PAX extended header ('x'/'g')
        if typeflag == b'L' {
            let mut long_buf = vec![0u8; size as usize];
            reader
                .read_exact(&mut long_buf)
                .map_err(|source| ShuddhiError::StorageIo {
                    path: raw_name.clone(),
                    source,
                })?;
            skip_exact(reader, padded_blocks - size)?;
            gnu_long_name = Some(
                String::from_utf8_lossy(&long_buf)
                    .trim_matches('\0')
                    .to_owned(),
            );
            continue;
        }
        if typeflag == b'x' || typeflag == b'g' || typeflag == b'K' {
            skip_exact(reader, padded_blocks)?;
            continue;
        }

        let rel_path = sanitize_archive_rel_path(&raw_name)?;
        let out_path = dest_dir.join(&rel_path);

        match typeflag {
            b'5' => {
                fs::create_dir_all(&out_path).map_err(|source| ShuddhiError::StorageIo {
                    path: out_path.display().to_string(),
                    source,
                })?;
                skip_exact(reader, padded_blocks)?;
            }
            0 | b'0' => {
                if let Some(parent) = out_path.parent() {
                    fs::create_dir_all(parent).map_err(|source| ShuddhiError::StorageIo {
                        path: parent.display().to_string(),
                        source,
                    })?;
                }
                let mut out_file =
                    File::create(&out_path).map_err(|source| ShuddhiError::StorageIo {
                        path: out_path.display().to_string(),
                        source,
                    })?;
                copy_exact_bounded(reader, &mut out_file, size)?;
                skip_exact(reader, padded_blocks - size)?;
                total_bytes = total_bytes.saturating_add(size);

                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Ok(mode) = parse_tar_octal(&header[100..108]) {
                        let perm_bits = (mode as u32) & 0o777;
                        if perm_bits != 0 {
                            let _ = fs::set_permissions(
                                &out_path,
                                fs::Permissions::from_mode(perm_bits),
                            );
                        }
                    }
                }
                extracted_paths.push(out_path);
            }
            _ => {
                // Skip non-regular metadata/link entries safely without following arbitrary targets.
                skip_exact(reader, padded_blocks)?;
            }
        }
    }

    Ok(extracted_paths)
}

fn verify_tar_checksum(header: &[u8; 512]) -> Result<()> {
    let expected = parse_tar_octal(&header[148..156])?;
    let mut sum: u64 = 0;
    for (idx, &b) in header.iter().enumerate() {
        if (148..156).contains(&idx) {
            sum += b' ' as u64;
        } else {
            sum += b as u64;
        }
    }
    if sum != expected {
        return Err(ShuddhiError::StorageCorruption {
            path: "archive.tar".to_owned(),
            reason: format!("invalid tar header checksum (expected {expected}, got {sum})"),
        });
    }
    Ok(())
}

fn parse_tar_octal(slice: &[u8]) -> Result<u64> {
    let raw = String::from_utf8_lossy(slice);
    let trimmed = raw.trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    if trimmed.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(trimmed, 8).map_err(|_| ShuddhiError::StorageCorruption {
        path: "archive.tar".to_owned(),
        reason: format!("invalid tar octal field '{trimmed}'"),
    })
}

fn trim_nul_ascii(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<bool> {
    let mut offset = 0usize;
    while offset < buf.len() {
        match reader.read(&mut buf[offset..]) {
            Ok(0) => {
                if offset == 0 {
                    return Ok(false);
                }
                return Err(ShuddhiError::StorageCorruption {
                    path: "archive.tar".to_owned(),
                    reason: "unexpected EOF inside tar header".to_owned(),
                });
            }
            Ok(n) => offset += n,
            Err(source) => {
                return Err(ShuddhiError::StorageIo {
                    path: "archive.tar".to_owned(),
                    source,
                });
            }
        }
    }
    Ok(true)
}

fn copy_exact_bounded<R: Read, W: Write>(reader: &mut R, writer: &mut W, len: u64) -> Result<()> {
    let mut remaining = len;
    let mut chunk = [0u8; 32_768];
    while remaining > 0 {
        let to_read = remaining.min(chunk.len() as u64) as usize;
        reader
            .read_exact(&mut chunk[..to_read])
            .map_err(|source| ShuddhiError::StorageIo {
                path: "archive.tar".to_owned(),
                source,
            })?;
        writer
            .write_all(&chunk[..to_read])
            .map_err(|source| ShuddhiError::StorageIo {
                path: "archive.tar".to_owned(),
                source,
            })?;
        remaining -= to_read as u64;
    }
    Ok(())
}

fn skip_exact<R: Read>(reader: &mut R, len: u64) -> Result<()> {
    let mut remaining = len;
    let mut sink = [0u8; 8192];
    while remaining > 0 {
        let to_read = remaining.min(sink.len() as u64) as usize;
        reader
            .read_exact(&mut sink[..to_read])
            .map_err(|source| ShuddhiError::StorageIo {
                path: "archive.tar".to_owned(),
                source,
            })?;
        remaining -= to_read as u64;
    }
    Ok(())
}

/// Searches `root` recursively for a file whose name matches `target_name` (exact case or filename).
pub fn find_extracted_file(root: &Path, target_name: &str) -> Option<PathBuf> {
    let entries = fs::read_dir(root).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if let Some(found) = find_extracted_file(&path, target_name) {
                return Some(found);
            }
        } else if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == target_name)
        {
            return Some(path);
        }
    }
    None
}

/// Searches `root` recursively for a directory whose name matches `target_dir_name` (e.g., `Shuddhi.app`).
pub fn find_extracted_dir(root: &Path, target_dir_name: &str) -> Option<PathBuf> {
    let entries = fs::read_dir(root).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == target_dir_name)
            {
                return Some(path);
            }
            if let Some(found) = find_extracted_dir(&path, target_dir_name) {
                return Some(found);
            }
        }
    }
    None
}

/// Builds a deterministic single-file deflated `.zip` archive in memory (used by integration tests).
pub fn build_deflated_zip_bytes(entry_name: &str, payload: &[u8]) -> Result<Vec<u8>> {
    use flate2::Compression;
    use flate2::write::DeflateEncoder;

    let mut crc = Crc32Hasher::new();
    crc.update(payload);
    let crc32 = crc.finalize();

    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(payload)
        .map_err(|source| ShuddhiError::StorageIo {
            path: entry_name.to_owned(),
            source,
        })?;
    let compressed = encoder.finish().map_err(|source| ShuddhiError::StorageIo {
        path: entry_name.to_owned(),
        source,
    })?;

    let name_bytes = entry_name.as_bytes();
    let mut out = Vec::new();
    let local_offset = 0u32;

    // Local file header
    out.extend_from_slice(b"PK\x03\x04");
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&8u16.to_le_bytes()); // method = deflate
    out.extend_from_slice(&0u16.to_le_bytes()); // time
    out.extend_from_slice(&0u16.to_le_bytes()); // date
    out.extend_from_slice(&crc32.to_le_bytes());
    out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(name_bytes);
    out.extend_from_slice(&compressed);

    let cd_offset = out.len() as u32;
    // Central directory header
    out.extend_from_slice(b"PK\x01\x02");
    out.extend_from_slice(&20u16.to_le_bytes()); // version made by
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&8u16.to_le_bytes()); // method = deflate
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&crc32.to_le_bytes());
    out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&local_offset.to_le_bytes());
    out.extend_from_slice(name_bytes);

    let cd_size = (out.len() as u32) - cd_offset;
    // End of central directory
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());

    Ok(out)
}

/// Builds a deterministic USTAR `.tar.gz` archive in memory from `(path, bytes, mode)` entries.
pub fn build_tar_gz_bytes(entries: &[(&str, &[u8], u32)]) -> Result<Vec<u8>> {
    use flate2::Compression;
    use flate2::write::GzEncoder;

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    for &(path, payload, mode) in entries {
        let mut hdr = [0u8; 512];
        let name_bytes = path.as_bytes();
        let copy_len = name_bytes.len().min(100);
        hdr[..copy_len].copy_from_slice(&name_bytes[..copy_len]);
        let mode_str = format!("{:07o}\0", mode & 0o777);
        hdr[100..108].copy_from_slice(mode_str.as_bytes());
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let size_str = format!("{:011o}\0", payload.len());
        hdr[124..136].copy_from_slice(size_str.as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].fill(b' ');
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let sum: u32 = hdr.iter().map(|&b| b as u32).sum();
        let csum_str = format!("{sum:06o}\0 ");
        hdr[148..156].copy_from_slice(csum_str.as_bytes());

        encoder
            .write_all(&hdr)
            .and_then(|()| encoder.write_all(payload))
            .map_err(|source| ShuddhiError::StorageIo {
                path: path.to_owned(),
                source,
            })?;
        let rem = payload.len() % 512;
        if rem != 0 {
            let pad = vec![0u8; 512 - rem];
            encoder
                .write_all(&pad)
                .map_err(|source| ShuddhiError::StorageIo {
                    path: path.to_owned(),
                    source,
                })?;
        }
    }
    let end_blocks = [0u8; 1024];
    encoder
        .write_all(&end_blocks)
        .map_err(|source| ShuddhiError::StorageIo {
            path: "archive.tar.gz".to_owned(),
            source,
        })?;
    encoder.finish().map_err(|source| ShuddhiError::StorageIo {
        path: "archive.tar.gz".to_owned(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zip_extractor_roundtrips_deflate_and_rejects_crc_tampering_or_traversal() {
        let payload = b"shuddhi-real-binary-payload-bytes";
        let valid_zip = build_deflated_zip_bytes("shuddhi.exe", payload).unwrap();
        let extracted = extract_single_file_from_zip_bytes(&valid_zip, "shuddhi.exe").unwrap();
        assert_eq!(extracted, payload);

        // Corrupt a compressed payload byte -> must fail CRC-32 / deflate verification.
        let mut tampered_zip = valid_zip.clone();
        let mid = 45.min(tampered_zip.len() - 1);
        tampered_zip[mid] ^= 0xFF;
        assert!(extract_single_file_from_zip_bytes(&tampered_zip, "shuddhi.exe").is_err());

        // Traversal entry name must be rejected immediately.
        let traversal_zip = build_deflated_zip_bytes("../../evil/shuddhi.exe", payload).unwrap();
        assert!(extract_single_file_from_zip_bytes(&traversal_zip, "shuddhi.exe").is_err());
    }

    #[test]
    fn tar_gz_extractor_rejects_traversal_and_extracts_nested_entries() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("shuddhi_tar_test_{nanos}"));
        fs::create_dir_all(&root).unwrap();

        let tar_gz_path = root.join("bundle.tar.gz");
        let good_bytes = build_tar_gz_bytes(&[
            ("Shuddhi.app/Contents/MacOS/shuddhi", b"macho-bin", 0o755),
            ("Shuddhi.app/Contents/Info.plist", b"<plist/>", 0o644),
        ])
        .unwrap();
        fs::write(&tar_gz_path, good_bytes).unwrap();

        let out_dir = root.join("out");
        let extracted = extract_tar_gz_to_dir(&tar_gz_path, &out_dir).unwrap();
        assert_eq!(extracted.len(), 2);
        assert!(find_extracted_dir(&out_dir, "Shuddhi.app").is_some());
        assert_eq!(
            fs::read(find_extracted_file(&out_dir, "shuddhi").unwrap()).unwrap(),
            b"macho-bin"
        );

        let evil_tar = root.join("evil.tar.gz");
        let evil_bytes = build_tar_gz_bytes(&[("../outside.txt", b"bad", 0o644)]).unwrap();
        fs::write(&evil_tar, evil_bytes).unwrap();
        assert!(extract_tar_gz_to_dir(&evil_tar, &root.join("evil_out")).is_err());

        let _ = fs::remove_dir_all(&root);
    }
}
