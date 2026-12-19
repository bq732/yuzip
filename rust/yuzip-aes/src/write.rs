//! ZIP 写入内核：deflate 压缩、CRC32、WinZip AES-256 加密（PBKDF2 / AES-CTR / HMAC-SHA1）、
//! ZIP64 本地头/中央目录/结束记录，全部在本库完成。

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::slice;

use crc32fast::Hasher as Crc32Hasher;
use flate2::{Compress, Compression, FlushCompress, Status};
use hmac::{Hmac, Mac};
use sha1::Sha1;

use crate::crypto::{pbkdf2_sha1, random_bytes, Cipher, CtrStream};
use crate::error::*;
use crate::util::bytes_to_path;

const MAX32: u64 = 0xFFFF_FFFE;

type WriteCallback = extern "C" fn(i32, u64, u64, *mut c_void) -> i32;

#[repr(C)]
pub struct WriteEntry {
    pub path: *const u8,
    pub path_len: usize,
    pub name: *const u8,
    pub name_len: usize,
    pub is_dir: i32,
    pub dtime: u16,
    pub ddate: u16,
}

#[repr(C)]
pub struct WriteOptions {
    pub level: i32,
    pub encrypt: i32,
    pub password: *const u8,
    pub password_len: usize,
    pub zip64_threshold: u64,
}

struct OwnedEntry {
    path: std::path::PathBuf,
    name: Vec<u8>,
    is_dir: bool,
    dtime: u16,
    ddate: u16,
}

struct WriteConfig {
    level: u32,
    encrypt: bool,
    password: Vec<u8>,
    zip64_threshold: u64,
}

struct LocalHeader {
    start: u64,
    zip64: bool,
    z64_pos: u64,
}

struct CentralRecord {
    name: Vec<u8>,
    crc: u32,
    csize: u64,
    usize: u64,
    offset: u64,
    dtime: u16,
    ddate: u16,
    method: u16,
    flags: u16,
    extra: Vec<u8>,
    local_zip64: bool,
}

fn io_failure(context: &str, err: std::io::Error) -> Failure {
    Failure::new(CODE_IO, format!("{context}: {err}"))
}

fn notify(
    callback: Option<WriteCallback>,
    ctx: *mut c_void,
    event: i32,
    index: u64,
    value: u64,
) -> Result<(), Failure> {
    if let Some(func) = callback {
        if func(event, index, value, ctx) != 0 {
            return Err(Failure::new(CODE_CANCELLED, "任务已取消"));
        }
    }
    Ok(())
}

fn write_all(file: &mut File, data: &[u8]) -> Result<(), Failure> {
    file.write_all(data)
        .map_err(|err| io_failure("写入 ZIP 失败", err))
}

fn write_local_header(
    file: &mut File,
    name: &[u8],
    flags: u16,
    method: u16,
    dtime: u16,
    ddate: u16,
    usize_hint: u64,
    extra_orig: &[u8],
    zip64: bool,
) -> Result<LocalHeader, Failure> {
    let start = file
        .stream_position()
        .map_err(|err| io_failure("读取输出位置失败", err))?;
    let extra_full = if zip64 {
        let mut extra = Vec::with_capacity(extra_orig.len() + 20);
        extra.extend_from_slice(extra_orig);
        extra.extend_from_slice(&0x0001u16.to_le_bytes());
        extra.extend_from_slice(&16u16.to_le_bytes());
        extra.extend_from_slice(&usize_hint.to_le_bytes());
        extra.extend_from_slice(&0u64.to_le_bytes());
        extra
    } else {
        extra_orig.to_vec()
    };
    if name.len() > u16::MAX as usize || extra_full.len() > u16::MAX as usize {
        return Err(Failure::new(CODE_DATA, "ZIP 文件名或扩展字段过长"));
    }
    let z64_pos = if zip64 {
        start + 30 + name.len() as u64 + extra_orig.len() as u64 + 4
    } else {
        0
    };
    let (csize_field, usize_field, version) = if zip64 {
        (0xFFFF_FFFFu32, 0xFFFF_FFFFu32, 45u16)
    } else {
        (0u32, 0u32, 20u16)
    };
    let mut header = Vec::with_capacity(30 + name.len() + extra_full.len());
    header.extend_from_slice(b"PK\x03\x04");
    header.extend_from_slice(&version.to_le_bytes());
    header.extend_from_slice(&flags.to_le_bytes());
    header.extend_from_slice(&method.to_le_bytes());
    header.extend_from_slice(&dtime.to_le_bytes());
    header.extend_from_slice(&ddate.to_le_bytes());
    header.extend_from_slice(&0u32.to_le_bytes());
    header.extend_from_slice(&csize_field.to_le_bytes());
    header.extend_from_slice(&usize_field.to_le_bytes());
    header.extend_from_slice(&(name.len() as u16).to_le_bytes());
    header.extend_from_slice(&(extra_full.len() as u16).to_le_bytes());
    header.extend_from_slice(name);
    header.extend_from_slice(&extra_full);
    write_all(file, &header)?;
    Ok(LocalHeader {
        start,
        zip64,
        z64_pos,
    })
}

fn finish_local_entry(
    file: &mut File,
    header: &LocalHeader,
    crc: u32,
    csize: u64,
    usize: u64,
) -> Result<(), Failure> {
    let end = file
        .stream_position()
        .map_err(|err| io_failure("读取输出位置失败", err))?;
    if header.zip64 {
        file.seek(SeekFrom::Start(header.start + 14))
            .map_err(|err| io_failure("回填 ZIP 头失败", err))?;
        write_all(file, &crc.to_le_bytes())?;
        file.seek(SeekFrom::Start(header.z64_pos))
            .map_err(|err| io_failure("回填 ZIP 头失败", err))?;
        write_all(file, &usize.to_le_bytes())?;
        write_all(file, &csize.to_le_bytes())?;
    } else {
        if csize > MAX32 || usize > MAX32 {
            return Err(Failure::new(
                CODE_DATA,
                "文件在压缩过程中超过 4 GB，请重试",
            ));
        }
        file.seek(SeekFrom::Start(header.start + 14))
            .map_err(|err| io_failure("回填 ZIP 头失败", err))?;
        write_all(file, &crc.to_le_bytes())?;
        write_all(file, &(csize as u32).to_le_bytes())?;
        write_all(file, &(usize as u32).to_le_bytes())?;
    }
    file.seek(SeekFrom::Start(end))
        .map_err(|err| io_failure("恢复输出位置失败", err))?;
    Ok(())
}

fn write_eocd(file: &mut File, count: u64, cd_size: u64, cd_offset: u64) -> Result<(), Failure> {
    if count > 0xFFFF || cd_size > MAX32 || cd_offset > MAX32 {
        let z64_off = file
            .stream_position()
            .map_err(|err| io_failure("读取输出位置失败", err))?;
        let mut record = Vec::with_capacity(56);
        record.extend_from_slice(b"PK\x06\x06");
        record.extend_from_slice(&44u64.to_le_bytes());
        record.extend_from_slice(&45u16.to_le_bytes());
        record.extend_from_slice(&45u16.to_le_bytes());
        record.extend_from_slice(&0u32.to_le_bytes());
        record.extend_from_slice(&0u32.to_le_bytes());
        record.extend_from_slice(&count.to_le_bytes());
        record.extend_from_slice(&count.to_le_bytes());
        record.extend_from_slice(&cd_size.to_le_bytes());
        record.extend_from_slice(&cd_offset.to_le_bytes());
        write_all(file, &record)?;
        let mut locator = Vec::with_capacity(20);
        locator.extend_from_slice(b"PK\x06\x07");
        locator.extend_from_slice(&0u32.to_le_bytes());
        locator.extend_from_slice(&z64_off.to_le_bytes());
        locator.extend_from_slice(&1u32.to_le_bytes());
        write_all(file, &locator)?;
    }
    let count16 = if count > 0xFFFF { 0xFFFFu16 } else { count as u16 };
    let size32 = if cd_size > MAX32 { 0xFFFF_FFFFu32 } else { cd_size as u32 };
    let offset32 = if cd_offset > MAX32 { 0xFFFF_FFFFu32 } else { cd_offset as u32 };
    let mut eocd = Vec::with_capacity(22);
    eocd.extend_from_slice(b"PK\x05\x06");
    eocd.extend_from_slice(&0u16.to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes());
    eocd.extend_from_slice(&count16.to_le_bytes());
    eocd.extend_from_slice(&count16.to_le_bytes());
    eocd.extend_from_slice(&size32.to_le_bytes());
    eocd.extend_from_slice(&offset32.to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes());
    write_all(file, &eocd)?;
    Ok(())
}

fn write_central_and_end(file: &mut File, records: &[CentralRecord]) -> Result<(), Failure> {
    let cd_start = file
        .stream_position()
        .map_err(|err| io_failure("读取输出位置失败", err))?;
    for record in records {
        let mut values: Vec<u64> = Vec::new();
        let usize_field = if record.usize > MAX32 {
            values.push(record.usize);
            0xFFFF_FFFFu32
        } else {
            record.usize as u32
        };
        let csize_field = if record.csize > MAX32 {
            values.push(record.csize);
            0xFFFF_FFFFu32
        } else {
            record.csize as u32
        };
        let offset_field = if record.offset > MAX32 {
            values.push(record.offset);
            0xFFFF_FFFFu32
        } else {
            record.offset as u32
        };
        let mut extra = Vec::new();
        if !values.is_empty() {
            extra.extend_from_slice(&0x0001u16.to_le_bytes());
            extra.extend_from_slice(&((values.len() * 8) as u16).to_le_bytes());
            for value in &values {
                extra.extend_from_slice(&value.to_le_bytes());
            }
        }
        extra.extend_from_slice(&record.extra);
        if record.name.len() > u16::MAX as usize || extra.len() > u16::MAX as usize {
            return Err(Failure::new(CODE_DATA, "ZIP 中央目录名称或扩展字段过长"));
        }
        let need45 = !values.is_empty() || record.local_zip64;
        let version = if need45 { 45u16 } else { 20u16 };
        let made_by = (3u16 << 8) | version;
        let ext_attr: u32 = if record.method == 0 {
            (0o40755u32 & 0xFFFF) << 16
        } else {
            (0o100644u32 & 0xFFFF) << 16
        };
        let mut entry = Vec::with_capacity(46 + record.name.len() + extra.len());
        entry.extend_from_slice(b"PK\x01\x02");
        entry.extend_from_slice(&made_by.to_le_bytes());
        entry.extend_from_slice(&version.to_le_bytes());
        entry.extend_from_slice(&record.flags.to_le_bytes());
        entry.extend_from_slice(&record.method.to_le_bytes());
        entry.extend_from_slice(&record.dtime.to_le_bytes());
        entry.extend_from_slice(&record.ddate.to_le_bytes());
        entry.extend_from_slice(&record.crc.to_le_bytes());
        entry.extend_from_slice(&csize_field.to_le_bytes());
        entry.extend_from_slice(&usize_field.to_le_bytes());
        entry.extend_from_slice(&(record.name.len() as u16).to_le_bytes());
        entry.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        entry.extend_from_slice(&0u16.to_le_bytes());
        entry.extend_from_slice(&0u16.to_le_bytes());
        entry.extend_from_slice(&0u16.to_le_bytes());
        entry.extend_from_slice(&ext_attr.to_le_bytes());
        entry.extend_from_slice(&offset_field.to_le_bytes());
        entry.extend_from_slice(&record.name);
        entry.extend_from_slice(&extra);
        write_all(file, &entry)?;
    }
    let cd_end = file
        .stream_position()
        .map_err(|err| io_failure("读取输出位置失败", err))?;
    let cd_size = cd_end - cd_start;
    write_eocd(file, records.len() as u64, cd_size, cd_start)
}

#[allow(clippy::too_many_arguments)]
fn deflate_file<F>(
    source: &mut File,
    level: u32,
    mut emit: F,
    callback: Option<WriteCallback>,
    ctx: *mut c_void,
    index: u64,
) -> Result<(u32, u64, u64), Failure>
where
    F: FnMut(&mut [u8]) -> Result<(), Failure>,
{
    let mut compressor = Compress::new(Compression::new(level), false);
    let mut crc = Crc32Hasher::new();
    let mut in_buf = vec![0u8; 1024 * 1024];
    let mut out_buf = vec![0u8; 256 * 1024];
    let mut plain_total = 0u64;
    let mut compressed_total = 0u64;
    loop {
        let n = source
            .read(&mut in_buf)
            .map_err(|err| io_failure("读取源文件失败", err))?;
        if n > 0 {
            crc.update(&in_buf[..n]);
            plain_total += n as u64;
            notify(callback, ctx, 0, index, n as u64)?;
        }
        let flush = if n == 0 {
            FlushCompress::Finish
        } else {
            FlushCompress::None
        };
        let mut consumed = 0usize;
        loop {
            let before_in = compressor.total_in();
            let before_out = compressor.total_out();
            let status = compressor
                .compress(&in_buf[consumed..n], &mut out_buf, flush)
                .map_err(|err| Failure::new(CODE_DATA, format!("压缩数据失败: {err}")))?;
            let used = (compressor.total_in() - before_in) as usize;
            let produced = (compressor.total_out() - before_out) as usize;
            consumed += used;
            if produced > 0 {
                emit(&mut out_buf[..produced])?;
                compressed_total += produced as u64;
            }
            if n > 0 {
                if consumed == n {
                    break;
                }
            } else if status == Status::StreamEnd {
                break;
            } else if produced == 0 && used == 0 {
                return Err(Failure::new(CODE_DATA, "deflate 压缩未正常结束"));
            }
        }
        if n == 0 {
            break;
        }
    }
    Ok((crc.finalize(), plain_total, compressed_total))
}

fn write_archive(
    out_path: &Path,
    entries: &[OwnedEntry],
    config: &WriteConfig,
    callback: Option<WriteCallback>,
    ctx: *mut c_void,
) -> Result<(), Failure> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(out_path)
        .map_err(|err| io_failure("创建输出归档失败", err))?;
    let mut records: Vec<CentralRecord> = Vec::with_capacity(entries.len());
    for (idx, entry) in entries.iter().enumerate() {
        let index = idx as u64;
        if entry.is_dir {
            let (flags, method) = if config.encrypt {
                (0x0800u16, 0u16)
            } else {
                (0u16, 0u16)
            };
            let header = write_local_header(
                &mut file,
                &entry.name,
                flags,
                method,
                entry.dtime,
                entry.ddate,
                0,
                b"",
                false,
            )?;
            records.push(CentralRecord {
                name: entry.name.clone(),
                crc: 0,
                csize: 0,
                usize: 0,
                offset: header.start,
                dtime: entry.dtime,
                ddate: entry.ddate,
                method,
                flags,
                extra: Vec::new(),
                local_zip64: false,
            });
            notify(callback, ctx, 1, index, 0)?;
            continue;
        }
        let mut source = File::open(&entry.path)
            .map_err(|err| io_failure("打开源文件失败", err))?;
        let source_size = source
            .metadata()
            .map_err(|err| io_failure("读取源文件信息失败", err))?
            .len();
        let zip64 = source_size > config.zip64_threshold;
        if config.encrypt {
            let aes_extra: [u8; 11] = {
                let mut extra = Vec::with_capacity(11);
                extra.extend_from_slice(&0x9901u16.to_le_bytes());
                extra.extend_from_slice(&7u16.to_le_bytes());
                extra.extend_from_slice(&1u16.to_le_bytes());
                extra.extend_from_slice(b"AE");
                extra.push(3); // AES-256
                extra.extend_from_slice(&8u16.to_le_bytes()); // deflate
                let mut arr = [0u8; 11];
                arr.copy_from_slice(&extra);
                arr
            };
            let header = write_local_header(
                &mut file,
                &entry.name,
                0x0801,
                99,
                entry.dtime,
                entry.ddate,
                source_size,
                &aes_extra,
                zip64,
            )?;
            let mut salt = [0u8; 16];
            random_bytes(&mut salt)?;
            let mut derived = [0u8; 66];
            pbkdf2_sha1(&config.password, &salt, 1000, &mut derived);
            let key = &derived[..32];
            let mac_key = &derived[32..64];
            let verifier = &derived[64..66];
            write_all(&mut file, &salt)?;
            write_all(&mut file, verifier)?;
            let cipher = Cipher::new(key)?;
            let mut ctr = CtrStream::new(cipher);
            let mut hmac = <Hmac<Sha1> as Mac>::new_from_slice(mac_key)
                .map_err(|_| Failure::new(CODE_INTERNAL, "HMAC 初始化失败"))?;
            let (crc, usize, encrypted_len) = {
                let out_file = &mut file;
                deflate_file(
                    &mut source,
                    config.level,
                    |chunk| {
                        ctr.apply(chunk);
                        hmac.update(chunk);
                        write_all(out_file, chunk)
                    },
                    callback,
                    ctx,
                    index,
                )?
            };
            let tag = hmac.finalize().into_bytes();
            write_all(&mut file, &tag[..10])?;
            let csize = encrypted_len + 16 + 2 + 10;
            finish_local_entry(&mut file, &header, crc, csize, usize)?;
            records.push(CentralRecord {
                name: entry.name.clone(),
                crc,
                csize,
                usize,
                offset: header.start,
                dtime: entry.dtime,
                ddate: entry.ddate,
                method: 99,
                flags: 0x0801,
                extra: aes_extra.to_vec(),
                local_zip64: header.zip64,
            });
        } else {
            let header = write_local_header(
                &mut file,
                &entry.name,
                0,
                8,
                entry.dtime,
                entry.ddate,
                source_size,
                b"",
                zip64,
            )?;
            let (crc, usize, csize) = {
                let out_file = &mut file;
                deflate_file(
                    &mut source,
                    config.level,
                    |chunk| write_all(out_file, chunk),
                    callback,
                    ctx,
                    index,
                )?
            };
            finish_local_entry(&mut file, &header, crc, csize, usize)?;
            records.push(CentralRecord {
                name: entry.name.clone(),
                crc,
                csize,
                usize,
                offset: header.start,
                dtime: entry.dtime,
                ddate: entry.ddate,
                method: 8,
                flags: 0,
                extra: Vec::new(),
                local_zip64: header.zip64,
            });
        }
        notify(callback, ctx, 1, index, 0)?;
    }
    write_central_and_end(&mut file, &records)?;
    file.flush()
        .map_err(|err| io_failure("刷新输出归档失败", err))?;
    Ok(())
}

unsafe fn write_error(buf: *mut u8, capacity: usize, message: &str) {
    if buf.is_null() || capacity == 0 {
        return;
    }
    let bytes = message.as_bytes();
    let length = bytes.len().min(capacity.saturating_sub(1));
    std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, length);
    *buf.add(length) = 0;
}

#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn yuzip_zip_write(
    out_path: *const u8,
    out_path_len: usize,
    entries: *const WriteEntry,
    entry_count: usize,
    options: *const WriteOptions,
    callback: Option<WriteCallback>,
    ctx: *mut c_void,
    error_buf: *mut u8,
    error_cap: usize,
) -> i32 {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if out_path.is_null() || out_path_len == 0 || options.is_null() {
            return Err(Failure::new(CODE_IO, "ZIP 写入参数缺失"));
        }
        if entries.is_null() && entry_count > 0 {
            return Err(Failure::new(CODE_IO, "ZIP 条目列表为空"));
        }
        let out_bytes = slice::from_raw_parts(out_path, out_path_len);
        let out = bytes_to_path(out_bytes)?;
        let opts = &*options;
        if opts.level < 1 || opts.level > 9 {
            return Err(Failure::new(CODE_DATA, "压缩级别必须在 1-9 之间"));
        }
        if opts.encrypt != 0 && opts.password.is_null() && opts.password_len > 0 {
            return Err(Failure::new(CODE_IO, "密码缓冲为空"));
        }
        let password = if opts.password_len > 0 && !opts.password.is_null() {
            slice::from_raw_parts(opts.password, opts.password_len).to_vec()
        } else {
            Vec::new()
        };
        let raw_entries = if entry_count > 0 {
            slice::from_raw_parts(entries, entry_count)
        } else {
            &[]
        };
        let mut owned = Vec::with_capacity(raw_entries.len());
        for entry in raw_entries {
            if entry.path.is_null() || entry.name.is_null() {
                return Err(Failure::new(CODE_IO, "ZIP 条目路径或名称为空"));
            }
            let path_bytes = if entry.path_len > 0 {
                slice::from_raw_parts(entry.path, entry.path_len)
            } else {
                &[]
            };
            let name_bytes = if entry.name_len > 0 {
                slice::from_raw_parts(entry.name, entry.name_len)
            } else {
                &[]
            };
            owned.push(OwnedEntry {
                path: bytes_to_path(path_bytes)?,
                name: name_bytes.to_vec(),
                is_dir: entry.is_dir != 0,
                dtime: entry.dtime,
                ddate: entry.ddate,
            });
        }
        let config = WriteConfig {
            level: opts.level as u32,
            encrypt: opts.encrypt != 0,
            password,
            zip64_threshold: opts.zip64_threshold,
        };
        write_archive(&out, &owned, &config, callback, ctx)
    }));
    match result {
        Ok(Ok(())) => 0,
        Ok(Err(failure)) => {
            write_error(error_buf, error_cap, &failure.message);
            failure.code
        }
        Err(_) => {
            write_error(error_buf, error_cap, "原生 ZIP 写入内核内部异常");
            CODE_INTERNAL
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    fn temp_path(tag: &str) -> std::path::PathBuf {
        let mut dir = std::env::temp_dir();
        dir.push(format!(
            "yuzip-kernel-{}-{}-{}.bin",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        dir
    }

    fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        haystack.windows(needle.len()).position(|w| w == needle)
    }

    #[test]
    fn zip64_central_and_eocd_fields() {
        let path = temp_path("central");
        let records = [CentralRecord {
            name: b"big.bin".to_vec(),
            crc: 0,
            csize: 0x1_0000_0010,
            usize: 0x1_0000_0011,
            offset: 0x1_0000_0012,
            dtime: 0,
            ddate: 0x21,
            method: 8,
            flags: 0,
            extra: Vec::new(),
            local_zip64: false,
        }];
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&path)
                .unwrap();
            write_central_and_end(&mut file, &records).unwrap();
        }
        let mut blob = Vec::new();
        File::open(&path).unwrap().read_to_end(&mut blob).unwrap();
        let _ = std::fs::remove_file(&path);
        let mut expected = Vec::new();
        expected.extend_from_slice(&0x0001u16.to_le_bytes());
        expected.extend_from_slice(&24u16.to_le_bytes());
        expected.extend_from_slice(&0x1_0000_0011u64.to_le_bytes());
        expected.extend_from_slice(&0x1_0000_0010u64.to_le_bytes());
        expected.extend_from_slice(&0x1_0000_0012u64.to_le_bytes());
        assert!(find(&blob, &expected).is_some(), "缺少 ZIP64 中央目录扩展字段");
        assert!(find(&blob, b"PK\x05\x06").is_some(), "缺 EOCD");

        let path = temp_path("eocd");
        {
            let mut file = File::create(&path).unwrap();
            write_eocd(&mut file, 1, 0x1_0000_0012, 0x1_0000_0013).unwrap();
        }
        let mut eocd = Vec::new();
        File::open(&path).unwrap().read_to_end(&mut eocd).unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(find(&eocd, b"PK\x06\x06").is_some() && find(&eocd, b"PK\x06\x07").is_some());
        let mut offset_fields = Vec::new();
        offset_fields.extend_from_slice(&0x1_0000_0012u64.to_le_bytes());
        offset_fields.extend_from_slice(&0x1_0000_0013u64.to_le_bytes());
        assert!(find(&eocd, &offset_fields).is_some(), "ZIP64 EOCD 偏移/大小错误");
    }
}
