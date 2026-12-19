//! WinZip AES 成员解压内核：读盘、AES-CTR 分块/并行解密、HMAC-SHA1、CRC32、解压和写盘全部在本库完成。
//!
//! Python 侧只负责 ZIP 中央目录解析、密码派生与校验、暂存目录/原子替换和任务系统。

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::slice;
use std::sync::mpsc::{self, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread;

use aes::cipher::generic_array::{typenum::U16, GenericArray};
use aes::cipher::{BlockEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256};
use crc32fast::Hasher as Crc32Hasher;
use flate2::{Decompress, FlushDecompress, Status};
use hmac::{Hmac, Mac};
use sha1::Sha1;

const CODE_IO: i32 = 1;
const CODE_AUTH: i32 = 2;
const CODE_DATA: i32 = 3;
const CODE_CANCELLED: i32 = 4;
const CODE_ABORTED: i32 = 5;
const CODE_INTERNAL: i32 = 6;

const MIN_CHUNK: usize = 64 * 1024;
const MAX_CHUNK: usize = 8 * 1024 * 1024;
const MAX_THREADS: usize = 64;

type Block16 = GenericArray<u8, U16>;
type ChunkCallback = extern "C" fn(u64, u64, *mut c_void) -> i32;

#[derive(Debug)]
struct Failure {
    code: i32,
    message: String,
}

impl Failure {
    fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

enum Cipher {
    Aes128(Aes128),
    Aes192(Aes192),
    Aes256(Aes256),
}

impl Cipher {
    fn new(key: &[u8]) -> Result<Self, Failure> {
        match key.len() {
            16 => Aes128::new_from_slice(key)
                .map(Cipher::Aes128)
                .map_err(|_| Failure::new(CODE_INTERNAL, "AES-128 密钥初始化失败")),
            24 => Aes192::new_from_slice(key)
                .map(Cipher::Aes192)
                .map_err(|_| Failure::new(CODE_INTERNAL, "AES-192 密钥初始化失败")),
            32 => Aes256::new_from_slice(key)
                .map(Cipher::Aes256)
                .map_err(|_| Failure::new(CODE_INTERNAL, "AES-256 密钥初始化失败")),
            _ => Err(Failure::new(CODE_INTERNAL, "不支持的 AES 密钥长度")),
        }
    }

    fn encrypt_blocks(&self, blocks: &mut [Block16]) {
        match self {
            Cipher::Aes128(cipher) => cipher.encrypt_blocks(blocks),
            Cipher::Aes192(cipher) => cipher.encrypt_blocks(blocks),
            Cipher::Aes256(cipher) => cipher.encrypt_blocks(blocks),
        }
    }
}

struct Sink {
    output: Option<File>,
    crc: Crc32Hasher,
    written: u64,
}

impl Sink {
    fn new(output_path: Option<&PathBuf>) -> Result<Self, Failure> {
        let output = match output_path {
            Some(path) => Some(
                File::create(path)
                    .map_err(|err| Failure::new(CODE_IO, format!("创建输出文件失败: {err}")))?,
            ),
            None => None,
        };
        Ok(Self {
            output,
            crc: Crc32Hasher::new(),
            written: 0,
        })
    }

    fn write_plain(&mut self, data: &[u8]) -> Result<(), Failure> {
        if let Some(file) = self.output.as_mut() {
            file.write_all(data)
                .map_err(|err| Failure::new(CODE_IO, format!("写入输出文件失败: {err}")))?;
        }
        self.crc.update(data);
        self.written += data.len() as u64;
        Ok(())
    }
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn call_callback(
    callback: Option<ChunkCallback>,
    ctx: *mut c_void,
    plain: u64,
    packed: u64,
) -> Result<(), Failure> {
    if let Some(func) = callback {
        match func(plain, packed, ctx) {
            0 => {}
            1 => return Err(Failure::new(CODE_CANCELLED, "任务已取消")),
            _ => return Err(Failure::new(CODE_ABORTED, "任务已中止")),
        }
    }
    Ok(())
}

/// WinZip AES 使用 16 字节小端计数器，首块从 1 开始；start_block 为当前数据块对应的计数器值。
fn xor_keystream(cipher: &Cipher, start_block: u128, data: &mut [u8]) {
    if data.is_empty() {
        return;
    }
    const BATCH: usize = 8;
    let mut counter = start_block;
    let mut position = 0usize;
    let mut blocks = [Block16::default(); BATCH];
    while position < data.len() {
        let remaining = data.len() - position;
        let block_count = (remaining + 15) / 16;
        let take = block_count.min(BATCH);
        for block in blocks[..take].iter_mut() {
            *block = GenericArray::clone_from_slice(&counter.to_le_bytes());
            counter = counter.wrapping_add(1);
        }
        cipher.encrypt_blocks(&mut blocks[..take]);
        for (index, keystream) in blocks[..take].iter().enumerate() {
            let start = position + index * 16;
            if start >= data.len() {
                break;
            }
            let end = (start + 16).min(data.len());
            let slice = &mut data[start..end];
            for (dst, key_byte) in slice.iter_mut().zip(keystream.iter()) {
                *dst ^= *key_byte;
            }
        }
        position += take * 16;
    }
}

fn aligned_chunk_size(chunk_size: usize, data_len: u64) -> usize {
    let mut chunk = chunk_size.clamp(MIN_CHUNK, MAX_CHUNK);
    chunk = (chunk / 16) * 16;
    if chunk < 16 {
        chunk = MIN_CHUNK;
    }
    if data_len > 0 && data_len < chunk as u64 {
        // 小数据不必分配整块缓冲；仍保证对齐到 16 字节。
        let small = ((data_len as usize + 15) / 16) * 16;
        chunk = small.max(16);
    }
    chunk
}

fn verify_auth_and_finish(
    reader: &mut File,
    cipher_offset: u64,
    data_len: u64,
    hmac: Hmac<Sha1>,
    sink: &mut Sink,
    expected_size: u64,
    expected_crc: u32,
    vendor: i32,
) -> Result<u32, Failure> {
    let tag_offset = cipher_offset
        .checked_add(data_len)
        .ok_or_else(|| Failure::new(CODE_DATA, "加密数据偏移溢出"))?;
    reader
        .seek(SeekFrom::Start(tag_offset))
        .map_err(|err| Failure::new(CODE_IO, format!("定位认证标签失败: {err}")))?;
    let mut tag = [0u8; 10];
    reader
        .read_exact(&mut tag)
        .map_err(|err| Failure::new(CODE_IO, format!("读取认证标签失败: {err}")))?;
    let digest = hmac.finalize().into_bytes();
    if digest.len() < 10 || !constant_time_eq(&digest[..10], &tag) {
        return Err(Failure::new(CODE_AUTH, "密码错误或压缩包已损坏"));
    }
    if sink.written != expected_size {
        return Err(Failure::new(
            CODE_DATA,
            format!(
                "成员大小不一致：实际 {} 字节，预期 {} 字节",
                sink.written, expected_size
            ),
        ));
    }
    let crc = std::mem::replace(&mut sink.crc, Crc32Hasher::new()).finalize();
    let crc_ok = if vendor >= 2 {
        expected_crc == 0 || crc == expected_crc
    } else {
        crc == expected_crc
    };
    if !crc_ok {
        return Err(Failure::new(CODE_DATA, "成员 CRC32 校验失败"));
    }
    Ok(crc)
}

struct WorkerTask {
    seq: usize,
    offset: u64,
    data: Vec<u8>,
}

fn drain_ready(
    results: &mut BTreeMap<usize, Vec<u8>>,
    next: &mut usize,
    sink: &mut Sink,
    callback: Option<ChunkCallback>,
    ctx: *mut c_void,
) -> Result<(), Failure> {
    while let Some(data) = results.remove(next) {
        sink.write_plain(&data)?;
        let length = data.len() as u64;
        call_callback(callback, ctx, length, length)?;
        *next += 1;
    }
    Ok(())
}

fn extract_stored(
    reader: &mut File,
    cipher_offset: u64,
    data_len: u64,
    key: &[u8],
    mac: &[u8],
    output_path: Option<&PathBuf>,
    threads: usize,
    chunk_size: usize,
    callback: Option<ChunkCallback>,
    ctx: *mut c_void,
    expected_size: u64,
    expected_crc: u32,
    vendor: i32,
) -> Result<(), Failure> {
    reader
        .seek(SeekFrom::Start(cipher_offset))
        .map_err(|err| Failure::new(CODE_IO, format!("定位加密数据失败: {err}")))?;
    let cipher = Arc::new(Cipher::new(key)?);
    let mut hmac = <Hmac<Sha1> as Mac>::new_from_slice(mac)
        .map_err(|_| Failure::new(CODE_INTERNAL, "HMAC 初始化失败"))?;
    let chunk = aligned_chunk_size(chunk_size, data_len);
    let max_parallel = ((data_len + chunk as u64 - 1) / chunk as u64).max(1) as usize;
    let workers = threads.clamp(1, MAX_THREADS).min(max_parallel);
    let mut sink = Sink::new(output_path)?;

    if workers <= 1 {
        let mut buffer = vec![0u8; chunk];
        let mut offset = 0u64;
        while offset < data_len {
            let length = (data_len - offset).min(chunk as u64) as usize;
            reader
                .read_exact(&mut buffer[..length])
                .map_err(|err| Failure::new(CODE_IO, format!("读取加密数据失败: {err}")))?;
            hmac.update(&buffer[..length]);
            let start_block = 1u128 + (offset / 16) as u128;
            xor_keystream(&cipher, start_block, &mut buffer[..length]);
            sink.write_plain(&buffer[..length])?;
            call_callback(callback, ctx, length as u64, length as u64)?;
            offset += length as u64;
        }
        verify_auth_and_finish(
            reader,
            cipher_offset,
            data_len,
            hmac,
            &mut sink,
            expected_size,
            expected_crc,
            vendor,
        )?;
        return Ok(());
    }

    let (task_tx, task_rx) = mpsc::channel::<WorkerTask>();
    let task_rx = Arc::new(Mutex::new(task_rx));
    let (result_tx, result_rx) = mpsc::channel::<Result<(usize, Vec<u8>), Failure>>();
    let mut handles = Vec::with_capacity(workers);
    for _ in 0..workers {
        let task_rx = Arc::clone(&task_rx);
        let result_tx = result_tx.clone();
        let cipher = Arc::clone(&cipher);
        handles.push(thread::spawn(move || loop {
            let task = {
                let guard = task_rx.lock().unwrap_or_else(|poison| poison.into_inner());
                guard.recv()
            };
            match task {
                Ok(mut item) => {
                    let start_block = 1u128 + (item.offset / 16) as u128;
                    xor_keystream(&cipher, start_block, &mut item.data);
                    if result_tx.send(Ok((item.seq, item.data))).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }));
    }
    drop(result_tx);

    let work = (|| -> Result<(), Failure> {
        let mut results: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
        let mut seq = 0usize;
        let mut next = 0usize;
        let mut offset = 0u64;
        let window = (workers * 2).max(2);
        while offset < data_len {
            while seq - next >= window {
                let (item_seq, data) = result_rx
                    .recv()
                    .map_err(|_| Failure::new(CODE_INTERNAL, "AES 工作线程异常退出"))??;
                results.insert(item_seq, data);
                drain_ready(&mut results, &mut next, &mut sink, callback, ctx)?;
            }
            let length = (data_len - offset).min(chunk as u64) as usize;
            let mut buffer = vec![0u8; length];
            reader
                .read_exact(&mut buffer)
                .map_err(|err| Failure::new(CODE_IO, format!("读取加密数据失败: {err}")))?;
            hmac.update(&buffer);
            task_tx
                .send(WorkerTask {
                    seq,
                    offset,
                    data: buffer,
                })
                .map_err(|_| Failure::new(CODE_INTERNAL, "AES 工作线程已退出"))?;
            offset += length as u64;
            seq += 1;
            loop {
                match result_rx.try_recv() {
                    Ok(Ok((item_seq, data))) => {
                        results.insert(item_seq, data);
                    }
                    Ok(Err(failure)) => return Err(failure),
                    Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => break,
                }
            }
            drain_ready(&mut results, &mut next, &mut sink, callback, ctx)?;
        }
        while next < seq {
            let (item_seq, data) = result_rx
                .recv()
                .map_err(|_| Failure::new(CODE_INTERNAL, "AES 工作线程异常退出"))??;
            results.insert(item_seq, data);
            drain_ready(&mut results, &mut next, &mut sink, callback, ctx)?;
        }
        verify_auth_and_finish(
            reader,
            cipher_offset,
            data_len,
            hmac,
            &mut sink,
            expected_size,
            expected_crc,
            vendor,
        )?;
        Ok(())
    })();

    drop(task_tx);
    for handle in handles {
        let _ = handle.join();
    }
    work
}

fn extract_deflate(
    reader: &mut File,
    cipher_offset: u64,
    data_len: u64,
    key: &[u8],
    mac: &[u8],
    output_path: Option<&PathBuf>,
    chunk_size: usize,
    callback: Option<ChunkCallback>,
    ctx: *mut c_void,
    expected_size: u64,
    expected_crc: u32,
    vendor: i32,
) -> Result<(), Failure> {
    reader
        .seek(SeekFrom::Start(cipher_offset))
        .map_err(|err| Failure::new(CODE_IO, format!("定位加密数据失败: {err}")))?;
    let cipher = Cipher::new(key)?;
    let mut hmac = <Hmac<Sha1> as Mac>::new_from_slice(mac)
        .map_err(|_| Failure::new(CODE_INTERNAL, "HMAC 初始化失败"))?;
    let mut sink = Sink::new(output_path)?;
    let chunk = aligned_chunk_size(chunk_size, data_len);
    let mut input = vec![0u8; chunk];
    let mut output = vec![0u8; 256 * 1024];
    let mut decompress = Decompress::new(false);
    let mut offset = 0u64;

    while offset < data_len {
        let length = (data_len - offset).min(chunk as u64) as usize;
        reader
            .read_exact(&mut input[..length])
            .map_err(|err| Failure::new(CODE_IO, format!("读取加密数据失败: {err}")))?;
        hmac.update(&input[..length]);
        let start_block = 1u128 + (offset / 16) as u128;
        xor_keystream(&cipher, start_block, &mut input[..length]);
        let mut consumed_input = 0usize;
        let mut produced_chunk = 0u64;
        while consumed_input < length {
            let before_in = decompress.total_in();
            let before_out = decompress.total_out();
            let status = decompress
                .decompress(
                    &input[consumed_input..length],
                    &mut output,
                    FlushDecompress::None,
                )
                .map_err(|err| Failure::new(CODE_DATA, format!("解压数据损坏: {err}")))?;
            let consumed = (decompress.total_in() - before_in) as usize;
            let produced = (decompress.total_out() - before_out) as usize;
            consumed_input += consumed;
            if produced > 0 {
                if sink.written + produced as u64 > expected_size {
                    return Err(Failure::new(CODE_DATA, "解压后大小超过中央目录记录"));
                }
                sink.write_plain(&output[..produced])?;
                produced_chunk += produced as u64;
            }
            if status == Status::StreamEnd {
                break;
            }
            if consumed == 0 && produced == 0 {
                if consumed_input >= length {
                    break;
                }
                return Err(Failure::new(CODE_DATA, "解压数据损坏或不完整"));
            }
        }
        call_callback(callback, ctx, produced_chunk, length as u64)?;
        offset += length as u64;
    }

    // 收尾：让 inflate 输出残留并确认流已正常结束。
    loop {
        let before_out = decompress.total_out();
        let status = decompress
            .decompress(&[], &mut output, FlushDecompress::Finish)
            .map_err(|err| Failure::new(CODE_DATA, format!("解压数据损坏: {err}")))?;
        let produced = (decompress.total_out() - before_out) as usize;
        if produced > 0 {
            if sink.written + produced as u64 > expected_size {
                return Err(Failure::new(CODE_DATA, "解压后大小超过中央目录记录"));
            }
            sink.write_plain(&output[..produced])?;
        }
        if status == Status::StreamEnd {
            break;
        }
        if produced == 0 {
            return Err(Failure::new(CODE_DATA, "解压数据流未正常结束"));
        }
    }

    verify_auth_and_finish(
        reader,
        cipher_offset,
        data_len,
        hmac,
        &mut sink,
        expected_size,
        expected_crc,
        vendor,
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn extract_impl(
    path: &[u8],
    cipher_offset: u64,
    data_len: u64,
    key: &[u8],
    mac: &[u8],
    method: i32,
    expected_crc: u32,
    expected_size: u64,
    vendor: i32,
    output: Option<&[u8]>,
    threads: usize,
    chunk_size: usize,
    callback: Option<ChunkCallback>,
    ctx: *mut c_void,
) -> Result<(), Failure> {
    let input_path = bytes_to_path(path)?;
    let output_path = match output {
        Some(bytes) if !bytes.is_empty() => Some(bytes_to_path(bytes)?),
        _ => None,
    };
    let mut reader = File::open(&input_path)
        .map_err(|err| Failure::new(CODE_IO, format!("打开输入文件失败: {err}")))?;
    match method {
        0 => extract_stored(
            &mut reader,
            cipher_offset,
            data_len,
            key,
            mac,
            output_path.as_ref(),
            threads,
            chunk_size,
            callback,
            ctx,
            expected_size,
            expected_crc,
            vendor,
        ),
        8 => extract_deflate(
            &mut reader,
            cipher_offset,
            data_len,
            key,
            mac,
            output_path.as_ref(),
            chunk_size,
            callback,
            ctx,
            expected_size,
            expected_crc,
            vendor,
        ),
        _ => Err(Failure::new(
            CODE_INTERNAL,
            format!("不支持的 AES 压缩方式: {method}"),
        )),
    }
}

#[cfg(unix)]
fn bytes_to_path(bytes: &[u8]) -> Result<PathBuf, Failure> {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    if bytes.is_empty() {
        return Err(Failure::new(CODE_IO, "路径为空"));
    }
    Ok(PathBuf::from(OsStr::from_bytes(bytes)))
}

#[cfg(not(unix))]
fn bytes_to_path(bytes: &[u8]) -> Result<PathBuf, Failure> {
    if bytes.is_empty() {
        return Err(Failure::new(CODE_IO, "路径为空"));
    }
    let text =
        std::str::from_utf8(bytes).map_err(|_| Failure::new(CODE_IO, "路径不是有效的 UTF-8"))?;
    Ok(PathBuf::from(text))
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
pub unsafe extern "C" fn yuzip_aes_extract(
    path_ptr: *const u8,
    path_len: usize,
    cipher_offset: u64,
    data_len: u64,
    key_ptr: *const u8,
    key_len: usize,
    mac_ptr: *const u8,
    mac_len: usize,
    method: i32,
    expected_crc: u32,
    expected_size: u64,
    vendor: i32,
    output_ptr: *const u8,
    output_len: usize,
    threads: usize,
    chunk_size: usize,
    callback: Option<ChunkCallback>,
    callback_ctx: *mut c_void,
    error_buf: *mut u8,
    error_cap: usize,
) -> i32 {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if path_ptr.is_null() || key_ptr.is_null() || mac_ptr.is_null() {
            return Err(Failure::new(CODE_IO, "参数为空"));
        }
        let path = slice::from_raw_parts(path_ptr, path_len);
        let key = slice::from_raw_parts(key_ptr, key_len);
        let mac = slice::from_raw_parts(mac_ptr, mac_len);
        let output = if output_ptr.is_null() || output_len == 0 {
            None
        } else {
            Some(slice::from_raw_parts(output_ptr, output_len))
        };
        extract_impl(
            path,
            cipher_offset,
            data_len,
            key,
            mac,
            method,
            expected_crc,
            expected_size,
            vendor,
            output,
            threads,
            chunk_size,
            callback,
            callback_ctx,
        )
    }));
    match result {
        Ok(Ok(())) => 0,
        Ok(Err(failure)) => {
            write_error(error_buf, error_cap, &failure.message);
            failure.code
        }
        Err(_) => {
            write_error(error_buf, error_cap, "原生 AES 内核内部异常");
            CODE_INTERNAL
        }
    }
}
