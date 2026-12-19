//! ZIP 数据解压内核：多卷/单文件读盘、WinZip AES-CTR 分块并行解密、deflate 解压、
//! HMAC-SHA1/CRC32 校验，以及写文件/内存输出全部在本库完成。
//!
//! Python 侧只负责 ZIP 中央目录/文件名解码、密码派生与校验、暂存提交和任务系统。

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::fs::File;
use std::io::Write;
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
const CODE_UNSUPPORTED: i32 = 7;

const MIN_CHUNK: usize = 64 * 1024;
const MAX_CHUNK: usize = 8 * 1024 * 1024;
const MAX_THREADS: usize = 64;

type Block16 = GenericArray<u8, U16>;
type ChunkCallback = extern "C" fn(u64, u64, *mut c_void) -> i32;

/// 由 Python 按分卷顺序传入的路径数组；paths 为所有路径字节按 offsets/lengths 拼成的连续缓冲。
#[repr(C)]
pub struct PartList {
    pub paths: *const u8,
    pub paths_len: usize,
    pub path_offsets: *const usize,
    pub path_lengths: *const usize,
    pub count: usize,
}

/// 输出位置：kind 0=丢弃（仅校验）、1=文件路径、2=内存缓冲区。
#[repr(C)]
pub struct OutputSpec {
    pub kind: i32,
    pub path: *const u8,
    pub path_len: usize,
    pub memory: *mut u8,
    pub memory_cap: usize,
    pub memory_written: *mut u64,
}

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

struct Part {
    file: File,
    start: u64,
    len: u64,
}

/// 多分卷/单文件统一随机读取器：按总偏移映射到具体分卷，不把分卷拼成临时大文件。
struct Input {
    parts: Vec<Part>,
    total: u64,
}

fn bytes_to_path(bytes: &[u8]) -> Result<PathBuf, Failure> {
    if bytes.is_empty() {
        return Err(Failure::new(CODE_IO, "路径为空"));
    }
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        Ok(PathBuf::from(OsStr::from_bytes(bytes)))
    }
    #[cfg(not(unix))]
    {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| Failure::new(CODE_IO, "路径不是有效的 UTF-8"))?;
        Ok(PathBuf::from(text))
    }
}

#[cfg(unix)]
fn read_file_at(file: &File, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    let mut done = 0usize;
    while done < buf.len() {
        let read = file.read_at(&mut buf[done..], offset + done as u64)?;
        if read == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "分卷数据不完整",
            ));
        }
        done += read;
    }
    Ok(())
}

#[cfg(not(unix))]
fn read_file_at(_file: &File, _offset: u64, _buf: &mut [u8]) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "当前平台不支持随机读取原生内核",
    ))
}

impl Input {
    unsafe fn from_list(list: &PartList) -> Result<Self, Failure> {
        if list.count == 0 || list.path_offsets.is_null() || list.path_lengths.is_null() {
            return Err(Failure::new(CODE_IO, "缺少输入文件列表"));
        }
        if list.paths.is_null() && list.paths_len > 0 {
            return Err(Failure::new(CODE_IO, "输入路径缓冲为空"));
        }
        let blob = if list.paths_len > 0 {
            slice::from_raw_parts(list.paths, list.paths_len)
        } else {
            &[]
        };
        let offsets = slice::from_raw_parts(list.path_offsets, list.count);
        let lengths = slice::from_raw_parts(list.path_lengths, list.count);
        let mut parts = Vec::with_capacity(list.count);
        let mut start = 0u64;
        for index in 0..list.count {
            let offset = offsets[index];
            let length = lengths[index];
            let end = offset
                .checked_add(length)
                .ok_or_else(|| Failure::new(CODE_IO, "输入路径长度溢出"))?;
            if end > blob.len() {
                return Err(Failure::new(CODE_IO, "输入路径越界"));
            }
            let path = bytes_to_path(&blob[offset..end])?;
            let file = File::open(&path)
                .map_err(|err| Failure::new(CODE_IO, format!("打开输入文件失败: {err}")))?;
            let size = file
                .metadata()
                .map_err(|err| Failure::new(CODE_IO, format!("读取输入文件信息失败: {err}")))?
                .len();
            if size == 0 {
                continue;
            }
            parts.push(Part {
                file,
                start,
                len: size,
            });
            start = start
                .checked_add(size)
                .ok_or_else(|| Failure::new(CODE_IO, "输入文件总大小溢出"))?;
        }
        if parts.is_empty() {
            return Err(Failure::new(CODE_IO, "输入文件为空"));
        }
        Ok(Self {
            parts,
            total: start,
        })
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), Failure> {
        if buf.is_empty() {
            return Ok(());
        }
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| Failure::new(CODE_DATA, "读取偏移溢出"))?;
        if end > self.total {
            return Err(Failure::new(CODE_DATA, "读取超出归档范围"));
        }
        let mut index = self.parts.partition_point(|part| part.start <= offset);
        if index == 0 {
            return Err(Failure::new(CODE_DATA, "读取偏移无效"));
        }
        index -= 1;
        let mut position = offset;
        let mut done = 0usize;
        while done < buf.len() {
            let part = self
                .parts
                .get(index)
                .ok_or_else(|| Failure::new(CODE_DATA, "读取超出分卷末尾"))?;
            let part_offset = position - part.start;
            let available = (part.len - part_offset) as usize;
            let take = available.min(buf.len() - done);
            if take == 0 {
                index += 1;
                continue;
            }
            read_file_at(&part.file, part_offset, &mut buf[done..done + take])
                .map_err(|err| Failure::new(CODE_IO, format!("读取输入文件失败: {err}")))?;
            done += take;
            position += take as u64;
            index += 1;
        }
        Ok(())
    }
}

enum Output {
    Discard,
    File(File),
    Memory {
        ptr: *mut u8,
        cap: usize,
        written_ptr: *mut u64,
    },
}

struct Sink {
    output: Output,
    crc: Crc32Hasher,
    written: u64,
}

impl Sink {
    unsafe fn from_spec(spec: Option<&OutputSpec>) -> Result<Self, Failure> {
        let output = match spec {
            None => Output::Discard,
            Some(spec) => match spec.kind {
                0 => Output::Discard,
                1 => {
                    if spec.path.is_null() || spec.path_len == 0 {
                        return Err(Failure::new(CODE_IO, "输出路径为空"));
                    }
                    let bytes = slice::from_raw_parts(spec.path, spec.path_len);
                    let path = bytes_to_path(bytes)?;
                    let file = File::create(&path)
                        .map_err(|err| Failure::new(CODE_IO, format!("创建输出文件失败: {err}")))?;
                    Output::File(file)
                }
                2 => {
                    if spec.memory_cap > 0 && spec.memory.is_null() {
                        return Err(Failure::new(CODE_IO, "输出内存缓冲区为空"));
                    }
                    Output::Memory {
                        ptr: spec.memory,
                        cap: spec.memory_cap,
                        written_ptr: spec.memory_written,
                    }
                }
                other => {
                    return Err(Failure::new(
                        CODE_INTERNAL,
                        format!("未知的输出类型: {other}"),
                    ))
                }
            },
        };
        Ok(Self {
            output,
            crc: Crc32Hasher::new(),
            written: 0,
        })
    }

    fn write_plain(&mut self, data: &[u8]) -> Result<(), Failure> {
        match self.output {
            Output::Discard => {}
            Output::File(ref mut file) => file
                .write_all(data)
                .map_err(|err| Failure::new(CODE_IO, format!("写入输出文件失败: {err}")))?,
            Output::Memory { ptr, cap, .. } => {
                if self.written as usize + data.len() > cap {
                    return Err(Failure::new(CODE_DATA, "输出内存缓冲区不足"));
                }
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        data.as_ptr(),
                        ptr.add(self.written as usize),
                        data.len(),
                    );
                }
            }
        }
        self.crc.update(data);
        self.written += data.len() as u64;
        Ok(())
    }

    fn finish_checks(
        &mut self,
        expected_size: u64,
        expected_crc: u32,
        crc_allow_zero: bool,
    ) -> Result<(), Failure> {
        if self.written != expected_size {
            return Err(Failure::new(
                CODE_DATA,
                format!(
                    "成员大小不一致：实际 {} 字节，预期 {} 字节",
                    self.written, expected_size
                ),
            ));
        }
        let crc = std::mem::replace(&mut self.crc, Crc32Hasher::new()).finalize();
        let crc_ok = if crc_allow_zero {
            expected_crc == 0 || crc == expected_crc
        } else {
            crc == expected_crc
        };
        if !crc_ok {
            return Err(Failure::new(CODE_DATA, "成员 CRC32 校验失败"));
        }
        if let Output::Memory { written_ptr, .. } = &self.output {
            if !written_ptr.is_null() {
                unsafe {
                    **written_ptr = self.written;
                }
            }
        }
        Ok(())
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
        let small = ((data_len as usize + 15) / 16) * 16;
        chunk = small.max(16);
    }
    chunk
}

fn verify_hmac(input: &Input, tag_offset: u64, hmac: Hmac<Sha1>) -> Result<(), Failure> {
    let mut tag = [0u8; 10];
    input.read_exact_at(tag_offset, &mut tag)?;
    let digest = hmac.finalize().into_bytes();
    if digest.len() < 10 || !constant_time_eq(&digest[..10], &tag) {
        return Err(Failure::new(CODE_AUTH, "密码错误或压缩包已损坏"));
    }
    Ok(())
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

#[allow(clippy::too_many_arguments)]
fn extract_stored(
    input: &Input,
    cipher_offset: u64,
    data_len: u64,
    key: &[u8],
    mac: &[u8],
    output: Option<&OutputSpec>,
    threads: usize,
    chunk_size: usize,
    callback: Option<ChunkCallback>,
    ctx: *mut c_void,
    expected_size: u64,
    expected_crc: u32,
    vendor: i32,
) -> Result<(), Failure> {
    if cipher_offset.checked_add(data_len).is_none() {
        return Err(Failure::new(CODE_DATA, "加密数据偏移溢出"));
    }
    let cipher = Arc::new(Cipher::new(key)?);
    let mut hmac = <Hmac<Sha1> as Mac>::new_from_slice(mac)
        .map_err(|_| Failure::new(CODE_INTERNAL, "HMAC 初始化失败"))?;
    let chunk = aligned_chunk_size(chunk_size, data_len);
    let max_parallel = ((data_len + chunk as u64 - 1) / chunk as u64).max(1) as usize;
    let workers = threads.clamp(1, MAX_THREADS).min(max_parallel);
    let mut sink = unsafe { Sink::from_spec(output)? };

    if workers <= 1 {
        let mut buffer = vec![0u8; chunk];
        let mut offset = 0u64;
        while offset < data_len {
            let length = (data_len - offset).min(chunk as u64) as usize;
            input.read_exact_at(cipher_offset + offset, &mut buffer[..length])?;
            hmac.update(&buffer[..length]);
            let start_block = 1u128 + (offset / 16) as u128;
            xor_keystream(&cipher, start_block, &mut buffer[..length]);
            sink.write_plain(&buffer[..length])?;
            call_callback(callback, ctx, length as u64, length as u64)?;
            offset += length as u64;
        }
        verify_hmac(input, cipher_offset + data_len, hmac)?;
        sink.finish_checks(expected_size, expected_crc, vendor >= 2)?;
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
            input.read_exact_at(cipher_offset + offset, &mut buffer)?;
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
        verify_hmac(input, cipher_offset + data_len, hmac)?;
        sink.finish_checks(expected_size, expected_crc, vendor >= 2)?;
        Ok(())
    })();

    drop(task_tx);
    for handle in handles {
        let _ = handle.join();
    }
    work
}

fn finish_deflate(
    decompress: &mut Decompress,
    output_buf: &mut [u8],
    sink: &mut Sink,
    expected_size: u64,
) -> Result<(), Failure> {
    loop {
        let before_out = decompress.total_out();
        let status = decompress
            .decompress(&[], output_buf, FlushDecompress::Finish)
            .map_err(|err| Failure::new(CODE_DATA, format!("解压数据损坏: {err}")))?;
        let produced = (decompress.total_out() - before_out) as usize;
        if produced > 0 {
            if sink.written + produced as u64 > expected_size {
                return Err(Failure::new(CODE_DATA, "解压后大小超过中央目录记录"));
            }
            sink.write_plain(&output_buf[..produced])?;
        }
        if status == Status::StreamEnd {
            return Ok(());
        }
        if produced == 0 {
            return Err(Failure::new(CODE_DATA, "解压数据流未正常结束"));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_aes_deflate(
    input: &Input,
    cipher_offset: u64,
    data_len: u64,
    key: &[u8],
    mac: &[u8],
    output: Option<&OutputSpec>,
    chunk_size: usize,
    callback: Option<ChunkCallback>,
    ctx: *mut c_void,
    expected_size: u64,
    expected_crc: u32,
    vendor: i32,
) -> Result<(), Failure> {
    let cipher = Cipher::new(key)?;
    let mut hmac = <Hmac<Sha1> as Mac>::new_from_slice(mac)
        .map_err(|_| Failure::new(CODE_INTERNAL, "HMAC 初始化失败"))?;
    let mut sink = unsafe { Sink::from_spec(output)? };
    let chunk = aligned_chunk_size(chunk_size, data_len);
    let mut encrypted = vec![0u8; chunk];
    let mut output_buf = vec![0u8; 256 * 1024];
    let mut decompress = Decompress::new(false);
    let mut offset = 0u64;

    while offset < data_len {
        let length = (data_len - offset).min(chunk as u64) as usize;
        input.read_exact_at(cipher_offset + offset, &mut encrypted[..length])?;
        hmac.update(&encrypted[..length]);
        let start_block = 1u128 + (offset / 16) as u128;
        xor_keystream(&cipher, start_block, &mut encrypted[..length]);
        let mut consumed_input = 0usize;
        let mut produced_chunk = 0u64;
        while consumed_input < length {
            let before_in = decompress.total_in();
            let before_out = decompress.total_out();
            let status = decompress
                .decompress(
                    &encrypted[consumed_input..length],
                    &mut output_buf,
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
                sink.write_plain(&output_buf[..produced])?;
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
    finish_deflate(&mut decompress, &mut output_buf, &mut sink, expected_size)?;
    verify_hmac(input, cipher_offset + data_len, hmac)?;
    sink.finish_checks(expected_size, expected_crc, vendor >= 2)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn extract_aes(
    input: &Input,
    cipher_offset: u64,
    data_len: u64,
    key: &[u8],
    mac: &[u8],
    method: i32,
    expected_crc: u32,
    expected_size: u64,
    vendor: i32,
    output: Option<&OutputSpec>,
    threads: usize,
    chunk_size: usize,
    callback: Option<ChunkCallback>,
    ctx: *mut c_void,
) -> Result<(), Failure> {
    if key.is_empty() || mac.is_empty() {
        return Err(Failure::new(CODE_IO, "缺少 AES 密钥"));
    }
    match method {
        0 => extract_stored(
            input,
            cipher_offset,
            data_len,
            key,
            mac,
            output,
            threads,
            chunk_size,
            callback,
            ctx,
            expected_size,
            expected_crc,
            vendor,
        ),
        8 => extract_aes_deflate(
            input,
            cipher_offset,
            data_len,
            key,
            mac,
            output,
            chunk_size,
            callback,
            ctx,
            expected_size,
            expected_crc,
            vendor,
        ),
        _ => Err(Failure::new(
            CODE_UNSUPPORTED,
            format!("不支持的 AES 压缩方式: {method}"),
        )),
    }
}

/// 普通 ZIP 成员（无加密、stored/deflate）提取：先读本地头得到数据偏移，再流式解压、校验 CRC/大小。
#[allow(clippy::too_many_arguments)]
fn extract_plain_zip(
    input: &Input,
    header_offset: u64,
    compressed_size: u64,
    file_size: u64,
    method: i32,
    expected_crc: u32,
    output: Option<&OutputSpec>,
    chunk_size: usize,
    callback: Option<ChunkCallback>,
    ctx: *mut c_void,
) -> Result<(), Failure> {
    let mut header = [0u8; 30];
    input.read_exact_at(header_offset, &mut header)?;
    if &header[..4] != b"PK\x03\x04" {
        return Err(Failure::new(CODE_DATA, "ZIP 本地文件头损坏"));
    }
    let name_len = u16::from_le_bytes([header[26], header[27]]) as u64;
    let extra_len = u16::from_le_bytes([header[28], header[29]]) as u64;
    let data_offset = header_offset
        .checked_add(30 + name_len + extra_len)
        .ok_or_else(|| Failure::new(CODE_DATA, "ZIP 数据偏移溢出"))?;
    let data_end = data_offset
        .checked_add(compressed_size)
        .ok_or_else(|| Failure::new(CODE_DATA, "ZIP 数据长度溢出"))?;
    if data_end > input.total {
        return Err(Failure::new(CODE_DATA, "ZIP 成员数据超出归档范围"));
    }
    if method != 0 && method != 8 {
        return Err(Failure::new(
            CODE_UNSUPPORTED,
            format!("不支持的 ZIP 压缩方式: {method}"),
        ));
    }
    let mut sink = unsafe { Sink::from_spec(output)? };
    let chunk = aligned_chunk_size(chunk_size, compressed_size);
    match method {
        0 => {
            let mut buffer = vec![0u8; chunk];
            let mut offset = 0u64;
            while offset < compressed_size {
                let length = (compressed_size - offset).min(chunk as u64) as usize;
                input.read_exact_at(data_offset + offset, &mut buffer[..length])?;
                sink.write_plain(&buffer[..length])?;
                call_callback(callback, ctx, length as u64, length as u64)?;
                offset += length as u64;
            }
        }
        8 => {
            let mut compressed = vec![0u8; chunk];
            let mut output_buf = vec![0u8; 256 * 1024];
            let mut decompress = Decompress::new(false);
            let mut offset = 0u64;
            while offset < compressed_size {
                let length = (compressed_size - offset).min(chunk as u64) as usize;
                input.read_exact_at(data_offset + offset, &mut compressed[..length])?;
                let mut consumed_input = 0usize;
                let mut produced_chunk = 0u64;
                while consumed_input < length {
                    let before_in = decompress.total_in();
                    let before_out = decompress.total_out();
                    let status = decompress
                        .decompress(
                            &compressed[consumed_input..length],
                            &mut output_buf,
                            FlushDecompress::None,
                        )
                        .map_err(|err| Failure::new(CODE_DATA, format!("解压数据损坏: {err}")))?;
                    let consumed = (decompress.total_in() - before_in) as usize;
                    let produced = (decompress.total_out() - before_out) as usize;
                    consumed_input += consumed;
                    if produced > 0 {
                        if sink.written + produced as u64 > file_size {
                            return Err(Failure::new(CODE_DATA, "解压后大小超过中央目录记录"));
                        }
                        sink.write_plain(&output_buf[..produced])?;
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
            finish_deflate(&mut decompress, &mut output_buf, &mut sink, file_size)?;
        }
        12 | 14 => {
            return Err(Failure::new(
                CODE_UNSUPPORTED,
                format!("ZIP 压缩方式 {method} 暂不支持原生内核"),
            ))
        }
        other => {
            return Err(Failure::new(
                CODE_UNSUPPORTED,
                format!("不支持的 ZIP 压缩方式: {other}"),
            ))
        }
    }
    sink.finish_checks(file_size, expected_crc, false)?;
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
pub unsafe extern "C" fn yuzip_aes_extract(
    parts: *const PartList,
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
    output: *const OutputSpec,
    threads: usize,
    chunk_size: usize,
    callback: Option<ChunkCallback>,
    callback_ctx: *mut c_void,
    error_buf: *mut u8,
    error_cap: usize,
) -> i32 {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if parts.is_null() {
            return Err(Failure::new(CODE_IO, "缺少输入文件列表"));
        }
        if key_ptr.is_null() || mac_ptr.is_null() {
            return Err(Failure::new(CODE_IO, "缺少 AES 密钥"));
        }
        let input = Input::from_list(&*parts)?;
        let key = slice::from_raw_parts(key_ptr, key_len);
        let mac = slice::from_raw_parts(mac_ptr, mac_len);
        extract_aes(
            &input,
            cipher_offset,
            data_len,
            key,
            mac,
            method,
            expected_crc,
            expected_size,
            vendor,
            output.as_ref(),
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

#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn yuzip_zip_extract(
    parts: *const PartList,
    header_offset: u64,
    compressed_size: u64,
    file_size: u64,
    method: i32,
    expected_crc: u32,
    output: *const OutputSpec,
    chunk_size: usize,
    callback: Option<ChunkCallback>,
    callback_ctx: *mut c_void,
    error_buf: *mut u8,
    error_cap: usize,
) -> i32 {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if parts.is_null() {
            return Err(Failure::new(CODE_IO, "缺少输入文件列表"));
        }
        let input = Input::from_list(&*parts)?;
        extract_plain_zip(
            &input,
            header_offset,
            compressed_size,
            file_size,
            method,
            expected_crc,
            output.as_ref(),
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
            write_error(error_buf, error_cap, "原生 ZIP 内核内部异常");
            CODE_INTERNAL
        }
    }
}
