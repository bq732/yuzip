//! ZIP 数据解压内核：多卷/单文件读盘、WinZip AES-CTR 分块并行解密、PBKDF2 密钥派生与
//! verifier 校验、deflate/deflate64/bzip2/LZMA 解压、HMAC-SHA1/CRC32 校验，
//! 以及写文件/内存输出全部在本库完成。

use std::cell::RefCell;
use std::ffi::c_void;
use std::fs::File;
use std::io::{self, BufReader, Cursor, Read, Write};
use std::rc::Rc;
use std::slice;
use std::sync::mpsc::{self, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread;

use bzip2_rs::DecoderReader as BzDecoderReader;
use crc32fast::Hasher as Crc32Hasher;
use deflate64::Deflate64Decoder;
use flate2::{Decompress, FlushDecompress, Status};
use hmac::{Hmac, Mac};
use sha1::Sha1;

use crate::crypto::{constant_time_eq, pbkdf2_sha1, xor_keystream, Cipher, CtrStream};
use crate::error::*;
use crate::util::bytes_to_path;
use crate::{ChunkCallback, OutputSpec, PartList};

const MIN_CHUNK: usize = 64 * 1024;
const MAX_CHUNK: usize = 8 * 1024 * 1024;
const MAX_THREADS: usize = 64;

struct Part {
    file: File,
    start: u64,
    len: u64,
}

/// 多分卷/单文件统一随机读取器：按总偏移映射到具体分卷，不把分卷拼成临时大文件。
pub struct Input {
    parts: Vec<Part>,
    total: u64,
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
    pub(crate) unsafe fn from_list(list: &PartList) -> Result<Self, Failure> {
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

    pub fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), Failure> {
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
    results: &mut std::collections::BTreeMap<usize, Vec<u8>>,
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
    vendor: u16,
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
        let mut results: std::collections::BTreeMap<usize, Vec<u8>> =
            std::collections::BTreeMap::new();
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
    vendor: u16,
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

struct AesHeader {
    data_offset: u64,
    salt_len: usize,
    key_len: usize,
    vendor: u16,
    strength: u8,
    actual_method: u16,
}

fn parse_aes_header(input: &Input, header_offset: u64) -> Result<AesHeader, Failure> {
    let mut hdr = [0u8; 30];
    input.read_exact_at(header_offset, &mut hdr)?;
    if &hdr[..4] != b"PK\x03\x04" {
        return Err(Failure::new(CODE_DATA, "ZIP 本地文件头损坏"));
    }
    let flags = u16::from_le_bytes([hdr[6], hdr[7]]);
    let method = u16::from_le_bytes([hdr[8], hdr[9]]);
    let name_len = u16::from_le_bytes([hdr[26], hdr[27]]) as u64;
    let extra_len = u16::from_le_bytes([hdr[28], hdr[29]]) as u64;
    let data_offset = header_offset
        .checked_add(30 + name_len + extra_len)
        .ok_or_else(|| Failure::new(CODE_DATA, "ZIP 数据偏移溢出"))?;
    if flags & 1 == 0 || method != 99 {
        return Err(Failure::new(CODE_UNSUPPORTED, "成员不是 WinZip AES 加密"));
    }
    let mut extra = vec![0u8; extra_len as usize];
    if extra_len > 0 {
        input.read_exact_at(header_offset + 30 + name_len, &mut extra)?;
    }
    let mut found = None;
    let mut i = 0usize;
    while i + 4 <= extra.len() {
        let hid = u16::from_le_bytes([extra[i], extra[i + 1]]);
        let size = u16::from_le_bytes([extra[i + 2], extra[i + 3]]) as usize;
        if hid == 0x9901 && size >= 7 && i + 4 + size <= extra.len() {
            let data = &extra[i + 4..i + 4 + size];
            if &data[2..4] == b"AE" {
                let vendor = u16::from_le_bytes([data[0], data[1]]);
                let strength = data[4];
                let actual_method = u16::from_le_bytes([data[5], data[6]]);
                found = Some((vendor, strength, actual_method));
                break;
            }
        }
        i += 4 + size;
    }
    let (vendor, strength, actual_method) = found.ok_or_else(|| {
        Failure::new(CODE_UNSUPPORTED, "成员不是有效的 WinZip AES 加密")
    })?;
    if !(1..=3).contains(&strength) {
        return Err(Failure::new(
            CODE_DATA,
            format!("成员 AES 强度不受支持（strength={strength}）"),
        ));
    }
    if !matches!(actual_method, 0 | 8 | 9 | 12 | 14) {
        return Err(Failure::new(
            CODE_UNSUPPORTED,
            format!("成员压缩方式不受支持（method={actual_method}）"),
        ));
    }
    Ok(AesHeader {
        data_offset,
        salt_len: 4 * (strength as usize + 1),
        key_len: 8 * (strength as usize + 1),
        vendor,
        strength,
        actual_method,
    })
}

/// 顺序分段读取器：把一个归档内的字节区间包装成 Read。
struct SectionReader<'a> {
    input: &'a Input,
    pos: u64,
    end: u64,
}

impl<'a> SectionReader<'a> {
    fn new(input: &'a Input, start: u64, len: u64) -> Self {
        Self {
            input,
            pos: start,
            end: start.saturating_add(len),
        }
    }
}

impl Read for SectionReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.end || buf.is_empty() {
            return Ok(0);
        }
        let take = (self.end - self.pos).min(buf.len() as u64) as usize;
        self.input
            .read_exact_at(self.pos, &mut buf[..take])
            .map_err(|failure| io::Error::new(io::ErrorKind::Other, failure.message))?;
        self.pos += take as u64;
        Ok(take)
    }
}

fn pump_decoder<R: Read>(
    mut reader: R,
    sink: &mut Sink,
    expected_size: u64,
    packed_total: u64,
    callback: Option<ChunkCallback>,
    ctx: *mut c_void,
) -> Result<(), Failure> {
    let mut buf = vec![0u8; 256 * 1024];
    let mut first = true;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|err| Failure::new(CODE_DATA, format!("解压数据损坏: {err}")))?;
        if n == 0 {
            break;
        }
        if sink.written + n as u64 > expected_size {
            return Err(Failure::new(CODE_DATA, "解压后大小超过中央目录记录"));
        }
        sink.write_plain(&buf[..n])?;
        let packed = if first { packed_total } else { 0 };
        first = false;
        call_callback(callback, ctx, n as u64, packed)?;
    }
    Ok(())
}

struct SinkWriter<'a> {
    sink: &'a mut Sink,
    expected_size: u64,
    packed_total: u64,
    first: bool,
    callback: Option<ChunkCallback>,
    ctx: *mut c_void,
    buf: Vec<u8>,
    failure: Option<Failure>,
}

impl<'a> SinkWriter<'a> {
    fn new(
        sink: &'a mut Sink,
        expected_size: u64,
        packed_total: u64,
        callback: Option<ChunkCallback>,
        ctx: *mut c_void,
    ) -> Self {
        Self {
            sink,
            expected_size,
            packed_total,
            first: true,
            callback,
            ctx,
            buf: Vec::with_capacity(256 * 1024),
            failure: None,
        }
    }

    fn push(&mut self, data: &[u8]) -> Result<(), Failure> {
        if self.sink.written + self.buf.len() as u64 + data.len() as u64 > self.expected_size {
            return Err(Failure::new(CODE_DATA, "解压后大小超过中央目录记录"));
        }
        self.buf.extend_from_slice(data);
        if self.buf.len() >= 256 * 1024 {
            self.flush_buf()?;
        }
        Ok(())
    }

    fn flush_buf(&mut self) -> Result<(), Failure> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let data = std::mem::take(&mut self.buf);
        let len = data.len() as u64;
        self.sink.write_plain(&data)?;
        let packed = if self.first { self.packed_total } else { 0 };
        self.first = false;
        call_callback(self.callback, self.ctx, len, packed)?;
        self.buf = Vec::with_capacity(256 * 1024);
        Ok(())
    }

    fn record(&mut self, failure: Failure) -> io::Error {
        let message = failure.message.clone();
        self.failure = Some(failure);
        io::Error::new(io::ErrorKind::Other, message)
    }
}

impl Write for SinkWriter<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if let Some(failure) = &self.failure {
            return Err(io::Error::new(io::ErrorKind::Other, failure.message.clone()));
        }
        match self.push(data) {
            Ok(()) => Ok(data.len()),
            Err(failure) => Err(self.record(failure)),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(failure) = &self.failure {
            return Err(io::Error::new(io::ErrorKind::Other, failure.message.clone()));
        }
        if let Err(failure) = self.flush_buf() {
            return Err(self.record(failure));
        }
        Ok(())
    }
}

fn read_exact_io<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<(), Failure> {
    reader
        .read_exact(buf)
        .map_err(|err| Failure::new(CODE_DATA, format!("解压数据损坏: {err}")))
}

/// 解压无加密 ZIP 的 bzip2 / LZMA / deflate64 成员（普通 ZIP 优先走 7-Zip，这里服务于 AES/特殊路径）。
fn extract_plain_rare<R: Read>(
    mut reader: R,
    method: u16,
    compressed_size: u64,
    expected_size: u64,
    sink: &mut Sink,
    callback: Option<ChunkCallback>,
    ctx: *mut c_void,
) -> Result<(), Failure> {
    match method {
        9 => {
            let decoder = Deflate64Decoder::new(reader);
            pump_decoder(decoder, sink, expected_size, compressed_size, callback, ctx)
        }
        12 => {
            let decoder = BzDecoderReader::new(reader);
            pump_decoder(decoder, sink, expected_size, compressed_size, callback, ctx)
        }
        14 => {
            let mut head = [0u8; 4];
            read_exact_io(&mut reader, &mut head)?;
            let props_size = u16::from_le_bytes([head[2], head[3]]) as usize;
            if props_size < 5 || props_size as u64 > compressed_size.saturating_sub(4) {
                return Err(Failure::new(CODE_DATA, "ZIP LZMA 头损坏"));
            }
            let mut props = vec![0u8; props_size];
            read_exact_io(&mut reader, &mut props)?;
            let mut synthetic = Vec::with_capacity(13);
            synthetic.extend_from_slice(&props[..5]);
            synthetic.extend_from_slice(&expected_size.to_le_bytes());
            let chained = Cursor::new(synthetic).chain(reader);
            let mut buf_reader = BufReader::new(chained);
            let (result, failure) = {
                let mut writer = SinkWriter::new(sink, expected_size, compressed_size, callback, ctx);
                let res = lzma_rs::lzma_decompress(&mut buf_reader, &mut writer);
                let flush_res = writer.flush_buf();
                let failure = writer.failure.take();
                let flush_failure = match flush_res {
                    Ok(()) => None,
                    Err(err) => Some(err),
                };
                (res, failure.or(flush_failure))
            };
            if let Some(failure) = failure {
                return Err(failure);
            }
            if let Err(err) = result {
                return Err(Failure::new(CODE_DATA, format!("解压数据损坏: {err}")));
            }
            Ok(())
        }
        other => Err(Failure::new(
            CODE_UNSUPPORTED,
            format!("不支持的 ZIP 压缩方式: {other}"),
        )),
    }
}

struct AesReadState {
    hmac: Option<Hmac<Sha1>>,
    pos: u64,
}

struct DecryptReader<'a> {
    input: &'a Input,
    data_offset: u64,
    data_len: u64,
    ctr: CtrStream,
    state: Rc<RefCell<AesReadState>>,
}

impl Read for DecryptReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let pos = self.state.borrow().pos;
        if pos >= self.data_len || buf.is_empty() {
            return Ok(0);
        }
        let take = (self.data_len - pos).min(buf.len() as u64) as usize;
        self.input
            .read_exact_at(self.data_offset + pos, &mut buf[..take])
            .map_err(|failure| io::Error::new(io::ErrorKind::Other, failure.message))?;
        {
            let mut state = self.state.borrow_mut();
            if let Some(hmac) = state.hmac.as_mut() {
                hmac.update(&buf[..take]);
            }
            state.pos += take as u64;
        }
        self.ctr.apply(&mut buf[..take]);
        Ok(take)
    }
}

fn finish_aes_ciphertext(
    input: &Input,
    data_offset: u64,
    data_len: u64,
    state: &Rc<RefCell<AesReadState>>,
) -> Result<(), Failure> {
    let (mut hmac, mut pos) = {
        let mut st = state.borrow_mut();
        let hmac = st
            .hmac
            .take()
            .ok_or_else(|| Failure::new(CODE_INTERNAL, "HMAC 状态丢失"))?;
        (hmac, st.pos)
    };
    let mut buf = vec![0u8; 64 * 1024];
    while pos < data_len {
        let take = (data_len - pos).min(buf.len() as u64) as usize;
        input.read_exact_at(data_offset + pos, &mut buf[..take])?;
        hmac.update(&buf[..take]);
        pos += take as u64;
    }
    verify_hmac(input, data_offset + data_len, hmac)
}

#[allow(clippy::too_many_arguments)]
fn extract_aes_rare(
    input: &Input,
    cipher_offset: u64,
    data_len: u64,
    key: &[u8],
    mac: &[u8],
    method: u16,
    expected_size: u64,
    expected_crc: u32,
    vendor: u16,
    output: Option<&OutputSpec>,
    callback: Option<ChunkCallback>,
    ctx: *mut c_void,
) -> Result<(), Failure> {
    if cipher_offset.checked_add(data_len).is_none() {
        return Err(Failure::new(CODE_DATA, "加密数据偏移溢出"));
    }
    let ctr = CtrStream::new(Cipher::new(key)?);
    let hmac = <Hmac<Sha1> as Mac>::new_from_slice(mac)
        .map_err(|_| Failure::new(CODE_INTERNAL, "HMAC 初始化失败"))?;
    let state = Rc::new(RefCell::new(AesReadState {
        hmac: Some(hmac),
        pos: 0,
    }));
    let reader = DecryptReader {
        input,
        data_offset: cipher_offset,
        data_len,
        ctr,
        state: Rc::clone(&state),
    };
    let mut sink = unsafe { Sink::from_spec(output)? };
    match method {
        9 => {
            let decoder = Deflate64Decoder::new(reader);
            pump_decoder(decoder, &mut sink, expected_size, data_len, callback, ctx)?;
        }
        12 => {
            let decoder = BzDecoderReader::new(reader);
            pump_decoder(decoder, &mut sink, expected_size, data_len, callback, ctx)?;
        }
        14 => {
            let mut reader = reader;
            let mut head = [0u8; 4];
            read_exact_io(&mut reader, &mut head)?;
            let props_size = u16::from_le_bytes([head[2], head[3]]) as usize;
            if props_size < 5 || props_size as u64 > data_len.saturating_sub(4) {
                return Err(Failure::new(CODE_DATA, "ZIP LZMA 头损坏"));
            }
            let mut props = vec![0u8; props_size];
            read_exact_io(&mut reader, &mut props)?;
            let mut synthetic = Vec::with_capacity(13);
            synthetic.extend_from_slice(&props[..5]);
            synthetic.extend_from_slice(&expected_size.to_le_bytes());
            let chained = Cursor::new(synthetic).chain(reader);
            let mut buf_reader = BufReader::new(chained);
            let (result, failure) = {
                let mut writer = SinkWriter::new(&mut sink, expected_size, data_len, callback, ctx);
                let res = lzma_rs::lzma_decompress(&mut buf_reader, &mut writer);
                let flush_res = writer.flush_buf();
                let failure = writer.failure.take();
                let flush_failure = match flush_res {
                    Ok(()) => None,
                    Err(err) => Some(err),
                };
                (res, failure.or(flush_failure))
            };
            if let Some(failure) = failure {
                return Err(failure);
            }
            if let Err(err) = result {
                return Err(Failure::new(CODE_DATA, format!("解压数据损坏: {err}")));
            }
        }
        other => {
            return Err(Failure::new(
                CODE_UNSUPPORTED,
                format!("不支持的 AES 压缩方式: {other}"),
            ))
        }
    }
    finish_aes_ciphertext(input, cipher_offset, data_len, &state)?;
    sink.finish_checks(expected_size, expected_crc, vendor >= 2)?;
    Ok(())
}

/// 普通 ZIP 成员（无加密）提取：读本地头得到数据偏移，再流式解压、校验 CRC/大小。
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
    let method_u16 = method as u16;
    if !matches!(method_u16, 0 | 8 | 9 | 12 | 14) {
        return Err(Failure::new(
            CODE_UNSUPPORTED,
            format!("不支持的 ZIP 压缩方式: {method}"),
        ));
    }
    let mut sink = unsafe { Sink::from_spec(output)? };
    let chunk = aligned_chunk_size(chunk_size, compressed_size);
    match method_u16 {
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
        rare => {
            let section = SectionReader::new(input, data_offset, compressed_size);
            extract_plain_rare(
                section,
                rare,
                compressed_size,
                file_size,
                &mut sink,
                callback,
                ctx,
            )?;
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
    header_offset: u64,
    compress_size: u64,
    password_ptr: *const u8,
    password_len: usize,
    expected_crc: u32,
    expected_size: u64,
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
        if password_ptr.is_null() && password_len > 0 {
            return Err(Failure::new(CODE_IO, "密码缓冲为空"));
        }
        let input = Input::from_list(&*parts)?;
        let password = if password_len > 0 {
            slice::from_raw_parts(password_ptr, password_len)
        } else {
            &[]
        };
        let header = parse_aes_header(&input, header_offset)?;
        let overhead = 12 + header.salt_len as u64;
        if compress_size < overhead {
            return Err(Failure::new(CODE_DATA, "成员加密数据过短"));
        }
        let data_len = compress_size - overhead;
        let mut salt = vec![0u8; header.salt_len];
        input.read_exact_at(header.data_offset, &mut salt)?;
        let mut verifier = [0u8; 2];
        input.read_exact_at(header.data_offset + header.salt_len as u64, &mut verifier)?;
        let mut derived = vec![0u8; 2 * header.key_len + 2];
        pbkdf2_sha1(password, &salt, 1000, &mut derived);
        let key = &derived[..header.key_len];
        let mac = &derived[header.key_len..2 * header.key_len];
        if !constant_time_eq(&derived[2 * header.key_len..], &verifier) {
            return Err(Failure::new(
                CODE_BAD_PASSWORD,
                format!("密码错误（按所选编码派生，strength={}）", header.strength),
            ));
        }
        let cipher_offset = header.data_offset + header.salt_len as u64 + 2;
        match header.actual_method {
            0 => extract_stored(
                &input,
                cipher_offset,
                data_len,
                key,
                mac,
                output.as_ref(),
                threads,
                chunk_size,
                callback,
                callback_ctx,
                expected_size,
                expected_crc,
                header.vendor,
            ),
            8 => extract_aes_deflate(
                &input,
                cipher_offset,
                data_len,
                key,
                mac,
                output.as_ref(),
                chunk_size,
                callback,
                callback_ctx,
                expected_size,
                expected_crc,
                header.vendor,
            ),
            method => extract_aes_rare(
                &input,
                cipher_offset,
                data_len,
                key,
                mac,
                method,
                expected_size,
                expected_crc,
                header.vendor,
                output.as_ref(),
                callback,
                callback_ctx,
            ),
        }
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

#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn yuzip_zip_aes_verify(
    parts: *const PartList,
    header_offset: u64,
    password_ptr: *const u8,
    password_len: usize,
    verifier_ok: *mut i32,
    error_buf: *mut u8,
    error_cap: usize,
) -> i32 {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if parts.is_null() {
            return Err(Failure::new(CODE_IO, "缺少输入文件列表"));
        }
        if password_ptr.is_null() && password_len > 0 {
            return Err(Failure::new(CODE_IO, "密码缓冲为空"));
        }
        let input = Input::from_list(&*parts)?;
        let header = match parse_aes_header(&input, header_offset) {
            Ok(header) => header,
            Err(failure) if failure.code == CODE_UNSUPPORTED => return Err(failure),
            Err(failure) => return Err(failure),
        };
        let password = if password_len > 0 {
            slice::from_raw_parts(password_ptr, password_len)
        } else {
            &[]
        };
        let mut salt = vec![0u8; header.salt_len];
        input.read_exact_at(header.data_offset, &mut salt)?;
        let mut verifier = [0u8; 2];
        input.read_exact_at(header.data_offset + header.salt_len as u64, &mut verifier)?;
        let mut derived = vec![0u8; 2 * header.key_len + 2];
        pbkdf2_sha1(password, &salt, 1000, &mut derived);
        let ok = constant_time_eq(&derived[2 * header.key_len..], &verifier);
        if !verifier_ok.is_null() {
            *verifier_ok = if ok { 1 } else { 0 };
        }
        Ok(())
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

#[no_mangle]
pub unsafe extern "C" fn yuzip_aes_ctr_xor_be(
    key_ptr: *const u8,
    key_len: usize,
    iv_ptr: *const u8,
    data_ptr: *mut u8,
    data_len: usize,
    error_buf: *mut u8,
    error_cap: usize,
) -> i32 {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if key_ptr.is_null() || key_len == 0 || iv_ptr.is_null() || (data_ptr.is_null() && data_len > 0) {
            return Err(Failure::new(CODE_IO, "AES-CTR 参数缺失"));
        }
        let key = slice::from_raw_parts(key_ptr, key_len);
        let cipher = Cipher::new(key)?;
        let mut iv = [0u8; 16];
        iv.copy_from_slice(slice::from_raw_parts(iv_ptr, 16));
        let data = if data_len > 0 {
            slice::from_raw_parts_mut(data_ptr, data_len)
        } else {
            &mut []
        };
        crate::crypto::ctr_xor_be(&cipher, &iv, data);
        Ok(())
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
pub unsafe extern "C" fn yuzip_aes_ctr_xor_le(
    key_ptr: *const u8,
    key_len: usize,
    start_block: u64,
    data_ptr: *mut u8,
    data_len: usize,
    error_buf: *mut u8,
    error_cap: usize,
) -> i32 {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if key_ptr.is_null() || key_len == 0 || (data_ptr.is_null() && data_len > 0) {
            return Err(Failure::new(CODE_IO, "AES-CTR 参数缺失"));
        }
        let key = slice::from_raw_parts(key_ptr, key_len);
        let cipher = Cipher::new(key)?;
        let data = if data_len > 0 {
            slice::from_raw_parts_mut(data_ptr, data_len)
        } else {
            &mut []
        };
        xor_keystream(&cipher, start_block as u128, data);
        Ok(())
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
pub unsafe extern "C" fn yuzip_crc32(data_ptr: *const u8, data_len: usize, init: u32) -> u32 {
    let data = if data_ptr.is_null() || data_len == 0 {
        &[]
    } else {
        slice::from_raw_parts(data_ptr, data_len)
    };
    let mut hasher = Crc32Hasher::new_with_initial(init);
    hasher.update(data);
    hasher.finalize()
}
