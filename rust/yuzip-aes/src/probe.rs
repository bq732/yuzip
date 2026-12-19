//! 格式嗅探辅助：只解出压缩流开头若干字节（gzip/bzip2/xz），用于判断是否是 tar 流。

use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::path::Path;
use std::slice;

use crate::error::*;
use crate::util::bytes_to_path;

fn read_head<R: Read>(mut reader: R, cap: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(cap);
    let mut buf = [0u8; 4096];
    while out.len() < cap {
        let want = (cap - out.len()).min(buf.len());
        let n = reader.read(&mut buf[..want])?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

struct HeadWriter {
    buf: Vec<u8>,
    cap: usize,
    full: bool,
}

impl Write for HeadWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buf.len() < self.cap {
            let remaining = self.cap - self.buf.len();
            let take = remaining.min(data.len());
            self.buf.extend_from_slice(&data[..take]);
        }
        if self.buf.len() >= self.cap {
            self.full = true;
            return Err(io::Error::new(io::ErrorKind::Other, "已读取足够头部数据"));
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn stream_head(path: &Path, kind: i32, cap: usize) -> Result<Vec<u8>, Failure> {
    if cap == 0 {
        return Ok(Vec::new());
    }
    let file = File::open(path).map_err(|err| Failure::new(CODE_IO, format!("打开文件失败: {err}")))?;
    match kind {
        0 => {
            let decoder = flate2::read::GzDecoder::new(file);
            read_head(decoder, cap).map_err(|err| Failure::new(CODE_DATA, format!("读取 gzip 流失败: {err}")))
        }
        1 => {
            let decoder = bzip2_rs::DecoderReader::new(file);
            read_head(decoder, cap).map_err(|err| Failure::new(CODE_DATA, format!("读取 bzip2 流失败: {err}")))
        }
        2 => {
            let mut reader = BufReader::new(file);
            let mut writer = HeadWriter {
                buf: Vec::with_capacity(cap),
                cap,
                full: false,
            };
            let result = lzma_rs::xz_decompress(&mut reader, &mut writer);
            if writer.full || result.is_ok() {
                Ok(writer.buf)
            } else {
                Err(Failure::new(
                    CODE_DATA,
                    format!("读取 xz 流失败: {}", result.err().map(|e| e.to_string()).unwrap_or_default()),
                ))
            }
        }
        other => Err(Failure::new(CODE_DATA, format!("未知的流类型: {other}"))),
    }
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
pub unsafe extern "C" fn yuzip_stream_head(
    path_ptr: *const u8,
    path_len: usize,
    kind: i32,
    out_ptr: *mut u8,
    out_cap: usize,
    out_len_ptr: *mut usize,
    error_buf: *mut u8,
    error_cap: usize,
) -> i32 {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if path_ptr.is_null() || path_len == 0 {
            return Err(Failure::new(CODE_IO, "路径为空"));
        }
        if out_ptr.is_null() && out_cap > 0 {
            return Err(Failure::new(CODE_IO, "输出缓冲为空"));
        }
        let path = bytes_to_path(slice::from_raw_parts(path_ptr, path_len))?;
        let head = stream_head(&path, kind, out_cap)?;
        if !out_ptr.is_null() && !head.is_empty() {
            std::ptr::copy_nonoverlapping(head.as_ptr(), out_ptr, head.len());
        }
        if !out_len_ptr.is_null() {
            *out_len_ptr = head.len();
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
            write_error(error_buf, error_cap, "原生流探测内核内部异常");
            CODE_INTERNAL
        }
    }
}
