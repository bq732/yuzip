//! YuZip 原生 ZIP 内核：
//! - 解压：多卷/单文件随机读取、WinZip AES（128/192/256 位，PBKDF2-HMAC-SHA1 + verifier）、
//!   AES-CTR 分块并行解密、deflate/deflate64/bzip2/LZMA 解压、HMAC-SHA1/CRC32/大小校验。
//! - 写入：deflate 压缩、CRC32、WinZip AES-256 加密、ZIP64 头/目录/结束记录。
//! - 辅助：大端计数器 AES-CTR（密码库旧格式）、压缩流头部探测、CRC32。
//!
//! Python 侧只负责 ZIP 中央目录/文件名解码、任务调度、暂存提交、路径与限制守卫。

use std::ffi::c_void;

pub mod crypto;
pub mod error;
mod extract;
mod probe;
mod util;
mod write;

pub type ChunkCallback = extern "C" fn(u64, u64, *mut c_void) -> i32;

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
