//! 路径字节转换（Unix 保留原始字节，其他平台按 UTF-8）。

use std::path::PathBuf;

use crate::error::{Failure, CODE_IO};

pub fn bytes_to_path(bytes: &[u8]) -> Result<PathBuf, Failure> {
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
