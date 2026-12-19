//! 原生内核共用错误类型与错误码。

pub const CODE_IO: i32 = 1;
pub const CODE_AUTH: i32 = 2;
pub const CODE_DATA: i32 = 3;
pub const CODE_CANCELLED: i32 = 4;
pub const CODE_ABORTED: i32 = 5;
pub const CODE_INTERNAL: i32 = 6;
pub const CODE_UNSUPPORTED: i32 = 7;
pub const CODE_BAD_PASSWORD: i32 = 8;

#[derive(Debug)]
pub struct Failure {
    pub code: i32,
    pub message: String,
}

impl Failure {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}
