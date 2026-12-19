//! 密码派生、AES-CTR 流加密/解密与 HMAC 公共实现。

use aes::cipher::generic_array::{typenum::U16, GenericArray};
use aes::cipher::{BlockEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256};
use hmac::{Hmac, Mac};
use sha1::Sha1;

use crate::error::{Failure, CODE_INTERNAL};

type Block16 = GenericArray<u8, U16>;

/// 支持 128/192/256 位密钥的 AES 分组加密器。
pub enum Cipher {
    Aes128(Aes128),
    Aes192(Aes192),
    Aes256(Aes256),
}

impl Cipher {
    pub fn new(key: &[u8]) -> Result<Self, Failure> {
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

    pub fn encrypt_blocks(&self, blocks: &mut [Block16]) {
        match self {
            Cipher::Aes128(cipher) => cipher.encrypt_blocks(blocks),
            Cipher::Aes192(cipher) => cipher.encrypt_blocks(blocks),
            Cipher::Aes256(cipher) => cipher.encrypt_blocks(blocks),
        }
    }
}

pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// WinZip AES 使用 16 字节小端计数器，首块从 1 开始；start_block 为当前数据块对应的计数器值。
pub fn xor_keystream(cipher: &Cipher, start_block: u128, data: &mut [u8]) {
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

/// 可跨任意分块边界续用的 WinZip AES-CTR 流（加解密同一操作，首块计数器为 1）。
pub struct CtrStream {
    cipher: Cipher,
    next_block: u128,
    pad: [u8; 16],
    pad_pos: usize,
}

impl CtrStream {
    pub fn new(cipher: Cipher) -> Self {
        Self {
            cipher,
            next_block: 1,
            pad: [0u8; 16],
            pad_pos: 16,
        }
    }

    pub fn apply(&mut self, mut data: &mut [u8]) {
        if data.is_empty() {
            return;
        }
        if self.pad_pos < 16 {
            let take = (16 - self.pad_pos).min(data.len());
            for (i, byte) in data[..take].iter_mut().enumerate() {
                *byte ^= self.pad[self.pad_pos + i];
            }
            self.pad_pos += take;
            data = &mut data[take..];
            if data.is_empty() {
                return;
            }
        }
        let full_blocks = data.len() / 16;
        if full_blocks > 0 {
            xor_keystream(&self.cipher, self.next_block, &mut data[..full_blocks * 16]);
            self.next_block = self.next_block.wrapping_add(full_blocks as u128);
        }
        let remainder = data.len() % 16;
        if remainder > 0 {
            let mut block = Block16::clone_from_slice(&self.next_block.to_le_bytes());
            self.cipher.encrypt_blocks(std::slice::from_mut(&mut block));
            self.pad.copy_from_slice(&block);
            let start = full_blocks * 16;
            for i in 0..remainder {
                data[start + i] ^= self.pad[i];
            }
            self.pad_pos = remainder;
            self.next_block = self.next_block.wrapping_add(1);
        }
    }
}

/// 大端计数器流（密码库旧格式：计数器从 iv+1 起逐块大端递增）。
pub fn ctr_xor_be(cipher: &Cipher, iv: &[u8; 16], data: &mut [u8]) {
    let mut counter = u128::from_be_bytes(*iv).wrapping_add(1);
    const BATCH: usize = 8;
    let mut position = 0usize;
    let mut blocks = [Block16::default(); BATCH];
    while position < data.len() {
        let remaining = data.len() - position;
        let block_count = (remaining + 15) / 16;
        let take = block_count.min(BATCH);
        for block in blocks[..take].iter_mut() {
            *block = GenericArray::clone_from_slice(&counter.to_be_bytes());
            counter = counter.wrapping_add(1);
        }
        cipher.encrypt_blocks(&mut blocks[..take]);
        for (index, keystream) in blocks[..take].iter().enumerate() {
            let start = position + index * 16;
            if start >= data.len() {
                break;
            }
            let end = (start + 16).min(data.len());
            for (dst, key_byte) in data[start..end].iter_mut().zip(keystream.iter()) {
                *dst ^= *key_byte;
            }
        }
        position += take * 16;
    }
}

/// PBKDF2-HMAC-SHA1（WinZip AES 固定 1000 轮）。
pub fn pbkdf2_sha1(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    let mut block_index: u32 = 1;
    for chunk in out.chunks_mut(20) {
        let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(password)
            .expect("HMAC accepts keys of any length");
        mac.update(salt);
        mac.update(&block_index.to_be_bytes());
        let mut u = mac.finalize().into_bytes();
        let mut t = u;
        for _ in 1..iterations {
            let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(password)
                .expect("HMAC accepts keys of any length");
            mac.update(&u);
            u = mac.finalize().into_bytes();
            for (dst, src) in t.iter_mut().zip(u.iter()) {
                *dst ^= *src;
            }
        }
        chunk.copy_from_slice(&t[..chunk.len()]);
        block_index = block_index.wrapping_add(1);
    }
}

pub fn random_bytes(out: &mut [u8]) -> Result<(), Failure> {
    getrandom::fill(out).map_err(|err| Failure::new(CODE_INTERNAL, format!("生成随机数失败: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pbkdf2_matches_known_vector() {
        let salt = [
            0x00u8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
            0x0d, 0x0e, 0x0f,
        ];
        let mut out = [0u8; 66];
        pbkdf2_sha1(b"password", &salt, 1000, &mut out);
        let expected = concat!(
            "0309e2fe4e0bdfe7d0fe4828d41c234416e2d9bfb61cdd8f643a11cfbfdfc119",
            "e78b0eb3d9243415743b2fe4f5e67c6689bd2c3e512d0fda622dd7d1b0565b83256b"
        );
        let hex: String = out.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(hex, expected);
    }

    #[test]
    fn ctr_stream_chunks_match_oneshot_and_is_symmetric() {
        let key = [0x11u8; 32];
        let cipher = Cipher::new(&key).unwrap();
        let data: Vec<u8> = (0..4099u32).map(|i| (i.wrapping_mul(73) & 0xff) as u8).collect();
        let mut oneshot = data.clone();
        xor_keystream(&cipher, 1, &mut oneshot);
        let cipher = Cipher::new(&key).unwrap();
        let mut stream = CtrStream::new(cipher);
        let mut chunked = data.clone();
        for chunk in chunked.chunks_mut(33) {
            stream.apply(chunk);
        }
        assert_eq!(chunked, oneshot);
        let cipher = Cipher::new(&key).unwrap();
        let mut back = chunked.clone();
        let mut stream = CtrStream::new(cipher);
        stream.apply(&mut back);
        assert_eq!(back, data);
    }

    #[test]
    fn ctr_be_differs_from_le_and_roundtrips() {
        let key = [0x22u8; 32];
        let cipher = Cipher::new(&key).unwrap();
        let iv = [0x33u8; 16];
        let data: Vec<u8> = (0..48u32).map(|i| i as u8).collect();
        let mut be = data.clone();
        ctr_xor_be(&cipher, &iv, &mut be);
        let cipher = Cipher::new(&key).unwrap();
        let mut le = data.clone();
        xor_keystream(&cipher, 1, &mut le);
        assert_ne!(be, le);
        let cipher = Cipher::new(&key).unwrap();
        let mut back = be.clone();
        ctr_xor_be(&cipher, &iv, &mut back);
        assert_eq!(back, data);
    }
}
