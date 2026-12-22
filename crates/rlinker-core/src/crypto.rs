//! AES-128-GCM 数据面加密（对齐 linker `AesGcmFast`）。
//!
//! - 密钥：`K = SHA256(password)[0..16]`；password = `machineId`
//! - 线格式：`[Nonce:12][Ciphertext:N][Tag:16]`，无 AAD
//! - Nonce：`TickCount64(8 LE) || TickCount(4 LE)`（由运行时填充）

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Key, Nonce};

pub const NONCE_SIZE: usize = 12;
pub const TAG_SIZE: usize = 16;
pub const KEY_SIZE: usize = 16;

/// 从 password 派生 16 字节密钥（SHA256 前 16 字节）。
pub fn derive_key(password: &str) -> [u8; KEY_SIZE] {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(password.as_bytes());
    let mut key = [0u8; KEY_SIZE];
    key.copy_from_slice(&hash[..KEY_SIZE]);
    key
}

/// 对称加密器（AES-128-GCM）。
pub struct SymmetricGcm {
    cipher: Aes128Gcm,
}

impl SymmetricGcm {
    pub fn new(password: &str) -> Self {
        let key = derive_key(password);
        Self::from_key(&key)
    }

    pub fn from_key(key: &[u8; KEY_SIZE]) -> Self {
        let cipher = Aes128Gcm::new(Key::<Aes128Gcm>::from_slice(key));
        Self { cipher }
    }

    /// 用指定 nonce 加密，输出 `[nonce:12][ciphertext][tag:16]`。
    pub fn encode_with_nonce(&self, nonce: &[u8; NONCE_SIZE], plaintext: &[u8]) -> Vec<u8> {
        let ct = self
            .cipher
            .encrypt(Nonce::from_slice(nonce), plaintext)
            .expect("aes-gcm encrypt");
        let mut out = Vec::with_capacity(NONCE_SIZE + pt_overhead(plaintext.len()) + tag_size());
        out.extend_from_slice(nonce);
        out.extend_from_slice(&ct); // aes-gcm 的 encrypt 输出为 ciphertext||tag
        out
    }

    /// 解密 `[nonce:12][ciphertext][tag:16]`，返回明文。
    pub fn decode(&self, encrypted: &[u8]) -> Option<Vec<u8>> {
        if encrypted.len() < NONCE_SIZE + TAG_SIZE {
            return None;
        }
        let nonce = Nonce::from_slice(&encrypted[..NONCE_SIZE]);
        let ct = &encrypted[NONCE_SIZE..];
        self.cipher.decrypt(nonce, ct).ok()
    }
}

fn pt_overhead(n: usize) -> usize {
    n
}
fn tag_size() -> usize {
    TAG_SIZE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_derivation_stable() {
        // 相同 password 必得相同 key
        assert_eq!(derive_key("machine-1"), derive_key("machine-1"));
        assert_ne!(derive_key("machine-1"), derive_key("machine-2"));
    }

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let c = SymmetricGcm::new("machine-abc");
        let nonce = [7u8; NONCE_SIZE];
        let pt = b"hello tunnel payload";
        let enc = c.encode_with_nonce(&nonce, pt);
        assert_eq!(enc.len(), NONCE_SIZE + pt.len() + TAG_SIZE);
        assert_eq!(&enc[..NONCE_SIZE], &nonce);
        let dec = c.decode(&enc).unwrap();
        assert_eq!(&dec, pt);
    }

    #[test]
    fn wrong_key_fails() {
        let c1 = SymmetricGcm::new("a");
        let c2 = SymmetricGcm::new("b");
        let enc = c1.encode_with_nonce(&[0u8; NONCE_SIZE], b"secret");
        assert!(c2.decode(&enc).is_none());
    }
}
