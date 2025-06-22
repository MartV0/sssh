use std::fmt;
use aes::Aes256;
use aes::cipher::{
    BlockEncrypt, BlockDecrypt, KeyInit,
    generic_array::GenericArray,
};

#[derive(PartialEq, Eq, Debug)]
pub struct Key {
    bytes: [u8; 32] // 256 bit key
}

impl Key {
    pub fn new(bytes: [u8; 32]) -> Key {
        Key { bytes }
    }
    
    fn bytes(self: &Key) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.bytes.iter() {
            write!(f, "{:x}", byte)?;
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct Cipher {
    cipher: Aes256
}

impl Cipher {
    /// Encrypt a buffer, assumes the buffer has size that is a multiple of block_size
    pub fn encrypt_buffer(self: &Cipher, mut buffer: &mut [u8]) {
        while let Some((block, rest)) = buffer.split_at_mut_checked(Cipher::block_size())
        {
            self.cipher.encrypt_block(block.into());
            buffer = rest;
        }
    }

    /// Decrypt a buffer, assumes the buffer has size that is a multiple of block_size
    pub fn decrypt_buffer(self: &Cipher, mut buffer: &mut [u8]) {
        while let Some((block, rest)) = buffer.split_at_mut_checked(Cipher::block_size())
        {
            self.cipher.decrypt_block(block.into());
            buffer = rest;
        }
    }
    
    pub fn new(key: &Key) -> Cipher {
        Cipher { cipher: Aes256::new(&GenericArray::from_slice(key.bytes())) }
    }

    pub const fn block_size() -> usize {
        16
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symmetric_encryption_works() {
        let secret_key: [u8; 32] = core::array::from_fn(|i| (i + 1) as u8);
        let secret_key = Key::new(secret_key);
        let cipher1 = Cipher::new(&secret_key);
        let cipher2 = Cipher::new(&secret_key);

        let mut message = "hello there, this is a secret!!!".to_string().into_bytes();
        let old_message = message.clone();
        cipher1.encrypt_buffer(&mut message);
        assert_ne!(message, old_message);
        cipher2.decrypt_buffer(&mut message);
        assert_eq!(message, old_message);

        let mut message = "Second message..".to_string().into_bytes();
        let old_message = message.clone();
        cipher1.encrypt_buffer(&mut message);
        assert_ne!(message, old_message);
        cipher2.decrypt_buffer(&mut message);
        assert_eq!(message, old_message);
    }
}
