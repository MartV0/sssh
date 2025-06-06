use std::fmt;

pub struct Key {
    bytes: [u8; 32] // 256 bit key
}

impl Key {
    pub fn new(bytes: [u8; 32]) -> Key {
        Key { bytes }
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

pub fn encrypt_buffer(key: Key, buffer: &mut [u8]) {
}

pub fn decrypt_buffer(key: Key, buffer: &mut [u8]) {
}
