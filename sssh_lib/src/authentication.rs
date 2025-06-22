use crate::key_gen::{KeyPair, PublicKey, SIGN_SIZE};
use crate::symmetric_encryption::Cipher;
use anyhow;
use rand;
use rand::prelude::*;
use std::io::{Read, Write};
use std::net::TcpStream;

const CHALLENGE_SIZE: usize = padd_size(256);

// Bytes used to indicate failure or successfull
const SUCCES_BYTE: u8 = 0x42;
const FAILURE_BYTE: u8 = 0;

/// Increase size so it is a multiple of cipher block size
const fn padd_size(size: usize) -> usize {
    size.div_ceil(Cipher::block_size()) * Cipher::block_size()
}

/// Authenticate using the given keypair
pub fn authenticate(
    key_pair: &KeyPair,
    mut tcp_stream: TcpStream,
    cipher: &mut Cipher,
) -> Result<(), anyhow::Error> {
    // Send public key
    let (public_key, private_key) = key_pair;
    let mut key_buffer = [0u8; padd_size(PublicKey::KEY_BUFFER_SIZE)];
    key_buffer.copy_from_slice(&public_key.to_bytes());
    cipher.encrypt_buffer(&mut key_buffer);
    tcp_stream.write_all(&key_buffer)?;

    // Receive challenge and sign
    let mut challenge = [0u8; CHALLENGE_SIZE];
    tcp_stream.read_exact(&mut challenge)?;
    cipher.decrypt_buffer(&mut challenge);
    let signature = private_key.sign(&challenge);
    let mut signature_buffer = [0u8; padd_size(SIGN_SIZE)];
    signature_buffer[..SIGN_SIZE].copy_from_slice(&signature);
    cipher.encrypt_buffer(&mut signature_buffer);
    tcp_stream.write_all(&signature_buffer)?;

    // Read authentication result
    let mut result = [0u8; padd_size(1)];
    tcp_stream.read_exact(&mut result)?;
    cipher.decrypt_buffer(&mut result);
    match result[0] {
        SUCCES_BYTE => Ok(()),
        _ => Err(anyhow::anyhow!(
            "Received negative authentication confirmation"
        )),
    }
}

/// Verify an incoming authentication, returns the public key if authentication was successful
pub fn verify(mut tcp_stream: TcpStream, cipher: &mut Cipher) -> Result<PublicKey, anyhow::Error> {
    // Receive public key
    let mut key_buf = [0u8; padd_size(PublicKey::KEY_BUFFER_SIZE)];
    tcp_stream.read_exact(&mut key_buf)?;
    cipher.decrypt_buffer(&mut key_buf);
    let public_key = PublicKey::try_from_bytes(&key_buf[..PublicKey::KEY_BUFFER_SIZE])?;

    // Create and send challenge
    let mut challenge = [0u8; CHALLENGE_SIZE];
    let mut rng = rand::thread_rng();
    for byte in challenge.iter_mut() {
        *byte = rng.r#gen();
    }
    let mut encrypted_challenge = challenge;
    cipher.encrypt_buffer(&mut encrypted_challenge);
    tcp_stream.write_all(&encrypted_challenge)?;

    // Receive and verify challenge response
    let mut signature = [0u8; padd_size(SIGN_SIZE)];
    tcp_stream.read_exact(&mut signature)?;
    cipher.decrypt_buffer(&mut signature);
    let result = public_key
        .verify(&challenge, &signature[..SIGN_SIZE])
        .map(|_| public_key);

    // Send verification result back
    let mut result_buffer = [0u8; padd_size(1)];
    result_buffer[0] = match result {
        Ok(_) => SUCCES_BYTE,
        Err(_) => FAILURE_BYTE,
    };
    cipher.encrypt_buffer(&mut result_buffer);
    tcp_stream.write_all(&result_buffer)?;

    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key_gen;
    use crate::symmetric_encryption::Key;
    use std::thread;

    fn create_cipher() -> Cipher {
        let secret_key: [u8; 32] = core::array::from_fn(|i| (i + 1) as u8);
        Cipher::new(&Key::new(secret_key))
    }

    #[test]
    fn authentication_succesfull() {
        // Setup tcpstreams
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client_stream = std::net::TcpStream::connect(addr).unwrap();
        let (server_stream, _addr) = listener.accept().unwrap();

        let key_pair = key_gen::generate_key_pair();

        let cloned_key = key_pair.clone();
        let t1 =
            thread::spawn(move || authenticate(&cloned_key, client_stream, &mut create_cipher()));
        let t2 = thread::spawn(move || verify(server_stream, &mut create_cipher()));

        t1.join().unwrap().unwrap();
        assert_eq!(key_pair.0, t2.join().unwrap().unwrap());
    }

    #[test]
    fn authentication_unsuccesfull() {
        // Setup tcpstreams
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client_stream = std::net::TcpStream::connect(addr).unwrap();
        let (server_stream, _addr) = listener.accept().unwrap();

        let (public_key, private_key) = key_gen::generate_key_pair();

        // Bitwise not on the public key to make it incorrect
        let mut bytes = public_key.to_bytes();
        for byte in bytes.iter_mut() {
            *byte = !*byte;
        }
        let wrong_public_key = PublicKey::try_from_bytes(&bytes).unwrap();
        let cloned_key = (wrong_public_key, private_key).clone();
        let t1 =
            thread::spawn(move || authenticate(&cloned_key, client_stream, &mut create_cipher()));
        let t2 = thread::spawn(move || verify(server_stream, &mut create_cipher()));

        // Both sides should report unsuccesfull authentication
        assert!(t1.join().unwrap().is_err());
        assert!(t2.join().unwrap().is_err());
    }
}
