use crate::key_gen::{KeyPair, PublicKey, SING_SIZE};
use anyhow;
use rand;
use rand::prelude::*;
use std::io::{Read, Write};
use std::net::TcpStream;

const CHALLENGE_SIZE: usize = 256;

// Bytes used to indicate failure or successfull
const SUCCES_BYTE: u8 = 0x42;
const FAILURE_BYTE: u8 = 0;

/// Authenticate using the given keypair
pub fn authenticate(key_pair: &KeyPair, mut tcp_stream: TcpStream) -> Result<(), anyhow::Error> {
    // Send public key
    let (public_key, private_key) = key_pair;
    tcp_stream.write_all(&public_key.to_bytes())?;

    // Receive challenge and sign
    let mut challenge = [0u8; CHALLENGE_SIZE];
    tcp_stream.read_exact(&mut challenge)?;
    let signature = private_key.sign(&challenge);
    tcp_stream.write_all(&signature)?;

    // Read authentication result
    let mut result = [0u8; 1];
    tcp_stream.read_exact(&mut result)?;
    match result[0] {
        SUCCES_BYTE => Ok(()),
        _ => Err(anyhow::anyhow!(
            "Received negative authentication confirmation"
        )),
    }
}

/// Verify an incoming authentication, returns the public key if authentication was successful
pub fn verify(mut tcp_stream: TcpStream) -> Result<PublicKey, anyhow::Error> {
    // Receive public key
    let mut key_buf = [0u8; PublicKey::KEY_BUFFER_SIZE];
    tcp_stream.read_exact(&mut key_buf)?;
    let public_key = PublicKey::try_from_bytes(&key_buf)?;

    // Create and send challenge
    let mut challenge = [0u8; CHALLENGE_SIZE];
    let mut rng = rand::thread_rng();
    for byte in challenge.iter_mut() {
        *byte = rng.r#gen();
    }
    tcp_stream.write_all(&challenge)?;

    // Receive and verify challenge response
    let mut signature = [0u8; SING_SIZE];
    tcp_stream.read_exact(&mut signature)?;
    let result = public_key
        .verify(&challenge, &signature)
        .map(|_| public_key);

    // Send verification result back
    tcp_stream.write(&[match result {
        Ok(_) => SUCCES_BYTE,
        Err(_) => FAILURE_BYTE,
    }])?;

    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key_gen;
    use std::thread;

    #[test]
    fn authentication_succesfull() {
        // Setup tcpstreams
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client_stream = std::net::TcpStream::connect(addr).unwrap();
        let (server_stream, _addr) = listener.accept().unwrap();

        let key_pair = key_gen::generate_key_pair();

        let cloned_key = key_pair.clone();
        let t1 = thread::spawn(move || authenticate(&cloned_key, client_stream));
        let t2 = thread::spawn(move || verify(server_stream));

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
        let t1 = thread::spawn(move || authenticate(&cloned_key, client_stream));
        let t2 = thread::spawn(move || verify(server_stream));

        // Both sides should report unsuccesfull authentication
        assert!(t1.join().unwrap().is_err());
        assert!(t2.join().unwrap().is_err());
    }
}
