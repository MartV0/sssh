use crate::symmetric_encryption::Cipher;
use bincode::{Decode, Encode, config, decode_from_slice, encode_to_vec};
use std::io::Read;
use std::io::Write;
use std::net::TcpStream;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread;
use std::thread::JoinHandle;

#[derive(Encode, Decode, Debug)]
pub enum Packet {
    Data(Vec<u8>),
    Signal(i32),
    Resize(u16, u16),
}

/// Creates thread that decrypts incoming data and handle the data
pub fn create_decrypt_thread(
    mut stream: TcpStream,
    cipher: Cipher,
    shutdown_flag: Arc<AtomicBool>,
    mut handle_packet: impl FnMut(Packet) -> bool + Send + 'static,
) -> JoinHandle<()> {
    let config = config::standard();

    thread::spawn(move || {
        let mut buffer = [0u8; 1 << 14]; // TODO: flexible size

        while !shutdown_flag.load(Ordering::SeqCst) {
            match stream.read(&mut buffer) {
                // Empty caused by CTRL+D, shut down
                Ok(0) | Err(_) => {
                    shutdown_flag.store(true, Ordering::SeqCst);
                    break;
                }
                Ok(len) => {
                    cipher.decrypt_buffer(&mut buffer[..len]);

                    // Deserialize with bincode
                    let decoded: Result<(Packet, usize), _> =
                        decode_from_slice(&buffer[..len], config);

                    match decoded {
                        Ok((packet, _)) => {
                            // If packet was not handled, stop
                            if !handle_packet(packet) {
                                shutdown_flag.store(true, Ordering::SeqCst);
                                break;
                            }
                        }
                        Err(e) => {
                            shutdown_flag.store(true, Ordering::SeqCst);
                            eprintln!("Failed to deserialize: {}", e);
                            break;
                        }
                    }
                }
            }
        }
    })
}

/// Creates thread that encrypts data and sends it
pub fn create_encrypt_thread(
    mut stream: TcpStream,
    cipher: Cipher,
    shutdown_flag: Arc<AtomicBool>,
    mut get_packet: impl FnMut() -> Packet + Send + 'static,
) -> JoinHandle<()> {
    let config = config::standard();
    let block_size = Cipher::block_size();

    thread::spawn(move || {
        while !shutdown_flag.load(Ordering::SeqCst) {
            let packet = get_packet();

            if let Packet::Data(data) = &packet {
                if data.is_empty() {
                    continue; // Skip sending empty packets
                }
            }

            // Serialize with bincode
            let encoded = match encode_to_vec(&packet, config) {
                Ok(data) => data,
                Err(_) => {
                    shutdown_flag.store(true, Ordering::SeqCst);
                    break;
                }
            };

            let padded_len = encoded.len().div_ceil(block_size) * block_size;

            let mut buffer = vec![0u8; padded_len];
            buffer[..encoded.len()].copy_from_slice(&encoded);

            cipher.encrypt_buffer(&mut buffer[..padded_len]);

            if stream.write_all(&buffer).is_err() {
                shutdown_flag.store(true, Ordering::SeqCst);
                break;
            }
        }
    })
}
