use crate::symmetric_encryption::Cipher;
use crate::symmetric_encryption::Key;
use std::io::Read;
use std::io::Write;
use std::net::TcpStream;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread;
use std::thread::JoinHandle;

pub fn create_decrypt_thread<T: Write + Send + 'static>(
    mut stream: TcpStream,
    mut writer: T,
    key: &Key,
    shutdown_flag: Arc<AtomicBool>,
) -> JoinHandle<()> {
    let cipher = Cipher::new(key);

    thread::spawn(move || {
        let mut buffer = [0; 1024];

        while !shutdown_flag.load(Ordering::SeqCst) {
            match stream.read(&mut buffer) {
                // Empty caused by CTRL+D, shut down
                Ok(0) | Err(_) => {
                    shutdown_flag.store(true, Ordering::SeqCst);
                    break;
                }
                Ok(len) => {
                    cipher.decrypt_buffer(&mut buffer[..len]);

                    if writer.write_all(&buffer[..len]).is_err() || writer.flush().is_err() {
                        shutdown_flag.store(true, Ordering::SeqCst);
                        break;
                    }
                }
            }
        }
    })
}

pub fn create_encrypt_thread<T: Read + Send + 'static>(
    mut stream: TcpStream,
    mut reader: T,
    key: &Key,
    shutdown_flag: Arc<AtomicBool>,
) -> JoinHandle<()> {
    let cipher = Cipher::new(key);
    let block_size = Cipher::block_size();

    thread::spawn(move || {
        let mut buffer = [0; 1024];

        while !shutdown_flag.load(Ordering::SeqCst) {
            let len = match reader.read(&mut buffer[..1024]) {
                Ok(0) | Err(_) => {
                    shutdown_flag.store(true, Ordering::SeqCst);
                    break;
                }
                Ok(n) => n,
            };

            let padded_len = len.div_ceil(block_size) * block_size;
            buffer[len..padded_len].fill(0); // zero fill padding

            cipher.encrypt_buffer(&mut buffer[..padded_len]);

            if stream.write_all(&buffer[..padded_len]).is_err() {
                shutdown_flag.store(true, Ordering::SeqCst);
                break;
            }
        }
    })
}
