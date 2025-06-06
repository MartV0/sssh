use std::io::Read;
use std::io::Write;
use std::net::TcpStream;
use std::thread;
use std::thread::JoinHandle;
use crate::symmetric_encryption::Key;

pub fn create_decrypt_thread<T: Write + Send + 'static>(
    mut tcp_stream: TcpStream,
    mut writer: T,
    key: &Key
) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut buffer = [0; 1024];
        loop {
            let len = tcp_stream.read(&mut buffer).unwrap();
            if len == 0 {
                break;
            }
            writer.write_all(&buffer[..len]).unwrap();
        }
    })
}

pub fn create_encrypt_thread<T: Read + Send + 'static>(
    mut tcp_stream: TcpStream,
    mut reader: T,
    key: &Key
) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut buffer = [0; 1024];
        loop {
            let len = reader.read(&mut buffer).unwrap();
            if len == 0 {
                break;
            }
            tcp_stream.write_all(&buffer[..len]).unwrap();
        }
    })
}
