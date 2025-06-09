use std::io::Read;
use std::io::Write;
use std::net::TcpStream;
use std::thread;
use std::thread::JoinHandle;
use crate::symmetric_encryption::Key;
use crate::symmetric_encryption::Cipher;

pub fn create_decrypt_thread<T: Write + Send + 'static>(
    mut tcp_stream: TcpStream,
    mut writer: T,
    key: &Key
) -> JoinHandle<()> {
    let cipher = Cipher::new(key);

    thread::spawn(move || {
        let mut buffer = [0; Cipher::block_size()];
        loop {
            // TODO: maybe read exact would be better now, because we want to read
            // exactly the cipher block size
            let len = tcp_stream.read(&mut buffer).unwrap();
            if len == 0 {
                break;
            }
            cipher.decrypt_buffer(&mut buffer);
            writer.write_all(&buffer).unwrap();
        }
    })
}

pub fn create_encrypt_thread<T: Read + Send + 'static>(
    mut tcp_stream: TcpStream,
    mut reader: T,
    key: &Key
) -> JoinHandle<()> {
    let cipher = Cipher::new(key);

    thread::spawn(move || {
        let mut buffer = [0; 1024];
        loop {
            let len = reader.read(&mut buffer).unwrap();
            if len == 0 {
                break;
            }
            let len_blocks = round_up(len, Cipher::block_size());
            cipher.encrypt_buffer(&mut buffer[..len_blocks]);
            tcp_stream.write_all(&buffer[..len_blocks]).unwrap();
        }
    })
}

/// Rounds a number up to the nearest multiple
fn round_up(num: usize, multiple: usize) -> usize
{
    let modd = num % multiple;
    let mut res = num / multiple * multiple;
    if modd > 0 {
        res += multiple;
    }
    res
}
