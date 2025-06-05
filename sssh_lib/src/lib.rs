use std::io::Read;
use std::io::Write;
use std::net::TcpStream;
use std::thread;
use std::thread::JoinHandle;

pub fn create_decrypt_thread<T: Write + Send + 'static>(
    mut tcp_stream: TcpStream,
    mut writer: T,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut buffer = [0; 1024];
        loop {
            println!("Waiting to receive");
            let len = tcp_stream.read(&mut buffer).unwrap();
            debug_buf(len, &buffer, "Received");
            if len == 0 {
                break;
            }
            writer.write(&buffer[..len]).unwrap();
        }
    })
}

pub fn create_encrypt_thread<T: Read + Send + 'static>(
    mut tcp_stream: TcpStream,
    mut reader: T,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut buffer = [0; 1024];
        loop {
            println!("Waiting to send");
            let len = reader.read(&mut buffer).unwrap();
            debug_buf(len, &buffer, "Sending");
            if len == 0 {
                break;
            }
            tcp_stream.write(&buffer[..len]).unwrap();
        }
    })
}

fn debug_buf(len: usize, buf: &[u8], message: &str) {
    let string = std::str::from_utf8(&buf[..len]).unwrap();
    println!("{message}: {string}");
}
