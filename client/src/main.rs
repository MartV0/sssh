use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use sssh_lib::buffer_threads::{create_decrypt_thread, create_encrypt_thread};
use sssh_lib::key_exchange::generate_key_sender;
use std::io::{stdin, stdout};
use std::net::TcpStream;
use std::sync::{Arc, atomic::AtomicBool};

fn main() {
    let stream = TcpStream::connect("127.0.0.1:2222").expect("Failed to connect to the server");
    println!("Connected to the server!");

    enable_raw_mode().expect("Failed to enable raw mode");

    handle_connection(stream);

    disable_raw_mode().expect("Failed to disable raw mode");
}

fn handle_connection(stream: TcpStream) {
    let key = generate_key_sender(stream.try_clone().expect("Failed to clone stream"));
    let cloned_stream = stream.try_clone().expect("Failed to clone stream");

    let shutdown_flag = Arc::new(AtomicBool::new(false));

    let t1 = create_encrypt_thread(stream, stdin(), &key, shutdown_flag.clone());
    let t2 = create_decrypt_thread(cloned_stream, stdout(), &key, shutdown_flag.clone());

    t1.join().unwrap();
    t2.join().unwrap();
}
