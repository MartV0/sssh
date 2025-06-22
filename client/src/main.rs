use anyhow;
use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use sssh_lib::authentication;
use sssh_lib::buffer_threads::{create_decrypt_thread, create_encrypt_thread};
use sssh_lib::key_exchange::generate_key_sender;
use sssh_lib::key_gen::KeyPair;
use sssh_lib::key_gen_io;
use sssh_lib::symmetric_encryption::Cipher;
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
    let authentication_keys = read_keys().expect("failed to read keys");
    authentication::authenticate(
        &authentication_keys,
        stream.try_clone().expect("Failed to clone stream"),
        Cipher::new(&key),
    )
    .expect("Authentication failed");
    let cloned_stream = stream.try_clone().expect("Failed to clone stream");

    let shutdown_flag = Arc::new(AtomicBool::new(false));

    let t1 = create_encrypt_thread(stream, stdin(), &key, shutdown_flag.clone());
    let t2 = create_decrypt_thread(cloned_stream, stdout(), &key, shutdown_flag.clone());

    t1.join().unwrap();
    t2.join().unwrap();
}

fn read_keys() -> Result<KeyPair, anyhow::Error> {
    let public = key_gen_io::read_public_key(&key_gen_io::default_public_path_client())?;
    let private = key_gen_io::read_private_key(&key_gen_io::default_private_path_client())?;
    Ok((public, private))
}
