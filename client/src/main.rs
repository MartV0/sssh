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
use std::io;

fn main() {
    let stream = TcpStream::connect("127.0.0.1:2222").expect("Failed to connect to the server");
    println!("Connected to the server!");

    handle_connection(stream);
}

fn handle_connection(stream: TcpStream) {
    let key = generate_key_sender(stream.try_clone().expect("Failed to clone stream"));
    let authentication_keys = read_keys().expect("failed to read keys");
    let mut cipher = Cipher::new(&key);
    authentication::authenticate(
        &authentication_keys,
        stream.try_clone().expect("Failed to clone stream"),
        &mut cipher,
    )
    .expect("Authentication failed");
    verify_server(stream.try_clone().unwrap(), &mut cipher).expect("Server failed authentication");
    let cloned_stream = stream.try_clone().expect("Failed to clone stream");

    enable_raw_mode().expect("Failed to enable raw mode");

    let shutdown_flag = Arc::new(AtomicBool::new(false));

    let t1 = create_encrypt_thread(stream, stdin(), &key, shutdown_flag.clone());
    let t2 = create_decrypt_thread(cloned_stream, stdout(), &key, shutdown_flag.clone());

    t1.join().unwrap();
    t2.join().unwrap();

    disable_raw_mode().expect("Failed to disable raw mode");
}

fn read_keys() -> Result<KeyPair, anyhow::Error> {
    let public = key_gen_io::read_public_key(&key_gen_io::default_public_path_client())?;
    let private = key_gen_io::read_private_key(&key_gen_io::default_private_path_client())?;
    Ok((public, private))
}

fn verify_server(stream: TcpStream, cipher: &mut Cipher) -> Result<(), anyhow::Error> {
    let public_key = authentication::verify(
        stream.try_clone().expect("Failed to clone stream"),
        cipher,
    )?;
    let path2 = key_gen_io::default_trusted_keys_path_client();
    let trusted_keys = key_gen_io::read_keys_from_dir(&path2);
    if trusted_keys.contains(&public_key) {
        Ok(())
    }
    // servers public key is not in trusted keys, ask if the user wants to trust it
    else {
        println!("Server finger print not in trusted keys list:");
        println!("{public_key}");
        let mut input;
        loop {
            input = String::new();
            println!("Trust this key? [y/n] (default: no)");
            io::stdin().read_line(&mut input)?;
            if input == "\n" || input == "y\n" || input == "n\n" {
                break;
            }
        }
        match input.as_str() {
            "y\n" => {
                let path = key_gen_io::new_trusted_key_path_client();
                println!("Putting servers new key in: {path:?}");
                key_gen_io::write_public_key(&path, &public_key)
            },
            _ => {
                Err(anyhow::anyhow!("Key was not trusted by the user"))
            }
        }
    }
}
