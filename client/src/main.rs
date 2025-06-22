use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use signal_hook::{consts::signal::*, iterator::Signals};
use sssh_lib::authentication;
use sssh_lib::buffer_threads::{Packet, create_decrypt_thread, create_encrypt_thread};
use sssh_lib::key_exchange::generate_key_sender;
use sssh_lib::key_gen::KeyPair;
use sssh_lib::key_gen_io;
use sssh_lib::symmetric_encryption::Cipher;
use std::io;
use std::io::{Read, Write, stdin, stdout};
use std::net::TcpStream;
use std::sync::mpsc;
use std::sync::{Arc, atomic::AtomicBool};
use std::thread;

fn main() {
    let stream = TcpStream::connect("127.0.0.1:2222").expect("Failed to connect to the server");
    println!("Connected to the server!");

    handle_connection(stream);
}

/// A thread that detects signals such as terminal resizes
/// Sends to a message channel, where you can try to get messages that haven't been looked at yet
/// Use try_recv for nonblocking message check
fn signal_listener(tx: mpsc::Sender<Packet>) {
    let mut signals = Signals::new([SIGINT, SIGTERM, SIGWINCH]).unwrap();

    thread::spawn(move || {
        for signal in signals.forever() {
            match signal {
                SIGWINCH => {
                    let (width, height) =
                        crossterm::terminal::size().expect("Error: no terminal size");
                    tx.send(Packet::Resize(width, height))
                        .expect("Client failed to send resize");
                }
                _ => {} // Nothing is added to the channel queue
            }
        }
    });
}

fn stdin_listener(tx: mpsc::Sender<Packet>) {
    thread::spawn(move || {
        let mut buffer = [0u8; 1 << 14]; // TODO: flexible size
        loop {
            let len = stdin().read(&mut buffer).expect("Error: stdin failed");
            if len == 0 {
                eprintln!("Error: stdin empty");
                tx.send(Packet::Signal(0)).expect("Failed to send shutdown");
                break; // Shutdown
            } else {
                tx.send(Packet::Data(buffer[..len].to_vec()))
                    .expect("Failed to send packet");
            }
        }
    });
}

/// Read from stdin and make a packet to send to the server
fn get_packet(
    signal_rx: mpsc::Receiver<Packet>,
    stdin_rx: mpsc::Receiver<Packet>,
) -> impl FnMut() -> Packet {
    // Closure to read from stdin and return a Packet
    move || -> Packet {
        // Check whether there's a signal, skipping if nothing has been added to the channel
        if let Ok(packet) = signal_rx.try_recv() {
            packet
        } else if let Ok(packet) = stdin_rx.try_recv() {
            packet
        } else {
            Packet::Data(vec![]) // Nothing, empty packet
        }
    }
}

/// Get a packet from the server and write to stdout
fn handle_packet(packet: Packet) -> bool {
    match packet {
        Packet::Data(data) => {
            stdout().write_all(&data).expect("stdout failed");
            stdout().flush().expect("stdout flush failed");
            true
        }
        Packet::Signal(signal) => signal != 0,
        Packet::Resize(_, _) => {
            eprintln!("Error: Resize from server?");
            true
        }
    }
}

fn handle_connection(stream: TcpStream) {
    // Key exchange
    let key = generate_key_sender(stream.try_clone().expect("Failed to clone stream"))
        .expect("failed to create key");
    let mut cipher = Cipher::new(&key);

    // Client authentication
    let authentication_keys = read_keys().expect("failed to read keys");
    authentication::authenticate(
        &authentication_keys,
        stream.try_clone().expect("Failed to clone stream"),
        &mut cipher,
    )
    .expect("Authentication failed");
    // Client server verification
    verify_server(stream.try_clone().unwrap(), &mut cipher).expect("Server failed authentication");

    // To ensure both threads exit when one does
    let shutdown_flag = Arc::new(AtomicBool::new(false));

    // Listens to signals like SIGWINCH
    // mpsc works as a message queue
    let (signal_tx, signal_rx) = mpsc::channel();
    signal_listener(signal_tx);
    let (stdin_tx, stdin_rx) = mpsc::channel();
    stdin_listener(stdin_tx);

    enable_raw_mode().expect("Failed to enable raw mode");
    let cloned_stream = stream.try_clone().expect("Failed to clone stream");
    let t1 = create_encrypt_thread(
        stream,
        cipher.clone(),
        shutdown_flag.clone(),
        get_packet(signal_rx, stdin_rx),
    );
    let t2 = create_decrypt_thread(cloned_stream, cipher, shutdown_flag.clone(), handle_packet);

    t1.join().unwrap();
    t2.join().unwrap();
    disable_raw_mode().expect("Failed to disable raw mode");
}

fn read_keys() -> Result<KeyPair, anyhow::Error> {
    let public = key_gen_io::read_public_key(&key_gen_io::default_public_path_client())?;
    let private = key_gen_io::read_private_key(&key_gen_io::default_private_path_client())?;
    Ok((public, private))
}

/// Verify the server, possibly adding the servers key to the trusted keys directory
fn verify_server(stream: TcpStream, cipher: &mut Cipher) -> Result<(), anyhow::Error> {
    let public_key =
        authentication::verify(stream.try_clone().expect("Failed to clone stream"), cipher)?;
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
            }
            _ => Err(anyhow::anyhow!("Key was not trusted by the user")),
        }
    }
}
