use pty::fork::{Fork, Master};
use sssh_lib::buffer_threads::{Packet, create_decrypt_thread, create_encrypt_thread};
use sssh_lib::key_gen::{self, KeyPair};
use sssh_lib::key_gen_io;
use sssh_lib::symmetric_encryption::Cipher;
use sssh_lib::{authentication, key_exchange};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::sync::{Arc, atomic::AtomicBool};

fn main() {
    let listener = TcpListener::bind("127.0.0.1:2222").unwrap();

    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let peer = s.peer_addr().unwrap();
                println!("Accepted connection from {peer}");
                std::thread::spawn(move || {
                    handle_connection(s);
                });
            }
            Err(e) => {
                eprintln!("Failed to accept connection: {e}");
                continue;
            }
        }
    }
}

fn handle_connection(stream: TcpStream) {
    // Key exchange
    let key = key_exchange::generate_key_receiver(stream.try_clone().unwrap())
        .expect("failed to create shared secret");
    let mut cipher = Cipher::new(&key);

    // Client authentication
    let incoming_id = authentication::verify(stream.try_clone().unwrap(), &mut cipher)
        .expect("client failed authentication");
    let trusted_keys_dir = &key_gen_io::default_trusted_keys_path_server();
    if !key_gen_io::read_keys_from_dir(trusted_keys_dir).contains(&incoming_id) {
        println!("Client key not in trusted keys directory: {trusted_keys_dir:?}");
        return; // TODO: turns this into an error
    }

    // Server authentication
    let keypair = read_or_create_key();
    let authentication_result =
        authentication::authenticate(&keypair, stream.try_clone().unwrap(), &mut cipher);
    authentication_result.expect("server failed to authenticate");

    let fork = Fork::from_ptmx().unwrap();
    // The process is now forked with 2 instances
    // one is Parent one is Child
    match &fork {
        Fork::Parent(_pid_t, master) => handle_parent(stream, *master, cipher),
        Fork::Child(_slave) => handle_child(),
    }
}

// Return closure that gets a packet from master tty
fn get_packet(mut master: impl Read + Send + 'static) -> impl FnMut() -> Packet + Send + 'static {
    let mut buffer = [0u8; 1 << 14];

    move || {
        match master.read(&mut buffer) {
            Ok(0) => Packet::Signal(0),
            Ok(len) => Packet::Data(buffer[..len].to_vec()),
            Err(e) => {
                eprintln!("Error reading from master: {e}");
                Packet::Signal(0) // TODO: error other than just shutdown
            }
        }
    }
}

// Handle a packet from the client, write to tty
fn handle_packet(
    mut master: impl Write + Send + 'static,
) -> impl FnMut(Packet) -> bool + Send + 'static {
    move |packet| {
        match packet {
            Packet::Data(data) => {
                if let Err(e) = master.write_all(&data) {
                    eprintln!("Error: cannot write to master: {e}");
                    return false;
                }
                if let Err(e) = master.flush() {
                    eprintln!("Error: cannot flush master: {e}");
                    return false;
                }
                true
            }
            Packet::Signal(signal) => {
                eprintln!("Error: Server got signal: {}", signal); // TODO:
                signal != 0 // 0 is shutdown
            }
            Packet::Resize(_, _) => {
                eprintln!("No resize yet"); // TODO: use a bty that can actually resize
                true
            }
        }
    }
}

fn handle_parent(stream: TcpStream, master: Master, cipher: Cipher) {
    let stream_clone = stream.try_clone().expect("Failed to clone stream");

    let shutdown_flag = Arc::new(AtomicBool::new(false));

    let t1 = create_decrypt_thread(
        stream,
        cipher.clone(),
        shutdown_flag.clone(),
        handle_packet(master),
    );
    let t2 = create_encrypt_thread(
        stream_clone,
        cipher,
        shutdown_flag.clone(),
        get_packet(master),
    );

    t1.join().expect("Failed to join decrypt thread");
    t2.join().expect("Failed to join encrypt thread");
}

fn handle_child() {
    let mut child = Command::new("bash")
        .env("TERM", "xterm-256color")
        .spawn()
        .expect("Failed to spawn shell");

    child.wait().expect("Failed to wait for child process");
    std::process::exit(0);
}

/// Create keypair if it doesn't exist yet
fn read_or_create_key() -> KeyPair {
    let public_key = key_gen_io::read_public_key(&key_gen_io::default_public_path_server());
    let private_key = key_gen_io::read_private_key(&key_gen_io::default_private_path_server());
    match (public_key, private_key) {
        (Ok(public_key), Ok(private_key)) => (public_key, private_key),
        _ => {
            fs::create_dir_all(key_gen_io::default_path_server())
                .expect("failed to create server directory");
            let (public_key, private_key) = key_gen::generate_key_pair();
            key_gen_io::write_public_key(&key_gen_io::default_public_path_server(), &public_key)
                .expect("failed to write public key");
            key_gen_io::write_private_key(&key_gen_io::default_private_path_server(), &private_key)
                .expect("failed to write private key");
            (public_key, private_key)
        }
    }
}
