use pty::fork::{Fork, Master};
use sssh_lib::buffer_threads::{create_decrypt_thread, create_encrypt_thread};
use sssh_lib::key_gen::{self, KeyPair};
use sssh_lib::key_gen_io;
use sssh_lib::{key_exchange, symmetric_encryption, authentication};
use sssh_lib::symmetric_encryption::Cipher;
use std::net::{TcpListener, TcpStream};
use std::os::unix::io::AsRawFd;
use std::process::Command;
use std::sync::{Arc, atomic::AtomicBool};
use std::fs;

fn main() {
    let listener = TcpListener::bind("127.0.0.1:2222").unwrap();

    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let peer = s.peer_addr().unwrap();
                println!("Accepted connection from {peer}");
                handle_connection(s);
            }
            Err(e) => {
                eprintln!("Failed to accept connection: {e}");
                continue;
            }
        }
    }
}

fn handle_connection(stream: TcpStream) {
    let key = key_exchange::generate_key_receiver(stream.try_clone().unwrap());
    let mut cipher = Cipher::new(&key);
    let incoming_id = authentication::verify(stream.try_clone().unwrap(), &mut cipher).expect("client failed authentication");
    let trusted_keys_dir = &key_gen_io::default_trusted_keys_path_server();
    if !key_gen_io::read_keys_from_dir(trusted_keys_dir).contains(&incoming_id){
        println!("Client key not in trusted keys directory: {trusted_keys_dir:?}");
        return; // TODO: turns this into an error
    }
    let keypair = read_or_create_key();
    let authentication_result = authentication::authenticate(&keypair, stream.try_clone().unwrap(), &mut cipher);
    authentication_result.expect("server failed to authenticate");
    let fork = Fork::from_ptmx().unwrap();

    // The process is now forked with 2 instances
    // one is Parent one is Child
    match &fork {
        pty::fork::Fork::Parent(_pid_t, master) => {
            println!("Forked with PID: {}", _pid_t);
            handle_parent(stream, *master, &key);
        }
        pty::fork::Fork::Child(slave) => {
            println!("Forked child with FD: {}", slave.as_raw_fd());
            handle_child();
        }
    }
}

fn handle_parent(stream: TcpStream, master: Master, key: &symmetric_encryption::Key) {
    let stream_clone = stream.try_clone().expect("Failed to clone stream");

    let shutdown_flag = Arc::new(AtomicBool::new(false));

    let t1 = create_decrypt_thread(stream, master, key, shutdown_flag.clone());
    let t2 = create_encrypt_thread(stream_clone, master, key, shutdown_flag.clone());

    t1.join().expect("Failed to join decrypt thread");
    t2.join().expect("Failed to join encrypt thread");
}

fn handle_child() {
    unsafe {
        std::env::set_var("TERM", "xterm-256color");
    }

    let mut child = Command::new("bash")
        .env("TERM", "xterm-256color")
        .spawn()
        .expect("Failed to spawn shell");

    child.wait().expect("Failed to wait for child process");
    std::process::exit(0);
}

fn read_or_create_key() -> KeyPair {
    let public_key = key_gen_io::read_public_key(&key_gen_io::default_public_path_server());
    let private_key = key_gen_io::read_private_key(&key_gen_io::default_private_path_server());
    match (public_key, private_key) {
        (Ok(public_key), Ok(private_key)) => (public_key, private_key),
        _ => {
            fs::create_dir_all(&key_gen_io::default_path_server()).expect("failed to create server directory");
            let (public_key, private_key) = key_gen::generate_key_pair();
            key_gen_io::write_public_key(&key_gen_io::default_public_path_server(), &public_key).expect("failed to write public key");
            key_gen_io::write_private_key(&key_gen_io::default_private_path_server(), &private_key).expect("failed to write private key");
            (public_key, private_key)
        }
    }
}
