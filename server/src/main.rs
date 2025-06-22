use pty::fork::{Fork, Master};
use sssh_lib::buffer_threads::{create_decrypt_thread, create_encrypt_thread};
use sssh_lib::key_gen_io;
use sssh_lib::{key_exchange, symmetric_encryption, authentication};
use sssh_lib::symmetric_encryption::Cipher;
use std::net::{TcpListener, TcpStream};
use std::os::unix::io::AsRawFd;
use std::process::Command;
use std::sync::{Arc, atomic::AtomicBool};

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
    let incoming_id = authentication::verify(stream.try_clone().unwrap(), Cipher::new(&key)).expect("client failed authentication");
    let trusted_keys_dir = &key_gen_io::default_trusted_keys_path();
    if !key_gen_io::read_keys_from_dir(trusted_keys_dir).contains(&incoming_id){
        println!("Client key not in trusted keys directory: {trusted_keys_dir:?}");
        return; // TODO: turns this into an error
    }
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
