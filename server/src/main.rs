use pty::fork::{Fork, Master};
use sssh_lib::buffer_threads::{Packet, create_decrypt_thread, create_encrypt_thread};
use sssh_lib::{key_exchange, symmetric_encryption};
use std::io::{Read, Write};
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

// Return closure that gets a packet from master tty
fn get_packet(mut master: impl Read + Send + 'static) -> impl FnMut() -> Packet + Send + 'static {
    let mut buffer = [0u8; 1 << 14]; // TODO: flexible size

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

fn handle_parent(stream: TcpStream, master: Master, key: &symmetric_encryption::Key) {
    let stream_clone = stream.try_clone().expect("Failed to clone stream");

    let shutdown_flag = Arc::new(AtomicBool::new(false));

    let t1 = create_decrypt_thread(stream, key, shutdown_flag.clone(), handle_packet(master));
    let t2 = create_encrypt_thread(stream_clone, key, shutdown_flag.clone(), get_packet(master));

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
