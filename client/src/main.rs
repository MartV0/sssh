use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use sssh_lib::buffer_threads::{Packet, create_decrypt_thread, create_encrypt_thread};
use sssh_lib::key_exchange::generate_key_sender;
use std::io::{Read, Write, stdin, stdout};
use std::net::TcpStream;
use std::sync::{Arc, atomic::AtomicBool};

fn main() {
    let stream = TcpStream::connect("127.0.0.1:2222").expect("Failed to connect to the server");
    println!("Connected to the server!");

    enable_raw_mode().expect("Failed to enable raw mode");

    handle_connection(stream);

    disable_raw_mode().expect("Failed to disable raw mode");
}

/// Read from stdin and make a packet to send to the server
fn get_packet() -> Packet {
    let mut buffer = [0u8; 1 << 14]; // TODO: flexible
    let len = stdin().read(&mut buffer).expect("Error: stdin failed");

    if len == 0 {
        eprintln!("Error: stdin empty");
        Packet::Signal(0) // Shutdown
    } else {
        Packet::Data(buffer[..len].to_vec())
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
        Packet::Signal(signal) => {
            eprintln!("Client got signal: {}", signal); // TODO: remove debug line
            signal != 0
        }
    }
}

fn handle_connection(stream: TcpStream) {
    let key = generate_key_sender(stream.try_clone().expect("Failed to clone stream"));
    let cloned_stream = stream.try_clone().expect("Failed to clone stream");

    let shutdown_flag = Arc::new(AtomicBool::new(false));

    let t1 = create_encrypt_thread(stream, &key, shutdown_flag.clone(), get_packet);
    let t2 = create_decrypt_thread(cloned_stream, &key, shutdown_flag.clone(), handle_packet);

    t1.join().unwrap();
    t2.join().unwrap();
}
