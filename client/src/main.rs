use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use signal_hook::{consts::signal::*, iterator::Signals};
use sssh_lib::buffer_threads::{Packet, create_decrypt_thread, create_encrypt_thread};
use sssh_lib::key_exchange::generate_key_sender;
use std::io::{Read, Write, stdin, stdout};
use std::net::TcpStream;
use std::sync::mpsc;
use std::sync::{Arc, atomic::AtomicBool};
use std::thread;

fn main() {
    let stream = TcpStream::connect("127.0.0.1:2222").expect("Failed to connect to the server");
    println!("Connected to the server!");

    enable_raw_mode().expect("Failed to enable raw mode");

    handle_connection(stream);

    disable_raw_mode().expect("Failed to disable raw mode");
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

/// Read from stdin and make a packet to send to the server
fn get_packet(rx: mpsc::Receiver<Packet>) -> impl FnMut() -> Packet + Send + 'static {
    // Closure to read from stdin and return a Packet
    move || -> Packet {
        // Check whether there's a signal, skipping if nothing has been added to the channel
        if let Ok(packet) = rx.try_recv() {
            return packet; // Immediately send detected signal
        }

        // No signal, read stdin
        let mut buffer = [0u8; 1 << 14]; // TODO: flexible
        let len = stdin().read(&mut buffer).expect("Error: stdin failed");

        if len == 0 {
            eprintln!("Error: stdin empty");
            Packet::Signal(0) // Shutdown
        } else {
            Packet::Data(buffer[..len].to_vec())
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
        Packet::Signal(signal) => {
            eprintln!("Client got signal: {}", signal); // TODO: remove debug line
            signal != 0
        }
        Packet::Resize(_, _) => {
            eprintln!("Error: Resize from server?");
            true
        }
    }
}

fn handle_connection(stream: TcpStream) {
    let key = generate_key_sender(stream.try_clone().expect("Failed to clone stream"));
    let cloned_stream = stream.try_clone().expect("Failed to clone stream");

    // To ensure both threads exit when one does
    let shutdown_flag = Arc::new(AtomicBool::new(false));

    // Listens to signals like SIGWINCH
    // mpsc works as a message queue
    let (tx, rx) = mpsc::channel();
    signal_listener(tx);

    let t1 = create_encrypt_thread(stream, &key, shutdown_flag.clone(), get_packet(rx));
    let t2 = create_decrypt_thread(cloned_stream, &key, shutdown_flag.clone(), handle_packet);

    t1.join().unwrap();
    t2.join().unwrap();
}
