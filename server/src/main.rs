use std::process::Stdio;
use std::process::Command;
use std::net::{TcpListener, TcpStream};
use sssh_lib::buffer_threads;
use sssh_lib::key_exchange;

fn main() {
    let listener = TcpListener::bind("127.0.0.1:2222").unwrap();

    for stream in listener.incoming() {
        let stream = stream.unwrap();
        let peer = stream.peer_addr().unwrap();
        println!("Incoming connection from {peer}");
        handle_connection(stream);
    }
}

fn handle_connection(stream: TcpStream) {
    let key = key_exchange::generate_key_receiver(stream.try_clone().unwrap());
    let mut shell = Command::new("bash")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Failed to execute command");
    let stdin = shell.stdin.take().expect("Failed to open stdin");
    let stdout = shell.stdout.take().expect("Failed to open stdout");
    // let stderr = shell.stderr.take().expect("Failed to open stderr");

    let cloned_stream = stream.try_clone().expect("Failed to clone stream");

    let t1 = buffer_threads::create_decrypt_thread(stream, stdin, &key);
    let t2 = buffer_threads::create_encrypt_thread(cloned_stream, stdout, &key);

    t1.join().unwrap();
    t2.join().unwrap();

    // Make sure the command process is finished.
    if let Err(_) = shell.try_wait() {
        shell.kill().expect("Couldn't kill shell session");
    }
}
