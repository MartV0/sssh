use std::process::Stdio;
use std::process::Command;
use std::net::{TcpListener, TcpStream};

fn main() {
    let listener = TcpListener::bind("127.0.0.1:2222").unwrap();

    for stream in listener.incoming() {
        let stream = stream.unwrap();
        handle_connection(stream);
    }
}

fn handle_connection(mut stream: TcpStream) {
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

    let t1 = sssh_lib::create_decrypt_thread(stream, stdin);
    let t2 = sssh_lib::create_encrypt_thread(cloned_stream, stdout);

    t1.join().unwrap();
    t2.join().unwrap();
}
