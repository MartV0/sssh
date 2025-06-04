use std::thread::JoinHandle;
use std::process::Stdio;
use std::process::Command;
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::io::Read;
use std::io::Write;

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

    let input_thread = create_input_thread(stream, stdin);
    let output_thread = create_output_thread(cloned_stream, stdout);

    input_thread.join().unwrap();
    output_thread.join().unwrap();
}

/// Creates the thread that sends the input from the tcp connection to the shell command
fn create_input_thread(mut stream: TcpStream, mut stdin: std::process::ChildStdin) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut buffer = [0; 1024];
        loop {
            let len = stream.read(&mut buffer).unwrap();
            if len == 0 {
                break;
            }
            stdin.write(&buffer[..len]).unwrap();
        }
    })
}

/// Creates the thread that sends the output from the shell command to the tcp connection
fn create_output_thread(mut stream: TcpStream, mut stdout: std::process::ChildStdout) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut buffer = [0; 1024];
        loop {
            let len = stdout.read(&mut buffer).unwrap();
            if len == 0 {
                break;
            }
            stream.write(&buffer[..len]).unwrap();
        }
    })
}
