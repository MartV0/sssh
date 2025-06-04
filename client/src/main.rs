use std::io::Read;
use std::thread::JoinHandle;
use std::io::Write;
use std::net::TcpStream;
use std::thread;

fn main() {
    let stream = TcpStream::connect("127.0.0.1:2222").unwrap();
    println!("Connected to the server!");

    handle_connection(stream);
}


fn handle_connection(stream: TcpStream) {
    let cloned_stream = stream.try_clone().expect("Failed to clone stream");

    create_stdin_thread(stream).join().unwrap();
    create_stdout_thread(cloned_stream).join().unwrap();
}

// Spawns the thread that read stdin an send it to the tcp connection
fn create_stdin_thread(mut stream: TcpStream) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut buffer = [0; 1024];
        loop {
            let len = std::io::stdin().read(&mut buffer).unwrap();
            if len == 0 {
                break;
            }
            stream.write(&buffer[..len]).unwrap();
        }
    })
}

// Spawns the thread that receives from the tcp connection and print it to stdout
fn create_stdout_thread(mut stream: TcpStream) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut buffer = [0; 1024];
        loop {
            let len = stream.read(&mut buffer).unwrap();
            if len == 0 {
                break;
            }
            std::io::stdout().write(&buffer[..len]).unwrap();
        }
    })
}
