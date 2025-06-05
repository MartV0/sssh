use std::net::TcpStream;
use sssh_lib::buffer_threads;

fn main() {
    let stream = TcpStream::connect("127.0.0.1:2222").unwrap();
    println!("Connected to the server!");

    handle_connection(stream);
}


fn handle_connection(stream: TcpStream) {
    let cloned_stream = stream.try_clone().expect("Failed to clone stream");

    let t1 = buffer_threads::create_encrypt_thread(stream, std::io::stdin());
    let t2 = buffer_threads::create_decrypt_thread(cloned_stream, std::io::stdout());

    t1.join().unwrap();
    t2.join().unwrap();
}
