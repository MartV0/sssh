use std::net::TcpStream;
use sssh_lib::buffer_threads;
use sssh_lib::key_exchange;

fn main() {
    let stream = TcpStream::connect("127.0.0.1:2222").unwrap();
    println!("Connected to the server!");

    handle_connection(stream);
}


fn handle_connection(stream: TcpStream) {
    let key = key_exchange::generate_key_sender(stream.try_clone().unwrap());
    let cloned_stream = stream.try_clone().expect("Failed to clone stream");

    let t1 = buffer_threads::create_encrypt_thread(stream, std::io::stdin(), &key);
    let t2 = buffer_threads::create_decrypt_thread(cloned_stream, std::io::stdout(), &key);

    t1.join().unwrap();
    t2.join().unwrap();
}
