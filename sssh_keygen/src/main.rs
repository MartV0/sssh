use sssh_lib::{key_gen, key_gen_io};
use std::fs;

fn main() {
    fs::create_dir_all(key_gen_io::default_path_client())
        .expect("Failed to create default .sssh path");
    let (pub_key, priv_key) = key_gen::generate_key_pair();
    let public_path = &key_gen_io::default_public_path_client();
    let private_path = &key_gen_io::default_private_path_client();
    key_gen_io::write_public_key(public_path, &pub_key).expect("Failed to write public key");
    key_gen_io::write_private_key(private_path, &priv_key).expect("Failed to write private key");
    let public_path = public_path.to_str().unwrap();
    let private_path = private_path.to_str().unwrap();
    println!("Succesfully wrote public key to {public_path} and private key to {private_path}");
}
