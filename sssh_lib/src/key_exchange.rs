use super::symmetric_encryption::Key;
use ml_kem::{Encoded, EncodedSizeUser, KemCore, MlKem1024, MlKem1024Params};
use ml_kem::array::Array;
use ml_kem::kem::{Decapsulate, Encapsulate, EncapsulationKey};
use std::io::{Read, Write};
use std::net::TcpStream;

pub fn generate_key_sender(mut stream: TcpStream) -> Key {
    let mut rng = rand::thread_rng();

    let (dk, ek) = MlKem1024::generate(&mut rng);

    let public_buffer = ek.as_bytes();
    stream.write_all(&public_buffer).unwrap();

    // TODO I have now hardcoded this length, theoretically you could extract it from some hybrid
    // array type, I have no idea how though
    let mut input_buffer = vec![0; 1568];
    stream.read_exact(&mut input_buffer).unwrap();
    let ct = <Encoded<EncapsulationKey<MlKem1024Params>>>::try_from(&input_buffer[..]).expect("failed to parse key");
    let k_recv = dk.decapsulate(&ct).unwrap();

    Key::new(k_recv.0)
}

pub fn generate_key_receiver(mut stream: TcpStream) -> Key {
    let mut input_buffer = vec![0; 1568]; // TODO hardcoded length
    stream.read_exact(&mut input_buffer).unwrap();
    let arr = &Array::try_from(&input_buffer[..]).unwrap();
    let ek: EncapsulationKey<MlKem1024Params> = <EncapsulationKey<MlKem1024Params>>::from_bytes(arr);
    let mut rng = rand::thread_rng();

    let (ct, k_send) = ek.encapsulate(&mut rng).unwrap();
    let public_buffer = ct.0;
    stream.write_all(&public_buffer).unwrap();

    Key::new(k_send.0)
}
