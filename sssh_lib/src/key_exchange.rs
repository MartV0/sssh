use super::symmetric_encryption::Key;
use anyhow;
use ml_kem::array::Array;
use ml_kem::kem::{Decapsulate, Encapsulate, EncapsulationKey};
use ml_kem::{Encoded, EncodedSizeUser, KemCore, MlKem1024, MlKem1024Params};
use std::io::{Read, Write};
use std::net::TcpStream;

/// Do a keyexchange with the given tcp connection
/// Other side should use generate_key_receiver
pub fn generate_key_sender(mut stream: TcpStream) -> Result<Key, anyhow::Error> {
    let mut rng = rand::thread_rng();
    let (dk, ek) = MlKem1024::generate(&mut rng);

    let public_buffer = ek.as_bytes();
    stream.write_all(&public_buffer)?;

    // TODO I have now hardcoded this length, theoretically you could extract it from some hybrid
    // array type, I have no idea how though
    let mut input_buffer = vec![0; 1568];
    stream.read_exact(&mut input_buffer)?;
    let ct = <Encoded<EncapsulationKey<MlKem1024Params>>>::try_from(&input_buffer[..])?;
    let k_recv = dk
        .decapsulate(&ct)
        .map_err(|_| anyhow::anyhow!("Failed to decapsulate secret"))?;

    Ok(Key::new(k_recv.0))
}

/// Do a keyexchange with the given tcp connection
/// Other side should use generate_key_sender
pub fn generate_key_receiver(mut stream: TcpStream) -> Result<Key, anyhow::Error> {
    let mut input_buffer = vec![0; 1568]; // TODO: hardcoded length
    stream.read_exact(&mut input_buffer)?;
    let arr = &Array::try_from(&input_buffer[..])?;
    let ek: EncapsulationKey<MlKem1024Params> =
        <EncapsulationKey<MlKem1024Params>>::from_bytes(arr);
    let mut rng = rand::thread_rng();

    let (ct, k_send) = ek
        .encapsulate(&mut rng)
        .map_err(|_| anyhow::anyhow!("Failed to encapsulate secret"))?;
    let public_buffer = ct.0;
    stream.write_all(&public_buffer)?;

    Ok(Key::new(k_send.0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn key_exchange_works() {
        // Setup tcpstreams
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client_stream = std::net::TcpStream::connect(addr).unwrap();
        let (server_stream, _addr) = listener.accept().unwrap();

        let t1 = thread::spawn(move || generate_key_receiver(client_stream));
        let t2 = thread::spawn(move || generate_key_sender(server_stream));

        assert_eq!(t1.join().unwrap().unwrap(), t2.join().unwrap().unwrap());
    }
}
