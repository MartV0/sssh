use anyhow;
use ml_dsa;
use ml_dsa::signature::{Signer, Verifier};
use ml_dsa::{KeyGen, Signature};
use std::array::TryFromSliceError;
use std::fmt;

type Algorithm = ml_dsa::MlDsa65;

#[derive(PartialEq, Debug, Clone)]
pub struct PrivateKey {
    key: ml_dsa::SigningKey<Algorithm>,
}

#[derive(PartialEq, Debug, Clone)]
pub struct PublicKey {
    key: ml_dsa::VerifyingKey<Algorithm>,
}

pub type KeyPair = (PublicKey, PrivateKey);

const STRING_PREFIX_PUB: &str = "sssh-mldsa87-pub ";
const STRING_PREFIX_PRIV: &str = "sssh-mldsa87-priv ";

/// Generate new random keypair
pub fn generate_key_pair() -> KeyPair {
    let mut rng = rand::thread_rng();
    let key_pair = Algorithm::key_gen(&mut rng);
    let public = key_pair.verifying_key().clone();
    let private = key_pair.signing_key().clone();
    (PublicKey { key: public }, PrivateKey { key: private })
}

impl PublicKey {
    pub const KEY_BUFFER_SIZE: usize = 1952;

    pub fn to_bytes(&self) -> [u8; Self::KEY_BUFFER_SIZE] {
        self.key.encode().0
    }

    pub fn try_from_bytes(bytes: &[u8]) -> Result<PublicKey, anyhow::Error> {
        Ok(PublicKey {
            key: <ml_dsa::VerifyingKey<Algorithm>>::decode(
                &(<ml_dsa::EncodedVerifyingKey<Algorithm>>::try_from(bytes)?),
            ),
        })
    }

    /// Verify if the signature if valid for a given public key and message content
    pub fn verify(&self, content: &[u8], signature: &[u8]) -> Result<(), anyhow::Error> {
        let signature: Signature<Algorithm> = ml_dsa::Signature::try_from(signature)
            .map_err(|_| anyhow::anyhow!("Failed to convert to signature"))?;
        self.key
            .verify(content, &signature)
            .map_err(|_| anyhow::anyhow!("Signature not valid for this public key"))
    }
}

pub const SIGN_SIZE: usize = 3309;

impl PrivateKey {
    pub fn sign(&self, buffer: &[u8]) -> [u8; SIGN_SIZE] {
        self.key.sign(buffer).encode().0
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{STRING_PREFIX_PUB}")?;
        let encoded = self.key.encode();
        write_hexadecimal(f, &encoded)
    }
}

impl fmt::Display for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{STRING_PREFIX_PRIV}")?;
        let encoded = self.key.encode();
        write_hexadecimal(f, &encoded)
    }
}

/// Write bytes in the given formatter in hexadecimal format
fn write_hexadecimal(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    for byte in bytes {
        write!(f, "{:02x}", byte)?;
    }
    Ok(())
}

impl std::str::FromStr for PublicKey {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_key(
            s,
            |bytes: &[u8]| <ml_dsa::EncodedVerifyingKey<Algorithm>>::try_from(bytes),
            |encoded| <ml_dsa::VerifyingKey<Algorithm>>::decode(encoded),
            STRING_PREFIX_PUB,
        )
        .map(|key| PublicKey { key })
    }
}

impl std::str::FromStr for PrivateKey {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_key(
            s,
            |bytes: &[u8]| <ml_dsa::EncodedSigningKey<Algorithm>>::try_from(bytes),
            |encoded| <ml_dsa::SigningKey<Algorithm>>::decode(encoded),
            STRING_PREFIX_PRIV,
        )
        .map(|key| PrivateKey { key })
    }
}

/// Parse s into a decoded key, given a function to encode and decode it
fn parse_key<Encoded, Decoded>(
    s: &str,
    encode: fn(&[u8]) -> Result<Encoded, TryFromSliceError>,
    decode: fn(&Encoded) -> Decoded,
    string_prefix: &str,
) -> Result<Decoded, anyhow::Error> {
    let prefix = &s[..string_prefix.len()];
    if prefix != string_prefix {
        return Err(anyhow::anyhow!(
            "Incorrect string prefix. Found {prefix}, expected {STRING_PREFIX_PUB}"
        ));
    }
    let key = &s[string_prefix.len()..];
    let bytes = from_hexadecimal(key)?;
    let encoded_key = encode(&bytes[..])?;
    Ok(decode(&encoded_key))
}

// Convert a hexadecimal encoded string to bytes
fn from_hexadecimal(s: &str) -> Result<Vec<u8>, std::num::ParseIntError> {
    // Make sure len is divisible by 2
    let len = s.len() / 2 * 2;
    (0..len)
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2].to_lowercase(), 16))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    struct TestBytes([u8; 8]);

    impl fmt::Display for TestBytes {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write_hexadecimal(f, &self.0)
        }
    }

    #[test]
    fn from_hexadecimal_works() {
        let test = TestBytes([1, 3, 4, 10, 255, 100, 120, 222]);
        let string = test.to_string();
        let decoded = from_hexadecimal(&string).unwrap();
        assert_eq!(&test.0[..], &decoded[..]);
    }

    #[test]
    fn public_key_to_and_from_str() {
        let (public, _) = generate_key_pair();
        let encoded = public.to_string();
        assert_eq!(public, PublicKey::from_str(&encoded).unwrap());
    }

    #[test]
    fn private_key_to_and_from_str() {
        let (_, private) = generate_key_pair();
        let encoded = private.to_string();
        assert_eq!(private, PrivateKey::from_str(&encoded).unwrap());
    }

    #[test]
    fn sign_and_verify_works() {
        let (public, private) = generate_key_pair();
        let message = [1, 10, 40, 10, 250, 103, 42, 31, 41];
        let signature = private.sign(&message);
        public
            .verify(&message, &signature)
            .expect("verification should be successful");
    }

    #[test]
    fn sign_and_verify_reports_failure() {
        let (public, private) = generate_key_pair();
        let message = [1, 10, 40, 10, 250, 103, 42, 31, 41];
        let signature = private.sign(&message);
        let mut wrong_signature = signature;
        wrong_signature[0] = !wrong_signature[0];
        assert!(public.verify(&message, &wrong_signature).is_err());
    }
}
