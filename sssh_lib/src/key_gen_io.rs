use crate::key_gen::{PrivateKey, PublicKey};
use std::path::{Path, PathBuf};
use anyhow;
use std::fs;
use std::str::FromStr;
use std::env::home_dir;

const DEFAULT_CLIENT_DIR: &str = ".sssh";
const DEFAULT_CLIENT_FILE_NAME_PUB: &str = "public-key";
const DEFAULT_CLIENT_FILE_NAME_PRIVATE: &str = "private-key";

pub fn default_path_client() -> PathBuf {
    let mut home_dir = home_dir().unwrap();
    home_dir.push(DEFAULT_CLIENT_DIR);
    home_dir
}

pub fn default_private_path_client() -> PathBuf {
    let mut path = default_path_client();
    path.push(DEFAULT_CLIENT_FILE_NAME_PRIVATE);
    path
}

pub fn default_public_path_client() -> PathBuf {
    let mut path = default_path_client();
    path.push(DEFAULT_CLIENT_FILE_NAME_PUB);
    path
}

pub fn read_private_key(path: &Path) -> Result<PrivateKey, anyhow::Error> {
    let contents = fs::read_to_string(path)?;
    PrivateKey::from_str(&contents)
}

pub fn read_public_key(path: &Path) -> Result<PublicKey, anyhow::Error> {
    let contents = fs::read_to_string(path)?;
    PublicKey::from_str(&contents)
}

pub fn write_public_key(path: &Path, key: PublicKey) -> Result<(), anyhow::Error> {
    Ok(fs::write(path, key.to_string())?)
}

pub fn write_private_key(path: &Path, key: PrivateKey) -> Result<(), anyhow::Error> {
    Ok(fs::write(path, key.to_string())?)
}
