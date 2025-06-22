use crate::key_gen::{PrivateKey, PublicKey};
use anyhow;
use std::env::home_dir;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

const DEFAULT_CLIENT_DIR: &str = ".sssh";
const DEFAULT_CLIENT_FILE_NAME_PUB: &str = "public-key";
const DEFAULT_CLIENT_FILE_NAME_PRIVATE: &str = "private-key";

const DEFAULT_SERVER_DIR: &str = ".sssh-server";
const DEFAULT_TRUSTED_KEYS_SERVER: &str = "authorized-keys";

pub fn default_trusted_keys_path() -> PathBuf {
    let mut home_dir = home_dir().unwrap();
    home_dir.push(DEFAULT_SERVER_DIR);
    home_dir.push(DEFAULT_TRUSTED_KEYS_SERVER);
    home_dir
}

/// Read all public keys in a directory
pub fn read_keys_from_dir(path: &Path) -> Vec<PublicKey> {
    let dirs = match fs::read_dir(path) {
        Ok(iter) => iter,
        Err(_) => return vec![],
    };

    dirs.flatten()
        .flat_map(|dir| read_public_key(&dir.path()))
        .collect()
}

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
