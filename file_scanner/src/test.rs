use serde::Deserialize;
use std::error::Error;
use std::fs::{File, read_to_string};

fn main() -> Result<(), Box<dyn Error>> {
    let mut mal_hash_file = File::open("md5_hashes.json")?;
    let mut mal_hash = String::new();
    mal_hash_file.read_to_string(&mut mal_hash)?;

    println!("{:?}", mal_hash);
}
