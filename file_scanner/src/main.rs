use libmagic_rs::MagicDatabase;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::error::Error;
use std::fs::File;
use std::io::{self, Read};
fn main() -> Result<(), Box<dyn Error>> {
    let db = MagicDatabase::load_from_file("src/magic_rules.txt")?;

    let mut name_file = String::new();
    println!("Введите путь к файлу");
    io::stdin().read_line(&mut name_file)?;
    let result = db.evaluate_file(name_file.trim())?;

    println!("File type: {}", result.description);

    let mut file = File::open(name_file.trim())?;
    let metada = file.metadata()?;

    println!("Размер файла равен {:?} байт", metada.len());

    let mut buffer = [0u8; 65536];
    let mut hasher = Sha256::new();

    loop {
        let bytes_read = file.read(&mut buffer)?;
        if bytes_read == 0 {
            break;
        };
        hasher.update(&buffer[..bytes_read]);
    }
    let hash256 = hasher.finalize();

    let mut mal_hash_file = File::open("src/md5_hashes.json")?;
    let mut mal_hash = String::new();
    mal_hash_file.read_to_string(&mut mal_hash)?;

    let h: HashSet<String> = serde_json::from_str(&mal_hash)?;
    let hash_hex = hex::encode(hash256);
    if h.contains(&hash_hex) {
        println!("Файл инфицирован!!")
    } else {
        println!("Живи спокойно, хеш малваря не обнаружен :)")
    }

    Ok(())
}
