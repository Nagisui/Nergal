use libmagic_rs::MagicDatabase;
use sha2::{Digest, Sha256};
use std::error::Error;
use std::fs::File;
use std::io::{self, Read};

fn main() -> Result<(), Box<dyn Error>> {
    let db = MagicDatabase::load_from_file("magic_rules.txt")?;

    let mut name_file = String::new();
    println!("Введите путь к файлу");
    io::stdin().read_line(&mut name_file)?;
    let result = db.evaluate_file(name_file.trim())?;

    println!("File type: {}", result.description);

    let mut file = File::open(name_file.trim())?;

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
    println!("{}", hex::encode(hash256));
    Ok(())
}
