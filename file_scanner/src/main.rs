use libmagic_rs::MagicDatabase;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::error::Error;
use std::fs::File;
use std::io::{self, Read};

fn main() -> Result<(), Box<dyn Error>> {
    let db = MagicDatabase::load_from_file("data/magic_rules.txt")?;

    let mut name_file = String::new();
    println!("Введите путь к файлу");
    io::stdin().read_line(&mut name_file)?;
    let result = db.evaluate_file(name_file.trim())?;

    println!("File type: {}", result.description);

    let mut file = File::open(name_file.trim())?;
    let metada = file.metadata()?;

    println!("Размер файла равен {:?} байт", metada.len());

    // Еботня с хэшем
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

    let mut mal_hash_file = File::open("data/md5_hashes.json")?;
    let mut mal_hash = String::new();
    mal_hash_file.read_to_string(&mut mal_hash)?;

    let h: HashSet<String> = serde_json::from_str(&mal_hash)?;
    let hash_hex = hex::encode(hash256);
    if h.contains(&hash_hex) {
        println!("Файл инфицирован!!")
    } else {
        println!("Живи спокойно, хеш малваря не обнаружен :)")
    }
    println!("Хеш малваря не обнаружен :)");

    // ЭНТРОПИЯ!!!
    let mut file2 = File::open(name_file.trim())?;
    let mut bytes = Vec::new();
    file2.read_to_end(&mut bytes)?;

    let mut entropy: f64 = 0.0;

    let mut counts = [0usize; 256];

    for &b in &bytes {
        counts[b as usize] += 1;
    }

    for &count in &counts {
        if count > 0 {
            let p = (count as f64) / metada.len() as f64;
            entropy -= p * p.log2();
        }
    }

    if entropy < 7.5 {
        println!(
            "Нет повода для беспокойства, энтропия {} в пределах нормы",
            entropy
        )
    } else {
        println!(
            "Странный файл, энтропия {} не в пределах нормы, будем распаковывать :)",
            entropy
        )
    }

    let info = infer::Infer::new();
    match info.get_from_path(name_file.trim())? {
        Some(kind) => {
            println!("MIME: {}", kind.mime_type());
            println!("Похоже это файл с {} расширением", kind.extension());
        }
        None => println!("Хз что за формат"),
    };

    println!();

    Ok(())
}
