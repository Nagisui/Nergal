use crate::types::FileData;
use std::collections::HashSet;
use std::error::Error;
use std::fs::File;
use std::io::Read;

pub fn analyze_file(data: &mut FileData) -> Result<(), Box<dyn Error>> {
    let mut mal_hash_file = File::open("data/md5_hashes.json")?;
    let mut mal_hash = String::new();
    mal_hash_file.read_to_string(&mut mal_hash)?;

    let h: HashSet<String> = serde_json::from_str(&mal_hash)?;
    if h.contains(&data.sha256) {
        println!("Файл инфицирован!!");
    } else {
        println!("Живи спокойно, хеш малваря не обнаружен :)");
    }

    let mut file2 = File::open(&data.path)?;
    let mut bytes = Vec::new();
    file2.read_to_end(&mut bytes)?;

    let mut entropy: f64 = 0.0;
    let mut counts = [0usize; 256];

    for &b in &bytes {
        counts[b as usize] += 1;
    }

    for &count in &counts {
        if count > 0 {
            let p = (count as f64) / data.size as f64;
            entropy -= p * p.log2();
        }
    }

    data.entropy = entropy;

    if entropy < 7.5 {
        println!(
            "Нет повода для беспокойства, энтропия {} в пределах нормы",
            entropy
        );
    } else {
        println!(
            "Странный файл, энтропия {} не в пределах нормы, будем распаковывать :)",
            entropy
        );
    }

    Ok(())
}
