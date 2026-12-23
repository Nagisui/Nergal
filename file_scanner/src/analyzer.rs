use crate::types::FileData;
use std::collections::HashSet;
use std::error::Error;
use std::fs::File;
use std::io::Read;

const SUSPICIOUS_APIS: &[(&str, u32)] = &[
    ("WriteProcessMemory", 25),
    ("CreateRemoteThread", 25),
    ("VirtualAllocEx", 15),
    ("IsDebuggerPresent", 15),
    ("ptrace", 30),
    ("memfd_create", 40),
    ("mprotect", 15),
];

pub fn analyze_file(data: &mut FileData) -> Result<(), Box<dyn Error>> {
    let mut score: u32 = 0;
    let mut reasons = Vec::new();
    let mut mal_hash_file = File::open("data/md5_hashes.json")?;
    let mut mal_hash = String::new();
    mal_hash_file.read_to_string(&mut mal_hash)?;

    let h: HashSet<String> = serde_json::from_str(&mal_hash)?;
    if h.contains(&data.sha256) {
        println!("Файл инфицирован!!");
        score += 100;
        println!("Начисленоо {} баллов", score);
        return Ok(());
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
        score += 25;
    }

    if let Some(headers) = &data.headers {
        for sec in &headers.sections {
            if sec.is_executable && sec.is_writable {
                score += 35;
                reasons.push(format!("Секция {} имеет права W+X", sec.name));
            }
        }

        for imp in &headers.imports {
            for &(api_name, weight) in SUSPICIOUS_APIS {
                if imp.function == api_name {
                    reasons.push(format!("Подозрительный импорт: {} {}", api_name, weight));
                }
            }
        }
    }

    println!("------Мини-отчет------");
    if !reasons.is_empty() {
        println!("Причины:");
        for reason in &reasons {
            println!("  - {}", reason);
        }
    }

    match score {
        0..=24 => println!("Файл выглядит безопасным"),
        25..=59 => println!("Файл требует внимания"),
        _ => println!("!! Файл ОПАСЕН !!"),
    }

    Ok(())
}
