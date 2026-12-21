mod analyzer;
mod archive;
mod file_info;
mod types;

use std::error::Error;
use std::io;

fn main() -> Result<(), Box<dyn Error>> {
    let mut name_file = String::new();
    println!("Введите путь к файлу");
    io::stdin().read_line(&mut name_file)?;
    let trimmed_path = name_file.trim();

    let mut data = file_info::get_file_info(trimmed_path)?;
    analyzer::analyze_file(&mut data)?;
    archive::process_archive(&data)?;

    if let Some(headers) = &data.headers {
        println!("\n--- Заголовки PE ---");
        println!("{:#?}", headers);
    }

    Ok(())
}
