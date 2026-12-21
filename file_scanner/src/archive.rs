use crate::types::FileData;
use std::error::Error;

pub fn process_archive(data: &FileData) -> Result<(), Box<dyn Error>> {
    if data.entropy >= 7.5 {
        // Здесь позже добавим распаковку
    }
    Ok(())
}
