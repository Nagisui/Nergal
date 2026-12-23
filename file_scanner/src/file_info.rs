use crate::types::{BinaryHeaders, FileData, ImportInfo, SectionInfo};
use goblin::elf64::section_header::{SHF_EXECINSTR, SHF_WRITE};
use goblin::pe::section_table::{IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_WRITE};
use libmagic_rs::MagicDatabase;
use memmap2::Mmap;
use sha2::{Digest, Sha256};
use std::error::Error;
use std::fs::File;
use std::io::Read;

pub fn get_file_info(file_path: &str) -> Result<FileData, Box<dyn Error>> {
    let db = MagicDatabase::load_from_file("data/magic_rules.txt")?;
    let result = db.evaluate_file(file_path)?;
    println!("File type: {}", result.description);

    let mut file = File::open(file_path)?;
    let metada = file.metadata()?;
    println!("Размер файла равен {:?} байт", metada.len());

    let mut buffer = [0u8; 65536];
    let mut hasher = Sha256::new();

    loop {
        let bytes_read = file.read(&mut buffer)?;
        if bytes_read == 0 {
            break;
        }
        hasher.update(&buffer[..bytes_read]);
    }
    let hash256 = hasher.finalize();
    let hash_hex = hex::encode(hash256);

    let info = infer::Infer::new();
    let (mime, extension) = match info.get_from_path(file_path)? {
        Some(kind) => {
            println!("MIME: {}", kind.mime_type());
            println!("Похоже это файл с {} расширением", kind.extension());
            (
                Some(kind.mime_type().to_string()),
                Some(kind.extension().to_string()),
            )
        }
        None => {
            println!("Хз что за формат");
            (None, None)
        }
    };

    let headers = get_header(file_path)?;

    Ok(FileData {
        path: file_path.to_string(),
        size: metada.len(),
        sha256: hash_hex,
        entropy: 0.0,
        magic_desc: result.description,
        mime,
        extension,
        headers,
    })
}

pub fn get_header(file_path: &str) -> Result<Option<BinaryHeaders>, Box<dyn Error>> {
    let file = File::open(file_path)?;

    if file.metadata()?.len() == 0 {
        return Ok(None);
    }

    let mmap = unsafe { Mmap::map(&file)? };

    match goblin::Object::parse(&mmap) {
        Ok(goblin::Object::PE(pe)) => {
            let mut sections = Vec::new();
            for sec in &pe.sections {
                let name = sec.name().unwrap_or("unknown").to_string();
                let is_executable = (sec.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
                let is_writable = (sec.characteristics & IMAGE_SCN_MEM_WRITE) != 0;

                sections.push(SectionInfo {
                    name,
                    virtual_size: sec.virtual_size,
                    raw_size: sec.size_of_raw_data,
                    is_executable,
                    is_writable,
                });
            }

            let mut imports = Vec::new();
            for imp in &pe.imports {
                imports.push(ImportInfo {
                    dll: imp.dll.to_lowercase(),
                    function: imp.name.to_string(),
                });
            }

            Ok(Some(BinaryHeaders {
                format_h: if pe.is_64 {
                    String::from("PE32+")
                } else {
                    String::from("PE32")
                },
                is_64bit: pe.is_64,
                entry_point: pe.entry as u64,
                sections,
                imports,
            }))
        }

        Ok(goblin::Object::Elf(elf)) => {
            let mut sections = Vec::new();
            for sec in &elf.section_headers {
                let name = elf
                    .shdr_strtab
                    .get_at(sec.sh_name)
                    .unwrap_or("unknown")
                    .to_string();
                let raw_size = if sec.sh_type == goblin::elf::section_header::SHT_NOBITS {
                    0
                } else {
                    sec.sh_size as u32
                };
                let is_executable = sec.sh_flags & (SHF_EXECINSTR as u64) != 0;
                let is_writable = sec.sh_flags & (SHF_WRITE as u64) != 0;
                sections.push(SectionInfo {
                    name,
                    virtual_size: sec.sh_size as u32,
                    raw_size,
                    is_executable,
                    is_writable,
                });
            }

            let mut imports = Vec::new();
            let libs = if elf.libraries.is_empty() {
                String::from("unknown")
            } else {
                elf.libraries.join(", ")
            };
            for imp in &elf.dynsyms {
                if !imp.is_import() {
                    continue;
                };
                if let Some(func_name) = elf.dynstrtab.get_at(imp.st_name)
                    && !func_name.is_empty()
                {
                    imports.push(ImportInfo {
                        dll: libs.clone(),
                        function: func_name.to_string(),
                    });
                }
            }

            Ok(Some(BinaryHeaders {
                format_h: if elf.is_64 {
                    String::from("ELF32+")
                } else {
                    String::from("ELF32")
                },
                is_64bit: elf.is_64,
                entry_point: elf.entry,
                sections,
                imports,
            }))
        }

        Ok(_) | Err(_) => Ok(None),
    }
}
