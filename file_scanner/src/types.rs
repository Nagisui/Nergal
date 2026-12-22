#[derive(Debug)]
#[allow(dead_code)]
pub struct SectionInfo {
    pub name: String,
    pub virtual_size: u32,
    pub raw_size: u32,
    pub is_executable: bool,
    pub is_writable: bool,
}

#[allow(dead_code)]
#[derive(Debug)]
pub struct ImportInfo {
    pub dll: String,
    pub function: String,
}

#[allow(dead_code)]
#[derive(Debug)]
pub struct BinaryHeaders {
    pub format_h: String,
    pub is_64bit: bool,
    pub entry_point: u64,
    pub sections: Vec<SectionInfo>,
    pub imports: Vec<ImportInfo>,
}

#[allow(dead_code)]
#[derive(Debug)]
pub struct FileData {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    pub entropy: f64,
    pub magic_desc: String,
    pub mime: Option<String>,
    pub extension: Option<String>,
    pub headers: Option<BinaryHeaders>,
}
