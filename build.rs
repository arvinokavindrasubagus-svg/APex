







use std::env;
use std::fs;
use std::path::PathBuf;

const LANG_EN_US: u16 = 0x0409;
const MEM_ICON: u16 = 0x1010;
const MEM_GROUP_ICON: u16 = 0x1030;

fn u16_le(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

fn u32_le(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *b.get(at)?,
        *b.get(at + 1)?,
        *b.get(at + 2)?,
        *b.get(at + 3)?,
    ]))
}


fn push_resource(out: &mut Vec<u8>, type_id: u16, name_id: u16, mem_flags: u16, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&32u32.to_le_bytes());
    out.extend_from_slice(&0xFFFFu16.to_le_bytes());
    out.extend_from_slice(&type_id.to_le_bytes());
    out.extend_from_slice(&0xFFFFu16.to_le_bytes());
    out.extend_from_slice(&name_id.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); 
    out.extend_from_slice(&mem_flags.to_le_bytes());
    out.extend_from_slice(&LANG_EN_US.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); 
    out.extend_from_slice(&0u32.to_le_bytes()); 
    out.extend_from_slice(data);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}


fn build_res(ico: &[u8]) -> Result<Vec<u8>, String> {
    if ico.len() < 6 {
        return Err("icon file is too small".into());
    }
    let reserved = u16_le(ico, 0).unwrap_or(1);
    let kind = u16_le(ico, 2).unwrap_or(0);
    let count = u16_le(ico, 4).unwrap_or(0) as usize;
    if reserved != 0 || kind != 1 || count == 0 || count > 64 {
        return Err(format!(
            "unsupported icon header (reserved={}, type={}, count={})",
            reserved, kind, count
        ));
    }
    let dir_end = 6 + count * 16;
    if ico.len() < dir_end {
        return Err("icon directory is truncated".into());
    }

    let mut images: Vec<&[u8]> = Vec::with_capacity(count);
    let mut group = Vec::with_capacity(6 + count * 14);
    group.extend_from_slice(&0u16.to_le_bytes()); 
    group.extend_from_slice(&1u16.to_le_bytes()); 
    group.extend_from_slice(&(count as u16).to_le_bytes());
    for i in 0..count {
        let entry = &ico[6 + i * 16..6 + (i + 1) * 16];
        let size = u32_le(entry, 8).ok_or("missing icon size")? as usize;
        let offset = u32_le(entry, 12).ok_or("missing icon offset")? as usize;
        let end = offset.checked_add(size).ok_or("icon offset overflow")?;
        if size == 0 || end > ico.len() {
            return Err(format!("icon image {} is out of bounds", i + 1));
        }
        images.push(&ico[offset..end]);
        
        
        
        group.extend_from_slice(&entry[..12]);
        group.extend_from_slice(&((i + 1) as u16).to_le_bytes());
    }

    let mut res = Vec::new();
    
    
    res.extend_from_slice(&[
        0x00, 0x00, 0x00, 0x00, 
        0x20, 0x00, 0x00, 0x00, 
        0xFF, 0xFF, 0x00, 0x00, 
        0xFF, 0xFF, 0x00, 0x00, 
        0x00, 0x00, 0x00, 0x00, 
        0x00, 0x00, 
        0x00, 0x00, 
        0x00, 0x00, 0x00, 0x00, 
        0x00, 0x00, 0x00, 0x00, 
    ]);
    for (i, image) in images.iter().enumerate() {
        push_resource(&mut res, 3, (i + 1) as u16, MEM_ICON, image);
    }
    push_resource(&mut res, 14, 1, MEM_GROUP_ICON, &group);
    Ok(res)
}

fn main() {
    if env::var("CARGO_CFG_TARGET_OS").map(|os| os != "windows").unwrap_or(false) {
        return;
    }
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    
    
    let candidates = [
        manifest.join("assets").join("cmd.ico"),
        manifest.join("..").join("assets").join("cmd.ico"),
    ];
    let icon_path = candidates
        .iter()
        .find(|p| p.is_file())
        .cloned()
        .unwrap_or_else(|| candidates[0].clone());
    println!("cargo:rerun-if-changed={}", icon_path.display());

    let ico = fs::read(&icon_path).unwrap_or_else(|e| {
        panic!("cannot read icon asset {}: {}", icon_path.display(), e)
    });
    let res = build_res(&ico).unwrap_or_else(|e| {
        panic!("cannot build icon resource from {}: {}", icon_path.display(), e)
    });
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let res_path = out_dir.join("apex_icon.res");
    fs::write(&res_path, &res).expect("cannot write icon resource");
    println!("cargo:rustc-link-arg={}", res_path.display());
}
