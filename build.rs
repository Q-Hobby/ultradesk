use std::env;
use std::fs;
use std::path::PathBuf;

fn push_pad4(buf: &mut Vec<u8>) {
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

fn push_res_entry(out: &mut Vec<u8>, res_type: u16, res_id: u16, data: &[u8]) {
    let header_size: u32 = 32;
    let data_size = data.len() as u32;
    out.extend_from_slice(&data_size.to_le_bytes());
    out.extend_from_slice(&header_size.to_le_bytes());
    out.extend_from_slice(&0xFFFFu16.to_le_bytes());
    out.extend_from_slice(&res_type.to_le_bytes());
    out.extend_from_slice(&0xFFFFu16.to_le_bytes());
    out.extend_from_slice(&res_id.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0x0030u16.to_le_bytes());
    out.extend_from_slice(&0x0409u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(data);
    push_pad4(out);
}

fn build_windows_icon_res(ico: &[u8]) -> Result<Vec<u8>, String> {
    if ico.len() < 6 {
        return Err("ICO file is too short".to_string());
    }
    let reserved = u16::from_le_bytes([ico[0], ico[1]]);
    let ico_type = u16::from_le_bytes([ico[2], ico[3]]);
    let count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
    if reserved != 0 || ico_type != 1 || count == 0 {
        return Err("Invalid ICO header".to_string());
    }
    let dir_end = 6 + count * 16;
    if ico.len() < dir_end {
        return Err("ICO directory truncated".to_string());
    }

    let mut res = Vec::with_capacity(ico.len() + 256);
    res.extend_from_slice(&0u32.to_le_bytes());
    res.extend_from_slice(&32u32.to_le_bytes());
    res.extend_from_slice(&0xFFFFu16.to_le_bytes());
    res.extend_from_slice(&0u16.to_le_bytes());
    res.extend_from_slice(&0xFFFFu16.to_le_bytes());
    res.extend_from_slice(&0u16.to_le_bytes());
    res.extend_from_slice(&0u32.to_le_bytes());
    res.extend_from_slice(&0u16.to_le_bytes());
    res.extend_from_slice(&0u16.to_le_bytes());
    res.extend_from_slice(&0u32.to_le_bytes());
    res.extend_from_slice(&0u32.to_le_bytes());

    let mut group_icon = Vec::with_capacity(6 + count * 14);
    group_icon.extend_from_slice(&0u16.to_le_bytes());
    group_icon.extend_from_slice(&1u16.to_le_bytes());
    group_icon.extend_from_slice(&(count as u16).to_le_bytes());

    for idx in 0..count {
        let base = 6 + idx * 16;
        let bytes_in_res =
            u32::from_le_bytes([ico[base + 8], ico[base + 9], ico[base + 10], ico[base + 11]])
                as usize;
        let image_offset = u32::from_le_bytes([
            ico[base + 12],
            ico[base + 13],
            ico[base + 14],
            ico[base + 15],
        ]) as usize;
        let image_end = image_offset
            .checked_add(bytes_in_res)
            .ok_or_else(|| "ICO image offset overflow".to_string())?;
        if image_end > ico.len() {
            return Err("ICO image slice out of bounds".to_string());
        }

        let icon_id = (idx + 1) as u16;
        push_res_entry(&mut res, 3, icon_id, &ico[image_offset..image_end]);

        group_icon.extend_from_slice(&ico[base..base + 12]);
        group_icon.extend_from_slice(&icon_id.to_le_bytes());
    }

    push_res_entry(&mut res, 14, 1, &group_icon);
    Ok(res)
}

fn main() {
    println!("cargo:rerun-if-changed=packaging/windows/ultradesk-rust.ico");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let ico_path = manifest_dir
        .join("packaging")
        .join("windows")
        .join("ultradesk-rust.ico");
    let ico_bytes = fs::read(&ico_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {}", ico_path.display(), e));
    let res_bytes = build_windows_icon_res(&ico_bytes)
        .unwrap_or_else(|e| panic!("failed to build Windows icon resource: {}", e));

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let res_path = out_dir.join("ultradesk-rust.res");
    fs::write(&res_path, res_bytes)
        .unwrap_or_else(|e| panic!("failed to write {}: {}", res_path.display(), e));

    println!(
        "cargo:rustc-link-arg-bin=ultradesk-rust={}",
        res_path.display()
    );
}
