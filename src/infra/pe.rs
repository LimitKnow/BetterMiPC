//! PE32 / PE32+ 解析、RVA↔文件偏移转换、追加新节与 PE 校验和重算。

use anyhow::{Result, bail};

#[derive(Debug, Clone)]
pub struct Section {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub raw_offset: u32,
    pub characteristics: u32,
}

#[derive(Debug, Clone)]
pub struct PeInfo {
    pub pe_offset: usize,
    pub opt_offset: usize,
    pub opt_size: usize,
    pub is_pe64: bool,
    pub data_dir_offset: usize,
    pub num_data_dirs: usize,
    pub section_table_offset: usize,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub size_of_image: u32,
    pub sections: Vec<Section>,
}

fn read_u16(b: &[u8], off: usize) -> Result<u16> {
    let s = b
        .get(off..off + 2)
        .ok_or_else(|| anyhow::anyhow!("PE 越界读取 u16 @ {off:#x}"))?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| anyhow::anyhow!("PE 越界读取 u32 @ {off:#x}"))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn write_u16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn write_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn align_up(v: u32, align: u32) -> u32 {
    if align <= 1 {
        return v;
    }
    (v + align - 1) & !(align - 1)
}

impl PeInfo {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 0x40 || &data[0..2] != b"MZ" {
            bail!("无效的 PE 文件（缺少 MZ 头）");
        }
        let pe_offset = read_u32(data, 0x3C)? as usize;
        if data.get(pe_offset..pe_offset + 4) != Some(b"PE\0\0") {
            bail!("无效的 PE 签名");
        }
        let num_sections = read_u16(data, pe_offset + 6)? as usize;
        let opt_size = read_u16(data, pe_offset + 20)? as usize;
        let opt_offset = pe_offset + 24;
        let magic = read_u16(data, opt_offset)?;
        let is_pe64 = match magic {
            0x20B => true,
            0x10B => false,
            other => bail!("不支持的 PE OptionalHeader magic: {other:#x}"),
        };
        let section_alignment = read_u32(data, opt_offset + 32)?;
        let file_alignment = read_u32(data, opt_offset + 36)?;
        let size_of_image = read_u32(data, opt_offset + 56)?;
        let dd_rel = if is_pe64 { 112 } else { 96 };
        let data_dir_offset = opt_offset + dd_rel;
        let num_data_dirs = read_u32(data, opt_offset + dd_rel - 4)? as usize;
        let section_table_offset = opt_offset + opt_size;

        let mut sections = Vec::with_capacity(num_sections);
        for i in 0..num_sections {
            let so = section_table_offset + i * 40;
            let raw_name = data
                .get(so..so + 8)
                .ok_or_else(|| anyhow::anyhow!("节表越界"))?;
            let end = raw_name.iter().position(|&c| c == 0).unwrap_or(8);
            let name = String::from_utf8_lossy(&raw_name[..end]).into_owned();
            sections.push(Section {
                name,
                virtual_size: read_u32(data, so + 8)?,
                virtual_address: read_u32(data, so + 12)?,
                raw_size: read_u32(data, so + 16)?,
                raw_offset: read_u32(data, so + 20)?,
                characteristics: read_u32(data, so + 36)?,
            });
        }

        Ok(Self {
            pe_offset,
            opt_offset,
            opt_size,
            is_pe64,
            data_dir_offset,
            num_data_dirs,
            section_table_offset,
            section_alignment,
            file_alignment,
            size_of_image,
            sections,
        })
    }

    pub fn data_directory(&self, data: &[u8], index: usize) -> Result<(u32, u32)> {
        if index >= self.num_data_dirs {
            return Ok((0, 0));
        }
        let off = self.data_dir_offset + index * 8;
        Ok((read_u32(data, off)?, read_u32(data, off + 4)?))
    }

    pub fn rva_to_offset(&self, rva: u32) -> Result<usize> {
        for s in &self.sections {
            let span = s.virtual_size.max(s.raw_size);
            if rva >= s.virtual_address && rva < s.virtual_address + span {
                return Ok((s.raw_offset + (rva - s.virtual_address)) as usize);
            }
        }
        bail!("RVA {rva:#x} 不在任何 PE 节内")
    }
}

/// 剥离失效的 Authenticode 签名（DataDirectory[4]），避免改写二进制后签名校验冲突。
pub fn strip_authenticode(data: &mut Vec<u8>) -> Result<()> {
    let info = PeInfo::parse(data)?;
    if info.num_data_dirs > 4 {
        let sec_dd_off = info.data_dir_offset + 4 * 8;
        let cert_off = read_u32(data, sec_dd_off)? as usize;
        let cert_size = read_u32(data, sec_dd_off + 4)? as usize;
        if cert_off != 0 && cert_size != 0 {
            write_u32(data, sec_dd_off, 0);
            write_u32(data, sec_dd_off + 4, 0);
            if cert_off + cert_size == data.len() {
                data.truncate(cert_off);
            }
        }
    }
    Ok(())
}

/// 向 PE 追加一个新节并自动维护 `NumberOfSections`、`SizeOfImage` 与 `CheckSum`。
/// 返回新节的起始 RVA。
pub fn append_section(
    data: &mut Vec<u8>,
    name: &[u8; 8],
    payload: &[u8],
    characteristics: u32,
) -> Result<u32> {
    strip_authenticode(data)?;
    let info = PeInfo::parse(data)?;

    let new_hdr_off = info.section_table_offset + info.sections.len() * 40;
    let first_raw = info
        .sections
        .iter()
        .filter(|s| s.raw_offset > 0)
        .map(|s| s.raw_offset as usize)
        .min()
        .unwrap_or(0);
    if new_hdr_off + 40 > first_raw {
        bail!("PE 节头空间不足，无法追加新节");
    }

    let last_va_end = info
        .sections
        .iter()
        .map(|s| {
            s.virtual_address + align_up(s.virtual_size.max(s.raw_size), info.section_alignment)
        })
        .max()
        .unwrap_or(info.section_alignment);
    let new_va = align_up(last_va_end, info.section_alignment);

    let raw_off = align_up(data.len() as u32, info.file_alignment);
    data.resize(raw_off as usize, 0);

    let virtual_size = payload.len() as u32;
    let raw_size = align_up(virtual_size.max(1), info.file_alignment);
    data.extend_from_slice(payload);
    data.resize((raw_off + raw_size) as usize, 0);

    // 写入 40 字节节头
    data[new_hdr_off..new_hdr_off + 8].copy_from_slice(name);
    write_u32(data, new_hdr_off + 8, virtual_size);
    write_u32(data, new_hdr_off + 12, new_va);
    write_u32(data, new_hdr_off + 16, raw_size);
    write_u32(data, new_hdr_off + 20, raw_off);
    write_u32(data, new_hdr_off + 24, 0);
    write_u32(data, new_hdr_off + 28, 0);
    write_u16(data, new_hdr_off + 32, 0);
    write_u16(data, new_hdr_off + 34, 0);
    write_u32(data, new_hdr_off + 36, characteristics);

    // 更新 NumberOfSections & SizeOfImage
    write_u16(data, info.pe_offset + 6, (info.sections.len() + 1) as u16);
    let new_size_of_image = align_up(new_va + virtual_size.max(1), info.section_alignment);
    write_u32(data, info.opt_offset + 56, new_size_of_image);

    update_pe_checksum(data)?;
    Ok(new_va)
}

/// 重新计算并写入标准 Windows PE CheckSum（OptionalHeader + 64）。
pub fn update_pe_checksum(data: &mut [u8]) -> Result<u32> {
    let info = PeInfo::parse(data)?;
    let csum_off = info.opt_offset + 64;
    write_u32(data, csum_off, 0);

    let mut sum: u64 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        let word = u16::from_le_bytes([data[i], data[i + 1]]) as u64;
        sum += word;
        sum = (sum & 0xFFFF) + (sum >> 16);
        i += 2;
    }
    if i < data.len() {
        sum += data[i] as u64;
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum = (sum & 0xFFFF) + (sum >> 16);
    let final_csum = (sum as u32).wrapping_add(data.len() as u32);
    write_u32(data, csum_off, final_csum);
    Ok(final_csum)
}
