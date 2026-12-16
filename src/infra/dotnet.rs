//! 纯 Rust ECMA-335 元数据解析与 TINY 方法体重定位引擎。
//! 支持按 `TypeName::MethodName` 精确定位 MethodDef、校验返回类型签名，
//! 并将补丁后的 TINY IL 统一重定位到新节 `.bmipc`（零元数据堆改写、100% CLR 合法）。

use crate::infra::pe::{self, PeInfo};
use anyhow::{Result, bail};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReturnKind {
    Void,
    Bool,
    ClassOrTask,
    Other(u8),
}

#[derive(Debug, Clone)]
pub struct MethodRef {
    pub type_full_name: String,
    pub method_name: String,
    pub token: u32,
    pub rva: u32,
    pub rva_file_offset: usize,
    pub return_kind: ReturnKind,
}

#[derive(Debug, Clone, Copy)]
pub enum StubBehavior {
    /// `ret`（仅允许 Void 方法）
    ReturnVoid,
    /// `ldc.i4.0; ret`（仅允许 Bool 方法）
    ReturnFalse,
    /// `call Task::get_CompletedTask; ret`（仅允许返回 Task 的方法）
    ReturnCompletedTask,
}

#[derive(Debug, Clone)]
pub struct MethodPatchSpec {
    pub type_name: &'static str,
    pub method_name: &'static str,
    pub behavior: StubBehavior,
}

struct MetadataView<'a> {
    data: &'a [u8],
    strings_off: usize,
    blob_off: usize,
    table_offsets: [usize; 64],
    row_counts: [u32; 64],
    row_sizes: [usize; 64],
    str_idx_sz: usize,
    blob_idx_sz: usize,
}

fn rd16(b: &[u8], o: usize) -> Result<u16> {
    let s = b
        .get(o..o + 2)
        .ok_or_else(|| anyhow::anyhow!("metadata u16 越界"))?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn rd32(b: &[u8], o: usize) -> Result<u32> {
    let s = b
        .get(o..o + 4)
        .ok_or_else(|| anyhow::anyhow!("metadata u32 越界"))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn rd64(b: &[u8], o: usize) -> Result<u64> {
    let s = b
        .get(o..o + 8)
        .ok_or_else(|| anyhow::anyhow!("metadata u64 越界"))?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn rd_idx(b: &[u8], o: usize, sz: usize) -> Result<usize> {
    if sz == 4 {
        Ok(rd32(b, o)? as usize)
    } else {
        Ok(rd16(b, o)? as usize)
    }
}

fn decode_compressed_uint(b: &[u8], pos: &mut usize) -> Result<usize> {
    let b0 = *b
        .get(*pos)
        .ok_or_else(|| anyhow::anyhow!("compressed uint 越界"))? as usize;
    if (b0 & 0x80) == 0 {
        *pos += 1;
        Ok(b0)
    } else if (b0 & 0xC0) == 0x80 {
        let b1 = *b
            .get(*pos + 1)
            .ok_or_else(|| anyhow::anyhow!("compressed uint 越界"))? as usize;
        *pos += 2;
        Ok(((b0 & 0x3F) << 8) | b1)
    } else {
        let b1 = *b
            .get(*pos + 1)
            .ok_or_else(|| anyhow::anyhow!("compressed uint 越界"))? as usize;
        let b2 = *b
            .get(*pos + 2)
            .ok_or_else(|| anyhow::anyhow!("compressed uint 越界"))? as usize;
        let b3 = *b
            .get(*pos + 3)
            .ok_or_else(|| anyhow::anyhow!("compressed uint 越界"))? as usize;
        *pos += 4;
        Ok(((b0 & 0x1F) << 24) | (b1 << 16) | (b2 << 8) | b3)
    }
}

impl<'a> MetadataView<'a> {
    fn parse(data: &'a [u8]) -> Result<Self> {
        let pe = PeInfo::parse(data)?;
        let (clr_rva, clr_size) = pe.data_directory(data, 14)?;
        if clr_rva == 0 || clr_size == 0 {
            bail!("目标 PE 不是 .NET 托管程序集（无 CLR 头）");
        }
        let clr_off = pe.rva_to_offset(clr_rva)?;
        let meta_rva = rd32(data, clr_off + 8)?;
        let meta_off = pe.rva_to_offset(meta_rva)?;
        if data.get(meta_off..meta_off + 4) != Some(b"BSJB") {
            bail!("无效的 ECMA-335 元数据头（缺少 BSJB）");
        }

        let ver_len = rd32(data, meta_off + 12)? as usize;
        let mut pos = (meta_off + 16 + ver_len + 3) & !3;
        let num_streams = rd16(data, pos + 2)? as usize;
        pos += 4;

        let mut tables_off = 0usize;
        let mut strings_off = 0usize;
        let mut blob_off = 0usize;

        for _ in 0..num_streams {
            let soff = rd32(data, pos)? as usize;
            pos += 8;
            let name_start = pos;
            while data[pos] != 0 {
                pos += 1;
            }
            let name = std::str::from_utf8(&data[name_start..pos]).unwrap_or("");
            pos = (pos + 1 + 3) & !3;
            match name {
                "#~" | "#-" => tables_off = meta_off + soff,
                "#Strings" => strings_off = meta_off + soff,
                "#Blob" => blob_off = meta_off + soff,
                _ => {}
            }
        }

        if tables_off == 0 || strings_off == 0 || blob_off == 0 {
            bail!("元数据缺少必要流 (#~ / #Strings / #Blob)");
        }

        let heap_sizes = data[tables_off + 6];
        let valid_mask = rd64(data, tables_off + 8)?;
        let str_idx_sz = if (heap_sizes & 1) != 0 { 4 } else { 2 };
        let guid_idx_sz = if (heap_sizes & 2) != 0 { 4 } else { 2 };
        let blob_idx_sz = if (heap_sizes & 4) != 0 { 4 } else { 2 };

        let mut cur = tables_off + 24;
        let mut row_counts = [0u32; 64];
        for (tid, slot) in row_counts.iter_mut().enumerate() {
            if ((valid_mask >> tid) & 1) != 0 {
                *slot = rd32(data, cur)?;
                cur += 4;
            }
        }

        let tbl_sz = |tid: usize| -> usize { if row_counts[tid] > 0xFFFF { 4 } else { 2 } };
        let coded_sz = |tids: &[usize], bits: u32| -> usize {
            let mx = tids.iter().map(|&t| row_counts[t]).max().unwrap_or(0);
            if mx >= (1u32 << (16 - bits)) { 4 } else { 2 }
        };

        let mut row_sizes = [0usize; 64];
        row_sizes[0x00] = 2 + str_idx_sz + guid_idx_sz * 3; // Module
        row_sizes[0x01] = coded_sz(&[0x00, 0x1A, 0x23, 0x01], 2) + str_idx_sz * 2; // TypeRef
        row_sizes[0x02] =
            4 + str_idx_sz * 2 + coded_sz(&[0x02, 0x01, 0x1B], 2) + tbl_sz(0x04) + tbl_sz(0x06); // TypeDef
        row_sizes[0x04] = 2 + str_idx_sz + blob_idx_sz; // Field
        row_sizes[0x06] = 4 + 2 + 2 + str_idx_sz + blob_idx_sz + tbl_sz(0x08); // MethodDef
        row_sizes[0x08] = 2 + 2 + str_idx_sz; // Param
        row_sizes[0x09] = tbl_sz(0x02) + coded_sz(&[0x02, 0x01, 0x1B], 2); // InterfaceImpl
        row_sizes[0x0A] = coded_sz(&[0x02, 0x01, 0x1A, 0x06, 0x1B], 3) + str_idx_sz + blob_idx_sz; // MemberRef

        let mut table_offsets = [0usize; 64];
        for tid in 0..=0x0A {
            if ((valid_mask >> tid) & 1) != 0 {
                table_offsets[tid] = cur;
                cur += (row_counts[tid] as usize) * row_sizes[tid];
            }
        }

        Ok(Self {
            data,
            strings_off,
            blob_off,
            table_offsets,
            row_counts,
            row_sizes,
            str_idx_sz,
            blob_idx_sz,
        })
    }

    fn get_str(&self, idx: usize) -> &str {
        let start = self.strings_off + idx;
        let mut end = start;
        while end < self.data.len() && self.data[end] != 0 {
            end += 1;
        }
        std::str::from_utf8(&self.data[start..end]).unwrap_or("")
    }

    fn get_blob(&self, idx: usize) -> Result<&[u8]> {
        let mut pos = self.blob_off + idx;
        let len = decode_compressed_uint(self.data, &mut pos)?;
        self.data
            .get(pos..pos + len)
            .ok_or_else(|| anyhow::anyhow!("#Blob 越界"))
    }

    fn parse_return_kind(sig: &[u8]) -> Result<ReturnKind> {
        if sig.len() < 3 {
            bail!("方法签名过短");
        }
        let mut pos = 0;
        let calling_conv = sig[pos];
        pos += 1;
        if (calling_conv & 0x10) != 0 {
            // GENERIC: skip GenParamCount
            let _ = decode_compressed_uint(sig, &mut pos)?;
        }
        // Skip ParamCount
        let _ = decode_compressed_uint(sig, &mut pos)?;
        // Skip optional custom modifiers (CMOD_REQD=0x1F / CMOD_OPT=0x20)
        while pos < sig.len() && (sig[pos] == 0x1F || sig[pos] == 0x20) {
            pos += 1;
            let _ = decode_compressed_uint(sig, &mut pos)?;
        }
        let ret = *sig
            .get(pos)
            .ok_or_else(|| anyhow::anyhow!("方法签名缺少返回类型"))?;
        Ok(match ret {
            0x01 => ReturnKind::Void,
            0x02 => ReturnKind::Bool,
            0x12 => ReturnKind::ClassOrTask,
            other => ReturnKind::Other(other),
        })
    }

    fn find_method(&self, target_type: &str, target_method: &str) -> Result<MethodRef> {
        let td_rows = self.row_counts[0x02] as usize;
        let td_off = self.table_offsets[0x02];
        let td_rs = self.row_sizes[0x02];
        let md_rows = self.row_counts[0x06] as usize;
        let md_off = self.table_offsets[0x06];
        let md_rs = self.row_sizes[0x06];

        let tbl_sz = |tid: usize| -> usize { if self.row_counts[tid] > 0xFFFF { 4 } else { 2 } };
        let coded_sz = |tids: &[usize], bits: u32| -> usize {
            let mx = tids.iter().map(|&t| self.row_counts[t]).max().unwrap_or(0);
            if mx >= (1u32 << (16 - bits)) { 4 } else { 2 }
        };
        let ext_sz = coded_sz(&[0x02, 0x01, 0x1B], 2);
        let fld_sz = tbl_sz(0x04);
        let mth_sz = tbl_sz(0x06);

        let mut matches = Vec::new();
        for i in 0..td_rows {
            let ro = td_off + i * td_rs;
            let name = self.get_str(rd_idx(self.data, ro + 4, self.str_idx_sz)?);
            let ns = self.get_str(rd_idx(
                self.data,
                ro + 4 + self.str_idx_sz,
                self.str_idx_sz,
            )?);
            let full = if ns.is_empty() {
                name.to_string()
            } else {
                format!("{ns}.{name}")
            };

            if name != target_type && full != target_type {
                continue;
            }

            let m_start = rd_idx(
                self.data,
                ro + 4 + self.str_idx_sz * 2 + ext_sz + fld_sz,
                mth_sz,
            )?;
            let m_end = if i + 1 < td_rows {
                let next_ro = td_off + (i + 1) * td_rs;
                rd_idx(
                    self.data,
                    next_ro + 4 + self.str_idx_sz * 2 + ext_sz + fld_sz,
                    mth_sz,
                )?
            } else {
                md_rows + 1
            };

            for m_idx in m_start..m_end {
                if m_idx == 0 || m_idx > md_rows {
                    continue;
                }
                let mro = md_off + (m_idx - 1) * md_rs;
                let mname = self.get_str(rd_idx(self.data, mro + 8, self.str_idx_sz)?);
                if mname == target_method {
                    let rva = rd32(self.data, mro)?;
                    let sig_idx = rd_idx(self.data, mro + 8 + self.str_idx_sz, self.blob_idx_sz)?;
                    let sig = self.get_blob(sig_idx)?;
                    let return_kind = Self::parse_return_kind(sig)?;
                    matches.push(MethodRef {
                        type_full_name: full.clone(),
                        method_name: mname.to_string(),
                        token: 0x0600_0000 | (m_idx as u32),
                        rva,
                        rva_file_offset: mro,
                        return_kind,
                    });
                }
            }
        }

        match matches.len() {
            1 => Ok(matches.pop().unwrap()),
            0 => bail!("未在程序集中找到方法 {target_type}::{target_method}"),
            n => bail!("方法 {target_type}::{target_method} 匹配到 {n} 个重载，已中止以免误改"),
        }
    }

    fn find_member_ref_token(&self, target_name: &str) -> Result<u32> {
        let mr_rows = self.row_counts[0x0A] as usize;
        let mr_off = self.table_offsets[0x0A];
        let mr_rs = self.row_sizes[0x0A];
        let mx = [0x02, 0x01, 0x1A, 0x06, 0x1B]
            .iter()
            .map(|&t| self.row_counts[t])
            .max()
            .unwrap_or(0);
        let cls_sz = if mx >= (1u32 << (16 - 3)) { 4 } else { 2 };

        for i in 0..mr_rows {
            let ro = mr_off + i * mr_rs;
            let name = self.get_str(rd_idx(self.data, ro + cls_sz, self.str_idx_sz)?);
            if name == target_name {
                return Ok(0x0A00_0000 | ((i + 1) as u32));
            }
        }
        bail!("未在 MemberRef 表中找到 {target_name}")
    }
}

/// 批量将多个托管方法重定位到单个新节 `.mislm` 中的安全 TINY IL 桩。
/// 严格校验每个方法的返回类型，防止堆栈不平衡或 Task 空引用。
pub fn apply_method_stubs(data: &mut Vec<u8>, specs: &[MethodPatchSpec]) -> Result<Vec<String>> {
    if specs.is_empty() {
        return Ok(Vec::new());
    }

    let (resolved, completed_task_tok) = {
        let view = MetadataView::parse(data)?;
        let need_task = specs
            .iter()
            .any(|s| matches!(s.behavior, StubBehavior::ReturnCompletedTask));
        let task_tok = if need_task {
            Some(view.find_member_ref_token("get_CompletedTask")?)
        } else {
            None
        };

        let mut list = Vec::with_capacity(specs.len());
        for spec in specs {
            let m = view.find_method(spec.type_name, spec.method_name)?;
            match (spec.behavior, m.return_kind) {
                (StubBehavior::ReturnVoid, ReturnKind::Void) => {}
                (StubBehavior::ReturnFalse, ReturnKind::Bool) => {}
                (StubBehavior::ReturnCompletedTask, ReturnKind::ClassOrTask) => {}
                (beh, actual) => bail!(
                    "方法 {}::{} 返回类型校验失败: 期望 {:?}, 实际 {:?}",
                    m.type_full_name,
                    m.method_name,
                    beh,
                    actual
                ),
            }
            list.push((m, spec.behavior));
        }
        (list, task_tok)
    };

    // 拼接所有 TINY 方法体（4 字节对齐），一次写入单个 .bmipc 节
    let mut section_payload = Vec::new();
    let mut rel_offsets = Vec::with_capacity(resolved.len());
    let mut logs = Vec::with_capacity(resolved.len());

    for (m, behavior) in &resolved {
        while section_payload.len() % 4 != 0 {
            section_payload.push(0);
        }
        let rel = section_payload.len() as u32;
        rel_offsets.push((m.rva_file_offset, rel));

        let il: Vec<u8> = match behavior {
            StubBehavior::ReturnVoid => vec![0x2A],        // ret
            StubBehavior::ReturnFalse => vec![0x16, 0x2A], // ldc.i4.0; ret
            StubBehavior::ReturnCompletedTask => {
                let tok = completed_task_tok.unwrap();
                let tb = tok.to_le_bytes();
                vec![0x28, tb[0], tb[1], tb[2], tb[3], 0x2A] // call Task::get_CompletedTask; ret
            }
        };
        let tiny_hdr = ((il.len() as u8) << 2) | 0x02;
        section_payload.push(tiny_hdr);
        section_payload.extend_from_slice(&il);

        logs.push(format!(
            "IL 桩注入: {}::{} ({:?})",
            m.type_full_name, m.method_name, behavior
        ));
    }

    // IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ
    let new_sec_rva = pe::append_section(data, b".bmipc\0\0", &section_payload, 0x6000_0020)?;

    for (rva_file_off, rel) in rel_offsets {
        let target_rva = new_sec_rva + rel;
        data[rva_file_off..rva_file_off + 4].copy_from_slice(&target_rva.to_le_bytes());
    }
    pe::update_pe_checksum(data)?;

    Ok(logs)
}
