use anyhow::{Result, bail};

/// 在 `haystack` 中查找 `needle` 首次出现位置。
pub fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// 统计 `needle` 在 `haystack` 中出现的次数。
pub fn count_bytes(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || needle.len() > haystack.len() {
        return 0;
    }
    let mut count = 0;
    let mut pos = 0;
    while pos + needle.len() <= haystack.len() {
        if let Some(rel) = find_bytes(&haystack[pos..], needle) {
            count += 1;
            pos += rel + 1;
        } else {
            break;
        }
    }
    count
}

/// 定位唯一匹配位置；0 处或多处均报错，防止版本变更时误改。
pub fn locate_unique(haystack: &[u8], needle: &[u8], label: &str) -> Result<usize> {
    let first = find_bytes(haystack, needle)
        .ok_or_else(|| anyhow::anyhow!("未找到特征 [{label}]，当前版本结构可能不匹配"))?;
    let next = first + 1;
    if next < haystack.len() && find_bytes(&haystack[next..], needle).is_some() {
        bail!("特征 [{label}] 出现多处匹配，已中止以免误改");
    }
    Ok(first)
}

/// 精确唯一替换（允许变长，用于文本/JS 补丁）。
pub fn replace_unique(
    data: &mut Vec<u8>,
    needle: &[u8],
    replacement: &[u8],
    label: &str,
) -> Result<()> {
    let pos = locate_unique(data, needle, label)?;
    data.splice(pos..pos + needle.len(), replacement.iter().copied());
    Ok(())
}

/// 精确唯一等长替换（用于二进制/BAML 补丁，严格保证零偏移漂移）。
pub fn replace_unique_equal_len(
    data: &mut [u8],
    needle: &[u8],
    replacement: &[u8],
    label: &str,
) -> Result<usize> {
    if needle.len() != replacement.len() {
        bail!(
            "等长替换 [{label}] 长度不一致: orig={} vs repl={}",
            needle.len(),
            replacement.len()
        );
    }
    let pos = locate_unique(data, needle, label)?;
    data[pos..pos + needle.len()].copy_from_slice(replacement);
    Ok(pos)
}
