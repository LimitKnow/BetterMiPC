use std::path::PathBuf;

/// Only read this path. All writes go to disposable copies of the fixture.
pub fn sample_60039() -> PathBuf {
    let dir = std::env::var_os("BETTERMIPC_SAMPLE_60039")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files\MI\XiaomiPCManager\6.0.0.39"));
    assert_eq!(
        dir.file_name().and_then(|n| n.to_str()),
        Some("6.0.0.39"),
        "BETTERMIPC_SAMPLE_60039 需指向解包后的 6.0.0.39 目录"
    );
    assert!(
        dir.is_dir(),
        "未找到 6.0.0.39，请设置 BETTERMIPC_SAMPLE_60039"
    );
    dir
}
