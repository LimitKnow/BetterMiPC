//! A1–A3 先在内存生成全部输出。提交前写下原件、当前输出与待写输出的摘要，
//! 中断后根据实际字节恢复进度，绝不以同名备份或单个特征缺失认定归属。

use crate::config::{ServiceConfig, ServiceMode, SlimmerConfig, UiConfig};
use crate::infra::backup;
use crate::patches::{web_a1, web_a2, wpf_a3};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const INDEX: &str = "dist/index.html";
const CSS: &str = "dist/bettermipc.css";
const JS: &str = "dist/bettermipc.js";
const JOURNAL: &str = ".bettermipc-patches.json";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Layer {
    A1,
    A2,
    A3,
}

const INDEX_HTML_LEN: usize = 1044;
const INDEX_HTML_SHA256: &str = "b1c7552280de31bbb48762b59c84ec203e0652f02c8baf64cf573ec76ee7fff4";
const DLL_60230_LEN: usize = 28_749_912;
const DLL_60230_SHA256: &str = "1df923a88164c761f3a7f3a2fe109fc9832eba8426b7afbaa34075c274e3ed62";
const DLL_60247_LEN: usize = 28_784_728;
const DLL_60247_SHA256: &str = "9d2abe6cd577fa4ad17823ea9a77881fc405cc3a8d14b4ff7183e818a9cd18b5";

fn is_index_html_known(bytes: &[u8]) -> bool {
    bytes.len() == INDEX_HTML_LEN && Stamp::of(bytes).sha256 == INDEX_HTML_SHA256
}

fn is_dll_60230(bytes: &[u8]) -> bool {
    bytes.len() == DLL_60230_LEN && Stamp::of(bytes).sha256 == DLL_60230_SHA256
}

fn is_dll_60247(bytes: &[u8]) -> bool {
    bytes.len() == DLL_60247_LEN && Stamp::of(bytes).sha256 == DLL_60247_SHA256
}

impl Layer {
    fn path(self) -> &'static str {
        match self {
            Self::A1 => INDEX,
            Self::A2 => web_a2::MAIN_JS_REL,
            Self::A3 => wpf_a3::TARGET_DLL,
        }
    }

    fn enabled(self, cfg: &SlimmerConfig) -> bool {
        match self {
            Self::A1 => cfg.ui.any_web_active(),
            Self::A2 => cfg.ui.any_web_remove() || cfg.services.osd == ServiceMode::RemoveB2,
            Self::A3 => wpf_a3::needs_patch(&cfg.ui, &cfg.services),
        }
    }

    // 只有应用补丁时要求受支持版本且与已验证的 6.0.2.30 / 6.0.2.47 样本一致，并阻断未知版本与跨版本混用。撤销仍以写前记录为准。
    fn check_baseline(self, version: &str, original: &[u8]) -> Result<()> {
        ensure!(
            super::process::is_supported_version(version),
            "不支持的小米电脑管家版本目录 {version}（仅支持 {}），已停止应用 {} 补丁",
            super::process::SUPPORTED_VERSIONS.join(" / "),
            self.path()
        );
        let known = match (self, version) {
            // 三版 index.html 一致；6.0.2.30 / 6.0.2.47 强制校验精确摘要，6.0.0.39 保留原有结构校验兼容历史副本。
            (Self::A1, super::process::VERSION_60230 | super::process::VERSION_60247) => {
                is_index_html_known(original)
            }
            (Self::A2, super::process::VERSION_60230) => web_a2::is_v60230(original),
            (Self::A2, super::process::VERSION_60247) => web_a2::is_v60247(original),
            (Self::A2, _) => !web_a2::is_v60230(original) && !web_a2::is_v60247(original),
            (Self::A3, super::process::VERSION_60230) => is_dll_60230(original),
            (Self::A3, super::process::VERSION_60247) => is_dll_60247(original),
            (Self::A3, _) => !is_dll_60230(original) && !is_dll_60247(original),
            (Self::A1, _) => true,
        };
        ensure!(
            known,
            "{} 与已验证的 {version} 原件不符，已停止。请核对版本和备份，不要混用不同安装包的文件",
            self.path()
        );
        Ok(())
    }

    fn render(self, original: &[u8], cfg: &SlimmerConfig) -> Result<(Vec<u8>, Vec<String>)> {
        let mut out = original.to_vec();
        let logs = match self {
            Self::A1 => {
                out = web_a1::inject_index_html(std::str::from_utf8(original)?)?.into_bytes();
                vec!["✓ [A1] 已更新网页入口与布局脚本".into()]
            }
            Self::A2 => web_a2::patch_with_osd(
                &mut out,
                &cfg.ui,
                cfg.services.osd == ServiceMode::RemoveB2,
            )?,
            Self::A3 => wpf_a3::patch_dll_bytes(&mut out, &cfg.ui, &cfg.services)?,
        };
        ensure!(out != original, "{self:?} 没有生成有效的补丁输出");
        Ok((out, logs))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Stamp {
    size: usize,
    sha256: String,
}

impl Stamp {
    fn of(bytes: &[u8]) -> Self {
        Self {
            size: bytes.len(),
            sha256: format!("{:x}", Sha256::digest(bytes)),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    // 两个由 A1 生成的附属文件没有原件。撤销时只删除已核实的本工具输出。
    original: Option<Stamp>,
    output: Option<Stamp>,
    pending: Option<Stamp>,
}

impl Entry {
    fn check(&self, name: &str, current: Option<&[u8]>) -> Result<()> {
        if let Some(bytes) = current {
            let stamp = Stamp::of(bytes);
            ensure!(
                [
                    self.original.as_ref(),
                    self.output.as_ref(),
                    self.pending.as_ref()
                ]
                .contains(&Some(&stamp)),
                "{name} 已被外部修改，拒绝覆盖，已保留现用文件与备份"
            );
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    schema: u32,
    source_version: String,
    files: BTreeMap<String, Entry>,
}

fn read(path: &Path) -> Result<Option<Vec<u8>>> {
    backup::ensure_no_reparse_point(path)?;
    match fs::read(path) {
        Ok(data) => Ok(Some(data)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("无法读取 {}", path.display())),
    }
}

fn verify(path: &Path, expected: Option<&[u8]>) -> Result<()> {
    ensure!(
        read(path)?.as_deref() == expected,
        "文件内容与预期不符，已停止操作，保留冲突文件：{}",
        path.display()
    );
    Ok(())
}

fn replace(path: &Path, origin: Option<&[u8]>, target: Option<&[u8]>) -> Result<()> {
    verify(path, origin)?;
    if origin == target {
        return Ok(());
    }
    match (origin, target) {
        (None, Some(bytes)) => backup::create_file_atomic(path, bytes)?,
        (Some(_), Some(bytes)) => backup::write_file_atomic(path, bytes)?,
        (_, None) => {
            fs::remove_file(path).with_context(|| format!("删除失败：{}", path.display()))?
        }
    }
    verify(path, target)
}

struct Change {
    name: &'static str,
    before: Option<Vec<u8>>,
    after: Option<Vec<u8>>,
    original: Option<Vec<u8>>,
    create_backup: bool,
    enabled: bool,
}

pub(crate) struct FilePlan {
    dir: PathBuf,
    raw: Option<Vec<u8>>,
    journal: Journal,
    changes: Vec<Change>,
    logs: Vec<String>,
}

impl FilePlan {
    fn open(dir: &Path) -> Result<Self> {
        let raw = read(&backup::safe_join_under(dir, JOURNAL)?)?;
        let version = dir
            .file_name()
            .and_then(|s| s.to_str())
            .context("无法确定安装版本")?;
        let journal = match &raw {
            Some(data) => {
                serde_json::from_slice::<Journal>(data).context("文件补丁清单损坏，请核实后重试")?
            }
            None => Journal {
                schema: 1,
                source_version: version.to_owned(),
                files: BTreeMap::new(),
            },
        };
        ensure!(
            journal.schema == 1 && journal.source_version == version,
            "文件补丁清单与版本不匹配"
        );
        for (name, entry) in &journal.files {
            let primary = [INDEX, web_a2::MAIN_JS_REL, wpf_a3::TARGET_DLL].contains(&name.as_str());
            ensure!(
                (primary || matches!(name.as_str(), CSS | JS))
                    && primary == entry.original.is_some(),
                "文件补丁清单含无效记录：{name}"
            );
        }
        ensure!(
            journal.files.contains_key(INDEX) == journal.files.contains_key(CSS)
                && journal.files.contains_key(INDEX) == journal.files.contains_key(JS),
            "A1 入口与附属文件的记录不完整"
        );
        Ok(Self {
            dir: dir.to_owned(),
            raw,
            journal,
            changes: Vec::new(),
            logs: Vec::new(),
        })
    }

    fn plan_layer(&mut self, layer: Layer, cfg: &SlimmerConfig, single: bool) -> Result<bool> {
        let enabled = layer.enabled(cfg);
        let name = layer.path();
        let path = backup::safe_join_under(&self.dir, name)?;
        let saved = read(&backup::backup_path(&path))?;
        let entry = self.journal.files.get(name);
        if !enabled && layer != Layer::A1 && saved.is_none() && entry.is_none() {
            return Ok(false);
        }
        let current = read(&path)?;
        let mut legacy = false;
        let mut active = false;
        let original = if let Some(bytes) = &saved {
            ensure!(!bytes.is_empty(), "{name} 的备份为空，拒绝使用");
            if let Some(record) = entry {
                ensure!(
                    record.original == Some(Stamp::of(bytes)),
                    "{name} 备份长度或 SHA-256 校验失败"
                );
                record.check(name, current.as_deref())?;
                active = current.as_ref().is_some_and(|data| data != bytes);
            } else {
                let data = current
                    .as_deref()
                    .context("主文件缺失且旧备份没有校验记录，无法确认归属")?;
                if data != bytes {
                    if single
                        && !enabled
                        && layer == Layer::A2
                        && !web_a2::lost_signature(data, bytes)
                    {
                        self.logs
                            .push("⚠ [A2] 发现无关改动，已保留脚本与备份".into());
                        return Ok(false);
                    }
                    legacy = candidates(&self.dir, cfg).into_iter().any(|mut c| {
                        let matches = |c: &SlimmerConfig| {
                            layer.enabled(c)
                                && layer.render(bytes, c).is_ok_and(|(out, _)| out == data)
                        };
                        if matches(&c) {
                            return true;
                        }
                        // 早期 B2 仅隔离两个 OSD 程序，不改工具页或 DLL。旧版也必须逐字节重现。
                        if layer != Layer::A1 && c.services.osd == ServiceMode::RemoveB2 {
                            c.services.osd = ServiceMode::Keep;
                            return matches(&c);
                        }
                        false
                    });
                    ensure!(legacy, "{name} 无法从旧备份精确重现，已保留现用文件与备份");
                    active = true;
                } else if !enabled {
                    return Ok(false);
                }
            }
            bytes
        } else {
            if !enabled && entry.is_none() {
                if layer == Layer::A1
                    && current
                        .as_deref()
                        .is_some_and(|data| web_a1::has_injection(&String::from_utf8_lossy(data)))
                {
                    bail!("网页入口存在补丁标记但原件备份缺失");
                }
                return Ok(false);
            }
            let data = current.as_ref().context("主文件与备份均缺失")?;
            if let Some(record) = entry {
                // 创建备份前或还原后清理备份期间中断，主文件必须已经是已知原件。
                ensure!(
                    record.original == Some(Stamp::of(data)),
                    "{name} 缺少匹配的原件备份"
                );
            }
            data
        };
        ensure!(!original.is_empty(), "{name} 原件为空");
        let after = if enabled {
            layer.check_baseline(&self.journal.source_version, original)?;
            let (out, logs) = layer.render(original, cfg)?;
            self.logs.extend(logs);
            out
        } else {
            self.logs.push(format!("✓ [{layer:?}] 已核验并还原 {name}"));
            original.clone()
        };
        if legacy {
            self.logs
                .push(format!("✓ [{layer:?}] 旧版补丁逐字节重放校验通过"));
        }
        let create_backup = saved.is_none();
        let mut change = Change {
            name,
            before: current,
            after: Some(after),
            original: saved,
            create_backup,
            enabled,
        };
        if create_backup {
            change.original = change.before.clone();
        }
        if layer == Layer::A1 {
            let assets = self.assets(cfg, enabled, legacy)?;
            active &= assets.iter().all(|item| item.before.is_some());
            // 启用先写资源、最后写入口，撤销则先移除入口引用。
            if enabled {
                self.changes.extend(assets);
                self.changes.push(change);
            } else {
                self.changes.push(change);
                self.changes.extend(assets);
            }
        } else {
            self.changes.push(change);
        }
        Ok(active)
    }

    fn assets(&self, cfg: &SlimmerConfig, enabled: bool, legacy: bool) -> Result<Vec<Change>> {
        let mut items = Vec::new();
        for name in [CSS, JS] {
            let before = read(&backup::safe_join_under(&self.dir, name)?)?;
            if let Some(record) = self.journal.files.get(name) {
                record.check(name, before.as_deref())?;
            } else if let Some(data) = &before {
                let matches = match name {
                    CSS => data == web_a1::ASSET_CSS.as_bytes(),
                    _ => candidates(&self.dir, cfg)
                        .iter()
                        .any(|c| web_a1::matches_legacy_script(data, &c.ui)),
                };
                ensure!(legacy && matches, "{name} 归属不明或已有外部修改，拒绝覆盖");
            }
            let after = enabled.then(|| match name {
                CSS => web_a1::ASSET_CSS.as_bytes().to_vec(),
                _ => web_a1::build_js_with_config(&cfg.ui).into_bytes(),
            });
            items.push(Change {
                name,
                before,
                after,
                original: None,
                create_backup: false,
                enabled,
            });
        }
        Ok(items)
    }

    fn save_journal(&mut self) -> Result<()> {
        let path = backup::safe_join_under(&self.dir, JOURNAL)?;
        let next = if self.journal.files.is_empty() {
            None
        } else {
            Some(serde_json::to_vec_pretty(&self.journal)?)
        };
        replace(&path, self.raw.as_deref(), next.as_deref())?;
        self.raw = next;
        Ok(())
    }

    fn start(&mut self) -> Result<()> {
        for change in &self.changes {
            let path = backup::safe_join_under(&self.dir, change.name)?;
            verify(&path, change.before.as_deref())?;
            if let Some(original) = &change.original {
                verify(
                    &backup::backup_path(&path),
                    (!change.create_backup).then_some(original.as_slice()),
                )?;
            }
            self.journal.files.insert(
                change.name.into(),
                Entry {
                    original: change.original.as_deref().map(Stamp::of),
                    output: change.before.as_deref().map(Stamp::of),
                    pending: change.after.as_deref().map(Stamp::of),
                },
            );
        }
        self.save_journal()?;
        for change in &self.changes {
            if change.create_backup && change.enabled {
                let path = backup::safe_join_under(&self.dir, change.name)?;
                replace(
                    &backup::backup_path(&path),
                    None,
                    change.original.as_deref(),
                )?;
            }
        }
        Ok(())
    }

    fn write_targets(&self, completed: &mut Vec<&'static str>) -> Result<()> {
        for change in &self.changes {
            let path = backup::safe_join_under(&self.dir, change.name)?;
            if change.original.is_some() && (!change.create_backup || change.enabled) {
                verify(&backup::backup_path(&path), change.original.as_deref())?;
            }
            replace(&path, change.before.as_deref(), change.after.as_deref())?;
            completed.push(change.name);
        }
        Ok(())
    }

    fn finish(&mut self) -> Result<()> {
        for change in &self.changes {
            let path = backup::safe_join_under(&self.dir, change.name)?;
            verify(&path, change.after.as_deref())?;
            if change.enabled {
                let entry = self
                    .journal
                    .files
                    .get_mut(change.name)
                    .context("补丁记录缺失")?;
                entry.output = entry.pending.take();
            } else {
                if !change.create_backup && change.original.is_some() {
                    replace(
                        &backup::backup_path(&path),
                        change.original.as_deref(),
                        None,
                    )?;
                }
                self.journal.files.remove(change.name);
            }
        }
        self.save_journal()
    }

    pub(crate) fn existing_target_rel_paths(&self) -> Vec<String> {
        let mut paths = Vec::new();
        for change in &self.changes {
            if change.before.is_some() && change.before != change.after {
                paths.push(change.name.to_owned());
            }
        }
        if self.raw.is_some() && !self.changes.is_empty() {
            paths.push(JOURNAL.to_owned());
        }
        paths
    }

    pub(crate) fn commit(mut self) -> Result<Vec<String>> {
        if self.changes.is_empty() {
            return Ok(self.logs);
        }
        self.start()
            .context("创建文件补丁记录或备份失败，尚未写入主文件")?;
        let mut completed = Vec::new();
        if let Err(e) = self
            .write_targets(&mut completed)
            .and_then(|()| self.finish())
        {
            bail!(
                "文件提交中断，已写入并核验 {completed:?}。保留写前记录，可重试应用或还原：{e:#}"
            );
        }
        Ok(self.logs)
    }
}

// 旧版仅有 .orig.bak。配置只是重放候选，必须与现用文件逐字节相等。
fn candidates(dir: &Path, requested: &SlimmerConfig) -> Vec<SlimmerConfig> {
    let mut configs = Vec::new();
    let vault = backup::vault_root_for(dir);
    if let Ok(path) = backup::safe_join_under(&vault, "applied_config.json")
        && let Ok(cfg) = SlimmerConfig::load_from_file(&path)
    {
        configs.push(cfg);
    }
    configs.push(requested.clone());
    configs.push(SlimmerConfig::recommended_remove());
    configs.push(SlimmerConfig::conservative_hide());
    configs.push(SlimmerConfig {
        ui: UiConfig::all_remove(),
        ..SlimmerConfig::recommended_remove()
    });
    configs.push(SlimmerConfig {
        ui: UiConfig::all_hide(),
        ..SlimmerConfig::conservative_hide()
    });
    configs
}

pub(crate) fn has_verified_current_journal(dir: &Path) -> Result<bool> {
    if !backup::safe_join_under(dir, JOURNAL)?.try_exists()? {
        return Ok(false);
    }
    let plan = FilePlan::open(dir)?;
    Ok(!plan.journal.files.is_empty())
}

/// 只返回可带入归档的文件，永不跨版本重放它们。新版接管前逐层核对干净原件。
pub(crate) fn upgrade_files(
    dir: &Path,
    require_clean: bool,
    allow_partial_old: bool,
) -> Result<(Vec<String>, Option<String>)> {
    let plan = FilePlan::open(dir)?;
    ensure!(
        allow_partial_old
            || !plan
                .journal
                .files
                .values()
                .any(|entry| entry.pending.is_some()),
        "文件补丁仍有待提交记录，请先在原版本完成还原"
    );
    let mut files = vec![JOURNAL.to_owned(), CSS.to_owned(), JS.to_owned()];
    for layer in [Layer::A1, Layer::A2, Layer::A3] {
        files.push(format!("{}{}", layer.path(), backup::BACKUP_SUFFIX));
        if require_clean {
            let path = backup::safe_join_under(dir, layer.path())?;
            let bytes = read(&path)?.with_context(|| format!("缺少新版原件 {}", layer.path()))?;
            layer.check_baseline(&plan.journal.source_version, &bytes)?;
        }
    }
    let mut present = Vec::new();
    for rel in files {
        let path = backup::safe_join_under(dir, &rel)?;
        if path.try_exists()? {
            ensure!(path.is_file(), "备份类型异常：{rel}");
            present.push(rel);
        }
    }
    let mut note = None;
    if require_clean {
        ensure!(
            present.is_empty(),
            "新版目录已有补丁或备份，拒绝接管：{}",
            present.join("、")
        );
    } else if !present.is_empty() {
        // 复用还原的全量校验，绝不提交计划。已覆盖安装时允许将残余旧备份作为只读证据纳入快照。
        if let Err(err) = prepare(dir, None) {
            if allow_partial_old {
                note = Some("旧版目录文件已不完整，现存备份已按只读证据纳入快照。".into());
            } else {
                return Err(err).context("旧版补丁或原件备份未通过还原预检");
            }
        }
    }
    Ok((present, note))
}

pub(crate) fn prepare(dir: &Path, cfg: Option<&SlimmerConfig>) -> Result<FilePlan> {
    let mut plan = FilePlan::open(dir)?;
    let keep = SlimmerConfig::all_keep();
    for layer in [Layer::A1, Layer::A2, Layer::A3] {
        plan.plan_layer(layer, cfg.unwrap_or(&keep), false)
            .with_context(|| format!("[{layer:?}] {} 预检失败", layer.path()))?;
    }
    Ok(plan)
}

pub(crate) fn single(
    dir: &Path,
    layer: Layer,
    ui: &UiConfig,
    services: Option<&ServiceConfig>,
) -> Result<Vec<String>> {
    let _lock = backup::OperationLock::acquire(dir)?;
    let cfg = SlimmerConfig {
        ui: ui.clone(),
        services: services.cloned().unwrap_or_else(ServiceConfig::all_keep),
        ..SlimmerConfig::all_keep()
    };
    let mut plan = FilePlan::open(dir)?;
    plan.plan_layer(layer, &cfg, true)?;
    plan.commit()
}

pub(crate) fn is_active(dir: &Path, layer: Layer) -> bool {
    FilePlan::open(dir)
        .and_then(|mut plan| plan.plan_layer(layer, &SlimmerConfig::all_keep(), true))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::UiAction;

    const HTML: &[u8] = b"<html><body>demo</body></html>";

    struct Fixture(PathBuf);

    impl Fixture {
        fn new(label: &str) -> Self {
            let root = std::env::temp_dir()
                .join(format!("bettermipc_plan_{}_{label}", std::process::id()));
            fs::create_dir(&root).unwrap();
            let fixture = Self(root);
            fs::create_dir_all(fixture.dir().join("dist")).unwrap();
            fs::write(fixture.dir().join(INDEX), HTML).unwrap();
            fixture
        }

        fn dir(&self) -> PathBuf {
            self.0.join("6.0.0.39")
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn hide() -> SlimmerConfig {
        let mut cfg = SlimmerConfig::all_keep();
        cfg.ui.home_banner = UiAction::Hide;
        cfg
    }

    #[test]
    fn equal_size_corrupt_backup_blocks_restore() {
        let fixture = Fixture::new("digest");
        let dir = fixture.dir();
        prepare(&dir, Some(&hide())).unwrap().commit().unwrap();
        assert!(is_active(&dir, Layer::A1));
        let path = dir.join(INDEX);
        let before = fs::read(&path).unwrap();
        let bak = backup::backup_path(&path);
        let mut bad = HTML.to_vec();
        bad[0] ^= 1;
        fs::write(&bak, &bad).unwrap();
        assert!(!is_active(&dir, Layer::A1));
        assert!(prepare(&dir, None).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(fs::read(&bak).unwrap(), bad);
    }

    #[test]
    fn rechecks_preflight_before_creating_any_backup() {
        let fixture = Fixture::new("changed");
        let dir = fixture.dir();
        let plan = prepare(&dir, Some(&hide())).unwrap();
        fs::write(dir.join(JS), b"external").unwrap();
        assert!(plan.commit().is_err());
        assert_eq!(fs::read(dir.join(JS)).unwrap(), b"external");
        assert_eq!(fs::read(dir.join(INDEX)).unwrap(), HTML);
        assert!(!backup::backup_path(&dir.join(INDEX)).exists());
        assert!(!dir.join(JOURNAL).exists());
    }

    #[test]
    fn partial_install_is_recoverable_without_active_entry_point() {
        let fixture = Fixture::new("partial");
        let dir = fixture.dir();
        let mut plan = prepare(&dir, Some(&hide())).unwrap();
        plan.start().unwrap();
        fs::write(dir.join(CSS), web_a1::ASSET_CSS).unwrap();
        drop(plan);
        assert!(!is_active(&dir, Layer::A1));
        prepare(&dir, None).unwrap().commit().unwrap();
        assert_eq!(fs::read(dir.join(INDEX)).unwrap(), HTML);
        assert!(!dir.join(CSS).exists());
        assert!(!dir.join(JOURNAL).exists());
    }

    #[test]
    fn interrupted_restore_after_backup_cleanup_can_finish() {
        let fixture = Fixture::new("cleanup");
        let dir = fixture.dir();
        prepare(&dir, Some(&hide())).unwrap().commit().unwrap();
        let mut undo = prepare(&dir, None).unwrap();
        undo.start().unwrap();
        undo.write_targets(&mut Vec::new()).unwrap();
        fs::remove_file(backup::backup_path(&dir.join(INDEX))).unwrap();
        drop(undo);
        prepare(&dir, None).unwrap().commit().unwrap();
        assert_eq!(fs::read(dir.join(INDEX)).unwrap(), HTML);
        assert!(!dir.join(JOURNAL).exists());
    }

    #[test]
    fn legacy_config_is_only_a_candidate_for_exact_replay() {
        let fixture = Fixture::new("legacy");
        let dir = fixture.dir();
        let cfg = hide();
        let index = dir.join(INDEX);
        fs::write(backup::backup_path(&index), HTML).unwrap();
        fs::write(&index, Layer::A1.render(HTML, &cfg).unwrap().0).unwrap();
        cfg.save_to_file(&backup::vault_root_for(&dir).join("applied_config.json"))
            .unwrap();
        fs::write(dir.join(CSS), web_a1::ASSET_CSS).unwrap();
        let js = web_a1::build_js_with_config(&cfg.ui);
        fs::write(dir.join(JS), format!("{js}/* edit */")).unwrap();
        assert!(prepare(&dir, None).is_err());
        assert!(!dir.join(JOURNAL).exists());
        fs::write(dir.join(JS), js).unwrap();
        assert!(is_active(&dir, Layer::A1));
        prepare(&dir, Some(&cfg)).unwrap().commit().unwrap();
        assert!(dir.join(JOURNAL).is_file());
        prepare(&dir, None).unwrap().commit().unwrap();
        assert_eq!(fs::read(index).unwrap(), HTML);
        assert!(!dir.join(JS).exists());
    }
}
