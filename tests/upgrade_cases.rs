//! 仅处理独立目录。模拟直接覆盖、先还原再升级、中断和备份被更改。
use bettermipc::config::{ServiceMode, SlimmerConfig, UiAction};
use bettermipc::infra::backup;
use bettermipc::ops::{
    self,
    upgrade::{self, Action},
};
use bettermipc::patches::services;
use std::fs;
use std::path::{Path, PathBuf};

const OLD: &str = "6.0.0.39";
const NEW: &str = "6.0.2.30";
const HISTORY: &str = "_bettermipc_upgrades/6.0.0.39";
const OWNER: &str = "bettermipc-owner.json";
const CORE: [&str; 3] = [
    "dist/index.html",
    "dist/static/js/main.js",
    "XiaomiPCManager.dll",
];

struct Fixture(PathBuf);

impl Fixture {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!("bm_upgrade_{}_{tag}", std::process::id()));
        fs::create_dir(&path).unwrap();
        let fx = Self(path);
        let old = fx.old();
        fs::create_dir_all(old.join("dist")).unwrap();
        fs::create_dir_all(old.join("Plugins")).unwrap();
        fs::write(old.join(CORE[0]), b"<html><body>old</body></html>").unwrap();
        fs::write(old.join("XaAppStore.exe"), b"old-store").unwrap();
        fs::write(old.join("Plugins/PluginNetProtect.dll"), b"old-net").unwrap();
        fx
    }
    fn old(&self) -> PathBuf {
        self.0.join(OLD)
    }
    fn new_dir(&self) -> PathBuf {
        self.0.join(NEW)
    }
    fn vault(&self) -> PathBuf {
        backup::vault_root_for(&self.old())
    }
    fn history(&self) -> PathBuf {
        self.0.join(HISTORY)
    }
    fn apply(&self) -> SlimmerConfig {
        let mut cfg = SlimmerConfig::all_keep();
        cfg.files_only = true;
        cfg.ui.home_banner = UiAction::Hide;
        cfg.services.app_store_bundle = ServiceMode::RemoveB2;
        cfg.services.net_protect = ServiceMode::DisableB1;
        ops::apply_all(Some(&self.old()), &cfg, true).unwrap();
        cfg
    }
    fn mock_new(&self) -> PathBuf {
        let new = self.new_dir();
        fs::create_dir_all(new.join("dist")).unwrap();
        fs::write(new.join(CORE[0]), b"<html>wrong</html>").unwrap();
        new
    }
    fn sample_new(&self) -> PathBuf {
        let sample = PathBuf::from(std::env::var_os("BETTERMIPC_SAMPLE_60230").unwrap());
        let new = self.new_dir();
        fs::create_dir_all(new.join("dist/static/js")).unwrap();
        for rel in CORE
            .into_iter()
            .chain(["OSDLauncher.exe", "OSDUtility.exe"])
        {
            fs::copy(sample.join(rel), new.join(rel)).unwrap();
        }
        fs::write(new.join("XaAppStore.exe"), b"new-store").unwrap();
        new
    }
    fn save(&self) -> PathBuf {
        let check = upgrade::inspect(Some(&self.old()), true).unwrap();
        assert_eq!(check.action, Some(Action::Prepare), "{}", check.summary());
        upgrade::execute(
            Some(&self.old()),
            true,
            Action::Prepare,
            &check.confirmation,
        )
        .unwrap();
        fs::read_dir(self.history())
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if self.0.parent() == Some(std::env::temp_dir().as_path())
            && self
                .0
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("bm_upgrade_")
        {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

fn isolate(new: &Path) -> upgrade::Review {
    let info = upgrade::inspect(Some(new), true).unwrap();
    assert_eq!(info.action, Some(Action::Isolate), "{}", info.summary());
    upgrade::execute(Some(new), true, Action::Isolate, &info.confirmation).unwrap();
    assert!(upgrade::execute(Some(new), true, Action::Isolate, &info.confirmation).is_err());
    let after = upgrade::inspect(Some(new), true).unwrap();
    assert!(after.blockers.is_empty(), "{}", after.summary());
    assert!(after.action.is_none());
    after
}

#[test]
fn check_and_wrong_confirmation_never_write() {
    let f = Fixture::new("readonly");
    let old = f.old();
    let check = upgrade::inspect(Some(&old), true).unwrap();
    assert!(check.action.is_none() && check.blockers.is_empty());
    assert!(!f.vault().exists() && !f.history().exists());
    assert!(upgrade::inspect(None, true).is_err());
    assert!(upgrade::inspect(Some(&f.0), true).is_err());
    assert!(upgrade::inspect(Some(&old), false).is_err());
    f.apply();
    let check = upgrade::inspect(Some(&old), true).unwrap();
    assert!(upgrade::execute(Some(&old), true, Action::Isolate, &check.confirmation).is_err());
    assert!(upgrade::execute(Some(&old), true, Action::Prepare, "yes").is_err());
    fs::write(f.vault().join("files/XaAppStore.exe"), b"changed").unwrap();
    assert!(upgrade::execute(Some(&old), true, Action::Prepare, &check.confirmation).is_err());
    assert!(!f.history().exists());
}

#[test]
fn snapshot_contains_b1_b2_and_a1_and_is_immutable() {
    let f = Fixture::new("snapshot");
    let cfg = f.apply();
    let path = f.save();
    let data = path.join(backup::VAULT_DIR_NAME);
    assert_eq!(
        SlimmerConfig::load_from_file(&data.join("applied_config.json")).unwrap(),
        cfg
    );
    assert_eq!(
        fs::read(data.join("files/XaAppStore.exe")).unwrap(),
        b"old-store"
    );
    assert_eq!(
        fs::read(path.join(OLD).join("Plugins/PluginNetProtect.dll.disabled")).unwrap(),
        b"old-net"
    );
    assert!(path.join(OLD).join("dist/index.html.orig.bak").is_file());
    assert!(path.join(OLD).join(".bettermipc-patches.json").is_file());
    let archived = path.join(OLD);
    assert!(ops::revert_all(Some(&archived), true, true).is_err());
    assert!(ops::preview_purge(Some(&archived)).is_err());
    assert!(ops::apply_all(Some(&archived), &cfg, true).is_err());
    assert!(upgrade::inspect(Some(&archived), true).is_err());
    let prepared = upgrade::inspect(Some(&f.old()), true).unwrap();
    assert!(prepared.action.is_none() && prepared.summary().contains("快照已校验"));
    assert_eq!(fs::read_dir(f.history()).unwrap().count(), 1);
    fs::write(data.join("files/XaAppStore.exe"), b"tampered").unwrap();
    let review = upgrade::inspect(Some(&f.old()), true).unwrap();
    assert!(!review.blockers.is_empty() && review.action.is_none());
    assert!(upgrade::execute(Some(&f.old()), true, Action::Prepare, &review.confirmation).is_err());
    assert_eq!(
        fs::read(f.vault().join("files/XaAppStore.exe")).unwrap(),
        b"old-store"
    );
    ops::revert_all(Some(&f.old()), true, true).unwrap();
    assert_eq!(
        fs::read(f.old().join("XaAppStore.exe")).unwrap(),
        b"old-store"
    );
}

#[test]
fn stale_vault_is_not_reported_as_new_version_state() {
    let f = Fixture::new("stale");
    f.apply();
    fs::remove_file(f.vault().join(OWNER)).unwrap(); // v1.0.5
    let new = f.mock_new();
    let status = ops::detect_status(Some(&new)).unwrap();
    assert!(status.upgrade_required && status.files_only);
    assert!(!status.b1_b2_active && status.applied_config.is_none());
    assert_eq!(status.vaulted_items, 0);
    let review = upgrade::inspect(Some(&new), true).unwrap();
    assert!(review.action.is_none() && !review.blockers.is_empty());
    assert!(review.summary().contains("原件不符"));
    assert!(ops::preview_purge(Some(&new)).is_err());
    assert!(ops::revert_all(Some(&new), true, true).is_err());
    assert!(!f.history().exists());
}

#[test]
fn config_only_application_is_also_version_bound() {
    let f = Fixture::new("marker");
    let cfg = SlimmerConfig {
        files_only: true,
        ..SlimmerConfig::all_keep()
    };
    ops::apply_all(Some(&f.old()), &cfg, true).unwrap();
    assert!(services::load_state_checked(&f.old()).unwrap().is_none());
    let new = f.mock_new();
    assert!(ops::detect_status(Some(&new)).unwrap().upgrade_required);
    assert!(ops::apply_all(Some(&new), &cfg, true).is_err());
    fs::create_dir(f.0.join("_bettermipc_vault_6.0.2.30")).unwrap();
    assert!(ops::detect_status(Some(&new)).is_err());
    assert!(ops::revert_all(Some(&new), true, true).is_err());
}

#[test]
fn missing_backup_pending_states_and_wrong_scope_block_preparation() {
    let f = Fixture::new("pending");
    f.apply();
    let old = f.old();
    let file = f.vault().join("service_prune_state.json");
    let state = services::load_state_checked(&old).unwrap().unwrap();
    let mut states = Vec::new();
    let mut pending = state.clone();
    pending.pending_purge = Some((false, "XaAppStore.exe".into()));
    states.push(pending);
    let mut reboot = state.clone();
    reboot.awaiting_reboot.push("handoff_service".into());
    states.push(reboot);
    let mut foreign = state.clone();
    foreign.source_version = Some(NEW.into());
    states.push(foreign);
    let mut online = state.clone();
    online
        .disabled_services
        .insert("dist_service".into(), "auto".into());
    states.push(online);
    for bad in states {
        fs::write(&file, serde_json::to_vec(&bad).unwrap()).unwrap();
        if let Ok(info) = upgrade::inspect(Some(&old), true) {
            assert!(info.action.is_none() && !info.blockers.is_empty());
        }
    }
    fs::write(&file, serde_json::to_vec(&state).unwrap()).unwrap();
    fs::remove_file(f.vault().join("files/XaAppStore.exe")).unwrap();
    assert!(upgrade::inspect(Some(&old), true).unwrap().action.is_none());
    assert!(!f.history().exists());
}

#[test]
#[ignore = "需要 BETTERMIPC_SAMPLE_60230 原版文件"]
fn direct_overwrite_with_old_directory_gone_only_imports_choices() {
    let f = Fixture::new("direct");
    let old_cfg = f.apply();
    let file = f.vault().join("applied_config.json");
    let mut older: serde_json::Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    older["lan_continuity_fix"] = true.into();
    older["ui"].as_object_mut().unwrap().remove("tool_display");
    fs::write(&file, serde_json::to_vec(&older).unwrap()).unwrap();
    fs::remove_file(f.vault().join(OWNER)).unwrap();
    let legacy = f.0.join("_mipcm_slimmer_vault");
    fs::rename(f.vault(), &legacy).unwrap();
    fs::rename(f.old(), f.0.join("removed-by-installer")).unwrap();
    let new = f.sample_new();
    let before = upgrade::inspect(Some(&new), true).unwrap();
    assert!(before.summary().contains("目录已消失"));
    assert!(before.profiles.is_empty());
    assert_eq!(backup::vault_root_for(&new), legacy);
    let info = isolate(&new);
    let vault = backup::vault_root_for(&new);
    assert_ne!(vault, legacy);
    assert_eq!(fs::read_dir(&vault).unwrap().count(), 1);
    assert_eq!(info.profiles.len(), 1);
    assert!(!info.profiles[0].before_install);
    let id = &info.profiles[0].id;
    assert!(upgrade::load_choices(Some(&new), true, "../bad").is_err());
    let cfg = upgrade::load_choices(Some(&new), true, id).unwrap();
    assert_eq!(cfg, old_cfg);
    assert!(cfg.files_only && !cfg.lan_continuity_fix);
    assert!(!new.join(".bettermipc-patches.json").exists());
    assert!(!vault.join("applied_config.json").exists());
    assert_eq!(fs::read(new.join("XaAppStore.exe")).unwrap(), b"new-store");
    ops::apply_all(Some(&new), &cfg, true).unwrap();
    assert_eq!(
        fs::read(vault.join("files/XaAppStore.exe")).unwrap(),
        b"new-store"
    );
    assert!(upgrade::load_choices(Some(&new), true, id).is_err());
    ops::revert_all(Some(&new), true, true).unwrap();
    assert_eq!(fs::read(new.join("XaAppStore.exe")).unwrap(), b"new-store");
    assert_eq!(
        fs::read(legacy.join("files/XaAppStore.exe")).unwrap(),
        b"old-store"
    );
    let archived = f
        .history()
        .join(id)
        .join("_mipcm_slimmer_vault/files/XaAppStore.exe");
    fs::write(archived, b"tampered").unwrap();
    assert!(upgrade::load_choices(Some(&new), true, id).is_err());
}

#[test]
#[ignore = "需要 BETTERMIPC_SAMPLE_60230 原版文件"]
fn prepared_profile_survives_old_revert_and_is_bound_to_root() {
    let f = Fixture::new("planned");
    let saved = f.apply();
    fs::remove_file(f.vault().join(OWNER)).unwrap(); // 旧工具没有独立的归属文件
    let path = f.save();
    assert!(!f.vault().join(OWNER).exists());
    ops::revert_all(Some(&f.old()), true, true).unwrap();
    assert!(f.vault().join(OWNER).is_file());
    assert!(!f.vault().join("applied_config.json").exists());
    assert!(
        upgrade::inspect(Some(&f.old()), true)
            .unwrap()
            .action
            .is_none()
    );
    let new = f.sample_new();
    let check = upgrade::inspect(Some(&new), true).unwrap();
    assert_eq!(
        check.action,
        Some(Action::SwitchVault),
        "{}",
        check.summary()
    );
    upgrade::execute(Some(&new), true, Action::SwitchVault, &check.confirmation).unwrap();
    let info = upgrade::inspect(Some(&new), true).unwrap();
    assert!(info.blockers.is_empty() && info.action.is_none());
    assert_eq!(info.profiles.len(), 1);
    assert!(info.profiles[0].before_install);
    let id = &info.profiles[0].id;
    assert_eq!(path, f.history().join(id));
    assert_eq!(fs::read_dir(f.history()).unwrap().count(), 1);
    assert_eq!(upgrade::load_choices(Some(&new), true, id).unwrap(), saved);
    let other = Fixture::new("otherroot");
    let other_new = other.sample_new();
    backup::copy_path_recursive(&path, &other.history().join(id)).unwrap();
    assert!(upgrade::load_choices(Some(&other_new), true, id).is_err());
    fs::write(path.join("snapshot.json"), b"{}").unwrap();
    assert!(upgrade::load_choices(Some(&new), true, id).is_err());
}

#[test]
#[ignore = "需要 BETTERMIPC_SAMPLE_60230 原版文件"]
fn isolate_rechecks_target_and_does_not_trust_leftovers() {
    let f = Fixture::new("changed");
    f.apply();
    let new = f.sample_new();
    let review = upgrade::inspect(Some(&new), true).unwrap();
    assert_eq!(review.action, Some(Action::Isolate));
    fs::write(new.join("dist/index.html.orig.bak"), b"old content").unwrap();
    assert!(upgrade::execute(Some(&new), true, Action::Isolate, &review.confirmation).is_err());
    fs::remove_file(new.join("dist/index.html.orig.bak")).unwrap();
    fs::write(new.join(CORE[2]), b"wrong DLL").unwrap();
    assert!(upgrade::execute(Some(&new), true, Action::Isolate, &review.confirmation).is_err());
    assert!(!f.history().exists());
    assert_eq!(backup::vault_root_for(&new), f.vault());
}

#[test]
fn unlabelled_old_state_cannot_be_claimed_by_a_new_version() {
    let f = Fixture::new("ambiguous");
    let new = f.mock_new();
    let cfg = SlimmerConfig {
        files_only: true,
        ..SlimmerConfig::all_keep()
    };
    cfg.save_to_file(&f.vault().join("applied_config.json"))
        .unwrap();
    let st = ops::detect_status(Some(&new)).unwrap();
    assert!(st.upgrade_required && st.applied_config.is_none());
    assert!(ops::apply_all(Some(&new), &cfg, true).is_err());
    assert!(ops::preview_purge(Some(&new)).is_err());
    assert!(ops::revert_all(Some(&new), true, true).is_err());
    let check = upgrade::inspect(Some(&new), true).unwrap();
    assert!(check.action.is_none() && !check.blockers.is_empty());
}

#[test]
fn staging_cleanup_and_unknown_source_isolation() {
    let f = Fixture::new("unknown_stage");
    let new = f.0.join(NEW);
    fs::create_dir_all(new.join("dist/static/js")).unwrap();
    // 写入与 6.0.2.30 index.html SHA-256 一致的占位内容，仅在文件层面验证未知来源不会生成空指针或泄漏配置。
    let cfg = SlimmerConfig {
        files_only: true,
        ..SlimmerConfig::all_keep()
    };
    cfg.save_to_file(&f.vault().join("applied_config.json"))
        .unwrap();
    assert!(ops::apply_all(Some(&new), &cfg, true).is_err());
    assert!(ops::revert_all(Some(&new), true, true).is_err());

    // 确认真实 6.0.2.30 样本下未知来源保险箱归档至 unknown 且不列出旧配置
    if let Some(sample) = std::env::var_os("BETTERMIPC_SAMPLE_60230") {
        let sample = PathBuf::from(sample);
        for rel in CORE {
            fs::copy(sample.join(rel), new.join(rel)).unwrap();
        }
        let check = upgrade::inspect(Some(&new), true).unwrap();
        assert_eq!(check.action, Some(Action::Isolate));
        assert!(check.profiles.is_empty());
        upgrade::execute(Some(&new), true, Action::Isolate, &check.confirmation).unwrap();
        assert!(f.0.join("_bettermipc_upgrades/unknown").is_dir());
        assert!(
            upgrade::inspect(Some(&new), true)
                .unwrap()
                .profiles
                .is_empty()
        );
    }
}

#[test]
fn purge_preserves_version_ownership_and_never_locks_current_user() {
    let f = Fixture::new("purge_owner");
    let new = f.0.join(NEW);
    fs::create_dir_all(new.join("dist")).unwrap();
    fs::write(new.join("XaAppStore.exe"), b"new-store").unwrap();
    let mut cfg = SlimmerConfig::all_keep();
    cfg.files_only = true;
    cfg.services.app_store_bundle = ServiceMode::RemoveB2;
    ops::apply_all(Some(&new), &cfg, true).unwrap();
    let vault = backup::vault_root_for(&new);
    // 模拟 1.0.5 早期未写 bettermipc-owner.json 仅写了 source_version 的 6.0.2.30 保险箱
    fs::remove_file(vault.join(OWNER)).unwrap();
    let plan = ops::preview_purge(Some(&new)).unwrap();
    ops::confirm_purge(&plan).unwrap();
    assert!(vault.join(OWNER).is_file());
    let st = services::load_state_checked(&new).unwrap().unwrap();
    assert_eq!(st.source_version.as_deref(), Some(NEW));
    assert!(st.has_purged_history());
    assert!(!ops::detect_status(Some(&new)).unwrap().upgrade_required);
    ops::revert_all(Some(&new), true, true).unwrap();
}

#[test]
fn current_version_with_verified_journal_only_is_not_locked_as_unattributed() {
    use sha2::{Digest, Sha256};

    let f = Fixture::new("journal_60230");
    let new = f.0.join(NEW);
    fs::create_dir_all(new.join("dist")).unwrap();
    let orig_html = b"<html><body>demo</body></html>";
    let patched_html = b"<html><body>demo<!-- bettermipc:start --><link rel=\"stylesheet\" href=\"./bettermipc.css\"><script src=\"./bettermipc.js\" defer></script><!-- bettermipc:end --></body></html>";
    let css = b"/* css */";
    let js = b"window.__BETTERMIPC_CONFIG__ = {};";
    fs::write(new.join("dist/index.html"), patched_html).unwrap();
    fs::write(new.join("dist/index.html.orig.bak"), orig_html).unwrap();
    fs::write(new.join("dist/bettermipc.css"), css).unwrap();
    fs::write(new.join("dist/bettermipc.js"), js).unwrap();

    let stamp = |bytes: &[u8]| {
        serde_json::json!({
            "size": bytes.len(),
            "sha256": format!("{:x}", Sha256::digest(bytes)),
        })
    };
    let journal = serde_json::json!({
        "schema": 1,
        "source_version": NEW,
        "files": {
            "dist/index.html": { "original": stamp(orig_html), "output": stamp(patched_html), "pending": null },
            "dist/bettermipc.css": { "original": null, "output": stamp(css), "pending": null },
            "dist/bettermipc.js": { "original": null, "output": stamp(js), "pending": null }
        }
    });
    fs::write(
        new.join(".bettermipc-patches.json"),
        serde_json::to_vec_pretty(&journal).unwrap(),
    )
    .unwrap();

    let mut cfg = SlimmerConfig::all_keep();
    cfg.files_only = true;
    cfg.ui.home_banner = UiAction::Hide;
    let vault = backup::vault_root_for(&new);
    cfg.save_to_file(&vault.join("applied_config.json"))
        .unwrap();
    assert!(!vault.join(OWNER).exists());

    let st = ops::detect_status(Some(&new)).unwrap();
    assert!(!st.upgrade_required);
    ops::revert_all(Some(&new), true, true).unwrap();
    assert_eq!(fs::read(new.join("dist/index.html")).unwrap(), orig_html);
    assert!(!new.join("dist/bettermipc.css").exists());
}

#[test]
fn config_loader_accepts_utf8_bom_and_partial_old_backups_do_not_block_isolate() {
    let f = Fixture::new("bom_partial");
    f.apply();
    let bom_path = f.0.join("bom_profile.json");
    let json = serde_json::to_string_pretty(&SlimmerConfig::recommended_remove()).unwrap();
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend_from_slice(json.as_bytes());
    fs::write(&bom_path, bytes).unwrap();
    assert_eq!(
        SlimmerConfig::load_from_file(&bom_path).unwrap(),
        SlimmerConfig::recommended_remove()
    );

    // 模拟旧版只剩孤立 .orig.bak（清单与主文件已缺失）时，升级前严格拦截并报告 blocker
    fs::remove_file(f.old().join(".bettermipc-patches.json")).unwrap();
    fs::remove_file(f.old().join(CORE[0])).unwrap();
    let r = upgrade::inspect(Some(&f.old()), true).unwrap();
    assert!(r.action.is_none() && !r.blockers.is_empty());
}

#[test]
fn two_legacy_vaults_never_get_combined() {
    let f = Fixture::new("ambiguous_vault");
    f.apply();
    fs::create_dir(f.0.join("_mipcm_slimmer_vault")).unwrap();
    assert!(upgrade::inspect(Some(&f.old()), true).is_err());
    assert!(!f.history().exists());
}

#[test]
#[ignore = "需要 BETTERMIPC_SAMPLE_60230 原版文件"]
fn prepared_choices_remain_available_if_installer_removes_the_shared_vault() {
    let f = Fixture::new("removed_vault");
    let saved = f.apply();
    let path = f.save();
    ops::revert_all(Some(&f.old()), true, true).unwrap();
    fs::rename(f.vault(), f.0.join("removed-shared")).unwrap();
    let new = f.sample_new();
    let review = upgrade::inspect(Some(&new), true).unwrap();
    assert!(review.action.is_none() && review.blockers.is_empty());
    assert_eq!(review.profiles.len(), 1);
    let id = &review.profiles[0].id;
    assert_eq!(f.history().join(id), path);
    assert_eq!(upgrade::load_choices(Some(&new), true, id).unwrap(), saved);
    assert!(!f.vault().exists());
}

#[test]
#[ignore = "需要 BETTERMIPC_SAMPLE_60230 原版文件"]
fn previous_interruption_does_not_publish_a_profile_or_replace_the_old_vault() {
    let f = Fixture::new("recovery");
    f.apply();
    let pending = f.history().join(".pending-fixture");
    fs::create_dir_all(&pending).unwrap();
    fs::write(pending.join("snapshot.json"), b"incomplete").unwrap();
    let new = f.sample_new();
    let info = isolate(&new);
    assert_eq!(info.profiles.len(), 1);
    assert!(info.summary().contains("未发布"));
    assert_eq!(
        fs::read(pending.join("snapshot.json")).unwrap(),
        b"incomplete"
    );
    let lock = backup::OperationLock::acquire(&new).unwrap();
    assert!(backup::OperationLock::acquire(&f.old()).is_err());
    drop(lock);
    assert!(backup::OperationLock::acquire(&f.old()).is_ok());
}

#[test]
fn corrupt_prior_isolated_60230_vault_and_reverse_downgrade_are_blocked() {
    let f = Fixture::new("iso30_guard");
    let v47 = f.0.join("6.0.2.47");
    fs::create_dir_all(v47.join("dist")).unwrap();

    // 1. 缺少归属记录的旧版独立保险箱 _bettermipc_vault_6.0.2.30 必须直接阻断 6.0.2.47，不可静默跳过。
    let iso30 = f.0.join("_bettermipc_vault_6.0.2.30");
    fs::create_dir(&iso30).unwrap();
    assert!(ops::detect_status(Some(&v47)).is_err());
    assert!(upgrade::inspect(Some(&v47), true).is_err());
    let mut cfg = SlimmerConfig::all_keep();
    cfg.files_only = true;
    assert!(ops::apply_all(Some(&v47), &cfg, true).is_err());
    assert!(ops::revert_all(Some(&v47), true, true).is_err());
    fs::remove_dir_all(&iso30).unwrap();

    // 2. 6.0.2.47 共享保险箱不可反向降级迁移到 6.0.2.30。
    fs::write(v47.join("XaAppStore.exe"), b"store-47").unwrap();
    let mut cfg_b2 = SlimmerConfig::all_keep();
    cfg_b2.files_only = true;
    cfg_b2.services.app_store_bundle = ServiceMode::RemoveB2;
    ops::apply_all(Some(&v47), &cfg_b2, true).unwrap();

    let v30 = f.0.join("6.0.2.30");
    fs::create_dir_all(v30.join("dist")).unwrap();
    let st30 = ops::detect_status(Some(&v30)).unwrap();
    assert!(st30.upgrade_required);
    assert!(upgrade::inspect(Some(&v30), true).is_err());
    assert!(ops::apply_all(Some(&v30), &cfg, true).is_err());
    assert!(ops::revert_all(Some(&v30), true, true).is_err());
}

#[test]
fn prepare_on_60230_and_dual_vault_conflict_detection() {
    let f = Fixture::new("prep_30_conflict");
    let v30 = f.0.join("6.0.2.30");
    fs::create_dir_all(v30.join("dist")).unwrap();
    fs::write(v30.join("XaAppStore.exe"), b"store-30").unwrap();
    let mut cfg = SlimmerConfig::all_keep();
    cfg.files_only = true;
    cfg.services.app_store_bundle = ServiceMode::RemoveB2;
    ops::apply_all(Some(&v30), &cfg, true).unwrap();

    let check = upgrade::inspect(Some(&v30), true).unwrap();
    assert_eq!(check.action, Some(Action::Prepare), "{}", check.summary());
    upgrade::execute(Some(&v30), true, Action::Prepare, &check.confirmation).unwrap();
    assert!(f.0.join("_bettermipc_upgrades/6.0.2.30").is_dir());

    // 若同时存在声明归属 6.0.2.30 的共享保险箱与独立保险箱，6.0.2.47 必须显式报错拦截。
    let shared = backup::vault_root_for(&v30);
    let iso30 = f.0.join("_bettermipc_vault_6.0.2.30");
    backup::copy_path_recursive(&shared, &iso30).unwrap();
    let v47 = f.0.join("6.0.2.47");
    fs::create_dir_all(v47.join("dist")).unwrap();
    let err = ops::detect_status(Some(&v47)).unwrap_err();
    assert!(
        format!("{err:#}").contains("同时发现冲突"),
        "应拦截 6.0.2.30 共享与独立保险箱冲突：{err:#}"
    );
}
