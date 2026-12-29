//! 独立审查的文件回归用例。只在临时目录创建夹具，不调用系统服务。
mod common;

use bettermipc::config::{ServiceMode, SlimmerConfig, UiAction, UiConfig};
use bettermipc::infra::backup;
use bettermipc::ops;
use bettermipc::patches::{services, web_a1, web_a2, wpf_a3};
use std::fs;
use std::path::{Path, PathBuf};

const TOP: &str = r#"Object(c.jsxs)("div",{className:IT.a["home-content__top"],children:[Object(c.jsx)(QD,{}),Object(c.jsx)(JD,{}),Object(c.jsx)(sB,{})]})"#;

struct Fixture(PathBuf);
impl Fixture {
    fn new(name: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("bm_file_review_{}_{name}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let case = Fixture(root);
        let ver = case.version();
        fs::create_dir_all(ver.join("dist/static/js")).unwrap();
        fs::write(
            ver.join("dist/index.html"),
            b"<html><body>demo</body></html>",
        )
        .unwrap();
        fs::write(ver.join(web_a2::MAIN_JS_REL), TOP).unwrap();
        fs::write(ver.join("XiaomiPCManager.dll"), b"fixture: unsupported DLL").unwrap();
        case
    }
    fn version(&self) -> PathBuf {
        self.0.join("6.0.0.39")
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
                .starts_with("bm_file_review_")
        {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

fn remove_one(ver: &Path) {
    let mut ui = UiConfig::all_keep();
    ui.home_banner = UiAction::Remove;
    web_a2::apply(ver, &ui).unwrap();
    assert!(web_a2::is_patched(ver));
}

#[test]
fn audit_control_owned_script_roundtrip() {
    let f = Fixture::new("control");
    let ver = f.version();
    remove_one(&ver);
    ops::revert_all(Some(&ver), true, true).unwrap();
    assert_eq!(
        fs::read_to_string(ver.join(web_a2::MAIN_JS_REL)).unwrap(),
        TOP
    );
}

#[test]
fn audit_missing_script_is_restored_from_verified_backup() {
    let f = Fixture::new("missing");
    let ver = f.version();
    remove_one(&ver);
    let js = ver.join(web_a2::MAIN_JS_REL);
    assert!(backup::backup_path(&js).is_file());
    fs::remove_file(&js).unwrap();
    ops::revert_all(Some(&ver), true, true).unwrap();
    assert_eq!(fs::read(&js).unwrap(), TOP.as_bytes());
    assert!(!backup::backup_path(&js).exists());
}

#[test]
fn audit_external_format_edit_is_not_a2() {
    let f = Fixture::new("other");
    let ver = f.version();
    let js = ver.join(web_a2::MAIN_JS_REL);
    fs::write(backup::backup_path(&js), TOP).unwrap();
    // 没有应用 A2。第三方只在 children 属性后插入空格。
    let other = TOP.replace("children:[", "children: [");
    fs::write(&js, &other).unwrap();
    let active = web_a2::is_patched(&ver);
    let r = web_a2::revert(&ver);
    assert_eq!(
        fs::read_to_string(&js).unwrap(),
        other,
        "仅格式调整被判为 A2={active}，操作返回 {r:?}"
    );
}

#[test]
fn audit_revert_keeps_edit_made_after_a2() {
    let f = Fixture::new("after");
    let ver = f.version();
    remove_one(&ver);
    let js = ver.join(web_a2::MAIN_JS_REL);
    let other = fs::read_to_string(&js).unwrap() + "/* external edit */";
    fs::write(&js, &other).unwrap();
    let r = web_a2::revert(&ver);
    assert!(
        fs::read_to_string(&js).unwrap().contains("external edit"),
        "A2 之后的外部改动丢失，返回 {r:?}"
    );
}

#[test]
fn audit_empty_dll_backup_cannot_replace_current_file() {
    let f = Fixture::new("empty");
    let ver = f.version();
    let dll = ver.join("XiaomiPCManager.dll");
    let prior = fs::read(&dll).unwrap();
    let bak = backup::backup_path(&dll);
    fs::write(&bak, []).unwrap();
    let r = ops::revert_all(Some(&ver), true, true);
    let after = fs::read(&dll).unwrap();
    assert!(
        after == prior,
        "原文件 {} 字节，撤销后 {} 字节，备份存在={}，返回 {r:?}",
        prior.len(),
        after.len(),
        bak.exists()
    );
}

#[test]
fn audit_incompatible_dll_does_not_leave_active_patches() {
    let f = Fixture::new("bad_dll");
    let ver = f.version();
    let mut cfg = SlimmerConfig::all_keep();
    cfg.files_only = true;
    cfg.ui.home_banner = UiAction::Remove;
    cfg.ui.cc_perf_mode = UiAction::Hide;
    let r = ops::apply_all(Some(&ver), &cfg, true);
    assert!(r.is_err());
    let flags = (
        web_a1::is_applied(&ver),
        web_a2::is_patched(&ver),
        wpf_a3::is_patched(&ver),
    );
    let unchanged =
        fs::read(ver.join("XiaomiPCManager.dll")).unwrap() == b"fixture: unsupported DLL";
    assert_eq!(
        flags,
        (false, false, false),
        "前两层已写入，DLL 字节未变={unchanged}，A1/A2/A3 状态={flags:?}，返回 {r:?}"
    );
}

fn prepare_vault(ver: &Path) -> PathBuf {
    fs::write(ver.join("XaAppStore.exe"), b"fixture").unwrap();
    let mut cfg = SlimmerConfig::all_keep();
    cfg.files_only = true;
    cfg.services.app_store_bundle = ServiceMode::RemoveB2;
    ops::apply_all(Some(ver), &cfg, true).unwrap();
    let vault = backup::vault_root_for(ver);
    assert!(vault.join("files/XaAppStore.exe").is_file());
    assert_eq!(
        services::load_state(ver).source_version.as_deref(),
        Some("6.0.0.39")
    );
    vault
}

#[test]
fn pending_restore_is_not_reported_as_active_pruning() {
    let f = Fixture::new("pending_restore");
    let ver = f.version();
    let vault = backup::vault_root_for(&ver);
    fs::create_dir_all(&vault).unwrap();
    let mut state = services::load_state(&ver);
    state.awaiting_reboot.push("handoff_service".into());
    let path = vault.join("service_prune_state.json");
    fs::write(&path, serde_json::to_vec(&state).unwrap()).unwrap();
    let status = ops::detect_status(Some(&ver)).unwrap();
    assert!(status.vault_warning.unwrap().contains("待重启"));
    assert!(!status.b1_b2_active);
    state.deleted_services.push("dist_service".into());
    fs::write(path, serde_json::to_vec(&state).unwrap()).unwrap();
    assert!(ops::detect_status(Some(&ver)).unwrap().b1_b2_active);
}

#[test]
fn supported_versions_cannot_share_a_nonempty_vault() {
    let f = Fixture::new("supported_cross_version");
    let vault = prepare_vault(&f.version());
    let new = f.0.join("6.0.2.30");
    fs::create_dir_all(new.join("dist")).unwrap();
    let mut cfg = SlimmerConfig::all_keep();
    cfg.files_only = true;
    let err = ops::apply_all(Some(&new), &cfg, true).unwrap_err();
    assert!(format!("{err:#}").contains("跨版本"));
    assert!(ops::revert_all(Some(&new), true, true).is_err());
    assert!(ops::preview_purge(Some(&new)).is_err());
    assert_eq!(
        fs::read(vault.join("files/XaAppStore.exe")).unwrap(),
        b"fixture"
    );
    assert!(!new.join("XaAppStore.exe").exists());
}

#[test]
fn relabeling_an_old_bundle_does_not_enable_the_new_patch_set() {
    let f = Fixture::new("mixed_60230");
    let new = f.0.join("6.0.2.30");
    fs::create_dir_all(new.join("dist/static/js")).unwrap();
    let mut ui = UiConfig::all_keep();
    ui.home_banner = UiAction::Remove;
    ui.cc_perf_mode = UiAction::Hide;
    let files = ["dist/index.html", web_a2::MAIN_JS_REL, wpf_a3::TARGET_DLL];
    for file in files {
        fs::copy(f.version().join(file), new.join(file)).unwrap();
    }
    for result in [
        web_a1::apply(&new, &ui),
        web_a2::apply(&new, &ui),
        wpf_a3::apply(&new, &ui, &bettermipc::config::ServiceConfig::all_keep()),
    ] {
        assert!(format!("{:#}", result.unwrap_err()).contains("6.0.2.30 原件"));
    }
    for file in files {
        assert_eq!(
            fs::read(f.version().join(file)).unwrap(),
            fs::read(new.join(file)).unwrap()
        );
        assert!(!backup::backup_path(&new.join(file)).exists());
    }
    assert!(!new.join(".bettermipc-patches.json").exists());
}

#[test]
fn audit_control_wrong_version_restore_rejected() {
    let f = Fixture::new("cross_control");
    let vault = prepare_vault(&f.version());
    let new = f.0.join("6.0.0.40");
    fs::create_dir_all(new.join("dist")).unwrap();
    assert!(ops::revert_all(Some(&new), true, true).is_err());
    assert!(vault.join("files/XaAppStore.exe").is_file());
}

#[test]
fn audit_cross_version_purge_requires_source_awareness() {
    let f = Fixture::new("cross_purge");
    let vault = prepare_vault(&f.version());
    let new = f.0.join("6.0.0.40");
    fs::create_dir_all(new.join("dist")).unwrap();
    assert!(ops::revert_all(Some(&new), true, true).is_err());
    let r = ops::preview_purge(Some(&new)).and_then(|plan| ops::confirm_purge(&plan));
    assert!(
        r.is_err() && vault.join("files/XaAppStore.exe").is_file(),
        "6.0.0.40 可以直接清空 6.0.0.39 的备份，返回 {r:?}"
    );
}

#[test]
fn audit_lost_manifest_is_not_full_restore() {
    let f = Fixture::new("lost");
    let ver = f.version();
    let vault = prepare_vault(&ver);
    fs::remove_file(vault.join("service_prune_state.json")).unwrap();
    let r = ops::revert_all(Some(&ver), true, true);
    assert!(r.is_err(), "缺失索引必须阻止还原：{r:?}");
    assert!(ops::preview_purge(Some(&ver)).is_err());
    assert!(vault.join("files/XaAppStore.exe").is_file());
    assert!(!ver.join("XaAppStore.exe").exists());
}

#[cfg(windows)]
#[test]
fn audit_purge_preserves_history_after_partial_failure() {
    use std::os::windows::fs::OpenOptionsExt;
    let f = Fixture::new("partial_purge");
    let ver = f.version();
    let vault = prepare_vault(&ver);
    // 两类文件均在保险箱中，第二类的测试文件被独占打开。
    let old = vault.join("old_versions/5.3.2.401");
    fs::create_dir_all(&old).unwrap();
    let locked = old.join("fixture.txt");
    fs::write(&locked, b"held").unwrap();
    let mut st = services::load_state(&ver);
    st.vaulted_old_versions.push("5.3.2.401".into());
    fs::write(
        vault.join("service_prune_state.json"),
        serde_json::to_vec(&st).unwrap(),
    )
    .unwrap();
    let handle = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&locked)
        .unwrap();
    let r = ops::preview_purge(Some(&ver)).and_then(|plan| ops::confirm_purge(&plan));
    drop(handle);
    let after = services::load_state_checked(&ver).unwrap().unwrap();
    let gone = !vault.join("files/XaAppStore.exe").is_file();
    let recorded = after
        .purged_version_paths
        .iter()
        .any(|p| p == "XaAppStore.exe");
    assert!(
        r.is_err() && (!gone || recorded),
        "首次删除已生效，状态仍列为可恢复={:?}，永久清理记录={:?}，返回 {r:?}",
        after.vaulted_version_paths,
        after.purged_version_paths
    );
}

#[cfg(windows)]
#[test]
#[ignore = "需要 BETTERMIPC_SAMPLE_60039 或本机 6.0.0.39 原件或对应的 .orig.bak"]
fn audit_recommended_offline_real_copy_scope() {
    let sample = common::sample_60039();
    let source = sample.as_path();
    let f = Fixture::new("real_copy");
    let ver = f.version();
    // 全新安装和完整还原后没有 .orig.bak。此时只允许从未打补丁的样本读取基线。
    let pristine = !web_a1::is_applied(source)
        && !web_a2::is_patched(source)
        && !wpf_a3::is_patched(source)
        && !source.join(".bettermipc-patches.json").exists();
    for name in [
        "dist/index.html",
        web_a2::MAIN_JS_REL,
        "XiaomiPCManager.dll",
    ] {
        let file = source.join(name);
        let baseline = backup::backup_path(&file);
        let original = if baseline.is_file() {
            baseline
        } else {
            assert!(pristine, "缺少 {name} 的原始样本，不能使用已打补丁的文件");
            file
        };
        fs::copy(original, ver.join(name)).unwrap();
    }
    let notes = f.0.join("1.0").join("notes.txt");
    fs::create_dir(notes.parent().unwrap()).unwrap();
    fs::write(&notes, b"unrelated").unwrap();
    let mut cfg = SlimmerConfig::recommended_remove();
    cfg.files_only = true;
    let result = ops::apply_all(Some(&ver), &cfg, true).unwrap();
    let vault = backup::vault_root_for(&ver);
    let moved = vault.join("old_versions/1.0/notes.txt");
    let vaulted = fs::read(&moved).is_ok_and(|data| data == b"unrelated");
    let before_undo = notes.exists();
    let message = result.iter().find(|s| s.contains("旧版本残留目录"));
    let restored = ops::revert_all(Some(&ver), true, true).is_ok() && notes.exists();
    assert!(
        before_undo && restored && !vaulted,
        "真实样本副本，推荐预设，files_only=true，no_kill=true。同级笔记移入保险箱={vaulted}，日志={message:?}，普通还原后笔记存在={restored}"
    );
}

#[test]
fn purge_rechecks_preview_and_preserves_unlisted_files() {
    let f = Fixture::new("stale_purge");
    let ver = f.version();
    let vault = prepare_vault(&ver);
    let preview = ops::preview_purge(Some(&ver)).unwrap();
    assert!(preview.summary().contains("6.0.0.39"));
    assert!(preview.summary().contains("XaAppStore.exe"));
    let file = vault.join("files/XaAppStore.exe");
    fs::write(&file, b"changed").unwrap();
    assert!(ops::confirm_purge(&preview).is_err());
    assert_eq!(fs::read(&file).unwrap(), b"changed");
    fs::write(vault.join("files/notes.txt"), b"unrelated").unwrap();
    assert!(ops::preview_purge(Some(&ver)).is_err());
    assert!(file.exists());
}

#[cfg(windows)]
#[test]
fn interrupted_purge_records_first_item_then_resumes() {
    use std::os::windows::fs::OpenOptionsExt;
    let f = Fixture::new("purge_resume");
    let ver = f.version();
    fs::write(ver.join("AppShorePlugs.dll"), b"two").unwrap();
    let vault = prepare_vault(&ver);
    let second = vault.join("files/AppShorePlugs.dll");
    let first = vault.join("files/XaAppStore.exe");
    let plan = ops::preview_purge(Some(&ver)).unwrap();
    let handle = fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(&second)
        .unwrap();
    let result = ops::confirm_purge(&plan);
    drop(handle);
    assert!(result.is_err());
    let state = services::load_state_checked(&ver).unwrap().unwrap();
    assert!(!first.exists() && second.is_file());
    assert_eq!(state.purged_version_paths, vec!["XaAppStore.exe"]);
    assert_eq!(state.vaulted_version_paths, vec!["AppShorePlugs.dll"]);
    assert!(state.pending_purge.is_none());
    services::preflight_revert(&ver).unwrap();
    // 模拟下一次清理在删除成功与提交结果之间中断。
    let mut pending = state;
    pending.pending_purge = Some((false, "AppShorePlugs.dll".into()));
    fs::write(
        vault.join("service_prune_state.json"),
        serde_json::to_vec(&pending).unwrap(),
    )
    .unwrap();
    fs::remove_file(&second).unwrap();
    assert!(ops::revert_all(Some(&ver), true, true).is_err());
    let retry = ops::preview_purge(Some(&ver)).unwrap();
    ops::confirm_purge(&retry).unwrap();
    let state = services::load_state_checked(&ver).unwrap().unwrap();
    assert!(state.is_empty());
    assert_eq!(state.purged_version_paths.len(), 2);
}

#[test]
fn system_mode_refuses_copy_before_writing() {
    let f = Fixture::new("offline_only");
    let dir = f.version();
    let mut cfg = SlimmerConfig::all_keep();
    cfg.ui.home_banner = UiAction::Remove;
    assert!(ops::detect_status(Some(&dir)).unwrap().files_only);
    assert!(ops::apply_all(Some(&dir), &cfg, true).is_err());
    assert!(ops::revert_all(Some(&dir), false, true).is_err());
    assert!(ops::repair_micont_service(Some(&dir), true).is_err());
    assert!(ops::apply_continuity_only(Some(&dir), true).is_err());
    assert!(ops::revert_continuity_only(Some(&dir), true).is_err());
    assert_eq!(
        fs::read(dir.join(web_a2::MAIN_JS_REL)).unwrap(),
        TOP.as_bytes()
    );
    assert!(!backup::vault_root_for(&dir).exists());
}

#[test]
fn invalid_saved_scope_never_falls_back_to_recommended() {
    let f = Fixture::new("broken_config");
    let ver = f.version();
    let vault = backup::vault_root_for(&ver);
    fs::create_dir(&vault).unwrap();
    fs::write(vault.join("applied_config.json"), b"{broken").unwrap();
    assert!(ops::detect_status(Some(&ver)).is_err());
    let mut cfg = SlimmerConfig::all_keep();
    cfg.files_only = true;
    assert!(ops::apply_all(Some(&ver), &cfg, true).is_err());
    assert!(ops::apply_all(None, &cfg, true).is_err());
    assert!(ops::apply_all(Some(&f.0), &cfg, true).is_err());
    assert!(ops::revert_all(None, true, true).is_err());
    assert_eq!(
        fs::read(vault.join("applied_config.json")).unwrap(),
        b"{broken"
    );
}

#[test]
fn unknown_version_blocks_offline_apply_for_a1_and_b2_without_writes() {
    let f = Fixture::new("unknown_60248");
    let unknown = f.0.join("6.0.2.48");
    fs::create_dir_all(unknown.join("dist")).unwrap();
    let html = b"<html><body>future</body></html>";
    fs::write(unknown.join("dist/index.html"), html).unwrap();
    fs::write(unknown.join("XaAppStore.exe"), b"future-store").unwrap();

    let st = ops::detect_status(Some(&unknown)).unwrap();
    assert!(st.files_only);
    assert!(
        st.vault_warning
            .as_deref()
            .is_some_and(|w| w.contains("6.0.2.48") && w.contains("不在受支持范围"))
    );

    let mut hide_only = SlimmerConfig::all_keep();
    hide_only.files_only = true;
    hide_only.ui.home_banner = UiAction::Hide;
    let err_a1 = ops::apply_all(Some(&unknown), &hide_only, true).unwrap_err();
    assert!(format!("{err_a1:#}").contains("6.0.2.48"));
    assert!(web_a1::apply(&unknown, &hide_only.ui).is_err());

    let mut b2_only = SlimmerConfig::all_keep();
    b2_only.files_only = true;
    b2_only.services.app_store_bundle = ServiceMode::RemoveB2;
    let err_b2 = ops::apply_all(Some(&unknown), &b2_only, true).unwrap_err();
    assert!(format!("{err_b2:#}").contains("6.0.2.48"));

    let mut keep_only = SlimmerConfig::all_keep();
    keep_only.files_only = true;
    assert!(ops::apply_all(Some(&unknown), &keep_only, true).is_err());

    assert_eq!(fs::read(unknown.join("dist/index.html")).unwrap(), html);
    assert_eq!(
        fs::read(unknown.join("XaAppStore.exe")).unwrap(),
        b"future-store"
    );
    assert!(!backup::backup_path(&unknown.join("dist/index.html")).exists());
    assert!(!unknown.join("dist/bettermipc.js").exists());
    assert!(!unknown.join("dist/bettermipc.css").exists());
    assert!(!unknown.join(".bettermipc-patches.json").exists());
    assert!(!backup::vault_root_for(&unknown).exists());
}

#[test]
fn relabeling_an_old_bundle_does_not_enable_60247_patch_set() {
    let f = Fixture::new("mixed_60247");
    let new = f.0.join("6.0.2.47");
    fs::create_dir_all(new.join("dist/static/js")).unwrap();
    let mut ui = UiConfig::all_keep();
    ui.home_banner = UiAction::Remove;
    ui.cc_perf_mode = UiAction::Hide;
    let files = ["dist/index.html", web_a2::MAIN_JS_REL, wpf_a3::TARGET_DLL];
    for file in files {
        fs::copy(f.version().join(file), new.join(file)).unwrap();
    }
    for result in [
        web_a1::apply(&new, &ui),
        web_a2::apply(&new, &ui),
        wpf_a3::apply(&new, &ui, &bettermipc::config::ServiceConfig::all_keep()),
    ] {
        assert!(format!("{:#}", result.unwrap_err()).contains("6.0.2.47 原件"));
    }
    for file in files {
        assert_eq!(
            fs::read(f.version().join(file)).unwrap(),
            fs::read(new.join(file)).unwrap()
        );
        assert!(!backup::backup_path(&new.join(file)).exists());
    }
    assert!(!new.join(".bettermipc-patches.json").exists());
}

#[test]
fn supported_versions_60230_and_60247_cannot_share_a_nonempty_vault() {
    let f = Fixture::new("cross_30_47");
    let v30 = f.0.join("6.0.2.30");
    fs::create_dir_all(v30.join("dist")).unwrap();
    fs::write(v30.join("XaAppStore.exe"), b"store-30").unwrap();
    let mut cfg = SlimmerConfig::all_keep();
    cfg.files_only = true;
    cfg.services.app_store_bundle = ServiceMode::RemoveB2;
    ops::apply_all(Some(&v30), &cfg, true).unwrap();

    let v47 = f.0.join("6.0.2.47");
    fs::create_dir_all(v47.join("dist")).unwrap();
    fs::write(v47.join("XaAppStore.exe"), b"store-47").unwrap();
    let err = ops::apply_all(Some(&v47), &cfg, true).unwrap_err();
    assert!(format!("{err:#}").contains("跨版本"));
    assert!(ops::revert_all(Some(&v47), true, true).is_err());
    assert!(ops::preview_purge(Some(&v47)).is_err());
    assert_eq!(fs::read(v47.join("XaAppStore.exe")).unwrap(), b"store-47");
}
