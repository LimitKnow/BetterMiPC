//! 只读 BETTERMIPC_SAMPLE_60247（以及可选 BETTERMIPC_SAMPLE_60230）。写入范围限定为独立的临时副本。
use bettermipc::config::{
    PROTECTED_RELATIVE_FILES, ServiceMode, SlimmerConfig, UiAction, UiConfig,
};
use bettermipc::infra::{backup, pe::PeInfo, process};
use bettermipc::ops::{
    self,
    upgrade::{self, Action},
};
use bettermipc::patches::{services, web_a1, web_a2, wpf_a3};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const VERSION: &str = "6.0.2.47";
const CORE: [&str; 3] = ["dist/index.html", web_a2::MAIN_JS_REL, wpf_a3::TARGET_DLL];

fn sample() -> PathBuf {
    let path = PathBuf::from(
        std::env::var_os("BETTERMIPC_SAMPLE_60247").expect("请指定解包后的 6.0.2.47 原始版本目录"),
    );
    assert_eq!(path.file_name().unwrap(), VERSION);
    path
}

fn check_js(data: &[u8]) {
    let mut child = Command::new("node")
        .args(["--check", "-"])
        .stdin(Stdio::piped())
        .spawn()
        .expect("需要 Node.js");
    child.stdin.take().unwrap().write_all(data).unwrap();
    assert!(child.wait().unwrap().success());
}

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("bm60247-{tag}-{}", std::process::id()));
        if root.exists() {
            let _ = fs::remove_dir_all(&root);
        }
        fs::create_dir(&root).unwrap();
        Self(root)
    }

    fn copy_core_47(&self, src: &Path) -> PathBuf {
        let dir = self.0.join(VERSION);
        fs::create_dir_all(dir.join("dist/static/js")).unwrap();
        for file in CORE {
            fs::copy(src.join(file), dir.join(file)).unwrap();
        }
        dir
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        if self.0.parent() == Some(std::env::temp_dir().as_path())
            && self
                .0
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("bm60247-")
        {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

#[test]
#[ignore = "需要 BETTERMIPC_SAMPLE_60247 签名样本和 Windows 信任链"]
fn verified_sample_60247_identity_and_protected_layout() {
    let dir = sample();
    process::verify_product(&dir).unwrap();
    process::require_copy(&dir).unwrap();
    assert!(process::require_install(&dir, false).is_err());
    let (found, _) = process::detect_versions(dir.parent().unwrap()).unwrap();
    assert_eq!(found, dir);

    for rel in PROTECTED_RELATIVE_FILES {
        assert!(dir.join(rel).is_file(), "受保护文件缺失：{rel}");
    }
    for rel in [
        "MiService2_Setup.exe",
        "windowsdesktop-runtime-8.0.29-win-x64.exe",
        r"MiSmartShare\handoff\handoff_svc.exe",
        r"Plugins\PluginJunkCleaner.dll",
        r"Plugins\PluginSystemBoost.dll",
        r"Plugins\PluginNetProtect.dll",
        r"Plugins\netfilter2\netfilter2.inf",
        "OSDLauncher.exe",
        "OSDUtility.exe",
        "FixServiceTool.exe",
        r"MiSmartShare\FixServiceTool.exe",
    ] {
        assert!(dir.join(rel).is_file(), "关键业务文件缺失：{rel}");
    }
}

#[test]
#[ignore = "需要 BETTERMIPC_SAMPLE_60247 原版 main.js 和 Node.js"]
fn web_controls_60247_are_independent_and_parseable() {
    let original = fs::read(sample().join(web_a2::MAIN_JS_REL)).unwrap();
    let checks = [
        ("nav_feedback", "ov.ServiceAndFeedback"),
        ("top_app_store", r#"key:"app-store""#),
        // 首页轮播也有同名 key，右上按钮独有 label，轮播项使用 desc。
        ("top_migrate", r#"key:"replacement-assistant",label:"#),
        ("home_banner", "Object(c.jsx)(IB,{})"),
        ("home_cleaner", "Object(c.jsx)(VB,{})"),
        ("home_battery", "Object(c.jsx)($B,{})"),
        ("home_boot_boost", r#"key:"speedup""#),
        ("home_driver", r#"key:"driver""#),
        ("home_perf_mode", r#"NB.a["mode-list"]"#),
        ("tool_display", r#"value:"show""#),
        ("tool_cleaner", r#"value:"cleanup""#),
        ("tool_boot_boost", r#"value:"speedup""#),
    ];
    let mut cases = vec![
        UiConfig::all_keep(),
        UiConfig::all_remove(),
        UiConfig::recommended_remove(),
    ];
    for (key, _) in checks {
        let mut settings = serde_json::to_value(UiConfig::all_keep()).unwrap();
        settings[key] = "remove".into();
        cases.push(serde_json::from_value(settings).unwrap());
    }
    for ui in cases {
        let mut js = original.clone();
        let logs = web_a2::patch_main_js_bytes(&mut js, &ui).unwrap();
        let text = std::str::from_utf8(&js).unwrap();
        let options = serde_json::to_value(&ui).unwrap();
        let mut removed = 0;
        for (key, marker) in checks {
            let remove = options[key] == "remove";
            removed += usize::from(remove);
            assert_eq!(text.contains(marker), !remove, "{key} {ui:?}");
        }
        assert_eq!(logs.len(), removed);
        assert!(text.contains(r#"key:"replacement-assistant",desc:"#));
        assert_eq!(
            text.contains(r#"icon:"nav_right_service""#),
            !ui.top_migrate.is_remove()
        );
        assert_eq!(
            text.contains("const e=d.current;return Oi().then("),
            !ui.top_app_store.is_remove()
        );
        assert!(text.contains("()=>{d.current+=1;const e=f.current"));
        // 电池续航时间同步 useEffect 必须始终保留，只停用性能模式查询 Gh / Qh。
        assert!(
            text.contains("Object(a.useEffect)((()=>{x.current===f?k(d):x.current=f}),[d,s,n,f])")
        );
        assert_eq!(
            text.contains("Object(a.useEffect)((()=>{Gh((e=>{y(e.result)}"),
            !ui.home_perf_mode.is_remove()
        );
        assert_eq!(
            text.contains("return Qh().then("),
            !ui.home_perf_mode.is_remove()
        );
        for keep in [
            r#"key:"fileTrans""#,
            r#"key:"shareDesktop""#,
            r#"value:"osd""#,
            "osdPageRef",
            "get_show_clipboard_tray_btn",
            "register_mi_device_service_status_change",
            r#"value:"xiaomiNetworkModule""#,
            r#"value:"remoteControl""#,
            r#"value:"anomalyRepair""#,
            r#"value:"meetingAssistant""#,
        ] {
            assert!(text.contains(keep), "{keep}");
        }
        check_js(&js);
    }
}

#[test]
#[ignore = "需要 BETTERMIPC_SAMPLE_60247 原版文件及 Node.js"]
fn presets_osd_reapply_and_revert_on_a_private_copy() {
    let src = sample();
    let root = TempRoot::new("presets");
    let dir = root.0.join(VERSION);
    let files = CORE.into_iter().chain([
        "XiaomiPCManager.exe",
        "OSDLauncher.exe",
        "OSDUtility.exe",
        "XaAppStore.exe",
        "FixServiceTool.exe",
        r"Plugins\PluginNetProtect.dll",
        r"Plugins\PluginJunkCleaner.dll",
        "XiaomiClipboard.exe",
        r"MiSmartShare\micont_service.exe",
        r"MiSmartShare\MiSmartShareDLL.dll",
        r"MiSmartShare\MiDropShellExt.dll",
        r"MiSmartShare\handoff\handoff_svc.exe",
    ]);
    for file in files.clone() {
        fs::create_dir_all(dir.join(file).parent().unwrap()).unwrap();
        fs::copy(src.join(file), dir.join(file)).unwrap();
    }

    let mut osd_only = SlimmerConfig::all_keep();
    osd_only.services.osd = ServiceMode::RemoveB2;
    let mut keep_osd_settings = osd_only.clone();
    keep_osd_settings.services.osd = ServiceMode::DisableB1;
    let mut recommended = SlimmerConfig::recommended_remove();
    recommended.files_only = true;
    let mut initial = None;

    for mut cfg in [
        recommended.clone(),
        recommended.clone(),
        SlimmerConfig::conservative_hide(),
        keep_osd_settings,
        osd_only,
    ] {
        cfg.files_only = true;
        let logs = ops::apply_all(Some(&dir), &cfg, true).unwrap();
        let js = fs::read_to_string(dir.join(web_a2::MAIN_JS_REL)).unwrap();
        check_js(js.as_bytes());
        let removed = cfg.services.osd == ServiceMode::RemoveB2;
        for key in [
            r#"value:"osd""#,
            "Cb.Osd",
            "osd_icon.png",
            "OsdPage",
            "get_osd_caps_lock_enabled",
            "register_osd_num_lock_enabled",
            "set_osd_caps_lock_enabled",
        ] {
            assert_eq!(js.contains(key), !removed, "{key}");
        }
        for key in [
            "osdPageRef",
            "get_show_clipboard_tray_btn",
            "register_mi_device_service_status_change",
            r#"value:"anomalyRepair""#,
            r#"value:"meetingAssistant""#,
            r#"key:"fileTrans""#,
            r#"key:"shareDesktop""#,
        ] {
            assert!(js.contains(key), "{key}");
        }
        for file in ["OSDLauncher.exe", "OSDUtility.exe"] {
            assert_eq!(dir.join(file).is_file(), !removed);
        }
        let dll = fs::read(dir.join(wpf_a3::TARGET_DLL)).unwrap();
        let pe = PeInfo::parse(&dll).unwrap();
        assert_eq!(
            pe.sections.iter().filter(|s| s.name == ".bmipc").count(),
            usize::from(removed)
        );
        if cfg == recommended {
            assert_eq!(logs.iter().filter(|s| s.contains("IL 桩注入")).count(), 12);
            assert!(logs.iter().any(|s| s.contains("568px 同步收紧为 468px")));
            assert!(js.contains("Object(c.jsx)($B,{})"));
            assert!(!js.contains(r#"key:"driver""#));
            assert!(!dir.join("XaAppStore.exe").exists());
            assert!(!dir.join(r"MiSmartShare\handoff").exists());
            assert_eq!(
                services::load_state(&dir).source_version.as_deref(),
                Some(VERSION)
            );
            if let Some((previous_js, previous_dll)) = &initial {
                assert!(previous_js == &js && previous_dll == &dll);
            } else {
                initial = Some((js, dll));
            }
        } else if cfg.ui.cc_perf_mode == UiAction::Hide {
            assert!(js.contains(r#"key:"driver""#));
            assert!(logs.iter().any(|s| s.contains("Visibility=Collapsed")));
            assert!(dir.join(r"Plugins\PluginNetProtect.dll.disabled").is_file());
        }
        for file in [
            "XiaomiPCManager.exe",
            "XiaomiClipboard.exe",
            r"MiSmartShare\micont_service.exe",
            r"MiSmartShare\MiSmartShareDLL.dll",
            r"MiSmartShare\MiDropShellExt.dll",
        ] {
            assert!(
                fs::read(src.join(file)).unwrap() == fs::read(dir.join(file)).unwrap(),
                "{file}"
            );
        }
    }

    ops::revert_all(Some(&dir), true, true).unwrap();
    for file in files {
        assert!(
            fs::read(src.join(file)).unwrap() == fs::read(dir.join(file)).unwrap(),
            "{file}"
        );
        assert!(!backup::backup_path(&dir.join(file)).exists());
    }
    for file in [
        "dist/bettermipc.js",
        "dist/bettermipc.css",
        ".bettermipc-patches.json",
    ] {
        assert!(!dir.join(file).exists(), "{file}");
    }
}

#[test]
#[ignore = "需要 BETTERMIPC_SAMPLE_60247 原版文件"]
fn changed_baseline_cross_version_and_unknown_version_stop_before_writes() {
    let src = sample();
    let root = TempRoot::new("conflict");
    let dir = root.copy_core_47(&src);

    let mut cfg = SlimmerConfig::recommended_remove();
    cfg.files_only = true;
    let dll = dir.join(wpf_a3::TARGET_DLL);
    let mut bytes = fs::read(&dll).unwrap();
    bytes[0] ^= 1;
    fs::write(&dll, &bytes).unwrap();
    let err = ops::apply_all(Some(&dir), &cfg, true).unwrap_err();
    assert!(format!("{err:#}").contains("XiaomiPCManager.dll 与已验证的 6.0.2.47 原件不符"));
    for file in CORE {
        assert!(!backup::backup_path(&dir.join(file)).exists());
    }
    assert!(fs::read(&dll).unwrap() == bytes);
    for file in &CORE[..2] {
        assert!(fs::read(dir.join(file)).unwrap() == fs::read(src.join(file)).unwrap());
    }
    assert!(!dir.join(".bettermipc-patches.json").exists());
    assert!(!dir.join("dist/bettermipc.js").exists());

    // 即使 A3 结构一致，也不能把 6.0.2.47 原件放进 6.0.0.39 或 6.0.2.30 目录应用。
    for wrong_ver in ["6.0.0.39", "6.0.2.30"] {
        let wrong = root.0.join(wrong_ver);
        fs::create_dir_all(wrong.join("dist/static/js")).unwrap();
        for file in CORE {
            fs::copy(src.join(file), wrong.join(file)).unwrap();
        }
        assert!(web_a2::apply(&wrong, &cfg.ui).is_err(), "{wrong_ver}");
        assert!(
            wpf_a3::apply(&wrong, &cfg.ui, &cfg.services).is_err(),
            "{wrong_ver}"
        );
        assert!(!wrong.join(".bettermipc-patches.json").exists());
    }

    // 未知版本目录（6.0.2.48）即便是仅 A1 隐藏或仅 B2 也必须在写入前阻断。
    let unknown = root.0.join("6.0.2.48");
    fs::create_dir_all(unknown.join("dist")).unwrap();
    fs::copy(src.join("dist/index.html"), unknown.join("dist/index.html")).unwrap();
    fs::write(unknown.join("XaAppStore.exe"), b"unknown-store").unwrap();
    let mut hide_only = SlimmerConfig::all_keep();
    hide_only.files_only = true;
    hide_only.ui.home_banner = UiAction::Hide;
    let err_hide = ops::apply_all(Some(&unknown), &hide_only, true).unwrap_err();
    assert!(format!("{err_hide:#}").contains("不支持的小米电脑管家版本目录 6.0.2.48"));
    assert!(web_a1::apply(&unknown, &hide_only.ui).is_err());

    let mut b2_only = SlimmerConfig::all_keep();
    b2_only.files_only = true;
    b2_only.services.app_store_bundle = ServiceMode::RemoveB2;
    assert!(ops::apply_all(Some(&unknown), &b2_only, true).is_err());
    assert_eq!(
        fs::read(unknown.join("dist/index.html")).unwrap(),
        fs::read(src.join("dist/index.html")).unwrap()
    );
    assert_eq!(
        fs::read(unknown.join("XaAppStore.exe")).unwrap(),
        b"unknown-store"
    );
    assert!(!unknown.join(".bettermipc-patches.json").exists());
    assert!(!unknown.join("dist/bettermipc.js").exists());
    assert!(!backup::vault_root_for(&unknown).exists());
}

#[test]
#[ignore = "需要 BETTERMIPC_SAMPLE_60247 原版文件"]
fn upgrade_from_60230_shared_and_isolated_vaults_to_60247_migrates_choices_only() {
    let src = sample();

    // 场景 A：6.0.2.30 使用共享保险箱 _bettermipc_vault → 覆盖升级到 6.0.2.47（旧目录消失）
    {
        let root = TempRoot::new("upg30-shared");
        let v30 = root.0.join("6.0.2.30");
        fs::create_dir_all(v30.join("dist")).unwrap();
        fs::create_dir_all(v30.join("Plugins")).unwrap();
        fs::write(v30.join("XaAppStore.exe"), b"store-30").unwrap();
        fs::write(v30.join("Plugins/PluginNetProtect.dll"), b"net-30").unwrap();
        let mut cfg30 = SlimmerConfig::all_keep();
        cfg30.files_only = true;
        cfg30.ui.home_driver = UiAction::Remove;
        cfg30.services.app_store_bundle = ServiceMode::RemoveB2;
        cfg30.services.net_protect = ServiceMode::DisableB1;
        // 通过 B1/B2 应用（不需 6.0.2.30 样本，或若提供了 BETTERMIPC_SAMPLE_60230 也同样成立）
        let mut cfg30_b = cfg30.clone();
        cfg30_b.ui = UiConfig::all_keep();
        ops::apply_all(Some(&v30), &cfg30_b, true).unwrap();
        // 模拟带自定义 UI 选项的 applied_config.json（并置 lan_continuity_fix=true 验证迁移时强制关闭）
        let shared = backup::vault_root_for(&v30);
        let mut saved_with_cont = cfg30.clone();
        saved_with_cont.lan_continuity_fix = true;
        saved_with_cont
            .save_to_file(&shared.join("applied_config.json"))
            .unwrap();
        fs::rename(&v30, root.0.join("removed-30")).unwrap();

        let v47 = root.copy_core_47(&src);
        fs::write(v47.join("XaAppStore.exe"), b"store-47").unwrap();
        let st = ops::detect_status(Some(&v47)).unwrap();
        assert!(st.upgrade_required && st.applied_config.is_none() && !st.b1_b2_active);
        assert!(
            st.vault_warning
                .as_deref()
                .unwrap()
                .contains("6.0.2.30 → 6.0.2.47")
        );
        assert!(ops::apply_all(Some(&v47), &cfg30, true).is_err());
        assert!(ops::revert_all(Some(&v47), true, true).is_err());
        assert!(ops::preview_purge(Some(&v47)).is_err());

        let before = upgrade::inspect(Some(&v47), true).unwrap();
        assert_eq!(before.action, Some(Action::Isolate), "{}", before.summary());
        assert!(before.summary().contains("6.0.2.30 → 6.0.2.47"));
        upgrade::execute(Some(&v47), true, Action::Isolate, &before.confirmation).unwrap();

        let v47_vault = backup::vault_root_for(&v47);
        assert_eq!(v47_vault, root.0.join("_bettermipc_vault_6.0.2.47"));
        assert_eq!(
            fs::read(shared.join("files/XaAppStore.exe")).unwrap(),
            b"store-30"
        );

        let after = upgrade::inspect(Some(&v47), true).unwrap();
        assert!(after.blockers.is_empty() && after.action.is_none());
        assert_eq!(after.profiles.len(), 1);
        assert_eq!(after.profiles[0].source_version, "6.0.2.30");
        assert!(after.profiles[0].title().starts_with("6.0.2.30 · 覆盖后"));

        let migrated = upgrade::load_choices(Some(&v47), true, &after.profiles[0].id).unwrap();
        assert_eq!(migrated, cfg30);
        assert!(!migrated.lan_continuity_fix);
        assert_eq!(fs::read(v47.join("XaAppStore.exe")).unwrap(), b"store-47");

        ops::apply_all(Some(&v47), &migrated, true).unwrap();
        assert_eq!(
            fs::read(v47_vault.join("files/XaAppStore.exe")).unwrap(),
            b"store-47"
        );
        assert_eq!(
            fs::read(shared.join("files/XaAppStore.exe")).unwrap(),
            b"store-30"
        );
        ops::revert_all(Some(&v47), true, true).unwrap();
        assert_eq!(fs::read(v47.join("XaAppStore.exe")).unwrap(), b"store-47");
    }

    // 场景 B：6.0.0.39 → 6.0.2.30（已启用独立保险箱 _bettermipc_vault_6.0.2.30）→ 覆盖升级到 6.0.2.47
    if let Some(sample30) = std::env::var_os("BETTERMIPC_SAMPLE_60230") {
        let src30 = PathBuf::from(sample30);
        let root = TempRoot::new("upg30-isolated");
        let v39 = root.0.join("6.0.0.39");
        fs::create_dir_all(v39.join("dist")).unwrap();
        fs::write(v39.join("dist/index.html"), b"<html><body>39</body></html>").unwrap();
        fs::write(v39.join("XaAppStore.exe"), b"store-39").unwrap();
        let mut cfg39 = SlimmerConfig::all_keep();
        cfg39.files_only = true;
        cfg39.ui.home_banner = UiAction::Hide;
        cfg39.services.app_store_bundle = ServiceMode::RemoveB2;
        ops::apply_all(Some(&v39), &cfg39, true).unwrap();

        let v30 = root.0.join("6.0.2.30");
        fs::create_dir_all(v30.join("dist/static/js")).unwrap();
        for rel in CORE {
            fs::copy(src30.join(rel), v30.join(rel)).unwrap();
        }
        fs::write(v30.join("XaAppStore.exe"), b"store-30").unwrap();
        let r30 = upgrade::inspect(Some(&v30), true).unwrap();
        assert_eq!(r30.action, Some(Action::Isolate), "{}", r30.summary());
        upgrade::execute(Some(&v30), true, Action::Isolate, &r30.confirmation).unwrap();
        let iso30 = backup::vault_root_for(&v30);
        assert_eq!(iso30, root.0.join("_bettermipc_vault_6.0.2.30"));

        let mut cfg30 = SlimmerConfig::all_keep();
        cfg30.files_only = true;
        cfg30.ui.home_cleaner = UiAction::Remove;
        cfg30.services.app_store_bundle = ServiceMode::RemoveB2;
        ops::apply_all(Some(&v30), &cfg30, true).unwrap();

        // 也验证在 6.0.2.30 独立保险箱上可执行 Prepare 升级前快照
        let prep30 = upgrade::inspect(Some(&v30), true).unwrap();
        assert_eq!(prep30.action, Some(Action::Prepare), "{}", prep30.summary());

        // 直接覆盖安装 6.0.2.47（此时共享库属 6.0.0.39，独立库 _bettermipc_vault_6.0.2.30 属 6.0.2.30）
        let v47 = root.copy_core_47(&src);
        fs::write(v47.join("XaAppStore.exe"), b"store-47").unwrap();
        let st47 = ops::detect_status(Some(&v47)).unwrap();
        assert!(st47.upgrade_required);
        assert!(
            st47.vault_warning
                .as_deref()
                .unwrap()
                .contains("6.0.2.30 → 6.0.2.47"),
            "必须优先识别 6.0.2.30 独立保险箱而非回落到 6.0.0.39 共享库：{:?}",
            st47.vault_warning
        );
        assert!(ops::apply_all(Some(&v47), &cfg30, true).is_err());
        assert!(ops::revert_all(Some(&v47), true, true).is_err());

        let r47 = upgrade::inspect(Some(&v47), true).unwrap();
        assert_eq!(r47.action, Some(Action::Isolate), "{}", r47.summary());
        assert!(r47.summary().contains("_bettermipc_vault_6.0.2.30"));
        assert!(r47.summary().contains("6.0.2.30 → 6.0.2.47"));
        upgrade::execute(Some(&v47), true, Action::Isolate, &r47.confirmation).unwrap();
        assert_eq!(
            backup::vault_root_for(&v47),
            root.0.join("_bettermipc_vault_6.0.2.47")
        );

        let after47 = upgrade::inspect(Some(&v47), true).unwrap();
        assert!(after47.blockers.is_empty() && after47.action.is_none());
        let p30 = after47
            .profiles
            .iter()
            .find(|p| p.source_version == "6.0.2.30")
            .expect("应列出 6.0.2.30 快照");
        let p39 = after47
            .profiles
            .iter()
            .find(|p| p.source_version == "6.0.0.39")
            .expect("也应保留历史 6.0.0.39 快照");
        assert_eq!(
            upgrade::load_choices(Some(&v47), true, &p30.id).unwrap(),
            cfg30
        );
        assert_eq!(
            upgrade::load_choices(Some(&v47), true, &p39.id).unwrap(),
            cfg39
        );
        assert_eq!(fs::read(v47.join("XaAppStore.exe")).unwrap(), b"store-47");
        assert_eq!(
            fs::read(iso30.join("files/XaAppStore.exe")).unwrap(),
            b"store-30"
        );
        assert_eq!(
            fs::read(root.0.join("_bettermipc_vault/files/XaAppStore.exe")).unwrap(),
            b"store-39"
        );
    }
}

#[test]
#[ignore = "需要 BETTERMIPC_SAMPLE_60247 原版文件"]
fn prepare_revert_switch_vault_60230_to_60247_and_unknown_source_isolation() {
    let src = sample();

    // 场景 1：6.0.2.30 升级前保存快照 → 完整还原 → 安装 6.0.2.47 → SwitchVault → 载入 6.0.2.30 选择
    {
        let root = TempRoot::new("prep-switch-30-47");
        let v30 = root.0.join("6.0.2.30");
        fs::create_dir_all(v30.join("dist")).unwrap();
        fs::write(v30.join("XaAppStore.exe"), b"store-30").unwrap();
        let mut cfg30 = SlimmerConfig::all_keep();
        cfg30.files_only = true;
        cfg30.services.app_store_bundle = ServiceMode::RemoveB2;
        ops::apply_all(Some(&v30), &cfg30, true).unwrap();

        let prep = upgrade::inspect(Some(&v30), true).unwrap();
        assert_eq!(prep.action, Some(Action::Prepare), "{}", prep.summary());
        upgrade::execute(Some(&v30), true, Action::Prepare, &prep.confirmation).unwrap();
        ops::revert_all(Some(&v30), true, true).unwrap();
        assert_eq!(fs::read(v30.join("XaAppStore.exe")).unwrap(), b"store-30");

        let v47 = root.copy_core_47(&src);
        let check = upgrade::inspect(Some(&v47), true).unwrap();
        assert_eq!(
            check.action,
            Some(Action::SwitchVault),
            "{}",
            check.summary()
        );
        upgrade::execute(Some(&v47), true, Action::SwitchVault, &check.confirmation).unwrap();
        let after = upgrade::inspect(Some(&v47), true).unwrap();
        assert!(after.blockers.is_empty() && after.action.is_none());
        assert_eq!(after.profiles.len(), 1);
        assert!(after.profiles[0].before_install);
        assert_eq!(after.profiles[0].source_version, "6.0.2.30");
        assert_eq!(
            upgrade::load_choices(Some(&v47), true, &after.profiles[0].id).unwrap(),
            cfg30
        );
    }

    // 场景 2：6.0.0.39 跨两代直接升级到 6.0.2.47
    {
        let root = TempRoot::new("direct-39-47");
        let v39 = root.0.join("6.0.0.39");
        fs::create_dir_all(v39.join("dist")).unwrap();
        fs::write(v39.join("dist/index.html"), b"<html><body>39</body></html>").unwrap();
        fs::write(v39.join("XaAppStore.exe"), b"store-39").unwrap();
        let mut cfg39 = SlimmerConfig::all_keep();
        cfg39.files_only = true;
        cfg39.ui.home_banner = UiAction::Hide;
        cfg39.services.app_store_bundle = ServiceMode::RemoveB2;
        ops::apply_all(Some(&v39), &cfg39, true).unwrap();

        let v47 = root.copy_core_47(&src);
        let check = upgrade::inspect(Some(&v47), true).unwrap();
        assert_eq!(check.action, Some(Action::Isolate), "{}", check.summary());
        assert!(check.summary().contains("6.0.0.39 → 6.0.2.47"));
        upgrade::execute(Some(&v47), true, Action::Isolate, &check.confirmation).unwrap();
        let after = upgrade::inspect(Some(&v47), true).unwrap();
        assert_eq!(after.profiles.len(), 1);
        assert_eq!(after.profiles[0].source_version, "6.0.0.39");
        assert_eq!(
            upgrade::load_choices(Some(&v47), true, &after.profiles[0].id).unwrap(),
            cfg39
        );
    }

    // 场景 3：来源未知的共享保险箱在 6.0.2.47 上必须归档至 unknown 且不迁移配置
    {
        let root = TempRoot::new("unknown-47");
        let v47 = root.copy_core_47(&src);
        let mut cfg = SlimmerConfig::all_keep();
        cfg.files_only = true;
        cfg.save_to_file(&root.0.join("_bettermipc_vault/applied_config.json"))
            .unwrap();
        assert!(ops::detect_status(Some(&v47)).unwrap().upgrade_required);
        let check = upgrade::inspect(Some(&v47), true).unwrap();
        assert_eq!(check.action, Some(Action::Isolate), "{}", check.summary());
        assert!(check.profiles.is_empty());
        upgrade::execute(Some(&v47), true, Action::Isolate, &check.confirmation).unwrap();
        assert!(root.0.join("_bettermipc_upgrades/unknown").is_dir());
        assert!(
            upgrade::inspect(Some(&v47), true)
                .unwrap()
                .profiles
                .is_empty()
        );
    }
}

#[cfg(windows)]
#[test]
#[ignore = "需要 BETTERMIPC_SAMPLE_60247 原版文件（真实句柄占用阻断与解锁后完整闭环）"]
fn real_60247_locked_plugins_data_rubbish_db_blocks_apply_with_zero_side_effects() {
    use std::os::windows::fs::OpenOptionsExt;

    let src = sample();
    let root = TempRoot::new("locked-47");
    let dir = root.copy_core_47(&src);

    let extra_files = [
        "XiaomiPCManager.exe",
        "OSDLauncher.exe",
        "OSDUtility.exe",
        "XaAppStore.exe",
        r"Plugins\PluginJunkCleaner.dll",
        r"Plugins\data\bc40176faf25412aba25222375892f17",
        r"Plugins\data\rubbish.dat",
        r"Plugins\data\rubbish.db",
        r"Plugins\data\rubbish_template.db",
    ];
    for rel in extra_files {
        fs::create_dir_all(dir.join(rel).parent().unwrap()).unwrap();
        fs::copy(src.join(rel), dir.join(rel)).unwrap();
    }

    // 将副本 rubbish.db 截为实机运行时大小 1,413,120 字节并持有允许读写、禁止删除的真实 Windows 句柄
    let db_path = dir.join(r"Plugins\data\rubbish.db");
    let live_db_bytes = {
        let mut raw = fs::read(&db_path).unwrap();
        raw.truncate(1_413_120);
        fs::write(&db_path, &raw).unwrap();
        raw
    };
    let lock_rw = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(1 | 2)
        .open(&db_path)
        .unwrap();

    let mut cfg = SlimmerConfig::recommended_remove();
    cfg.files_only = true;
    let err = ops::apply_all(Some(&dir), &cfg, true).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains(r"Plugins\data\rubbish.db"), "{msg}");
    assert!(
        !msg.contains("--kill-resident") && !msg.contains("结束所列进程"),
        "离线占用提示不应建议结束系统进程: {msg}"
    );

    // 确认在 file_plan.commit() 之前中止，A1/A2/A3、Plugins\data 与保险箱全部零改动
    for file in CORE {
        assert_eq!(
            fs::read(dir.join(file)).unwrap(),
            fs::read(src.join(file)).unwrap(),
            "阻断时 {file} 必须保持原样"
        );
        assert!(!backup::backup_path(&dir.join(file)).exists());
    }
    assert!(!dir.join(".bettermipc-patches.json").exists());
    assert!(!dir.join("dist/bettermipc.js").exists());
    assert!(!backup::vault_root_for(&dir).exists());
    for name in [
        "bc40176faf25412aba25222375892f17",
        "rubbish.dat",
        "rubbish.db",
        "rubbish_template.db",
    ] {
        assert!(dir.join(r"Plugins\data").join(name).is_file(), "{name}");
    }
    drop(lock_rw);

    // 解锁后应用与完整还原均闭环成功，且保留运行时 1,413,120 字节 rubbish.db
    ops::apply_all(Some(&dir), &cfg, true).unwrap();
    assert!(!dir.join(r"Plugins\data").exists());
    ops::revert_all(Some(&dir), true, true).unwrap();
    assert_eq!(fs::read(&db_path).unwrap(), live_db_bytes);
    for file in CORE {
        assert_eq!(
            fs::read(dir.join(file)).unwrap(),
            fs::read(src.join(file)).unwrap()
        );
    }
}

#[cfg(windows)]
#[test]
#[ignore = "需要 BETTERMIPC_SAMPLE_60247 原版文件（旧版半移入真实恢复、保险箱锁零改动与拒绝冲突回归）"]
fn real_60247_old_demo_partial_move_recovery_rejects_locks_and_conflicts_and_recovers_losslessly() {
    use std::os::windows::fs::OpenOptionsExt;

    let src = sample();
    let root = TempRoot::new("partial-rec-47");
    let dir = root.copy_core_47(&src);

    let extra_files = [
        "XiaomiPCManager.exe",
        "OSDLauncher.exe",
        "OSDUtility.exe",
        "XaAppStore.exe",
        "FixServiceTool.exe",
        r"Plugins\PluginJunkCleaner.dll",
        r"Plugins\data\bc40176faf25412aba25222375892f17",
        r"Plugins\data\rubbish.dat",
        r"Plugins\data\rubbish.db",
        r"Plugins\data\rubbish_template.db",
    ];
    for rel in extra_files {
        fs::create_dir_all(dir.join(rel).parent().unwrap()).unwrap();
        fs::copy(src.join(rel), dir.join(rel)).unwrap();
    }

    // 模拟实机运行后的动态 rubbish.db（1,413,120 字节 != 出厂 8,773,632 字节）
    let live_db_path = dir.join(r"Plugins\data\rubbish.db");
    let live_db_bytes = {
        let mut raw = fs::read(&live_db_path).unwrap();
        raw.truncate(1_413_120);
        fs::write(&live_db_path, &raw).unwrap();
        raw
    };

    let mut cfg = SlimmerConfig::recommended_remove();
    cfg.files_only = true;
    ops::apply_all(Some(&dir), &cfg, true).unwrap();

    // 精确重构旧版 Demo 在 rubbish.db 占用中断后的现场：
    // 1. 保险箱 files\Plugins\data 包含全部 4 份文件（其中 rubbish.db = 1,413,120 B），但从 vaulted_version_paths 除名；
    // 2. 现用 Plugins\data 仅剩 rubbish.db（1,413,120 B）和 rubbish_template.db，缺失 marker 和 rubbish.dat；
    // 3. pending_ops 为空，其余 B2 备份均已正常登记。
    let vault = backup::vault_root_for(&dir);
    let vault_data = vault.join(r"files\Plugins\data");
    let live_data = dir.join(r"Plugins\data");
    fs::create_dir_all(&live_data).unwrap();
    fs::copy(vault_data.join("rubbish.db"), live_data.join("rubbish.db")).unwrap();
    fs::copy(
        vault_data.join("rubbish_template.db"),
        live_data.join("rubbish_template.db"),
    )
    .unwrap();
    let mut state = services::load_state(&dir);
    state
        .vaulted_version_paths
        .retain(|p| !p.replace('/', "\\").eq_ignore_ascii_case(r"Plugins\data"));
    state.pending_ops.clear();
    let expected_registered = state.vaulted_version_paths.len();
    assert!(expected_registered >= 5);
    fs::write(
        vault.join("service_prune_state.json"),
        serde_json::to_vec_pretty(&state).unwrap(),
    )
    .unwrap();

    // 1. detect_status 传递 partial_recovery_available=true；普通 apply 与 revert 仍拦截且绝不自动修复
    let st = ops::detect_status(Some(&dir)).unwrap();
    assert!(st.partial_recovery_available);
    let warn = st.vault_warning.as_deref().unwrap();
    assert!(warn.contains("预览修复") && warn.contains("确认修复"));
    assert!(ops::apply_all(Some(&dir), &cfg, true).is_err());
    assert!(ops::revert_all(Some(&dir), true, true).is_err());
    assert!(!live_data.join("bc40176faf25412aba25222375892f17").exists());
    assert!(!live_data.join("rubbish.dat").exists());

    // 2. 只读预览通过，精准识别 2 项缺失静态文件与 2 项保留现用文件
    let plan = ops::preview_partial_vault_recovery(Some(&dir), true)
        .unwrap()
        .expect("应生成可确认的无损恢复计划");
    assert_eq!(plan.restore_count(), 2);
    assert_eq!(plan.keep_count(), 2);
    assert_eq!(plan.registered_vault_count, expected_registered);

    // 3. 验收返修核心回归：持有保险箱 files\Plugins\data\rubbish.db 读句柄 share=3 时确认必须零改动失败
    let vault_lock = fs::OpenOptions::new()
        .read(true)
        .share_mode(1 | 2)
        .open(vault_data.join("rubbish.db"))
        .unwrap();
    let lock_err = ops::confirm_partial_vault_recovery(&plan, true).unwrap_err();
    assert!(
        format!("{lock_err:#}").contains("正被占用"),
        "保险箱重复副本被占用时必须中止: {lock_err:#}"
    );
    assert!(
        !live_data.join("bc40176faf25412aba25222375892f17").exists()
            && !live_data.join("rubbish.dat").exists(),
        "探测失败时不得先写入现用目录"
    );
    for name in [
        "bc40176faf25412aba25222375892f17",
        "rubbish.dat",
        "rubbish.db",
        "rubbish_template.db",
    ] {
        assert!(
            vault_data.join(name).is_file(),
            "保险箱被占用时绝不可删半原备份文件 {name}"
        );
    }
    drop(vault_lock);
    assert_eq!(
        ops::preview_partial_vault_recovery(Some(&dir), true)
            .unwrap()
            .unwrap(),
        plan,
        "释放保险箱锁后下一次预览必须依然完好可用"
    );

    // 4. 负例：现用 rubbish.db 内容冲突 -> 拒绝并保留双方
    let mut mutated = live_db_bytes.clone();
    mutated[0] ^= 0xFF;
    fs::write(&live_db_path, &mutated).unwrap();
    assert!(ops::preview_partial_vault_recovery(Some(&dir), true).is_err());
    assert!(ops::confirm_partial_vault_recovery(&plan, true).is_err());
    assert_eq!(fs::read(&live_db_path).unwrap(), mutated);
    assert_eq!(
        fs::read(vault_data.join("rubbish.db")).unwrap(),
        live_db_bytes
    );
    fs::write(&live_db_path, &live_db_bytes).unwrap();

    // 5. 负例：额外文件（rubbish.db-wal）、其他孤儿、残缺备份均拒绝
    fs::write(live_data.join("rubbish.db-wal"), b"wal").unwrap();
    assert!(ops::preview_partial_vault_recovery(Some(&dir), true).is_err());
    fs::remove_file(live_data.join("rubbish.db-wal")).unwrap();

    fs::write(vault.join("files/OtherOrphan.dll"), b"x").unwrap();
    assert!(ops::preview_partial_vault_recovery(Some(&dir), true).is_err());
    fs::remove_file(vault.join("files/OtherOrphan.dll")).unwrap();

    let tmp_dat = root.0.join("hold_rubbish.dat");
    fs::rename(vault_data.join("rubbish.dat"), &tmp_dat).unwrap();
    assert!(ops::preview_partial_vault_recovery(Some(&dir), true).is_err());
    fs::rename(&tmp_dat, vault_data.join("rubbish.dat")).unwrap();

    // 6. 正式显式确认执行无损恢复：只修复半移入，不改动其余已登记备份与 A 层，保留 1,413,120 B rubbish.db
    let logs = ops::confirm_partial_vault_recovery(&plan, true).unwrap();
    assert!(logs.iter().any(|l| l.contains("无损补回")));
    assert_eq!(
        fs::read(live_data.join("bc40176faf25412aba25222375892f17")).unwrap(),
        fs::read(src.join(r"Plugins\data\bc40176faf25412aba25222375892f17")).unwrap()
    );
    assert_eq!(
        fs::read(live_data.join("rubbish.dat")).unwrap(),
        fs::read(src.join(r"Plugins\data\rubbish.dat")).unwrap()
    );
    assert_eq!(fs::read(&live_db_path).unwrap(), live_db_bytes);
    assert!(!vault_data.exists());
    assert!(!vault.join("_recovery_staging").exists());
    assert_eq!(
        services::load_state(&dir).vaulted_version_paths.len(),
        expected_registered,
        "无损修复绝不可触发全量还原或改动其余已登记备份"
    );
    assert!(!dir.join("XaAppStore.exe").exists());
    assert!(
        !ops::detect_status(Some(&dir))
            .unwrap()
            .partial_recovery_available
    );

    // 7. 修复后标准完整还原恢复全部文件且保留 1,413,120 B 动态数据库
    ops::revert_all(Some(&dir), true, true).unwrap();
    assert!(dir.join("XaAppStore.exe").is_file());
    assert_eq!(fs::read(&live_db_path).unwrap(), live_db_bytes);
    for file in CORE {
        assert_eq!(
            fs::read(dir.join(file)).unwrap(),
            fs::read(src.join(file)).unwrap()
        );
    }
}

mod common;

#[test]
#[ignore = "需要 BETTERMIPC_SAMPLE_60039 和 BETTERMIPC_SAMPLE_60247 两份解包原件"]
fn upgrade_from_60039_preserves_originals_and_resets_optional_switches() {
    let src = common::sample_60039();
    process::verify_product(&src).unwrap();
    process::require_copy(&src).unwrap();
    for rel in PROTECTED_RELATIVE_FILES {
        assert!(src.join(rel).is_file(), "6.0.0.39 核心文件缺失：{rel}");
    }

    let root = TempRoot::new("upg39-real");
    let old = root.0.join("6.0.0.39");
    let host = "XiaomiPcHost.exe";
    let gesture = "Plugins/PluginGesture.dll";
    let files = CORE.into_iter().chain([host, gesture, "XiaomiHost.exe"]);
    for rel in files.clone() {
        let dst = old.join(rel);
        fs::create_dir_all(dst.parent().unwrap()).unwrap();
        fs::copy(src.join(rel), dst).unwrap();
    }
    let mut cfg = SlimmerConfig::all_keep();
    cfg.files_only = true;
    cfg.ui.home_banner = UiAction::Hide;
    cfg.background_opt.disable_pchost = true;
    cfg.background_opt.disable_gesture = true;
    ops::apply_all(Some(&old), &cfg, true).unwrap();
    let vault = backup::vault_root_for(&old);
    let saved = vault.join("files").join(host);
    let check_saved = || {
        assert!(fs::read(&saved).unwrap() == fs::read(src.join(host)).unwrap());
        assert!(!old.join(host).exists() && !old.join(gesture).exists());
        assert!(
            fs::read(old.join("XiaomiHost.exe")).unwrap()
                == fs::read(src.join("XiaomiHost.exe")).unwrap()
        );
    };
    check_saved();
    let target = root.copy_core_47(&sample());
    assert!(ops::apply_all(Some(&target), &cfg, true).is_err());
    assert!(ops::revert_all(Some(&target), true, true).is_err());
    assert!(ops::preview_purge(Some(&target)).is_err());
    let plan = upgrade::inspect(Some(&target), true).unwrap();
    assert_eq!(plan.action, Some(Action::Isolate), "{}", plan.summary());
    upgrade::execute(Some(&target), true, Action::Isolate, &plan.confirmation).unwrap();
    assert_ne!(vault, backup::vault_root_for(&target));
    let after = upgrade::inspect(Some(&target), true).unwrap();
    let profile = after
        .profiles
        .iter()
        .find(|p| p.source_version == "6.0.0.39")
        .unwrap();
    let migrated = upgrade::load_choices(Some(&target), true, &profile.id).unwrap();
    assert_eq!(cfg.ui, migrated.ui);
    assert_eq!(cfg.services, migrated.services);
    assert!(!migrated.background_opt.any_active() && !migrated.lan_continuity_fix);
    ops::apply_all(Some(&target), &migrated, true).unwrap();
    ops::revert_all(Some(&target), true, true).unwrap();
    check_saved();
    ops::revert_all(Some(&old), true, true).unwrap();
    for rel in files {
        assert!(
            fs::read(old.join(rel)).unwrap() == fs::read(src.join(rel)).unwrap(),
            "{rel}"
        );
    }
    for rel in CORE {
        assert!(
            fs::read(target.join(rel)).unwrap() == fs::read(sample().join(rel)).unwrap(),
            "{rel}"
        );
    }
}
