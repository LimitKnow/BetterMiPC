//! 只读 BETTERMIPC_SAMPLE_60230。写入范围限定为独立的临时副本。
use bettermipc::config::{ServiceMode, SlimmerConfig, UiAction, UiConfig};
use bettermipc::infra::{backup, pe::PeInfo, process};
use bettermipc::ops;
use bettermipc::patches::{services, web_a2, wpf_a3};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const VERSION: &str = "6.0.2.30";
const CORE: [&str; 3] = ["dist/index.html", web_a2::MAIN_JS_REL, wpf_a3::TARGET_DLL];

fn sample() -> PathBuf {
    let path = PathBuf::from(
        std::env::var_os("BETTERMIPC_SAMPLE_60230").expect("请指定解包后的 6.0.2.30 原始版本目录"),
    );
    assert_eq!(path.file_name().unwrap(), VERSION);
    path
}

// 只检查语法，不执行厂商 JS。
fn check_js(data: &[u8]) {
    let mut child = Command::new("node")
        .args(["--check", "-"])
        .stdin(Stdio::piped())
        .spawn()
        .expect("需要 Node.js");
    child.stdin.take().unwrap().write_all(data).unwrap();
    assert!(child.wait().unwrap().success());
}

#[test]
#[ignore = "需要 6.0.2.30 签名样本和 Windows 信任链"]
fn verified_sample_is_not_a_registered_install() {
    let dir = sample();
    process::verify_product(&dir).unwrap();
    process::require_copy(&dir).unwrap();
    assert!(process::require_install(&dir, false).is_err());
    let (found, _) = process::detect_versions(dir.parent().unwrap()).unwrap();
    assert_eq!(found, dir);
}

#[test]
#[ignore = "需要 6.0.2.30 原版 main.js 和 Node.js"]
fn web_controls_are_independent_and_parseable() {
    let original = fs::read(sample().join(web_a2::MAIN_JS_REL)).unwrap();
    let checks = [
        ("nav_feedback", "lv.ServiceAndFeedback"),
        ("top_app_store", r#"key:"app-store""#),
        // 首页轮播也有同名 key，右上按钮独有 label，轮播项使用 desc。
        ("top_migrate", r#"key:"replacement-assistant",label:"#),
        ("home_banner", "Object(c.jsx)(MB,{})"),
        ("home_cleaner", "Object(c.jsx)(DB,{})"),
        ("home_battery", "Object(c.jsx)(KB,{})"),
        ("home_boot_boost", r#"key:"speedup""#),
        ("home_driver", r#"key:"driver""#),
        ("home_perf_mode", r#"_B.a["mode-list"]"#),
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
            text.contains("const e=d.current;return ki().then("),
            !ui.top_app_store.is_remove()
        );
        assert!(text.contains("()=>{d.current+=1;const e=f.current"));
        assert_eq!(
            text.contains("Object(a.useEffect)((()=>{Zh((e=>{v(e.result)}"),
            !ui.home_perf_mode.is_remove()
        );
        for keep in [
            r#"key:"fileTrans""#,
            r#"key:"shareDesktop""#,
            r#"value:"osd""#,
            "osdPageRef",
        ] {
            assert!(text.contains(keep), "{keep}");
        }
        check_js(&js);
    }
}

#[test]
#[ignore = "需要 6.0.2.30 原版文件及 Node.js"]
fn presets_osd_and_revert_on_a_private_copy() {
    let src = sample();
    let root = std::env::temp_dir().join(format!("bm60230-presets-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let dir = root.join(VERSION);
    fs::create_dir_all(dir.join("dist/static/js")).unwrap();
    let files = CORE.into_iter().chain([
        "XiaomiPCManager.exe",
        "OSDLauncher.exe",
        "OSDUtility.exe",
        "XiaomiClipboard.exe",
        "MiSmartShare/micont_service.exe",
        "MiSmartShare/MiSmartShareDLL.dll",
    ]);
    for file in files.clone() {
        fs::create_dir_all(dir.join(file).parent().unwrap()).unwrap();
        fs::copy(src.join(file), dir.join(file)).unwrap();
    }
    let mut osd = SlimmerConfig::all_keep();
    osd.services.osd = ServiceMode::RemoveB2;
    let mut keep_settings = osd.clone();
    keep_settings.services.osd = ServiceMode::DisableB1;
    let mut recommended = SlimmerConfig::recommended_remove();
    recommended.files_only = true;
    let mut initial = None;
    for mut cfg in [
        recommended.clone(),
        recommended.clone(),
        SlimmerConfig::conservative_hide(),
        keep_settings,
        osd,
    ] {
        cfg.files_only = true;
        let logs = ops::apply_all(Some(&dir), &cfg, true).unwrap();
        let js = fs::read_to_string(dir.join(web_a2::MAIN_JS_REL)).unwrap();
        check_js(js.as_bytes());
        let removed = cfg.services.osd == ServiceMode::RemoveB2;
        for key in [
            r#"value:"osd""#,
            "jb.Osd",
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
            assert!(js.contains("Object(c.jsx)(KB,{})"));
            assert!(!js.contains(r#"key:"driver""#));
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
        }
        for file in [
            "XiaomiPCManager.exe",
            "XiaomiClipboard.exe",
            "MiSmartShare/micont_service.exe",
            "MiSmartShare/MiSmartShareDLL.dll",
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
    fs::remove_dir_all(root).unwrap();
}

#[test]
#[ignore = "需要 6.0.2.30 原版文件"]
fn changed_dll_and_cross_version_inputs_stop_before_writes() {
    let src = sample();
    let root = std::env::temp_dir().join(format!("bm60230-conflict-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let dir = root.join(VERSION);
    fs::create_dir_all(dir.join("dist/static/js")).unwrap();
    for file in CORE {
        fs::copy(src.join(file), dir.join(file)).unwrap();
    }

    let mut cfg = SlimmerConfig::recommended_remove();
    cfg.files_only = true;
    let dll = dir.join(wpf_a3::TARGET_DLL);
    let mut bytes = fs::read(&dll).unwrap();
    bytes[0] ^= 1;
    fs::write(&dll, &bytes).unwrap();
    let err = ops::apply_all(Some(&dir), &cfg, true).unwrap_err();
    assert!(format!("{err:#}").contains("XiaomiPCManager.dll 与已验证的 6.0.2.30 原件不符"));
    for file in CORE {
        assert!(!backup::backup_path(&dir.join(file)).exists());
    }
    assert!(fs::read(&dll).unwrap() == bytes);
    for file in &CORE[..2] {
        assert!(fs::read(dir.join(file)).unwrap() == fs::read(src.join(file)).unwrap());
    }
    assert!(!dir.join(".bettermipc-patches.json").exists());
    assert!(!dir.join("dist/bettermipc.js").exists());

    // 即使 A3 的结构与旧版相同，也不能在旧目录应用新版的原件。
    let old = root.join("6.0.0.39");
    fs::create_dir_all(old.join("dist/static/js")).unwrap();
    for file in CORE {
        fs::copy(src.join(file), old.join(file)).unwrap();
    }
    assert!(web_a2::apply(&old, &cfg.ui).is_err());
    assert!(wpf_a3::apply(&old, &cfg.ui, &cfg.services).is_err());
    assert!(!old.join(".bettermipc-patches.json").exists());
    fs::remove_dir_all(root).unwrap();
}
