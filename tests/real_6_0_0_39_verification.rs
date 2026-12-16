use bettermipc::config::{ServiceConfig, ServiceMode, SlimmerConfig, UiAction, UiConfig};
use bettermipc::infra::pe::PeInfo;
use bettermipc::ops;
use bettermipc::patches::{web_a2, wpf_a3};
use std::fs;
use std::path::{Path, PathBuf};

const REAL_V6_DIR: &str = r"C:\Program Files\MI\XiaomiPCManager\6.0.0.39";

fn real_v6_exists() -> bool {
    Path::new(REAL_V6_DIR).join("XiaomiPCManager.dll").is_file()
        && Path::new(REAL_V6_DIR)
            .join("dist/static/js/main.js")
            .is_file()
}

fn read_factory_file(rel: &str) -> Vec<u8> {
    let base = Path::new(REAL_V6_DIR).join(rel);
    let mut bak_os = base.as_os_str().to_os_string();
    bak_os.push(".orig.bak");
    let bak = PathBuf::from(bak_os);
    if bak.is_file() {
        fs::read(bak).unwrap()
    } else {
        fs::read(base).unwrap()
    }
}

#[test]
#[ignore = "需要本机小米电脑管家 6.0.0.39 的原版 main.js 和 DLL"]
fn osd_only_switches_remove_the_page_and_restore_original_files() {
    let root = std::env::temp_dir().join(format!("bm_osd_{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let dir = root.join("6.0.0.39");
    let js = dir.join(web_a2::MAIN_JS_REL);
    fs::create_dir_all(js.parent().unwrap()).unwrap();
    let original = read_factory_file(web_a2::MAIN_JS_REL);
    fs::write(&js, &original).unwrap();
    let dll = dir.join(wpf_a3::TARGET_DLL);
    let pristine_dll = read_factory_file(wpf_a3::TARGET_DLL);
    fs::write(&dll, &pristine_dll).unwrap();
    let files = ["OSDLauncher.exe", "OSDUtility.exe"];
    for name in files {
        fs::write(dir.join(name), name).unwrap();
    }
    let mut cfg = SlimmerConfig::all_keep();
    cfg.files_only = true;
    for mode in [
        ServiceMode::RemoveB2,
        ServiceMode::RemoveB2,
        ServiceMode::DisableB1,
        ServiceMode::RemoveB2,
        ServiceMode::Keep,
        ServiceMode::RemoveB2,
    ] {
        cfg.services.osd = mode;
        let logs = ops::apply_all(Some(&dir), &cfg, true).unwrap();
        let after = fs::read_to_string(&js).unwrap();
        let removed = mode == ServiceMode::RemoveB2;
        assert_eq!(web_a2::is_patched(&dir), removed);
        for name in files {
            assert_eq!(dir.join(name).exists(), !removed);
        }
        if removed {
            assert!(logs.iter().any(|l| l.contains("OSD 设置")));
            assert!(logs.iter().any(|l| l.contains("TryHandleOsdRequest")));
            assert_eq!(logs.iter().filter(|l| l.contains("IL 桩注入")).count(), 1);
            for dropped in [
                r#"value:"osd""#,
                r#"e.Osd="osd""#,
                "ob.Osd",
                "osd_icon.png",
                "OsdPage",
                "get_osd_caps_lock_enabled",
                "set_osd_caps_lock_enabled",
                "register_osd_caps_lock_enabled",
                "get_osd_num_lock_enabled",
                "set_osd_num_lock_enabled",
                "register_osd_num_lock_enabled",
            ] {
                assert!(!after.contains(dropped), "残留 {dropped}");
            }
            for keep in [
                r#"value:"meetingAssistant""#,
                r#"value:"anomalyRepair""#,
                r#"value:"show""#,
                r#"value:"cleanup""#,
                r#"value:"speedup""#,
                r#"value:"fileTrans""#,
                r#"value:"shareDesktop""#,
                "osdPageRef",
                "register_mi_device_service_status_change",
                "get_show_clipboard_tray_btn",
            ] {
                assert!(after.contains(keep), "误删 {keep}");
            }
        } else {
            assert!(after.as_bytes() == original);
            assert!(fs::read(&dll).unwrap() == pristine_dll);
        }
    }
    ops::revert_all(Some(&dir), true, true).unwrap();
    assert!(fs::read(&js).unwrap() == original);
    assert!(fs::read(&dll).unwrap() == pristine_dll);
    for name in files {
        assert_eq!(fs::read_to_string(dir.join(name)).unwrap(), name);
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
#[ignore = "需要本机小米电脑管家 6.0.0.39 原版文件"]
fn previous_osd_b2_without_manifest_requires_byte_exact_replay() {
    use bettermipc::infra::backup;
    let root = std::env::temp_dir().join(format!("bm_osd_legacy_{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let dir = root.join("6.0.0.39");
    let js = dir.join(web_a2::MAIN_JS_REL);
    let dll = dir.join(wpf_a3::TARGET_DLL);
    fs::create_dir_all(js.parent().unwrap()).unwrap();
    let mut cfg = SlimmerConfig::all_keep();
    cfg.files_only = true;
    cfg.ui.home_driver = UiAction::Remove;
    let original = read_factory_file(web_a2::MAIN_JS_REL);
    let original_dll = read_factory_file(wpf_a3::TARGET_DLL);
    let mut old_js = original.clone();
    let mut old_dll = original_dll.clone();
    web_a2::patch_main_js_bytes(&mut old_js, &cfg.ui).unwrap();
    wpf_a3::patch_dll_bytes(&mut old_dll, &cfg.ui, &cfg.services).unwrap();
    fs::write(backup::backup_path(&js), &original).unwrap();
    fs::write(backup::backup_path(&dll), &original_dll).unwrap();
    fs::write(&dll, &old_dll).unwrap();
    cfg.services.osd = ServiceMode::RemoveB2;
    cfg.save_to_file(&backup::vault_root_for(&dir).join("applied_config.json"))
        .unwrap();
    let mut external = old_js.clone();
    external.extend_from_slice(b"/*external*/");
    fs::write(&js, &external).unwrap();
    assert!(ops::revert_all(Some(&dir), true, true).is_err());
    assert!(fs::read(&js).unwrap() == external);
    assert!(fs::read(&dll).unwrap() == old_dll);
    fs::write(&js, &old_js).unwrap();
    ops::revert_all(Some(&dir), true, true).unwrap();
    assert!(fs::read(&js).unwrap() == original);
    assert!(fs::read(&dll).unwrap() == original_dll);
    fs::remove_dir_all(root).unwrap();
}

#[test]
#[ignore = "需要本机小米电脑管家 6.0.0.39 文件样本"]
fn test_a2_all_combinations_on_real_main_js() {
    assert!(real_v6_exists(), "需要 6.0.0.39 样本");
    let orig = read_factory_file("dist/static/js/main.js");

    // 1a. 通用推荐移除（11 项 Web 移除，默认保留首页电池状态卡 sB 适配笔记本）
    let mut rec = orig.clone();
    let rec_logs = web_a2::patch_main_js_bytes(&mut rec, &UiConfig::recommended_remove()).unwrap();
    assert!(
        rec_logs.len() >= 11,
        "期望 11 项推荐移除日志, 实际: {rec_logs:?}"
    );
    let rec_str = String::from_utf8(rec).unwrap();
    assert!(rec_str.contains("Object(c.jsx)(sB,{})"));

    // 1b. 全部 12 项 Web 移除（含工具页 3 项 + 台式机适用项「首页电池状态卡 sB」）
    let mut full = orig.clone();
    let logs = web_a2::patch_main_js_bytes(&mut full, &UiConfig::all_remove()).unwrap();
    assert!(logs.len() >= 12, "期望 12 项全移除日志, 实际: {logs:?}");
    let full_str = String::from_utf8(full).unwrap();
    assert!(!full_str.contains(r#"key:"app-store""#));
    assert!(!full_str.contains(r#"icon:"nav_right_service""#));
    assert!(full_str.contains("j=[]"));
    assert!(!full_str.contains("Ym.ServiceAndFeedback"));
    assert!(!full_str.contains(r#"key:"speedup""#));
    assert!(!full_str.contains(r#"key:"driver""#));
    assert!(!full_str.contains(r#"value:"show",label:"\u5c4f\u5e55\u4e0e\u663e\u793a""#));
    assert!(!full_str.contains(r#"value:"cleanup",label:"\u7535\u8111\u6e05\u7406""#));
    assert!(!full_str.contains(r#"value:"speedup",label:"\u5f00\u673a\u52a0\u901f""#));
    assert!(!full_str.contains("Object(c.jsx)(sB,{})"));
    // 此处仅直接测试 UI 层。OSD 设置须由独立的后台 B2 选项控制。
    assert!(full_str.contains(r#"key:"fileTrans""#));
    assert!(full_str.contains(r#"key:"shareDesktop""#));
    assert!(full_str.contains(r#"value:"osd""#));

    // 2. 仅移除部分项（含工具页仅移除电脑清理、保留开机加速）
    let mut partial1 = orig.clone();
    let mut cfg1 = UiConfig::all_keep();
    cfg1.top_app_store = UiAction::Remove;
    cfg1.home_banner = UiAction::Remove;
    cfg1.home_driver = UiAction::Remove;
    cfg1.tool_display = UiAction::Remove;
    cfg1.tool_cleaner = UiAction::Remove;
    web_a2::patch_main_js_bytes(&mut partial1, &cfg1).unwrap();
    let p1 = String::from_utf8(partial1).unwrap();
    assert!(!p1.contains(r#"key:"app-store""#));
    assert!(p1.contains(r#"icon:"nav_right_service""#));
    assert!(p1.contains(r#"key:"speedup""#));
    assert!(!p1.contains(r#"key:"driver""#));
    assert!(!p1.contains(r#"value:"show",label:"\u5c4f\u5e55\u4e0e\u663e\u793a""#));
    assert!(!p1.contains(r#"value:"cleanup",label:"\u7535\u8111\u6e05\u7406""#));
    assert!(p1.contains(r#"value:"speedup",label:"\u5f00\u673a\u52a0\u901f""#));

    // 3. 仅移除换机助手按钮 + 性能模式 + 工具页仅移除开机加速、保留电脑清理
    let mut partial2 = orig.clone();
    let mut cfg2 = UiConfig::all_keep();
    cfg2.top_migrate = UiAction::Remove;
    cfg2.home_perf_mode = UiAction::Remove;
    cfg2.tool_boot_boost = UiAction::Remove;
    web_a2::patch_main_js_bytes(&mut partial2, &cfg2).unwrap();
    let p2 = String::from_utf8(partial2).unwrap();
    assert!(p2.contains(r#"key:"app-store""#));
    assert!(!p2.contains(r#"icon:"nav_right_service""#));
    assert!(p2.contains(r#"value:"cleanup",label:"\u7535\u8111\u6e05\u7406""#));
    assert!(!p2.contains(r#"value:"speedup",label:"\u5f00\u673a\u52a0\u901f""#));

    // 4. 仅移除首页顶部电池状态卡 sB（台式机常见配置）：保留 QD / JD，仅剔除 sB
    let mut partial3 = orig.clone();
    let mut cfg3 = UiConfig::all_keep();
    cfg3.home_battery = UiAction::Remove;
    let logs3 = web_a2::patch_main_js_bytes(&mut partial3, &cfg3).unwrap();
    assert_eq!(logs3.len(), 1);
    let p3 = String::from_utf8(partial3).unwrap();
    assert!(p3.contains("Object(c.jsx)(QD,{})"));
    assert!(p3.contains("Object(c.jsx)(JD,{})"));
    assert!(!p3.contains("Object(c.jsx)(sB,{})"));

    // 5. 旧版配置 JSON（缺少 home_battery 字段）反序列化必须向后兼容默认 Keep
    let legacy_json = r#"{
        "top_app_store":"remove","top_migrate":"remove","nav_feedback":"remove",
        "home_banner":"remove","home_cleaner":"remove","home_boot_boost":"remove",
        "home_driver":"remove","home_perf_mode":"remove","cc_perf_mode":"remove"
    }"#;
    let legacy: UiConfig = serde_json::from_str(legacy_json).unwrap();
    assert_eq!(legacy.home_battery, UiAction::Keep);
}

#[test]
#[ignore = "需要本机小米电脑管家 6.0.0.39 文件样本"]
fn test_a3_hide_and_remove_on_real_dll() {
    assert!(real_v6_exists(), "需要 6.0.0.39 样本");
    let orig = read_factory_file("XiaomiPCManager.dll");

    // 1. 仅隐藏控制中心性能模式（BAML 折叠 + 高度 568→468，不新增 .bmipc 节）
    let mut hide_dll = orig.clone();
    let mut ui_hide = UiConfig::all_keep();
    ui_hide.cc_perf_mode = UiAction::Hide;
    let hide_logs =
        wpf_a3::patch_dll_bytes(&mut hide_dll, &ui_hide, &ServiceConfig::all_keep()).unwrap();
    assert!(hide_logs.iter().any(|l| l.contains("Visibility=Collapsed")));
    assert!(
        hide_logs
            .iter()
            .any(|l| l.contains("568px 同步收紧为 468px"))
    );
    let pe_hide = PeInfo::parse(&hide_dll).unwrap();
    assert!(!pe_hide.sections.iter().any(|s| s.name == ".bmipc"));

    // 2. 全面移除模式（BAML + 568→468 + 含 OSD 的 12 个 .NET 8 IL 桩）
    let mut rem_dll = orig.clone();
    let rem_cfg = SlimmerConfig::recommended_remove();
    let rem_logs = wpf_a3::patch_dll_bytes(&mut rem_dll, &rem_cfg.ui, &rem_cfg.services).unwrap();
    assert!(
        rem_logs.iter().filter(|l| l.contains("IL 桩注入")).count() == 12,
        "期望 12 个 IL 桩, 实际日志: {rem_logs:#?}"
    );
    assert!(rem_logs.iter().any(|l| l.contains("TryHandleOsdRequest")));
    let pe_rem = PeInfo::parse(&rem_dll).unwrap();
    let bmipc = pe_rem
        .sections
        .iter()
        .find(|s| s.name == ".bmipc")
        .expect("应包含 .bmipc 新节");
    assert!(bmipc.virtual_size >= 40);
    // 确保补丁后的 DLL 依然合法且可被 PE/ECMA-335 解析
    assert!(pe_rem.data_directory(&rem_dll, 4).unwrap() == (0, 0));
    assert!(pe_rem.data_directory(&rem_dll, 14).unwrap().0 != 0);
}

#[test]
#[ignore = "需要本机小米电脑管家 6.0.0.39 文件样本"]
fn test_full_e2e_staging_apply_switch_and_byte_exact_revert() {
    assert!(real_v6_exists(), "需要 6.0.0.39 样本");

    let tmp_root = std::env::temp_dir().join(format!("bettermipc_e2e_test_{}", std::process::id()));
    fs::create_dir(&tmp_root).unwrap();
    let ver_dir = tmp_root.join("6.0.0.39");
    let old_dir = tmp_root.join("5.3.2.401");
    fs::create_dir_all(ver_dir.join("dist/static/js")).unwrap();
    fs::create_dir_all(ver_dir.join("Plugins/netfilter2")).unwrap();
    fs::create_dir_all(ver_dir.join("Plugins/data")).unwrap();
    fs::create_dir_all(ver_dir.join("Plugins/missing_dlls")).unwrap();
    fs::create_dir_all(ver_dir.join("MiSmartShare/handoff")).unwrap();
    fs::create_dir_all(&old_dir).unwrap();

    // 复制 3 个真实原厂核心文件用于逐字节验证
    let real_index = read_factory_file("dist/index.html");
    let real_js = read_factory_file("dist/static/js/main.js");
    let real_dll = read_factory_file("XiaomiPCManager.dll");
    fs::write(ver_dir.join("dist/index.html"), &real_index).unwrap();
    fs::write(ver_dir.join("dist/static/js/main.js"), &real_js).unwrap();
    fs::write(ver_dir.join("XiaomiPCManager.dll"), &real_dll).unwrap();

    // 创建模拟的核心保护文件与冗余待删文件
    let dummy_files: &[&str] = &[
        "XiaomiPCManager.exe",
        "XiaomiHost.exe",
        "XiaomiClipboard.exe",
        "XiaomiClipboard.dll",
        "MiSmartShare/MiSmartShareHost.exe",
        "MiSmartShare/MiScreenShare.exe",
        "MiSmartShare/MiDropTransfer.dll",
        "MiSmartShare/OneTrackDll.dll",
        "MiSmartShare/Update.dll",
        "MiSmartShare/MiPlayPCAudioDll.dll",
        "MiSmartShare/dist_data_sdk.dll",
        "MiSmartShare/dist_handoff_sys_sdk.dll",
        // 可移除冗余
        "XaAppStore.exe",
        "AppStoreCPlugs.dll",
        "MiMigrateCSharp.dll",
        "FixServiceTool.exe",
        "MiService2_Setup.exe",
        "windowsdesktop-runtime-8.0.29-win-x64.exe",
        "Plugins/PluginJunkCleaner.dll",
        "Plugins/CleanerEngine.dll",
        "Plugins/PluginSystemBoost.dll",
        "Plugins/PluginNetProtect.dll",
        "Plugins/netfilter2/netfilter2.sys",
        "Plugins/PluginAppRepair.dll",
        "MiSmartShare/PcyybAssistant.exe",
        "MiSmartShare/MiPCAudio.exe",
        "MiSmartShare/SambaServer.exe",
        "MiSmartShare/MiSmartShareHandoff.exe",
        "MiSmartShare/handoff/handoff_svc.exe",
        "MiSmartShare/handoff/dist_handoff_srv.dll",
    ];
    for rel in dummy_files {
        let p: PathBuf = ver_dir.join(rel);
        fs::write(&p, format!("dummy:{rel}")).unwrap();
    }
    fs::write(old_dir.join("legacy.txt"), b"old").unwrap();

    // 阶段 1：应用推荐全移除 + 台式机移除首页电池卡 (A1+A2+A3+B2)
    let mut cfg_rem = SlimmerConfig::recommended_remove();
    cfg_rem.ui.home_battery = UiAction::Remove;
    cfg_rem.files_only = true;
    ops::apply_all(Some(&ver_dir), &cfg_rem, true).unwrap();

    let patched_a1 = fs::read_to_string(ver_dir.join("dist/bettermipc.js")).unwrap();
    assert!(patched_a1.contains(r#""home_battery":"remove""#));
    let patched_main_js = fs::read_to_string(ver_dir.join("dist/static/js/main.js")).unwrap();
    assert!(!patched_main_js.contains("Object(c.jsx)(sB,{})"));
    assert!(!patched_main_js.contains(r#"value:"osd""#));
    assert!(!patched_main_js.contains("get_osd_caps_lock_enabled"));

    // 校验所有核心必保互联文件完好无损！
    for kept in [
        "XiaomiPCManager.exe",
        "XiaomiHost.exe",
        "XiaomiClipboard.exe",
        "XiaomiClipboard.dll",
        "MiSmartShare/MiSmartShareHost.exe",
        "MiSmartShare/MiScreenShare.exe",
        "MiSmartShare/MiDropTransfer.dll",
        "MiSmartShare/OneTrackDll.dll",
        "MiSmartShare/Update.dll",
        "MiSmartShare/MiPlayPCAudioDll.dll",
        "MiSmartShare/dist_data_sdk.dll",
        "MiSmartShare/dist_handoff_sys_sdk.dll",
    ] {
        assert!(ver_dir.join(kept).is_file(), "受保护文件不应被移除: {kept}");
    }
    // 校验冗余组件已从目录永久移除
    for gone in [
        "XaAppStore.exe",
        "MiMigrateCSharp.dll",
        "FixServiceTool.exe",
        "MiService2_Setup.exe",
        "Plugins/PluginJunkCleaner.dll",
        "Plugins/PluginNetProtect.dll",
        "MiSmartShare/PcyybAssistant.exe",
        "MiSmartShare/SambaServer.exe",
        "MiSmartShare/handoff",
    ] {
        assert!(!ver_dir.join(gone).exists(), "冗余文件应已被移出: {gone}");
    }
    assert!(old_dir.is_dir(), "离线模式不能移走同级目录");

    // 阶段 2：无缝切换到保守隐藏模式 (Remove -> Hide, B2 -> B1)
    let mut cfg_hide = SlimmerConfig::conservative_hide();
    cfg_hide.files_only = true;
    ops::apply_all(Some(&ver_dir), &cfg_hide, true).unwrap();

    assert!(
        ver_dir.join("XaAppStore.exe").is_file(),
        "切回 B1 后 EXE 应已恢复"
    );
    assert!(
        ver_dir
            .join("Plugins/PluginJunkCleaner.dll.disabled")
            .is_file(),
        "B1 模式下动态插件应重命名为 .disabled"
    );
    // 保守预设仍移除 OSD，但其它工具菜单恢复。显式保留 OSD 后逐字节回到原件。
    let hidden = fs::read_to_string(ver_dir.join(web_a2::MAIN_JS_REL)).unwrap();
    assert!(!hidden.contains(r#"value:"osd""#));
    assert!(hidden.contains(r#"value:"cleanup""#));
    cfg_hide.services.osd = ServiceMode::Keep;
    ops::apply_all(Some(&ver_dir), &cfg_hide, true).unwrap();
    assert!(fs::read(ver_dir.join(web_a2::MAIN_JS_REL)).unwrap() == real_js);

    // 阶段 3：一键完整还原 -> 逐字节校验完全等同出厂
    ops::revert_all(Some(&ver_dir), true, true).unwrap();
    assert_eq!(
        fs::read(ver_dir.join("dist/index.html")).unwrap(),
        real_index
    );
    assert_eq!(
        fs::read(ver_dir.join("dist/static/js/main.js")).unwrap(),
        real_js
    );
    assert_eq!(
        fs::read(ver_dir.join("XiaomiPCManager.dll")).unwrap(),
        real_dll
    );
    assert!(!ver_dir.join("dist/bettermipc.css").exists());
    assert!(!ver_dir.join("dist/bettermipc.js").exists());
    assert!(ver_dir.join("Plugins/PluginJunkCleaner.dll").is_file());
    assert!(
        ver_dir
            .join("MiSmartShare/handoff/handoff_svc.exe")
            .is_file()
    );
    assert!(old_dir.join("legacy.txt").is_file());

    let _ = fs::remove_dir_all(&tmp_root);
}
