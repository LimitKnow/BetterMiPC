// 针对 1.0.3 审查发现的服务、任务和注册表回归用例。
// 所有系统交互均交给已有的 SimExecutor。磁盘读写限于测试夹具目录。
struct AuditVersion(PathBuf);

#[test]
fn upgrade_rejects_stale_service_paths_tasks_and_pending_registry_flags() {
    let mut env = SimEnv::default();
    for name in [
        "micont_service",
        "XiaomiService",
        "MiDeviceService",
        "handoff_service",
        "dist_service",
    ] {
        env.services
            .insert(name.into(), ("auto".into(), true, false));
    }
    env.service_images.insert(
        "micont_service".into(),
        r#""D:\Mi\6.0.0.39\MiSmartShare\micont_service.exe" --service"#.into(),
    );
    env.service_images.insert(
        "XiaomiService".into(),
        r"D:\Mi\6.0.0.39\XiaomiService.exe".into(),
    );
    env.service_images.insert(
        "MiDeviceService".into(),
        r"D:\Mi\6.0.0.39\MiDeviceService.exe".into(),
    );
    env.service_images.insert(
        "handoff_service".into(),
        r"D:\Mi\6.0.0.390\handoff_svc.exe".into(),
    );
    env.reg_delete_flags.insert("dist_service".into());
    let command = br"<Task><Actions><Exec><Command>D:\Mi\6.0.0.39\XiaomiPcHost.exe</Command></Exec></Actions></Task>";
    env.tasks.insert(r"\XiaomiPCHostTask".into(), (command.to_vec(), false));
    let exec = SimExecutor::new(env);
    let mut before = UpgradeAudit::default();
    upgrade::inspect_with(&ServicePruneState::default(), false, &mut before, &exec).unwrap();
    assert_eq!(before.blockers.len(), 1);
    assert!(before.blockers[0].contains("dist_service"));
    let mut audit = UpgradeAudit::default();
    upgrade::inspect_with(&ServicePruneState::default(), true, &mut audit, &exec).unwrap();
    for name in [
        "micont_service",
        "XiaomiService",
        "MiDeviceService",
        "dist_service",
        "XiaomiPCHostTask",
    ] {
        assert!(
            audit.blockers.iter().any(|s| s.contains(name)),
            "{:?}",
            audit.blockers
        );
    }
    assert!(!audit.blockers.iter().any(|s| s.contains("handoff_service")));
    assert!(!audit.notes.join("\n").contains(r"D:\Mi"));
}

#[test]
fn upgrade_probes_distinguish_recreated_and_disabled_services_without_writes() {
    let mut env = SimEnv::default();
    env.services
        .insert("dist_service".into(), ("auto".into(), true, false));
    env.services
        .insert("handoff_service".into(), ("disabled".into(), false, false));
    env.ifeo
        .insert("XaAppStore.exe".into(), IFEO_SILENT_STUB.into());
    let task = r"\XiaomiPCHostTask";
    env.tasks.insert(
        task.into(),
        (
            b"<Task><Settings><Enabled>false</Enabled></Settings></Task>".to_vec(),
            true,
        ),
    );
    let exec = SimExecutor::new(env);
    let mut state = ServicePruneState::default();
    state.deleted_services.push("dist_service".into());
    state
        .disabled_services
        .insert("handoff_service".into(), "demand".into());
    state.ifeo_blocked_exes.push("XaAppStore.exe".into());
    state.disabled_tasks.push(task.into());

    let mut before = UpgradeAudit::default();
    upgrade::inspect_with(&state, false, &mut before, &exec).unwrap();
    assert!(before.blockers.is_empty() && before.b1_residues.is_empty());

    let mut after = UpgradeAudit::default();
    upgrade::inspect_with(&state, true, &mut after, &exec).unwrap();
    assert!(after.blockers.is_empty(), "{:?}", after.blockers);
    assert_eq!(after.b1_residues.len(), 3);
    assert!(
        after
            .notes
            .iter()
            .any(|s| s.contains("dist_service") && s.contains("现已存在"))
    );
    assert!(exec.calls().iter().all(|(tool, args)| matches!(
        (tool, args[0].as_str()),
        (SystemTool::Sc, "qc" | "query") | (SystemTool::Schtasks, "/Query")
    )));

    // 验证受控清理旧 B1 残留端到端生效且二次核验无残余
    let clean_logs = upgrade::cleanup_b1_with(&after.b1_residues, &exec).unwrap();
    assert_eq!(clean_logs.len(), 3);
    let mut recheck = UpgradeAudit::default();
    upgrade::inspect_with(&state, true, &mut recheck, &exec).unwrap();
    assert!(recheck.blockers.is_empty() && recheck.b1_residues.is_empty());

    // 若 IFEO 存在外部修改，则阻断而非自动覆盖
    exec.env
        .borrow_mut()
        .ifeo
        .insert("XaAppStore.exe".into(), r"C:\third_party\dbg.exe".into());
    let mut tampered = UpgradeAudit::default();
    upgrade::inspect_with(&state, true, &mut tampered, &exec).unwrap();
    assert!(
        tampered
            .blockers
            .iter()
            .any(|s| s.contains("XaAppStore.exe") && s.contains("外部变更"))
    );
    assert!(upgrade::cleanup_b1_with(&after.b1_residues, &exec).is_err());

    let mut env = exec.env.borrow_mut();
    env.fail_query_svc_denied.insert("dist_service".into());
    drop(env);
    assert!(upgrade::inspect_with(&state, true, &mut UpgradeAudit::default(), &exec).is_err());
}

impl Drop for AuditVersion {
    fn drop(&mut self) {
        let root = self.0.parent().unwrap();
        if root.parent() == Some(std::env::temp_dir().as_path())
            && root
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("bettermipc_svc_test_audit_")
        {
            let _ = fs::remove_dir_all(root);
        }
    }
}

#[test]
fn audit_registry_only_recheck_error_preserves_rollback() {
    // 向现有模拟器注入查询故障。预检和导出必须先成功，写前记录保存后才拒绝 sc qc。
    struct DenyAfterIntent<'a>(&'a SimExecutor);
    impl StateStore for DenyAfterIntent<'_> {
        fn save(&self, ver: &Path, st: &ServicePruneState) -> Result<()> {
            DiskStateStore.save(ver, st)?;
            if st.pending_ops.iter().any(|op| {
                    matches!(op, PendingOp::DeleteService { service } if service.name == "netfilter2")
                }) {
                    self.0.env.borrow_mut().fail_query_svc_denied.insert("netfilter2".into());
                }
            Ok(())
        }
    }
    let fixture = AuditVersion(make_temp_version_dir("audit_registry_only"));
    let ver = &fixture.0;
    let mut env = SimEnv::default();
    env.reg_only_services
        .insert("netfilter2".into(), ("demand".into(), false));
    let exec = SimExecutor::new(env);
    let mut cfg = ServiceConfig::all_keep();
    cfg.net_protect = ServiceMode::RemoveB2;
    let result = apply_with_io(ver, &[], &cfg, false, &exec, &DenyAfterIntent(&exec));
    assert!(result.is_err());
    assert!(
        backup::vault_root_for(ver)
            .join("services/netfilter2.reg")
            .is_file()
    );
    assert!(
        !exec
            .env
            .borrow()
            .reg_only_services
            .contains_key("netfilter2")
    );
    assert!(ver.join("Plugins/netfilter2").is_dir());
    let disk = load_state_checked(ver).unwrap();
    exec.env.borrow_mut().fail_query_svc_denied.clear();
    let retry = revert_with_io(ver, false, &exec, &DiskStateStore).unwrap();
    assert!(
        exec.query_service_reg_key("netfilter2").unwrap().is_some(),
        "删除成功、复查失败后，再次还原未重建服务。磁盘状态={disk:?}，重试结果={retry:?}"
    );
    assert!(retry.failures.is_empty());
}

#[test]
fn audit_pending_delete_must_not_be_acknowledged_as_restored() {
    let fixture = AuditVersion(make_temp_version_dir("audit_pending"));
    let ver = &fixture.0;
    let mut env = SimEnv {
        // 导入注册表不能让已标为待删的 SCM 对象变成一个新服务。
        reg_import_deferred_until_reboot: true,
        ..Default::default()
    };
    env.services
        .insert("netfilter2".into(), ("demand".into(), false, false));
    env.pending_delete_on_sc_delete.insert("netfilter2".into());
    let exec = SimExecutor::new(env);
    let mut cfg = ServiceConfig::all_keep();
    cfg.net_protect = ServiceMode::RemoveB2;
    assert!(apply_with_io(ver, &[], &cfg, false, &exec, &DiskStateStore).is_err());
    assert_eq!(load_state(ver).deleted_services, vec!["netfilter2"]);
    assert_eq!(
        query_service_info(&exec, "netfilter2"),
        ServiceQuery::PendingDelete
    );
    exec.clear_calls();
    let result = revert_with_io(ver, false, &exec, &DiskStateStore);
    let disk = load_state_checked(ver).unwrap();
    let after = query_service_info(&exec, "netfilter2");
    let imported = exec
        .calls()
        .iter()
        .any(|(t, args)| *t == SystemTool::Reg && args[0] == "import");
    assert!(
        after != ServiceQuery::PendingDelete
            || (!imported && disk.as_ref().is_some_and(|st| !st.is_empty())),
        "SCM 仍为待删除，不能直接导入并销账。import={imported}，磁盘状态={disk:?}，还原结果={result:?}"
    );
}

#[test]
fn audit_files_only_does_not_move_unrelated_numeric_sibling() {
    let fixture = AuditVersion(make_temp_version_dir("audit_sibling"));
    let ver = &fixture.0;
    fs::create_dir(ver.join("dist")).unwrap();
    let unrelated = ver.parent().unwrap().join("1.0");
    fs::create_dir(&unrelated).unwrap();
    fs::write(unrelated.join("notes.txt"), b"unrelated work").unwrap();
    let (current, older) = crate::infra::process::resolve_version_dir(Some(ver)).unwrap();
    assert_eq!(&current, ver);
    let exec = SimExecutor::new(SimEnv::default());
    let cfg = ServiceConfig::recommended_b2();
    apply_with_io(ver, &older, &cfg, true, &exec, &DiskStateStore).unwrap();
    assert!(exec.calls().is_empty());
    assert!(
        unrelated.join("notes.txt").is_file(),
        "指定版本目录之外的无关资料被移走，保险箱记录={:?}",
        load_state(ver).vaulted_old_versions
    );
}

#[test]
fn audit_ifeo_existing_identical_value_survives_apply_revert() {
    let fixture = AuditVersion(make_temp_version_dir("audit_ifeo_existing"));
    let ver = &fixture.0;
    let mut env = SimEnv::default();
    env.ifeo
        .insert("XaAppStore.exe".into(), IFEO_SILENT_STUB.into());
    let exec = SimExecutor::new(env);
    let mut cfg = ServiceConfig::all_keep();
    cfg.app_store_bundle = ServiceMode::DisableB1;
    apply_with_io(ver, &[], &cfg, false, &exec, &DiskStateStore).unwrap();
    let outcome = revert_with_io(ver, false, &exec, &DiskStateStore).unwrap();
    assert!(outcome.failures.is_empty());
    assert_eq!(
        exec.query_ifeo_debugger("XaAppStore.exe")
            .unwrap()
            .as_deref(),
        Some(IFEO_SILENT_STUB),
        "在 B1 前已存在的同值 Debugger 被还原流程清除"
    );
}

#[test]
fn audit_ifeo_retry_after_interrupted_apply_and_denied_query() {
    let fixture = AuditVersion(make_temp_version_dir("audit_ifeo_retry"));
    let ver = &fixture.0;
    let mut env = SimEnv::default();
    env.ifeo
        .insert("XaAppStore.exe".into(), "custom_dbg.exe".into());
    let exec = SimExecutor::new(env);
    let mut cfg = ServiceConfig::all_keep();
    cfg.app_store_bundle = ServiceMode::DisableB1;
    let failure = FaultStateStore::fail_on(2);
    assert!(apply_with_io(ver, &[], &cfg, false, &exec, &failure).is_err());
    assert_eq!(
        load_state(ver)
            .orig_ifeo_debuggers
            .get("XaAppStore.exe")
            .map(String::as_str),
        Some("custom_dbg.exe")
    );
    assert_eq!(
        exec.query_ifeo_debugger("XaAppStore.exe")
            .unwrap()
            .as_deref(),
        Some(IFEO_SILENT_STUB)
    );
    exec.env.borrow_mut().fail_ifeo = true;
    let _ = revert_with_io(ver, false, &exec, &DiskStateStore);
    let after_failure = load_state_checked(ver).unwrap();
    exec.env.borrow_mut().fail_ifeo = false;
    let retry = revert_with_io(ver, false, &exec, &DiskStateStore).unwrap();
    assert_eq!(
        exec.query_ifeo_debugger("XaAppStore.exe")
            .unwrap()
            .as_deref(),
        Some("custom_dbg.exe"),
        "中断后首次对账失败使原 Debugger 丢失，状态={after_failure:?}，再次还原={retry:?}"
    );
}

#[test]
fn audit_duplicate_plugin_first_save_failure_keeps_original_active() {
    let fixture = AuditVersion(make_temp_version_dir("audit_duplicate_plugin"));
    let ver = &fixture.0;
    let active = ver.join("Plugins/PluginJunkCleaner.dll");
    let disabled = ver.join("Plugins/PluginJunkCleaner.dll.disabled");
    fs::write(&active, b"same").unwrap();
    fs::write(&disabled, b"same").unwrap();
    let exec = SimExecutor::new(SimEnv::default());
    let mut cfg = ServiceConfig::all_keep();
    cfg.cleaner_boost = ServiceMode::DisableB1;
    let failure = FaultStateStore::fail_on(1);
    let _ = apply_with_io(ver, &[], &cfg, true, &exec, &failure);
    let retry = revert_with_io(ver, true, &exec, &DiskStateStore).unwrap();
    assert!(
        active.is_file() && disabled.is_file(),
        "首次写入状态失败，原文件消失且还原没有恢复它。还原结果={retry:?}"
    );
}

#[test]
fn audit_preserve_task_recreated_by_product_update() {
    let fixture = AuditVersion(make_temp_version_dir("audit_task_update"));
    let ver = &fixture.0;
    let tn = r"\XiaomiPCHostTask";
    let mut env = SimEnv::default();
    let old = normalize_task_xml_to_utf16le(&sample_mismatched_schtasks_xml()).unwrap();
    env.tasks.insert(tn.into(), (old.clone(), false));
    let exec = SimExecutor::new(env);
    let mut cfg = ServiceConfig::all_keep();
    cfg.aux_plugins_task = ServiceMode::RemoveB2;
    apply_with_io(ver, &[], &cfg, false, &exec, &DiskStateStore).unwrap();
    assert!(!exec.env.borrow().tasks.contains_key(tn));
    let xml = decode_utf16_bom(&old)
        .unwrap()
        .unwrap()
        .replace("6.0.0.39", "6.0.0.40");
    let mut new = vec![0xff, 0xfe];
    new.extend(xml.encode_utf16().flat_map(u16::to_le_bytes));
    assert_ne!(new, old);
    exec.env
        .borrow_mut()
        .tasks
        .insert(tn.into(), (new.clone(), false));
    let outcome = revert_with_io(ver, false, &exec, &DiskStateStore).unwrap();
    let kept = exec.env.borrow().tasks[tn].0 == new;
    let old_restored = exec.env.borrow().tasks[tn].0 == old;
    assert!(
        kept,
        "外部已重建的同名任务被改写，写回旧定义={old_restored}，还原结果={outcome:?}"
    );
}

#[test]
fn audit_repair_does_not_drop_dependency_on_query_denied() {
    let fixture = AuditVersion(make_temp_version_dir("audit_repair_denied"));
    let ver = &fixture.0;
    fs::write(ver.join("MiSmartShare/micont_service.exe"), b"fixture only").unwrap();
    let mut env = SimEnv::default();
    env.services
        .insert("MiService".into(), ("auto".into(), true, false));
    env.services.insert(
        "micont_service".into(),
        ("delayed-auto".into(), true, false),
    );
    env.reg_depends
        .insert("micont_service".into(), vec!["MiService".into()]);
    env.fail_query_svc_denied.insert("MiService".into());
    let exec = SimExecutor::new(env);
    assert!(matches!(
        query_service_info(&exec, "MiService"),
        ServiceQuery::Error(_)
    ));
    let r = repair_micont_service_with_io(ver, &exec);
    let deps = exec.env.borrow().reg_depends["micont_service"].clone();
    assert!(
        deps.iter().any(|d| d == "MiService"),
        "MiService 正在运行但拒绝查询，修复后依赖={deps:?}，返回 {r:?}"
    );
}
