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
    let stale = ["6.0.0.39"];
    let mut before = UpgradeAudit::default();
    upgrade::inspect_with(&ServicePruneState::default(), false, &stale, &mut before, &exec)
        .unwrap();
    assert_eq!(before.blockers.len(), 1);
    assert!(before.blockers[0].contains("dist_service"));
    let mut audit = UpgradeAudit::default();
    upgrade::inspect_with(&ServicePruneState::default(), true, &stale, &mut audit, &exec).unwrap();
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

    // 升级到 6.0.2.47 时，同时阻断仍指向 6.0.2.30 的服务与计划任务路径
    let mut env47 = SimEnv::default();
    env47
        .services
        .insert("micont_service".into(), ("auto".into(), true, false));
    env47.service_images.insert(
        "micont_service".into(),
        r#""D:\Mi\6.0.2.30\MiSmartShare\micont_service.exe" --service"#.into(),
    );
    let cmd30 = br"<Task><Actions><Exec><Command>D:\Mi\6.0.2.30\XiaomiPcHost.exe</Command></Exec></Actions></Task>";
    env47
        .tasks
        .insert(r"\XiaomiPCHostTask".into(), (cmd30.to_vec(), true));
    let exec47 = SimExecutor::new(env47);
    let stale47 = ["6.0.0.39", "6.0.2.30"];
    let mut audit47 = UpgradeAudit::default();
    upgrade::inspect_with(
        &ServicePruneState::default(),
        true,
        &stale47,
        &mut audit47,
        &exec47,
    )
    .unwrap();
    assert!(
        audit47
            .blockers
            .iter()
            .any(|s| s.contains("micont_service") && s.contains("6.0.2.30"))
    );
    assert!(
        audit47
            .blockers
            .iter()
            .any(|s| s.contains("XiaomiPCHostTask") && s.contains("6.0.2.30"))
    );
    assert!(
        upgrade::cleanup_b1_with(
            &[upgrade::B1Residue::Task {
                name: r"\XiaomiPCHostTask".into()
            }],
            &stale47,
            &exec47
        )
        .is_err()
    );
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

    let stale = ["6.0.0.39", "6.0.2.30"];
    let mut before = UpgradeAudit::default();
    upgrade::inspect_with(&state, false, &stale, &mut before, &exec).unwrap();
    assert!(before.blockers.is_empty() && before.b1_residues.is_empty());

    let mut after = UpgradeAudit::default();
    upgrade::inspect_with(&state, true, &stale, &mut after, &exec).unwrap();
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
    let clean_logs = upgrade::cleanup_b1_with(&after.b1_residues, &stale, &exec).unwrap();
    assert_eq!(clean_logs.len(), 3);
    let mut recheck = UpgradeAudit::default();
    upgrade::inspect_with(&state, true, &stale, &mut recheck, &exec).unwrap();
    assert!(recheck.blockers.is_empty() && recheck.b1_residues.is_empty());

    // 若 IFEO 存在外部修改，则阻断而非自动覆盖
    exec.env
        .borrow_mut()
        .ifeo
        .insert("XaAppStore.exe".into(), r"C:\third_party\dbg.exe".into());
    let mut tampered = UpgradeAudit::default();
    upgrade::inspect_with(&state, true, &stale, &mut tampered, &exec).unwrap();
    assert!(
        tampered
            .blockers
            .iter()
            .any(|s| s.contains("XaAppStore.exe") && s.contains("外部变更"))
    );
    assert!(upgrade::cleanup_b1_with(&after.b1_residues, &stale, &exec).is_err());

    let mut env = exec.env.borrow_mut();
    env.fail_query_svc_denied.insert("dist_service".into());
    drop(env);
    assert!(
        upgrade::inspect_with(&state, true, &stale, &mut UpgradeAudit::default(), &exec).is_err()
    );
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
        ServiceQuery::PendingDeleteInScm { was_running: false }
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
        !matches!(after, ServiceQuery::PendingDeleteInScm { .. })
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

#[test]
fn query_service_info_detects_delete_flag_even_when_sc_qc_succeeds_and_b2_refuses_export() {
    let fixture = AuditVersion(make_temp_version_dir("audit_qc_delete_flag"));
    let ver = &fixture.0;
    fs::create_dir_all(ver.join(r"MiSmartShare\handoff")).unwrap();
    fs::write(ver.join(r"MiSmartShare\handoff\handoff_svc.exe"), b"svc").unwrap();

    let mut env = SimEnv::default();
    env.services
        .insert("handoff_service".into(), ("disabled".into(), false, false));
    env.reg_delete_flags.insert("handoff_service".into());
    let exec = SimExecutor::new(env);

    // 1. sc qc 成功但注册表带 DeleteFlag=1 时，绝不能误判为普通 Exists { start_mode: "disabled" }
    assert_eq!(
        query_service_info(&exec, "handoff_service"),
        ServiceQuery::PendingDeleteInScm { was_running: false }
    );

    exec.env
        .borrow_mut()
        .services
        .insert("handoff_service".into(), ("disabled".into(), true, false));
    assert_eq!(
        query_service_info(&exec, "handoff_service"),
        ServiceQuery::PendingDeleteInScm { was_running: true }
    );

    // 2. B2 Phase 1 必须拒绝导出 .reg，且整组文件保持原位不动
    let mut cfg = ServiceConfig::all_keep();
    cfg.dist_handoff = ServiceMode::RemoveB2;
    assert!(apply_with_io(ver, &[], &cfg, false, &exec, &DiskStateStore).is_err());
    assert!(
        !backup::vault_root_for(ver)
            .join("services/handoff_service.reg")
            .exists(),
        "DeleteFlag=1 服务绝不可导出毒 .reg 备份"
    );
    assert!(
        !exec
            .calls()
            .iter()
            .any(|(t, a)| *t == SystemTool::Reg && a.first().map(String::as_str) == Some("export")),
        "检出待删服务时不应调用 reg export"
    );
    assert!(ver.join(r"MiSmartShare\handoff\handoff_svc.exe").is_file());
}

#[test]
fn poisoned_reg_backup_with_delete_flag_is_rejected_by_validation_and_revert() {
    let fixture = AuditVersion(make_temp_version_dir("audit_poisoned_reg"));
    let ver = &fixture.0;
    let vault = backup::vault_root_for(ver);
    fs::create_dir_all(vault.join("services")).unwrap();
    let reg_path = vault.join("services/handoff_service.reg");
    fs::write(
        &reg_path,
        make_reg_with_mode_and_delete_flag("handoff_service", "disabled", true),
    )
    .unwrap();

    let err = validated_reg_start_mode(&reg_path, "handoff_service").unwrap_err();
    assert!(format!("{err:#}").contains("DeleteFlag=1"));
    assert!(validate_reg_backup_file(&reg_path, "handoff_service").is_err());

    let state = ServicePruneState {
        source_version: Some("6.0.0.39".into()),
        deleted_services: vec!["handoff_service".into()],
        ..Default::default()
    };
    save_state_to_disk(ver, &state).unwrap();

    let exec = SimExecutor::new(SimEnv::default());
    let outcome = revert_with_io(ver, false, &exec, &DiskStateStore).unwrap();
    assert!(!outcome.failures.is_empty());
    assert!(
        outcome
            .failures
            .iter()
            .any(|msg| msg.contains("DeleteFlag=1")),
        "{:?}",
        outcome.failures
    );
    assert!(
        !exec
            .calls()
            .iter()
            .any(|(t, a)| *t == SystemTool::Reg && a.first().map(String::as_str) == Some("import")),
        "禁止对含 DeleteFlag=1 的毒 .reg 调用 reg import"
    );
    assert_eq!(query_service_info(&exec, "handoff_service"), ServiceQuery::NotFound);
}

#[test]
fn orphan_pending_delete_self_heals_with_valid_reg_and_breaks_poisoned_deadlock() {
    // 子场景 A：SCM=1060 + 注册表 DeleteFlag=1（OrphanPendingDelete）且拥有合法 .reg -> 自动删键自愈并干净导入
    let fixture_a = AuditVersion(make_temp_version_dir("audit_orphan_valid"));
    let ver_a = &fixture_a.0;
    let vault_a = backup::vault_root_for(ver_a);
    fs::create_dir_all(vault_a.join("services")).unwrap();
    fs::write(
        vault_a.join("services/handoff_service.reg"),
        make_reg_with_mode("handoff_service", "auto"),
    )
    .unwrap();

    let rec = ServiceRecord {
        name: "handoff_service".into(),
        orig_start_mode: "auto".into(),
        was_running: true,
        reg_backup_rel: Some("services/handoff_service.reg".into()),
    };
    let state_a = ServicePruneState {
        source_version: Some("6.0.0.39".into()),
        deleted_services: vec!["handoff_service".into()],
        service_records: BTreeMap::from([("handoff_service".into(), rec.clone())]),
        pending_ops: vec![PendingOp::RevertServiceImport { service: rec }],
        ..Default::default()
    };
    save_state_to_disk(ver_a, &state_a).unwrap();

    let mut env_a = SimEnv {
        reg_import_deferred_until_reboot: true,
        ..Default::default()
    };
    env_a
        .reg_only_services
        .insert("handoff_service".into(), ("disabled".into(), true));
    let exec_a = SimExecutor::new(env_a);
    assert_eq!(
        query_service_info(&exec_a, "handoff_service"),
        ServiceQuery::OrphanPendingDelete
    );

    let out_a = revert_with_io(ver_a, false, &exec_a, &DiskStateStore).unwrap();
    assert!(out_a.failures.is_empty(), "{:?}", out_a.failures);
    assert!(out_a.remaining.pending_ops.is_empty());
    assert_eq!(out_a.remaining.awaiting_reboot, vec!["handoff_service"]);
    assert_eq!(
        query_service_info(&exec_a, "handoff_service"),
        ServiceQuery::RegistryOnly {
            start_mode: "auto".into()
        }
    );
    assert_eq!(
        exec_a
            .calls()
            .iter()
            .filter(|(t, a)| *t == SystemTool::Reg && a.first().map(String::as_str) == Some("import"))
            .count(),
        1
    );

    // 子场景 B：OrphanPendingDelete + 毒 .reg -> Step 0 清理孤儿键并销账 RevertServiceImport，Step 6 拒收毒备份绝不死循环回灌
    let fixture_b = AuditVersion(make_temp_version_dir("audit_orphan_poison"));
    let ver_b = &fixture_b.0;
    let vault_b = backup::vault_root_for(ver_b);
    fs::create_dir_all(vault_b.join("services")).unwrap();
    fs::write(
        vault_b.join("services/handoff_service.reg"),
        make_reg_with_mode_and_delete_flag("handoff_service", "disabled", true),
    )
    .unwrap();

    let bad_rec = ServiceRecord {
        name: "handoff_service".into(),
        orig_start_mode: "disabled".into(),
        was_running: false,
        reg_backup_rel: Some("services/handoff_service.reg".into()),
    };
    let state_b = ServicePruneState {
        source_version: Some("6.0.0.39".into()),
        deleted_services: vec!["handoff_service".into()],
        service_records: BTreeMap::from([("handoff_service".into(), bad_rec.clone())]),
        pending_ops: vec![PendingOp::RevertServiceImport { service: bad_rec }],
        ..Default::default()
    };
    save_state_to_disk(ver_b, &state_b).unwrap();

    let mut env_b = SimEnv::default();
    env_b
        .reg_only_services
        .insert("handoff_service".into(), ("disabled".into(), true));
    let exec_b = SimExecutor::new(env_b);

    let out_b1 = revert_with_io(ver_b, false, &exec_b, &DiskStateStore).unwrap();
    assert!(!out_b1.failures.is_empty());
    assert!(out_b1.remaining.pending_ops.is_empty(), "不得滞留 RevertServiceImport");
    assert_eq!(
        query_service_info(&exec_b, "handoff_service"),
        ServiceQuery::NotFound,
        "孤儿待删键清理后不得再被毒 .reg 写回"
    );
    assert_eq!(
        exec_b
            .calls()
            .iter()
            .filter(|(t, a)| *t == SystemTool::Reg && a.first().map(String::as_str) == Some("import"))
            .count(),
        0
    );

    exec_b.clear_calls();
    let out_b2 = revert_with_io(ver_b, false, &exec_b, &DiskStateStore).unwrap();
    assert!(!out_b2.failures.is_empty());
    assert!(!out_b2.failures.iter().any(|m| m.contains("崩溃对账失败")));
    assert_eq!(query_service_info(&exec_b, "handoff_service"), ServiceQuery::NotFound);
    assert_eq!(
        exec_b
            .calls()
            .iter()
            .filter(|(t, a)| *t == SystemTool::Reg && a.first().map(String::as_str) == Some("import"))
            .count(),
        0
    );

    // 子场景 C：Step 0 Fail-Fast — 对账遇到 PendingDeleteInScm 时立即中止，不得继续把保险箱文件移回安装目录
    let fixture_c = AuditVersion(make_temp_version_dir("audit_step0_failfast"));
    let ver_c = &fixture_c.0;
    let vault_c = backup::vault_root_for(ver_c);
    fs::create_dir_all(vault_c.join(r"files\MiSmartShare\handoff")).unwrap();
    fs::write(
        vault_c.join(r"files\MiSmartShare\handoff\handoff_svc.exe"),
        b"svc",
    )
    .unwrap();

    let state_c = ServicePruneState {
        source_version: Some("6.0.0.39".into()),
        vaulted_version_paths: vec![r"MiSmartShare\handoff".into()],
        deleted_services: vec!["handoff_service".into()],
        pending_ops: vec![PendingOp::RevertServiceImport {
            service: ServiceRecord {
                name: "handoff_service".into(),
                orig_start_mode: "auto".into(),
                was_running: false,
                reg_backup_rel: Some("services/handoff_service.reg".into()),
            },
        }],
        ..Default::default()
    };
    save_state_to_disk(ver_c, &state_c).unwrap();

    let mut env_c = SimEnv::default();
    env_c
        .services
        .insert("handoff_service".into(), ("disabled".into(), false, true));
    let exec_c = SimExecutor::new(env_c);

    let out_c = revert_with_io(ver_c, false, &exec_c, &DiskStateStore).unwrap();
    assert!(!out_c.failures.is_empty());
    assert!(
        vault_c
            .join(r"files\MiSmartShare\handoff\handoff_svc.exe")
            .is_file(),
        "Step 0 失败后保险箱文件必须留在保险箱内"
    );
    assert!(
        !ver_c.join(r"MiSmartShare\handoff").exists(),
        "Step 0 失败后不得把保险箱文件移回原位造成裂脑半态"
    );
    assert_eq!(
        out_c.remaining.vaulted_version_paths,
        vec![r"MiSmartShare\handoff".to_string()]
    );
}

#[test]
fn recover_poisoned_service_backups_supports_drop_rebuild_and_refuses_driver_rebuild() {
    let fixture = AuditVersion(make_temp_version_dir("audit_recover_poison"));
    let ver = &fixture.0;
    let vault = backup::vault_root_for(ver);
    fs::create_dir_all(ver.join(r"MiSmartShare\handoff")).unwrap();
    fs::write(ver.join(r"MiSmartShare\handoff\handoff_svc.exe"), b"svc").unwrap();
    fs::create_dir_all(vault.join("services")).unwrap();

    let poisoned_reg = make_reg_with_mode_and_delete_flag("handoff_service", "disabled", true);
    let healthy_reg = make_reg_with_mode("dist_service", "auto");
    fs::write(vault.join("services/handoff_service.reg"), &poisoned_reg).unwrap();
    fs::write(vault.join("services/dist_service.reg"), &healthy_reg).unwrap();

    let h_rec = ServiceRecord {
        name: "handoff_service".into(),
        orig_start_mode: "disabled".into(),
        was_running: false,
        reg_backup_rel: Some("services/handoff_service.reg".into()),
    };
    let state = ServicePruneState {
        source_version: Some("6.0.0.39".into()),
        deleted_services: vec!["handoff_service".into(), "dist_service".into()],
        awaiting_reboot: vec!["handoff_service".into()],
        stopped_services: vec!["handoff_service".into()],
        service_records: BTreeMap::from([("handoff_service".into(), h_rec.clone())]),
        pending_ops: vec![PendingOp::RevertServiceImport { service: h_rec }],
        ..Default::default()
    };
    save_state_to_disk(ver, &state).unwrap();

    let mut env = SimEnv::default();
    env.reg_only_services
        .insert("handoff_service".into(), ("disabled".into(), true));
    let exec = SimExecutor::new(env);

    // 1. Drop 模式：清理孤儿键、隔离毒备份、不影响健康 dist_service.reg
    let drop_logs = recover_poisoned_service_backups_with_io(
        ver,
        PoisonedBackupRecoveryMode::Drop,
        &exec,
        &DiskStateStore,
        &|_| Ok(()),
    )
    .unwrap();
    assert!(drop_logs.iter().any(|l| l.contains("已隔离含 DeleteFlag=1")));
    assert_eq!(query_service_info(&exec, "handoff_service"), ServiceQuery::NotFound);
    assert!(!vault.join("services/handoff_service.reg").exists());
    assert!(vault.join("services/handoff_service.reg.poisoned.bak").is_file());
    assert!(vault.join("services/dist_service.reg").is_file());
    let after_drop = load_state(ver);
    assert!(after_drop.pending_ops.is_empty());
    assert_eq!(after_drop.deleted_services, vec!["dist_service"]);
    assert!(after_drop.awaiting_reboot.is_empty());

    // 2. Rebuild 模式：签名校验失败时不得删孤儿键或隔离毒备份；通过签名校验时重建为 auto
    fs::write(vault.join("services/handoff_service.reg"), &poisoned_reg).unwrap();
    let state2 = ServicePruneState {
        source_version: Some("6.0.0.39".into()),
        deleted_services: vec!["handoff_service".into()],
        ..Default::default()
    };
    save_state_to_disk(ver, &state2).unwrap();
    exec.env
        .borrow_mut()
        .reg_only_services
        .insert("handoff_service".into(), ("disabled".into(), true));

    assert!(
        recover_poisoned_service_backups_with_io(
            ver,
            PoisonedBackupRecoveryMode::Rebuild,
            &exec,
            &DiskStateStore,
            &|_| bail!("untrusted signature"),
        )
        .is_err()
    );
    assert_eq!(
        query_service_info(&exec, "handoff_service"),
        ServiceQuery::OrphanPendingDelete,
        "签名核验失败前不得修改注册表"
    );
    assert!(vault.join("services/handoff_service.reg").is_file());

    recover_poisoned_service_backups_with_io(
        ver,
        PoisonedBackupRecoveryMode::Rebuild,
        &exec,
        &DiskStateStore,
        &|_| Ok(()),
    )
    .unwrap();
    assert_eq!(
        query_service_info(&exec, "handoff_service"),
        ServiceQuery::Exists {
            start_mode: "auto".into(),
            was_running: false,
        }
    );
    assert!(vault.join("services/handoff_service.reg.poisoned.1.bak").is_file());
    assert!(load_state(ver).is_empty());

    // 3. Rebuild 模式必须明确拒绝内核驱动 netfilter2
    fs::write(
        vault.join("services/netfilter2.reg"),
        make_reg_with_mode_and_delete_flag("netfilter2", "disabled", true),
    )
    .unwrap();
    let state3 = ServicePruneState {
        source_version: Some("6.0.0.39".into()),
        deleted_services: vec!["netfilter2".into()],
        ..Default::default()
    };
    save_state_to_disk(ver, &state3).unwrap();
    let err_drv = recover_poisoned_service_backups_with_io(
        ver,
        PoisonedBackupRecoveryMode::Rebuild,
        &exec,
        &DiskStateStore,
        &|_| Ok(()),
    )
    .unwrap_err();
    assert!(format!("{err_drv:#}").contains("内核驱动服务 netfilter2 不支持自动重建"));
}

#[test]
fn preflight_system_blocks_pending_delete_and_poisoned_reg_without_side_effects() {
    let fixture = AuditVersion(make_temp_version_dir("audit_preflight_sys"));
    let ver = &fixture.0;
    let vault = backup::vault_root_for(ver);
    fs::create_dir_all(vault.join("services")).unwrap();

    // 1. Apply 预检：目标分组含 PendingDeleteInScm
    let mut env1 = SimEnv::default();
    env1.services
        .insert("handoff_service".into(), ("disabled".into(), false, false));
    env1.reg_delete_flags.insert("handoff_service".into());
    let exec1 = SimExecutor::new(env1);
    let mut cfg = ServiceConfig::all_keep();
    cfg.dist_handoff = ServiceMode::RemoveB2;
    let err1 = preflight_system_with_io(ver, Some(&cfg), false, &exec1).unwrap_err();
    assert!(format!("{err1:#}").contains("SCM 待删锁定中"));
    assert!(exec1.calls().iter().all(|(t, a)| {
        *t == SystemTool::Sc && matches!(a.first().map(String::as_str), Some("qc" | "query"))
    }));

    // 2. Apply 预检：未纳管的 OrphanPendingDelete
    let mut env2 = SimEnv::default();
    env2.reg_only_services
        .insert("handoff_service".into(), ("disabled".into(), true));
    let exec2 = SimExecutor::new(env2);
    let err2 = preflight_system_with_io(ver, Some(&cfg), false, &exec2).unwrap_err();
    assert!(format!("{err2:#}").contains("孤儿待删注册表键"));

    // 3. Apply/Revert 预检：deleted_services / RevertServiceImport 指向毒 .reg
    fs::write(
        vault.join("services/handoff_service.reg"),
        make_reg_with_mode_and_delete_flag("handoff_service", "disabled", true),
    )
    .unwrap();
    let st = ServicePruneState {
        source_version: Some("6.0.0.39".into()),
        deleted_services: vec!["handoff_service".into()],
        pending_ops: vec![PendingOp::RevertServiceImport {
            service: ServiceRecord {
                name: "handoff_service".into(),
                orig_start_mode: "disabled".into(),
                was_running: false,
                reg_backup_rel: Some("services/handoff_service.reg".into()),
            },
        }],
        ..Default::default()
    };
    save_state_to_disk(ver, &st).unwrap();
    let exec3 = SimExecutor::new(SimEnv::default());
    let err_apply = preflight_system_with_io(ver, Some(&cfg), false, &exec3).unwrap_err();
    assert!(format!("{err_apply:#}").contains("DeleteFlag=1"));
    let err_revert = preflight_system_with_io(ver, None, false, &exec3).unwrap_err();
    assert!(format!("{err_revert:#}").contains("DeleteFlag=1"));
    assert!(exec3.calls().iter().all(|(t, a)| {
        *t == SystemTool::Sc && matches!(a.first().map(String::as_str), Some("qc" | "query"))
    }));
}

#[test]
fn move_to_vault_failure_preserves_wal_when_vault_dst_exists_and_clears_when_atomic_lock_fails() {
    // 场景 A：保险箱侧已有冲突目标导致 move_to_vault 失败 -> 必须保留 PendingOp::MoveToVault 写前日志
    {
        let fixture = AuditVersion(make_temp_version_dir("audit_wal_preserve"));
        let ver = &fixture.0;
        let vault = backup::vault_root_for(ver);
        fs::create_dir_all(ver.join(r"Plugins\data")).unwrap();
        fs::write(ver.join(r"Plugins\data\rubbish.db"), b"live-v2").unwrap();
        fs::create_dir_all(vault.join(r"files\Plugins\data")).unwrap();
        fs::write(vault.join(r"files\Plugins\data\rubbish.db"), b"vault-v1").unwrap();

        let mut cfg = ServiceConfig::all_keep();
        cfg.cleaner_boost = ServiceMode::RemoveB2;
        let exec = SimExecutor::new(SimEnv::default());
        let err = apply_with_io(ver, &[], &cfg, true, &exec, &DiskStateStore).unwrap_err();
        assert!(format!("{err:#}").contains("移出组件"));

        let st = load_state(ver);
        assert!(
            st.pending_ops.iter().any(|op| matches!(
                op,
                PendingOp::MoveToVault {
                    rel_path,
                    is_old_version: false
                } if rel_path.eq_ignore_ascii_case(r"Plugins\data")
            )),
            "保险箱侧存在未确认目标时绝不可清除 PendingOp::MoveToVault: {:?}",
            st.pending_ops
        );
        assert_eq!(fs::read(ver.join(r"Plugins\data\rubbish.db")).unwrap(), b"live-v2");
        assert_eq!(
            fs::read(vault.join(r"files\Plugins\data\rubbish.db")).unwrap(),
            b"vault-v1"
        );
    }

    // 场景 B：真实 Windows 句柄占用源文件导致同卷原子移入失败且 vdst 不存在 -> 干净清除 WAL 且零残留
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;

        let fixture = AuditVersion(make_temp_version_dir("audit_wal_atomic_clean"));
        let ver = &fixture.0;
        let vault = backup::vault_root_for(ver);
        fs::create_dir_all(ver.join(r"Plugins\data")).unwrap();
        fs::write(ver.join(r"Plugins\data\bc40176faf25412aba25222375892f17"), b"").unwrap();
        fs::write(ver.join(r"Plugins\data\rubbish.db"), b"live-locked").unwrap();

        let lock_rw = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(1 | 2)
            .open(ver.join(r"Plugins\data\rubbish.db"))
            .unwrap();

        let mut cfg = ServiceConfig::all_keep();
        cfg.cleaner_boost = ServiceMode::RemoveB2;
        let exec = SimExecutor::new(SimEnv::default());
        let err = apply_with_io(ver, &[], &cfg, true, &exec, &DiskStateStore).unwrap_err();
        assert!(format!("{err:#}").contains("Plugins\\data"));
        drop(lock_rw);

        assert!(!vault.join(r"files\Plugins\data").exists());
        assert!(ver.join(r"Plugins\data\bc40176faf25412aba25222375892f17").is_file());
        assert!(ver.join(r"Plugins\data\rubbish.db").is_file());
        let st = load_state(ver);
        assert!(
            st.pending_ops.is_empty(),
            "确认 vdst 不存在时应安全清除 PendingOp::MoveToVault: {:?}",
            st.pending_ops
        );
    }
}
