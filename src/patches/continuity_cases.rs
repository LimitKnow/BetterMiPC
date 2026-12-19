// 互联配置和重启中断的回归用例。所有服务和计划任务均在内存中模拟。
#[test]
fn upgrade_guard_receipt_requires_complete_definition_and_same_root() {
    let old = temp_version_dir("upgrade_guard");
    let elsewhere = temp_version_dir("upgrade_guard_other");
    let new = old.parent().unwrap().join("6.0.2.30");
    let exec = SimContinuityExecutor::with_full_default();
    apply_with_executor(&old, true, false, false, &exec).unwrap();
    let saved = load_state_checked(&old).unwrap();
    let current = exec.task_definition(LOGON_TASK_NAME).unwrap().unwrap();
    let check = |dir: &Path| {
        inspect_guard_and_services(dir, &saved, &mut services::UpgradeAudit::default(), &exec)
    };
    let digest = check(&new).unwrap().unwrap();
    assert_eq!(saved.guard_sha256.as_ref(), Some(&digest));
    assert!(check(&elsewhere).is_err());
    let receipt = old.parent().unwrap().join("isolated");
    fs::create_dir(&receipt).unwrap();
    save_guard_receipt(&receipt, digest).unwrap();
    let clean: ContinuityFixState =
        serde_json::from_slice(&fs::read(receipt.join(STATE_FILE_NAME)).unwrap()).unwrap();
    assert!(
        clean.logon_task_installed
            && clean.modified_services.is_empty()
            && clean.pending_guard.is_none()
            && clean.legacy_guard_xml.is_none()
    );
    assert_eq!(
        exec.task_definition(LOGON_TASK_NAME).unwrap().unwrap(),
        current
    );
    set_sim_guard(
        &exec,
        &current.replace("BetterMiPC LAN Continuity Guard", "External task"),
    );
    assert!(check(&new).is_err());
    exec.env.borrow_mut().tasks.clear();
    assert!(check(&new).unwrap().is_none());
    let _ = fs::remove_dir_all(old.parent().unwrap());
    let _ = fs::remove_dir_all(elsewhere.parent().unwrap());
}

#[test]
fn audit_revert_directly_after_partial_apply() {
    let ver = temp_version_dir("audit_partial_apply");
    let exec = SimContinuityExecutor::with_full_default();
    {
        let mut env = exec.env.borrow_mut();
        env.services
            .retain(|name, _| name == CORE_SERVICE || name == SSO_SERVICE);
        env.fail_configure_services.insert(CORE_SERVICE.to_string());
    }
    let before = exec.query_service_config(CORE_SERVICE).unwrap().unwrap();
    assert!(apply_with_executor(&ver, true, false, false, &exec).is_err());
    {
        let mut env = exec.env.borrow_mut();
        env.fail_configure_services.clear();
        // 与现有 r2_half 用例相同，模拟 start= 成功、depend= 失败后留在 SCM 的中间态。
        env.services.get_mut(CORE_SERVICE).unwrap().0.start_mode = ServiceStartMode::DelayedAuto;
    }
    // 用户在应用报错后直接选撤销，没有再次执行应用。
    let result = revert_with_executor(&ver, false, false, &exec);
    let after = exec.query_service_config(CORE_SERVICE).unwrap().unwrap();
    let disk = load_state_checked(&ver).unwrap();
    let _ = fs::remove_dir_all(ver.parent().unwrap());
    assert_eq!(
        after, before,
        "直接撤销后仍残留配置，返回 {result:?}，状态 {disk:?}"
    );
    assert!(result.is_ok() && disk.is_empty() && disk.conflicts.is_empty());
}

#[test]
fn audit_retry_after_partial_revert() {
    let ver = temp_version_dir("audit_partial_revert");
    let exec = SimContinuityExecutor::with_full_default();
    exec.env
        .borrow_mut()
        .services
        .retain(|name, _| name == CORE_SERVICE || name == SSO_SERVICE);
    let before = exec.query_service_config(CORE_SERVICE).unwrap().unwrap();
    apply_with_executor(&ver, true, false, false, &exec).unwrap();
    exec.env
        .borrow_mut()
        .fail_configure_services
        .insert(CORE_SERVICE.to_string());
    assert!(revert_with_executor(&ver, false, false, &exec).is_err());
    {
        let mut env = exec.env.borrow_mut();
        env.fail_configure_services.clear();
        // 反向写入 start=auto 已成功，depend= 清空依赖时失败。
        let core = &mut env.services.get_mut(CORE_SERVICE).unwrap().0;
        core.start_mode = before.start_mode;
        assert!(has_dep_ci(&core.dependencies, SSO_SERVICE));
    }
    let retry = revert_with_executor(&ver, false, false, &exec);
    let after = exec.query_service_config(CORE_SERVICE).unwrap().unwrap();
    let disk = load_state_checked(&ver).unwrap();
    let _ = fs::remove_dir_all(ver.parent().unwrap());
    assert_eq!(
        after, before,
        "还原重试后依赖未恢复，返回 {retry:?}，状态 {disk:?}"
    );
    assert!(retry.is_ok() && disk.is_empty() && disk.conflicts.is_empty());
}

#[test]
fn audit_retry_core_start_without_dependent_services() {
    // 现有 mock 没有启动失败开关。仅在该测试内代理它，首次启动核心时报错。
    struct FailOneCoreStart<'a>(&'a SimContinuityExecutor, std::cell::Cell<bool>);
    impl ContinuityExecutor for FailOneCoreStart<'_> {
        fn query_service_config(&self, name: &str) -> Result<Option<SavedServiceConfig>> {
            self.0.query_service_config(name)
        }
        fn query_service_runtime_state(&self, name: &str) -> Result<ServiceRuntimeState> {
            self.0.query_service_runtime_state(name)
        }
        fn configure_service(&self, cfg: &SavedServiceConfig) -> Result<()> {
            self.0.configure_service(cfg)
        }
        fn stop_service(&self, name: &str) -> Result<()> {
            self.0.stop_service(name)
        }
        fn start_service(&self, name: &str) -> Result<()> {
            if name == CORE_SERVICE && self.1.replace(false) {
                bail!("audit: simulated transient core start failure");
            }
            self.0.start_service(name)
        }
        fn task_definition(&self, name: &str) -> Result<Option<String>> {
            self.0.task_definition(name)
        }
        fn query_task_exists(&self, name: &str) -> Result<bool> {
            self.0.query_task_exists(name)
        }
        fn create_task_from_xml(&self, vault: &Path, name: &str, xml: &[u8]) -> Result<()> {
            self.0.create_task_from_xml(vault, name, xml)
        }
        fn delete_task(&self, name: &str, expected_xml: &str) -> Result<bool> {
            self.0.delete_task(name, expected_xml)
        }
        fn query_running_pid(&self, name: &str) -> Option<u32> {
            self.0.query_running_pid(name)
        }
        fn powershell_path(&self) -> Result<PathBuf> {
            self.0.powershell_path()
        }
        fn sleep(&self, dur: Duration) {
            self.0.sleep(dur);
        }
    }

    let ver = temp_version_dir("audit_core_start");
    let exec = SimContinuityExecutor::with_full_default();
    exec.env
        .borrow_mut()
        .services
        .retain(|name, _| name == CORE_SERVICE || name == SSO_SERVICE);
    apply_with_executor(&ver, true, false, false, &exec).unwrap();
    let fault = FailOneCoreStart(&exec, std::cell::Cell::new(true));
    let first = revert_with_executor(&ver, false, true, &fault);
    let disk = load_state_checked(&ver).unwrap();
    let first_rt = exec.query_service_runtime_state(CORE_SERVICE).unwrap();
    assert!(first.is_err() && first_rt == ServiceRuntimeState::Stopped);
    // 第二次操作使用原始 mock，故障已消失，唯一的恢复信息来自磁盘。
    let retry = revert_with_executor(&ver, false, true, &exec);
    let final_rt = exec.query_service_runtime_state(CORE_SERVICE).unwrap();
    let _ = fs::remove_dir_all(ver.parent().unwrap());
    assert_eq!(
        final_rt,
        ServiceRuntimeState::Running,
        "核心服务未恢复，首次 {first:?}，运行态 {first_rt:?}，磁盘 {disk:?}，重试 {retry:?}"
    );
    assert!(retry.is_ok());
}

#[test]
fn audit_failed_apply_never_owns_another_roots_guard() {
    let a = temp_version_dir("audit_guard_a");
    let b = temp_version_dir("audit_guard_b");
    let exec = SimContinuityExecutor::with_full_default();
    let dep = "handoff_service";
    let newly_installed = exec.env.borrow_mut().services.remove(dep).unwrap();
    apply_with_executor(&a, true, false, false, &exec).unwrap();
    let original_xml = exec.env.borrow().tasks[LOGON_TASK_NAME].clone();
    {
        let mut env = exec.env.borrow_mut();
        // 在另一个安装根应用时新检测到关联服务，在配置服务阶段即报错，尚未注册任务。
        env.services.insert(dep.into(), newly_installed);
        env.fail_configure_services.insert(dep.into());
    }
    assert!(apply_with_executor(&b, true, false, false, &exec).is_err());
    exec.env.borrow_mut().fail_configure_services.clear();
    let after_failure = exec.env.borrow().tasks.get(LOGON_TASK_NAME).cloned();
    let undo = revert_with_executor(&b, false, false, &exec);
    let after_undo = exec.env.borrow().tasks.get(LOGON_TASK_NAME).cloned();
    let _ = fs::remove_dir_all(a.parent().unwrap());
    let _ = fs::remove_dir_all(b.parent().unwrap());
    assert!(after_failure.as_ref() == Some(&original_xml));
    assert!(
        after_undo.as_ref() == Some(&original_xml),
        "B 尚未注册过全局任务，撤销 B 却破坏了 A 的任务，撤销返回 {undo:?}"
    );
}

#[test]
fn audit_do_not_stop_running_core_with_missing_dependency() {
    let exec = SimContinuityExecutor::with_full_default();
    {
        let mut env = exec.env.borrow_mut();
        env.services.remove(SSO_SERVICE);
        env.services.get_mut(CORE_SERVICE).unwrap().0.dependencies = vec![SSO_SERVICE.into()];
    }
    // 原 mock 不检查启动时的依赖关系，因此仅验证停服前的检查是否生效。
    let res = restart_service_chain(false, &[], &[], &exec);
    assert!(
        !exec
            .env
            .borrow()
            .stop_log
            .iter()
            .any(|name| name == CORE_SERVICE),
        "依赖缺失时仍停止运行中的核心服务，返回 {res:?}"
    );
}

// 取自 v1.0.3 标签的 build_logon_guard_script()，只编码、比对，绝不执行。
// Scheduler 导出时会重排各节、省略默认值，并补上 IdleSettings。
fn exported_v103_guard() -> String {
    let script = include_str!("../../tests/fixtures/guard-v103.txt").replace("\r\n", "\n");
    let args = format!(
        "-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand {}",
        encode_powershell_encoded_command(&script)
    );
    assert_eq!(
        format!("{:x}", Sha256::digest(args.as_bytes())),
        "fa7ff631f2126bad468e88df3f43a9a74db1ba6abca9fbdd26620b7772e7be85"
    );
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>BetterMiPC LAN Continuity logon self-healing guard for micont_service.</Description>
    <URI>\BetterMiPC_ContinuityLogonGuard</URI>
  </RegistrationInfo>
  <Principals>
    <Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal>
  </Principals>
  <Settings>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT2M</ExecutionTimeLimit>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <IdleSettings><StopOnIdleEnd>true</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
  </Settings>
  <Triggers><LogonTrigger><Delay>PT15S</Delay></LogonTrigger></Triggers>
  <Actions Context="Author">
    <Exec>
      <Command>C:\WINDOWS\system32\WindowsPowerShell\v1.0\powershell.exe</Command>
      <Arguments>{args}</Arguments>
    </Exec>
  </Actions>
</Task>"#
    )
}

fn set_sim_guard(exec: &SimContinuityExecutor, xml: &str) {
    exec.env
        .borrow_mut()
        .tasks
        .insert(LOGON_TASK_NAME.into(), encode_utf16le_with_bom(xml));
}

fn assert_current_guard(ver: &Path, exec: &SimContinuityExecutor) {
    let xml = exec.task_definition(LOGON_TASK_NAME).unwrap().unwrap();
    assert!(xml.contains("BetterMiPC LAN Continuity Guard / "));
    assert!(xml.contains(&encode_powershell_encoded_command(
        &build_logon_guard_script()
    )));
    assert!(detect_status_with_executor(ver, exec).logon_task_installed);
    assert!(load_state_checked(ver).unwrap().logon_task_installed);
}

#[test]
fn guard_reinstall_migrates_v103_only_on_enable() {
    let ver = temp_version_dir("guard_reinstall");
    let exec = SimContinuityExecutor::with_full_default();
    let old = exported_v103_guard();
    set_sim_guard(&exec, &old);
    let before = exec.env.borrow().services.clone();
    let status = detect_status_with_executor(&ver, &exec);
    assert!(!status.logon_task_installed);
    assert!(status.summary.starts_with("检测到 v1.0.3 登录守护"));
    preflight_guard_with_executor(&ver, true, &exec).unwrap();
    preflight_guard_with_executor(&ver, false, &exec).unwrap();
    revert_with_executor(&ver, false, false, &exec).unwrap();
    assert!(exec.task_definition(LOGON_TASK_NAME).unwrap().unwrap() == old);
    assert_eq!(exec.env.borrow().services, before);
    assert!(!state_file_path(&ver).exists());

    apply_with_executor(&ver, true, false, false, &exec).unwrap();
    assert_current_guard(&ver, &exec);
    revert_with_executor(&ver, false, false, &exec).unwrap();
    assert!(!exec.query_task_exists(LOGON_TASK_NAME).unwrap());
    assert_eq!(exec.env.borrow().services, before);
    assert!(load_state_checked(&ver).unwrap().is_empty());
    let _ = fs::remove_dir_all(ver.parent().unwrap());
}

#[test]
fn guard_v103_record_supports_revert_and_preserves_service_baseline_on_upgrade() {
    let old = exported_v103_guard();
    for upgrade in [false, true] {
        let ver = temp_version_dir(&format!("guard_record_{upgrade}"));
        let exec = SimContinuityExecutor::with_full_default();
        let before = exec.env.borrow().services.clone();
        let saved = before[CORE_SERVICE].0.clone();
        exec.env
            .borrow_mut()
            .services
            .get_mut(CORE_SERVICE)
            .unwrap()
            .0 = target_config_for(&saved, true);
        let legacy = ContinuityFixState {
            logon_task_installed: true,
            modified_services: vec![saved],
            ..Default::default()
        };
        save_state(&ver, &legacy).unwrap();
        set_sim_guard(&exec, &old);
        preflight_guard_with_executor(&ver, upgrade, &exec).unwrap();
        if upgrade {
            apply_with_executor(&ver, true, false, false, &exec).unwrap();
            assert_current_guard(&ver, &exec);
        }
        revert_with_executor(&ver, false, false, &exec).unwrap();
        assert!(!exec.query_task_exists(LOGON_TASK_NAME).unwrap());
        assert_eq!(exec.env.borrow().services, before);
        assert!(load_state_checked(&ver).unwrap().is_empty());
        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }
}

#[test]
fn guard_v103_changes_block_preflight_before_modifying_services() {
    let ver = temp_version_dir("guard_altered");
    let exec = SimContinuityExecutor::with_full_default();
    let before = exec.env.borrow().services.clone();
    let old = exported_v103_guard();
    for (from, to) in [
        ("guard for micont_service.", "guard for another service."),
        (r"<URI>\BetterMiPC", r"<URI>\other"),
        ("S-1-5-18", "S-1-5-19"),
        ("HighestAvailable", "LeastPrivilege"),
        ("PT15S", "PT30S"),
        ("PT2M", "PT3M"),
        ("<Settings>", "<Settings><Enabled>false</Enabled>"),
        ("<LogonTrigger>", "<LogonTrigger><Enabled>false</Enabled>"),
        ("</Triggers>", "<BootTrigger/></Triggers>"),
        (
            "</Actions>",
            "<Exec><Command>other.exe</Command></Exec></Actions>",
        ),
        (
            "</Exec>",
            r"<WorkingDirectory>C:\</WorkingDirectory></Exec>",
        ),
        (r"C:\WINDOWS\system32", r"C:\other"),
        ("-NoLogo", "-NoLogO"),
        ("<Arguments>", "<Arguments>extra</Arguments><Arguments>"),
        ("Context=\"Author\"", "Context=\"other\""),
    ] {
        let altered = old.replacen(from, to, 1);
        assert!(altered != old, "{from}");
        set_sim_guard(&exec, &altered);
        assert!(
            preflight_guard_with_executor(&ver, true, &exec).is_err(),
            "{from}"
        );
        assert!(
            apply_with_executor(&ver, true, false, false, &exec).is_err(),
            "{from}"
        );
        assert!(exec.task_definition(LOGON_TASK_NAME).unwrap().unwrap() == altered);
        assert_eq!(exec.env.borrow().services, before);
        assert!(!state_file_path(&ver).exists());
    }
    let _ = fs::remove_dir_all(ver.parent().unwrap());
}

#[test]
fn guard_committed_hash_prevents_downgrade_to_v103() {
    let ver = temp_version_dir("guard_downgrade");
    let exec = SimContinuityExecutor::with_full_default();
    apply_with_executor(&ver, true, false, false, &exec).unwrap();
    let old = exported_v103_guard();
    set_sim_guard(&exec, &old);
    let before = exec.env.borrow().services.clone();
    for enable in [false, true] {
        assert!(preflight_guard_with_executor(&ver, enable, &exec).is_err());
    }
    assert!(apply_with_executor(&ver, true, false, false, &exec).is_err());
    assert!(revert_with_executor(&ver, false, false, &exec).is_err());
    assert!(exec.task_definition(LOGON_TASK_NAME).unwrap().unwrap() == old);
    assert_eq!(exec.env.borrow().services, before);
    let _ = fs::remove_dir_all(ver.parent().unwrap());
}

#[test]
fn guard_reclaims_unchanged_same_install_after_state_loss_without_rewriting() {
    let ver = temp_version_dir("guard_reclaim");
    let exec = SimContinuityExecutor::with_full_default();
    apply_with_executor(&ver, true, false, false, &exec).unwrap();
    let before = exec.task_definition(LOGON_TASK_NAME).unwrap().unwrap();
    fs::remove_file(state_file_path(&ver)).unwrap();
    exec.env
        .borrow_mut()
        .fail_delete_tasks
        .insert(LOGON_TASK_NAME.into());
    assert!(!detect_status_with_executor(&ver, &exec).logon_task_installed);
    preflight_guard_with_executor(&ver, true, &exec).unwrap();
    apply_with_executor(&ver, true, false, false, &exec).unwrap();
    assert!(exec.task_definition(LOGON_TASK_NAME).unwrap().unwrap() == before);
    assert_current_guard(&ver, &exec);
    let _ = fs::remove_dir_all(ver.parent().unwrap());
}

#[test]
fn guard_failed_registration_restores_v103_and_allows_retry_even_if_restore_failed() {
    let old = exported_v103_guard();
    for failures in [1, 2] {
        let ver = temp_version_dir(&format!("guard_rollback_{failures}"));
        let exec = SimContinuityExecutor::with_full_default();
        let before = exec.env.borrow().services.clone();
        set_sim_guard(&exec, &old);
        exec.env.borrow_mut().fail_create_count = failures;
        assert!(apply_with_executor(&ver, true, false, false, &exec).is_err());
        assert_eq!(exec.env.borrow().fail_create_count, 0);
        if failures == 1 {
            assert!(exec.task_definition(LOGON_TASK_NAME).unwrap().unwrap() == old);
        } else {
            assert!(!exec.query_task_exists(LOGON_TASK_NAME).unwrap());
            assert!(!load_state_checked(&ver).unwrap().is_empty());
        }
        preflight_guard_with_executor(&ver, true, &exec).unwrap();
        apply_with_executor(&ver, true, false, false, &exec).unwrap();
        assert_current_guard(&ver, &exec);
        revert_with_executor(&ver, false, false, &exec).unwrap();
        assert_eq!(exec.env.borrow().services, before);
        assert!(!exec.query_task_exists(LOGON_TASK_NAME).unwrap());
        let _ = fs::remove_dir_all(ver.parent().unwrap());
    }
}

#[test]
fn guard_backup_failure_leaves_old_definition_intact() {
    let ver = temp_version_dir("guard_no_backup");
    let exec = SimContinuityExecutor::with_full_default();
    let old = exported_v103_guard();
    set_sim_guard(&exec, &old);
    let spec = GuardSpec::new(&ver, &exec).unwrap();
    // 在读取状态后模拟状态文件无法原子写入。此时绝不能先删除旧任务。
    let mut state = ContinuityFixState::default();
    fs::create_dir_all(state_file_path(&ver)).unwrap();
    assert!(install_guard(&ver, &mut state, &spec, &exec).is_err());
    assert!(exec.task_definition(LOGON_TASK_NAME).unwrap().unwrap() == old);
    let _ = fs::remove_dir_all(ver.parent().unwrap());
}

#[test]
fn guard_revert_interrupted_migration_restores_only_verified_original() {
    let ver = temp_version_dir("guard_cancel");
    let exec = SimContinuityExecutor::with_full_default();
    let old = exported_v103_guard();
    let before = exec.env.borrow().services.clone();
    set_sim_guard(&exec, &old);
    exec.env.borrow_mut().fail_create_count = 2;
    assert!(apply_with_executor(&ver, true, false, false, &exec).is_err());
    let saved = load_state_checked(&ver).unwrap();
    let mut changed = saved.clone();
    changed.legacy_guard_xml = Some(old.replace("PT15S", "PT30S"));
    save_state(&ver, &changed).unwrap();
    assert!(preflight_guard_with_executor(&ver, true, &exec).is_err());
    assert!(revert_with_executor(&ver, false, false, &exec).is_err());
    assert!(!exec.query_task_exists(LOGON_TASK_NAME).unwrap());
    save_state(&ver, &saved).unwrap();
    revert_with_executor(&ver, false, false, &exec).unwrap();
    assert!(exec.task_definition(LOGON_TASK_NAME).unwrap().unwrap() == old);
    assert_eq!(exec.env.borrow().services, before);
    assert!(load_state_checked(&ver).unwrap().is_empty());
    let _ = fs::remove_dir_all(ver.parent().unwrap());
}
