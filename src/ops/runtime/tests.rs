//! 运行时复查与手动 WebView2 工作集回收单元测试与离线夹具验证。
//!
//! 全部回收测试均基于可控内存夹具（`MockRuntimeOs` / `MockHandle`）执行，绝不触碰本机真实进程。

use super::model::*;
use super::osd_log::*;
use anyhow::{Result, bail};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const REG_DIR: &str = r"C:\Program Files\MI\XiaomiPCManager\6.0.2.47";
const REG_ROOT: &str = r"C:\Program Files\MI\XiaomiPCManager";
const REG_MAIN_EXE: &str = r"C:\Program Files\MI\XiaomiPCManager\6.0.2.47\XiaomiPCManager.exe";
const WV2_EXE: &str =
    r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\155.0.4283.62\msedgewebview2.exe";

fn sample_target() -> RegisteredTarget {
    RegisteredTarget {
        canonical_dir: PathBuf::from(REG_DIR),
        display_dir: REG_DIR.to_string(),
        install_root: Some(PathBuf::from(REG_ROOT)),
        display_root: Some(REG_ROOT.to_string()),
        version: "6.0.2.47".to_string(),
        vault: VaultInspectSummary::Accessible {
            applied_config: Some(crate::config::SlimmerConfig::recommended_remove()),
            has_prune_state: true,
            vault_item_count: 12,
            pruned_services: Default::default(),
            pruned_exes: Default::default(),
        },
        is_elevated: false,
    }
}

fn ts(y: i32, m: u8, d: u8, h: u8, min: u8, s: u8) -> LocalTimestamp {
    LocalTimestamp::new(y, m, d, h, min, s).expect("valid test timestamp")
}

fn proc_known(
    pid: u32,
    ppid: u32,
    name: &str,
    session: u32,
    create_time: u64,
    path: &str,
    pws_mib: u64,
) -> ProcessEntry {
    let pws = pws_mib * 1024 * 1024;
    ProcessEntry {
        pid,
        parent_pid: ppid,
        name: name.to_string(),
        session_id: Some(session),
        create_time_100ns: Some(create_time),
        exe_path: PathState::Known(PathBuf::from(path)),
        memory: MemoryStats::from_nt_private_ws(pws, pws + 4 * 1024 * 1024, pws + 2 * 1024 * 1024),
    }
}

#[derive(Clone)]
struct MockHandleSpec {
    create_time: Result<u64, TrimOsError>,
    image_path: Result<PathBuf, TrimOsError>,
    parent_pid: Result<u32, TrimOsError>,
    session_id: Result<u32, TrimOsError>,
    before_mem: MemoryStats,
    after_mem: MemoryStats,
    trim_result: Result<(), TrimOsError>,
}

struct MockHandle {
    pid: u32,
    spec: MockHandleSpec,
    trimmed_flag: Arc<Mutex<bool>>,
    trim_log: Arc<Mutex<Vec<u32>>>,
}

impl ProcessHandle for MockHandle {
    fn query_create_time_100ns(&self) -> Result<u64, TrimOsError> {
        self.spec.create_time.clone()
    }

    fn query_image_path(&self) -> Result<PathBuf, TrimOsError> {
        self.spec.image_path.clone()
    }

    fn query_parent_pid(&self) -> Result<u32, TrimOsError> {
        self.spec.parent_pid.clone()
    }

    fn query_session_id(&self) -> Result<u32, TrimOsError> {
        self.spec.session_id.clone()
    }

    fn query_memory(&self) -> MemoryStats {
        if *self.trimmed_flag.lock().unwrap() {
            self.spec.after_mem
        } else {
            self.spec.before_mem
        }
    }

    fn empty_working_set(&self) -> Result<(), TrimOsError> {
        self.trim_log.lock().unwrap().push(self.pid);
        self.spec.trim_result.clone()?;
        *self.trimmed_flag.lock().unwrap() = true;
        Ok(())
    }
}

struct MockRuntimeOs {
    now: LocalTimestamp,
    current_session: u32,
    processes: Vec<ProcessEntry>,
    services: HashMap<String, ServiceQueryState>,
    /// 每次调用 `list_top_level_windows` 弹出队首（队列为空时复用最后一次结果），支持测试窗口竞态 TOCTOU。
    window_responses: Mutex<Vec<Result<Vec<WindowSnapshot>, String>>>,
    osd_log: OsdLogStatus,
    disk_files: Vec<String>,
    query_handles: HashMap<u32, Result<MockHandleSpec, TrimOsError>>,
    trim_handles: HashMap<u32, Result<MockHandleSpec, TrimOsError>>,
    trimmed_pids: Arc<Mutex<Vec<u32>>>,
}

impl MockRuntimeOs {
    fn new(processes: Vec<ProcessEntry>) -> Self {
        let mut query_handles = HashMap::new();
        let mut trim_handles = HashMap::new();
        for p in &processes {
            if let (Some(ct), PathState::Known(path), Some(sess)) =
                (p.create_time_100ns, &p.exe_path, p.session_id)
            {
                let before = p.memory;
                let after = match before.private_working_set_bytes {
                    Some(b) => {
                        let reduced = b / 3;
                        MemoryStats::from_nt_private_ws(
                            reduced,
                            reduced + 2 * 1024 * 1024,
                            before.private_commit_bytes.unwrap_or(b),
                        )
                    }
                    None => before,
                };
                let spec = MockHandleSpec {
                    create_time: Ok(ct),
                    image_path: Ok(path.clone()),
                    parent_pid: Ok(p.parent_pid),
                    session_id: Ok(sess),
                    before_mem: before,
                    after_mem: after,
                    trim_result: Ok(()),
                };
                query_handles.insert(p.pid, Ok(spec.clone()));
                trim_handles.insert(p.pid, Ok(spec));
            }
        }
        Self {
            now: ts(2026, 12, 30, 1, 0, 0),
            current_session: 1,
            processes,
            services: HashMap::new(),
            window_responses: Mutex::new(vec![Ok(Vec::new())]),
            osd_log: OsdLogStatus::Missing {
                path_display: r"C:\ProgramData\MI\MiDeviceService\log\MiDeviceService_log.txt"
                    .to_string(),
            },
            disk_files: Vec::new(),
            query_handles,
            trim_handles,
            trimmed_pids: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn set_windows(&self, wins: Vec<WindowSnapshot>) {
        *self.window_responses.lock().unwrap() = vec![Ok(wins)];
    }

    fn set_window_sequence(&self, seq: Vec<Result<Vec<WindowSnapshot>, String>>) {
        *self.window_responses.lock().unwrap() = seq;
    }

    fn trimmed_pids(&self) -> Vec<u32> {
        self.trimmed_pids.lock().unwrap().clone()
    }
}

impl RuntimeOs for MockRuntimeOs {
    fn now_local(&self) -> LocalTimestamp {
        self.now
    }

    fn current_session_id(&self) -> Result<u32> {
        Ok(self.current_session)
    }

    fn snapshot_processes(&self) -> Result<ProcessSnapshot> {
        Ok(ProcessSnapshot {
            processes: self.processes.clone(),
            metric_note: "私有工作集 = 夹具测试模拟 WorkingSetPrivateSize".to_string(),
        })
    }

    fn query_service(&self, name: &str) -> ServiceSnapshot {
        let query = self
            .services
            .get(name)
            .cloned()
            .unwrap_or(ServiceQueryState::NotInstalled);
        ServiceSnapshot {
            name: name.to_string(),
            query,
        }
    }

    fn list_top_level_windows(&self, pids: &[u32]) -> Result<Vec<WindowSnapshot>> {
        let mut queue = self.window_responses.lock().unwrap();
        let resp = if queue.len() > 1 {
            queue.remove(0)
        } else {
            queue.first().cloned().unwrap_or(Ok(Vec::new()))
        };
        match resp {
            Ok(all) => Ok(all.into_iter().filter(|w| pids.contains(&w.pid)).collect()),
            Err(e) => bail!("{e}"),
        }
    }

    fn inspect_osd_log(
        &self,
        _now_local: LocalTimestamp,
        _mi_device_service_start: Option<LocalTimestamp>,
    ) -> OsdLogStatus {
        self.osd_log.clone()
    }

    fn filetime_to_local(&self, filetime_100ns: u64) -> Option<LocalTimestamp> {
        // 夹具使用简洁递增秒数映射为 2026-12-30 00:00:xx，便于断言与阅读。
        let secs = (filetime_100ns / 10_000_000) % 3600;
        LocalTimestamp::new(2026, 12, 30, 0, (secs / 60) as u8, (secs % 60) as u8)
    }

    fn check_disk_presence(&self, _dir: &Path, _rel_paths: &[&str]) -> Vec<String> {
        self.disk_files.clone()
    }

    fn open_process_for_query(&self, pid: u32) -> Result<Box<dyn ProcessHandle>, TrimOsError> {
        let spec = self
            .query_handles
            .get(&pid)
            .cloned()
            .unwrap_or(Err(TrimOsError::ProcessExited))?;
        Ok(Box::new(MockHandle {
            pid,
            spec,
            trimmed_flag: Arc::new(Mutex::new(false)),
            trim_log: Arc::clone(&self.trimmed_pids),
        }))
    }

    fn open_process_for_trim(&self, pid: u32) -> Result<Box<dyn ProcessHandle>, TrimOsError> {
        let spec = self
            .trim_handles
            .get(&pid)
            .cloned()
            .unwrap_or(Err(TrimOsError::ProcessExited))?;
        Ok(Box::new(MockHandle {
            pid,
            spec,
            trimmed_flag: Arc::new(Mutex::new(false)),
            trim_log: Arc::clone(&self.trimmed_pids),
        }))
    }
}

// =========================================================================
// 1. 路径规范化、边界校验、隐私脱敏与服务 ImagePath 提取
// =========================================================================

#[test]
fn path_normalization_boundaries_and_privacy_redaction() {
    assert_eq!(
        normalize_win_path(Path::new(
            r"\\?\C:\Program Files\MI\XiaomiPCManager\6.0.2.47\"
        )),
        r"C:\Program Files\MI\XiaomiPCManager\6.0.2.47"
    );
    assert!(path_is_under_ci(
        Path::new(r"C:\Program Files\MI\XiaomiPCManager\6.0.2.47\XiaomiPCManager.exe"),
        Path::new(r"C:\Program Files\MI\XiaomiPCManager\6.0.2.47")
    ));
    // 防止同前缀伪造目录绕过（6.0.2.47_fake 不得命中 6.0.2.47）
    assert!(!path_is_under_ci(
        Path::new(r"C:\Program Files\MI\XiaomiPCManager\6.0.2.47_fake\XiaomiPCManager.exe"),
        Path::new(r"C:\Program Files\MI\XiaomiPCManager\6.0.2.47")
    ));

    // 用户目录个人用户名必须脱敏，公共与程序目录保留
    assert_eq!(
        sanitize_display_path(Path::new(r"C:\Users\AliceRealName\AppData\Local\foo.exe")),
        r"C:\Users\<USER>\AppData\Local\foo.exe"
    );
    assert_eq!(
        sanitize_display_path(Path::new(r"C:\Users\Public\Documents\sample.txt")),
        r"C:\Users\Public\Documents\sample.txt"
    );
    assert_eq!(sanitize_display_path(Path::new(REG_MAIN_EXE)), REG_MAIN_EXE);

    // 服务 ImagePath 提取必须剥离命令行参数（避免泄露敏感参数/token）
    let parsed = parse_service_image_path(
        r#""C:\Program Files\MI\XiaomiPCManager\6.0.2.47\XiaomiService.exe" --service --secret=abc"#,
    )
    .unwrap();
    assert_eq!(
        parsed,
        PathBuf::from(r"C:\Program Files\MI\XiaomiPCManager\6.0.2.47\XiaomiService.exe")
    );
    let parsed_unquoted = parse_service_image_path(
        r"C:\Program Files\MI\AIService\2.3.0.677\AIService.exe -token=xyz",
    )
    .unwrap();
    assert_eq!(
        parsed_unquoted,
        PathBuf::from(r"C:\Program Files\MI\AIService\2.3.0.677\AIService.exe")
    );
    assert!(!parsed_unquoted.to_string_lossy().contains("token"));

    // WebView2 白名单校验
    let reg = Path::new(REG_DIR);
    assert!(is_legitimate_webview2_path(Path::new(WV2_EXE), reg));
    assert!(!is_legitimate_webview2_path(
        Path::new(r"C:\Temp\msedgewebview2.exe"),
        reg
    ));
    assert!(!is_legitimate_webview2_path(
        Path::new(r"C:\Program Files\MI\XiaomiPCManager\6.0.2.47\XiaomiHost.exe"),
        reg
    ));
}

// =========================================================================
// 2. 父子进程链、错误父进程与歧义判定
// =========================================================================

#[test]
fn webview2_ancestry_distinguishes_valid_wrong_parent_wrong_dir_forged_and_orphan() {
    let procs = vec![
        // 合法已登记主程序 + 2 跳 WebView2 子树
        proc_known(100, 10, MAIN_APP_EXE, 1, 1000, REG_MAIN_EXE, 50),
        proc_known(101, 100, WEBVIEW2_EXE, 1, 1100, WV2_EXE, 40),
        proc_known(102, 101, WEBVIEW2_EXE, 1, 1200, WV2_EXE, 80),
        // 错误父进程 1：其他应用 Teams.exe
        proc_known(
            200,
            10,
            "Teams.exe",
            1,
            1000,
            r"C:\Apps\Teams\Teams.exe",
            60,
        ),
        proc_known(201, 200, WEBVIEW2_EXE, 1, 1100, WV2_EXE, 45),
        // 错误父进程 2：核心互联进程 XiaomiClipboard.exe（不应纳入管家 WebView2 子树）
        proc_known(
            210,
            100,
            "XiaomiClipboard.exe",
            1,
            1050,
            r"C:\Program Files\MI\XiaomiPCManager\6.0.2.47\XiaomiClipboard.exe",
            15,
        ),
        proc_known(211, 210, WEBVIEW2_EXE, 1, 1150, WV2_EXE, 12),
        // 错误目录的同名主程序
        proc_known(
            300,
            10,
            MAIN_APP_EXE,
            1,
            1000,
            r"D:\OfflineCopy\6.0.2.47\XiaomiPCManager.exe",
            50,
        ),
        proc_known(301, 300, WEBVIEW2_EXE, 1, 1100, WV2_EXE, 30),
        // 伪造路径的同名 msedgewebview2.exe
        proc_known(
            401,
            100,
            WEBVIEW2_EXE,
            1,
            1300,
            r"C:\Temp\msedgewebview2.exe",
            20,
        ),
        // 孤儿 WebView2（父进程 9999 已退出）
        proc_known(501, 9999, WEBVIEW2_EXE, 1, 1400, WV2_EXE, 25),
    ];
    let by_pid: HashMap<u32, &ProcessEntry> = procs.iter().map(|p| (p.pid, p)).collect();
    let reg = Path::new(REG_DIR);

    // 102：完整 3 节点合法链路（100 -> 101 -> 102）
    match trace_webview2_ancestry(by_pid[&102], &by_pid, reg) {
        WebView2Ancestry::Confirmed {
            chain,
            same_session_as_root,
        } => {
            assert!(same_session_as_root);
            let pids: Vec<u32> = chain.iter().map(|n| n.pid).collect();
            assert_eq!(pids, vec![100, 101, 102]);
        }
        other => panic!("期望 Confirmed，实际 {other:?}"),
    }

    // 201：其他应用 Teams
    assert!(matches!(
        trace_webview2_ancestry(by_pid[&201], &by_pid, reg),
        WebView2Ancestry::OtherApp { root_pid: 200, .. }
    ));

    // 211：核心剪贴板并非主程序 WebView2 宿主，归为 OtherApp 绝不触碰
    assert!(matches!(
        trace_webview2_ancestry(by_pid[&211], &by_pid, reg),
        WebView2Ancestry::OtherApp { root_pid: 210, .. }
    ));

    // 301：非已登记目录主程序
    assert!(matches!(
        trace_webview2_ancestry(by_pid[&301], &by_pid, reg),
        WebView2Ancestry::WrongXiaomiInstall { main_pid: 300, .. }
    ));

    // 401：伪造路径被拒
    assert!(matches!(
        trace_webview2_ancestry(by_pid[&401], &by_pid, reg),
        WebView2Ancestry::Ambiguous { .. }
    ));

    // 501：父进程已退出 -> Orphan
    assert!(matches!(
        trace_webview2_ancestry(by_pid[&501], &by_pid, reg),
        WebView2Ancestry::Orphan {
            missing_parent_pid: 9999
        }
    ));
}

// =========================================================================
// 3. 可见窗口门禁（可见保护、无框浮窗、最小化、EnumWindows 失败、隐藏放行、TOCTOU）
// =========================================================================

#[test]
fn window_visibility_policy_protects_visible_frameless_minimized_and_allows_hidden_tray() {
    // 隐藏托盘窗口：放行
    assert!(!is_blocking_visible_window(&WindowSnapshot {
        pid: 100,
        is_visible: false,
        is_iconic: false,
        has_owner: false,
        is_tool_window: false,
        title_len: 10,
        rect_wh: Some((1200, 800)),
    }));
    // 正常可见主窗口：阻断
    assert!(is_blocking_visible_window(&WindowSnapshot {
        pid: 100,
        is_visible: true,
        is_iconic: false,
        has_owner: false,
        is_tool_window: false,
        title_len: 6,
        rect_wh: Some((1200, 800)),
    }));
    // 无标题、工具窗口样式、有尺寸的控制中心浮窗：阻断！
    assert!(is_blocking_visible_window(&WindowSnapshot {
        pid: 100,
        is_visible: true,
        is_iconic: false,
        has_owner: true,
        is_tool_window: true,
        title_len: 0,
        rect_wh: Some((360, 560)),
    }));
    // 最小化到任务栏的窗口：阻断！
    assert!(is_blocking_visible_window(&WindowSnapshot {
        pid: 100,
        is_visible: true,
        is_iconic: true,
        has_owner: false,
        is_tool_window: false,
        title_len: 0,
        rect_wh: Some((0, 0)),
    }));
    // 无法读取尺寸的可见窗口：保守阻断！
    assert!(is_blocking_visible_window(&WindowSnapshot {
        pid: 100,
        is_visible: true,
        is_iconic: false,
        has_owner: false,
        is_tool_window: true,
        title_len: 0,
        rect_wh: None,
    }));
    // 0x0 无标题非最小化工具辅助占位窗：不误判为可见界面
    assert!(!is_blocking_visible_window(&WindowSnapshot {
        pid: 100,
        is_visible: true,
        is_iconic: false,
        has_owner: false,
        is_tool_window: true,
        title_len: 0,
        rect_wh: Some((0, 0)),
    }));
}

#[test]
fn trim_blocks_when_visible_window_present_or_enum_fails_or_toctou_window_appears() {
    let procs = vec![
        proc_known(100, 10, MAIN_APP_EXE, 1, 1000, REG_MAIN_EXE, 50),
        proc_known(101, 100, WEBVIEW2_EXE, 1, 1100, WV2_EXE, 40),
        proc_known(102, 101, WEBVIEW2_EXE, 1, 1200, WV2_EXE, 80),
    ];

    // 场景 A：主程序有可见窗口 -> 全部跳过，0 次回收调用
    let os_vis = MockRuntimeOs::new(procs.clone());
    os_vis.set_windows(vec![WindowSnapshot {
        pid: 100,
        is_visible: true,
        is_iconic: false,
        has_owner: false,
        is_tool_window: false,
        title_len: 6,
        rect_wh: Some((1024, 720)),
    }]);
    let report_vis = run_trim_webview(&sample_target(), &os_vis).unwrap();
    assert!(os_vis.trimmed_pids().is_empty(), "可见窗口存在时绝不可回收");
    assert!(report_vis.contains("检测到可见窗口"), "{report_vis}");
    assert!(report_vis.contains("成功回收 0 个"), "{report_vis}");

    // 场景 B：EnumWindows 失败 -> 未知绝不当隐藏，0 次回收调用
    let os_err = MockRuntimeOs::new(procs.clone());
    os_err.set_window_sequence(vec![Err("桌面句柄受限".to_string())]);
    let report_err = run_trim_webview(&sample_target(), &os_err).unwrap();
    assert!(os_err.trimmed_pids().is_empty(), "窗口枚举失败时绝不可回收");
    assert!(
        report_err.contains("无法枚举主程序可见窗口"),
        "{report_err}"
    );

    // 场景 C：TOCTOU —— 初筛时窗口隐藏，二次核实回收前窗口突然显示 -> 拦截！
    let os_toctou = MockRuntimeOs::new(procs);
    os_toctou.set_window_sequence(vec![
        Ok(vec![WindowSnapshot {
            pid: 100,
            is_visible: false,
            is_iconic: false,
            has_owner: false,
            is_tool_window: false,
            title_len: 6,
            rect_wh: Some((1024, 720)),
        }]),
        Ok(vec![WindowSnapshot {
            pid: 100,
            is_visible: true,
            is_iconic: false,
            has_owner: false,
            is_tool_window: false,
            title_len: 6,
            rect_wh: Some((1024, 720)),
        }]),
    ]);
    let report_toctou = run_trim_webview(&sample_target(), &os_toctou).unwrap();
    assert!(os_toctou.trimmed_pids().is_empty());
    assert!(
        report_toctou.contains("二次核实时检测到可见窗口已显示"),
        "{report_toctou}"
    );
}

#[test]
fn trim_succeeds_strictly_on_hidden_same_session_subtree_and_skips_others() {
    let procs = vec![
        // 当前会话 S1 的已登记主程序（隐藏托盘态）
        proc_known(100, 10, MAIN_APP_EXE, 1, 1000, REG_MAIN_EXE, 50),
        proc_known(101, 100, WEBVIEW2_EXE, 1, 1100, WV2_EXE, 60),
        proc_known(102, 101, WEBVIEW2_EXE, 1, 1200, WV2_EXE, 90),
        // 核心互联进程（同子树绝不触碰）
        proc_known(
            103,
            100,
            "XiaomiClipboard.exe",
            1,
            1150,
            r"C:\Program Files\MI\XiaomiPCManager\6.0.2.47\XiaomiClipboard.exe",
            12,
        ),
        proc_known(
            104,
            100,
            "MiSmartShareHost.exe",
            1,
            1160,
            r"C:\Program Files\MI\XiaomiPCManager\6.0.2.47\MiSmartShare\MiSmartShareHost.exe",
            24,
        ),
        // 跨会话 S2 的已登记主程序及其 WebView2（不同会话必须跳过）
        proc_known(200, 10, MAIN_APP_EXE, 2, 1000, REG_MAIN_EXE, 50),
        proc_known(201, 200, WEBVIEW2_EXE, 2, 1100, WV2_EXE, 45),
        // 其他应用 WebView2（必须排除）
        proc_known(
            300,
            10,
            "Widgets.exe",
            1,
            900,
            r"C:\Windows\Widgets.exe",
            30,
        ),
        proc_known(301, 300, WEBVIEW2_EXE, 1, 950, WV2_EXE, 70),
    ];

    let os = MockRuntimeOs::new(procs);
    // 主程序仅存在隐藏托盘窗口（is_visible = false）
    os.set_windows(vec![WindowSnapshot {
        pid: 100,
        is_visible: false,
        is_iconic: false,
        has_owner: false,
        is_tool_window: false,
        title_len: 6,
        rect_wh: Some((1200, 800)),
    }]);

    let report = run_trim_webview(&sample_target(), &os).unwrap();
    assert_eq!(os.trimmed_pids(), vec![101, 102]);
    assert!(report.contains("成功回收 2 个"), "{report}");
    assert!(report.contains("已跳过 1 个"), "{report}"); // PID 201 跨会话
    assert!(report.contains("已排除其他应用 WebView2 1 个"), "{report}"); // PID 301
    assert!(report.contains("150.0 MiB -> 50.0 MiB"), "{report}");
    assert!(report.contains("-100.0 MiB"), "{report}");
    assert!(report.contains("不保证固定长期收益"), "{report}");
    assert!(report.contains("会话不一致"), "{report}");
}

// =========================================================================
// 4. PID 复用防护、歧义阻断与权限错误诚实上报
// =========================================================================

#[test]
fn pid_reuse_blocked_in_snapshot_and_on_cycle() {
    let procs = vec![
        // 主程序创建时间 2000，比声明其为父进程的 WebView2 (创建时间 1000) 更晚 -> 典型 PID 复用！
        proc_known(100, 10, MAIN_APP_EXE, 1, 2000, REG_MAIN_EXE, 50),
        proc_known(101, 100, WEBVIEW2_EXE, 1, 1000, WV2_EXE, 40),
        // 环路 701 <-> 702
        proc_known(701, 702, WEBVIEW2_EXE, 1, 1000, WV2_EXE, 10),
        proc_known(702, 701, WEBVIEW2_EXE, 1, 1000, WV2_EXE, 10),
    ];

    let os = MockRuntimeOs::new(procs);
    let trim_report = run_trim_webview(&sample_target(), &os).unwrap();
    assert!(os.trimmed_pids().is_empty(), "PID 复用与环路绝不可回收");
    assert!(trim_report.contains("防 PID 复用拦截"), "{trim_report}");
    assert!(trim_report.contains("出现环路"), "{trim_report}");

    let inspect_report = run_inspect(&sample_target(), &os).unwrap();
    assert!(inspect_report.contains("疑似 PID 复用"), "{inspect_report}");
}

#[test]
fn pid_reuse_blocked_during_secondary_handle_verification() {
    let procs = vec![
        proc_known(100, 10, MAIN_APP_EXE, 1, 1000, REG_MAIN_EXE, 50),
        proc_known(101, 100, WEBVIEW2_EXE, 1, 1100, WV2_EXE, 40),
        proc_known(102, 101, WEBVIEW2_EXE, 1, 1200, WV2_EXE, 50),
        proc_known(103, 101, WEBVIEW2_EXE, 1, 1250, WV2_EXE, 60),
        proc_known(104, 101, WEBVIEW2_EXE, 1, 1300, WV2_EXE, 70),
    ];

    let mut os = MockRuntimeOs::new(procs);
    // 102：打开句柄后发现创建时间变化（PID 在扫描与打开之间被复用）
    if let Some(Ok(spec)) = os.trim_handles.get_mut(&102) {
        spec.create_time = Ok(9999);
    }
    // 103：打开句柄后发现镜像路径变成受保护的 XiaomiHost.exe
    if let Some(Ok(spec)) = os.trim_handles.get_mut(&103) {
        spec.image_path = Ok(PathBuf::from(
            r"C:\Program Files\MI\XiaomiPCManager\6.0.2.47\XiaomiHost.exe",
        ));
    }
    // 104：打开句柄后发现父进程 PID 漂移
    if let Some(Ok(spec)) = os.trim_handles.get_mut(&104) {
        spec.parent_pid = Ok(8888);
    }

    let report = run_trim_webview(&sample_target(), &os).unwrap();
    // 仅 101 通过全部二次核实；102/103/104 全部被拦截
    assert_eq!(os.trimmed_pids(), vec![101]);
    assert!(report.contains("已拦截 PID 复用"), "{report}");
    assert!(report.contains("镜像路径不一致"), "{report}");
    assert!(report.contains("父进程 PID 变化"), "{report}");
}

#[test]
fn ancestor_pid_reuse_between_scan_and_trim_blocks_descendant() {
    let procs = vec![
        proc_known(100, 10, MAIN_APP_EXE, 1, 1000, REG_MAIN_EXE, 50),
        proc_known(101, 100, WEBVIEW2_EXE, 1, 1100, WV2_EXE, 40),
        proc_known(102, 101, WEBVIEW2_EXE, 1, 1200, WV2_EXE, 80),
    ];
    let mut os = MockRuntimeOs::new(procs);
    // 主程序 100 在扫描后退出并被同 PID 新进程复用（创建时间变更）
    if let Some(Ok(spec)) = os.query_handles.get_mut(&100) {
        spec.create_time = Ok(5555);
    }

    let report = run_trim_webview(&sample_target(), &os).unwrap();
    assert!(
        os.trimmed_pids().is_empty(),
        "根主程序疑似 PID 复用时必须拦截整棵子树"
    );
    assert!(report.contains("二次核实拦截 PID 复用"), "{report}");
}

#[test]
fn ambiguity_and_permission_errors_are_blocked_or_reported_honestly() {
    // 1. 同会话存在路径拒绝访问的同名 XiaomiPCManager.exe -> 歧义阻断全部回收
    let procs_ambig = vec![
        proc_known(100, 10, MAIN_APP_EXE, 1, 1000, REG_MAIN_EXE, 50),
        ProcessEntry {
            pid: 199,
            parent_pid: 10,
            name: MAIN_APP_EXE.to_string(),
            session_id: Some(1),
            create_time_100ns: Some(1005),
            exe_path: PathState::AccessDenied,
            memory: MemoryStats::default(),
        },
        proc_known(101, 100, WEBVIEW2_EXE, 1, 1100, WV2_EXE, 40),
    ];
    let os_ambig = MockRuntimeOs::new(procs_ambig);
    let rep_ambig = run_trim_webview(&sample_target(), &os_ambig).unwrap();
    assert!(os_ambig.trimmed_pids().is_empty());
    assert!(rep_ambig.contains("归属歧义"), "{rep_ambig}");

    // 2. OpenProcess / EmptyWorkingSet 权限错误分别诚实报告
    let procs_perm = vec![
        proc_known(100, 10, MAIN_APP_EXE, 1, 1000, REG_MAIN_EXE, 50),
        proc_known(101, 100, WEBVIEW2_EXE, 1, 1100, WV2_EXE, 40),
        proc_known(102, 101, WEBVIEW2_EXE, 1, 1200, WV2_EXE, 50),
        proc_known(103, 101, WEBVIEW2_EXE, 1, 1250, WV2_EXE, 60),
    ];
    let mut os_perm = MockRuntimeOs::new(procs_perm);
    os_perm
        .trim_handles
        .insert(102, Err(TrimOsError::AccessDenied(5)));
    if let Some(Ok(spec)) = os_perm.trim_handles.get_mut(&103) {
        spec.trim_result = Err(TrimOsError::AccessDenied(5));
    }

    let rep_perm = run_trim_webview(&sample_target(), &os_perm).unwrap();
    assert!(rep_perm.contains("成功回收 1 个"), "{rep_perm}");
    assert!(rep_perm.contains("权限/执行错误 2 个"), "{rep_perm}");
    assert!(rep_perm.contains("OpenProcess 权限不足"), "{rep_perm}");
    assert!(rep_perm.contains("EmptyWorkingSet 权限不足"), "{rep_perm}");
}

// =========================================================================
// 5. 分组汇总逻辑与综合只读复查报告（保留核心、目标复活、远程桌面、独立 AI/AIBroker）
// =========================================================================

#[test]
fn group_summary_and_full_inspect_report_handle_unknowns_resurrection_and_ownership() {
    let mut g = GroupSummary::new("测试分组");
    g.add(&MemoryStats::from_nt_private_ws(
        10 * 1024 * 1024,
        15 * 1024 * 1024,
        12 * 1024 * 1024,
    ));
    g.add(&MemoryStats::default()); // 未知项绝不按 0 混为全部已知
    g.add(&MemoryStats::from_working_set_fallback(
        20 * 1024 * 1024,
        None,
    )); // 总工作集回退口径不混入精确私有工作集小计
    let line = g.format_line();
    assert!(line.contains("3 个进程"), "{line}");
    assert!(line.contains("10.0 MiB"), "{line}");
    assert!(line.contains("1/3 项可读，2 项未知"), "{line}");

    let procs = vec![
        proc_known(
            100,
            10,
            MAIN_APP_EXE,
            1,
            1000 * 10_000_000,
            REG_MAIN_EXE,
            50,
        ),
        proc_known(101, 100, WEBVIEW2_EXE, 1, 1010 * 10_000_000, WV2_EXE, 30),
        proc_known(102, 101, WEBVIEW2_EXE, 1, 1020 * 10_000_000, WV2_EXE, 70),
        proc_known(
            110,
            100,
            "XiaomiClipboard.exe",
            1,
            1015 * 10_000_000,
            r"C:\Program Files\MI\XiaomiPCManager\6.0.2.47\XiaomiClipboard.exe",
            10,
        ),
        proc_known(
            120,
            50,
            "XiaomiHost.exe",
            1,
            900 * 10_000_000,
            r"C:\Program Files\MI\XiaomiPCManager\6.0.2.47\XiaomiHost.exe",
            12,
        ),
        proc_known(
            50,
            4,
            "XiaomiService.exe",
            0,
            800 * 10_000_000,
            r"C:\Program Files\MI\XiaomiPCManager\6.0.2.47\XiaomiService.exe",
            8,
        ),
        proc_known(
            51,
            4,
            "micont_service.exe",
            0,
            810 * 10_000_000,
            r"C:\Program Files\MI\XiaomiPCManager\6.0.2.47\MiSmartShare\micont_service.exe",
            14,
        ),
        proc_known(
            60,
            4,
            "MiService.exe",
            0,
            700 * 10_000_000,
            r"C:\Program Files (x86)\Timi Personal Computing\MiService\4.1.1.870\MiService.exe",
            9,
        ),
        proc_known(
            61,
            4,
            "MiDeviceService.exe",
            0,
            705 * 10_000_000,
            r"C:\Program Files (x86)\Timi Personal Computing\MiService\4.1.1.870\MiDeviceService\MiDeviceService.exe",
            11,
        ),
        // 目标复活进程：由 MiDeviceService 拉起的 XiaomiPcHost.exe
        proc_known(
            70,
            61,
            "XiaomiPcHost.exe",
            1,
            720 * 10_000_000,
            r"C:\Program Files\MI\XiaomiPCManager\6.0.2.47\XiaomiPcHost.exe",
            18,
        ),
        // 扩展服务进程：归属当前版本目录的 MiRemoteDeskService.exe
        proc_known(
            80,
            4,
            "MiRemoteDeskService.exe",
            0,
            850 * 10_000_000,
            r"C:\Program Files\MI\XiaomiPCManager\6.0.2.47\MiRemoteDeskService.exe",
            16,
        ),
        // 独立安装的 AIService 与其子进程 AIBroker.exe
        proc_known(
            90,
            4,
            "AIService.exe",
            0,
            750 * 10_000_000,
            r"C:\Program Files\MI\AIService\2.3.0.677\AIService.exe",
            45,
        ),
        proc_known(
            91,
            90,
            "AIBroker.exe",
            1,
            755 * 10_000_000,
            r"C:\Program Files\MI\AIService\2.3.0.677\AIBroker.exe",
            25,
        ),
        // 其他应用 WebView2
        proc_known(
            500,
            10,
            "OtherApp.exe",
            1,
            700 * 10_000_000,
            r"C:\Other\OtherApp.exe",
            10,
        ),
        proc_known(501, 500, WEBVIEW2_EXE, 1, 710 * 10_000_000, WV2_EXE, 35),
    ];

    let mut os = MockRuntimeOs::new(procs);
    os.services.insert(
        "MiService".to_string(),
        ServiceQueryState::Installed {
            state: ServiceRunState::Running,
            start_mode: "auto".to_string(),
            pid: Some(60),
            image_path: Some(PathBuf::from(
                r"C:\Program Files (x86)\Timi Personal Computing\MiService\4.1.1.870\MiService.exe",
            )),
            marked_for_delete: false,
        },
    );
    os.services.insert(
        "MiDeviceService".to_string(),
        ServiceQueryState::Installed {
            state: ServiceRunState::StartPending,
            start_mode: "auto".to_string(),
            pid: Some(61),
            image_path: Some(PathBuf::from(
                r"C:\Program Files (x86)\Timi Personal Computing\MiService\4.1.1.870\MiDeviceService\MiDeviceService.exe",
            )),
            marked_for_delete: false,
        },
    );
    os.services.insert(
        "XiaomiService".to_string(),
        ServiceQueryState::Installed {
            state: ServiceRunState::Running,
            start_mode: "auto".to_string(),
            pid: Some(50),
            image_path: Some(PathBuf::from(
                r"C:\Program Files\MI\XiaomiPCManager\6.0.2.47\XiaomiService.exe",
            )),
            marked_for_delete: false,
        },
    );
    os.services.insert(
        "micont_service".to_string(),
        ServiceQueryState::Installed {
            state: ServiceRunState::Running,
            start_mode: "delayed-auto".to_string(),
            pid: Some(51),
            image_path: Some(PathBuf::from(
                r"C:\Program Files\MI\XiaomiPCManager\6.0.2.47\MiSmartShare\micont_service.exe",
            )),
            marked_for_delete: false,
        },
    );
    os.services.insert(
        "handoff_service".to_string(),
        ServiceQueryState::Installed {
            state: ServiceRunState::Running,
            start_mode: "auto".to_string(),
            pid: None,
            image_path: Some(PathBuf::from(
                r"C:\Program Files\MI\XiaomiPCManager\6.0.2.47\MiSmartShare\handoff\handoff_svc.exe",
            )),
            marked_for_delete: false,
        },
    );
    os.services.insert(
        "MAFSvr".to_string(),
        ServiceQueryState::AccessDenied("模拟权限受限".to_string()),
    );
    os.services.insert(
        "MiRemoteDeskService".to_string(),
        ServiceQueryState::Installed {
            state: ServiceRunState::Running,
            start_mode: "auto".to_string(),
            pid: Some(80),
            image_path: Some(PathBuf::from(
                r"C:\Program Files\MI\XiaomiPCManager\6.0.2.47\MiRemoteDeskService.exe",
            )),
            marked_for_delete: false,
        },
    );
    os.services.insert(
        "AIService".to_string(),
        ServiceQueryState::Installed {
            state: ServiceRunState::Running,
            start_mode: "auto".to_string(),
            pid: Some(90),
            image_path: Some(PathBuf::from(
                r"C:\Program Files\MI\AIService\2.3.0.677\AIService.exe",
            )),
            marked_for_delete: false,
        },
    );
    os.disk_files = vec![r"modules\svrc\OSDLauncher.exe".to_string()];

    let report = run_inspect(&sample_target(), &os).unwrap();
    // 已登记路径与汇总小计校验（主程序与核心互联 = 50+10+12+8+14 = 94.0 MiB；WebView2 = 30+70 = 100.0 MiB）
    assert!(report.contains(REG_DIR), "{report}");
    assert!(
        report.contains("主程序与核心互联进程: 5 个进程 | 私有工作集小计 94.0 MiB"),
        "{report}"
    );
    assert!(
        report.contains("管家专属 WebView2 子树: 2 个进程 | 私有工作集小计 100.0 MiB"),
        "{report}"
    );
    assert!(
        report.contains("管家本体 + 专属 WebView2 小计: 7 个进程 | 私有工作集 194.0 MiB"),
        "{report}"
    );
    assert!(
        report.contains("其他应用 WebView2（已排除，不纳入管家统计且绝不触碰）: 1 个"),
        "{report}"
    );
    // 保留核心服务与启动挂起态
    assert!(
        report.contains("MiDeviceService (小米设备核心服务): 启动挂起 (START_PENDING)"),
        "{report}"
    );
    // 目标复活服务（handoff_service 已设 B2 但仍在运行）+ 未知服务不按正常处理；
    // 而 XiaomiPcHost.exe 在 recommended_remove（aux_plugins_task=B2 且 disable_pchost=false 且无旧 IFEO）下
    // 仅移除了任务与插件，宿主仍可运行，绝不可误报为复活！
    assert!(
        report.contains("按策略应停用但仍运行（疑似复活）1 项，未知/查询受限 1 项"),
        "{report}"
    );
    assert!(report.contains("XiaomiPcHost.exe [插件宿主]"), "{report}");
    assert!(
        !report.contains("⚠ XiaomiPcHost.exe"),
        "B2 且 disable_pchost=false 时绝不可将宿主误报为复活: {report}"
    );
    assert!(
        report.contains("仅移除了开机计划任务与其他插件，未要求停用宿主，宿主仍可运行"),
        "{report}"
    );
    assert!(
        report.contains("MAFSvr (妙播音频框架服务): 未知 · 权限受限"),
        "{report}"
    );
    // 扩展与独立组件归属
    assert!(
        report.contains("MiRemoteDeskService (小米远程桌面服务): 运行中"),
        "{report}"
    );
    assert!(
        report.contains("归属当前已登记管家版本目录（6.0.2.47）"),
        "{report}"
    );
    assert!(
        report.contains("AIService (单独安装 AI 服务): 运行中"),
        "{report}"
    );
    assert!(
        report.contains("独立安装组件（位于 MI\\AIService，非小米电脑管家目录）"),
        "{report}"
    );
    assert!(report.contains("AIBroker.exe (PID=91"), "{report}");
    assert!(
        report.contains("父进程: AIService.exe (PID=90)"),
        "{report}"
    );
    // 无日志仍正常扫描
    assert!(report.contains("MiDeviceService 日志: 缺失"), "{report}");
}

#[test]
fn optional_components_and_osd_distinguish_revived_kept_and_unverified_policy() {
    use crate::config::{ServiceMode, SlimmerConfig};

    let procs = vec![
        proc_known(
            70,
            61,
            "XiaomiPcHost.exe",
            1,
            720 * 10_000_000,
            r"C:\Program Files\MI\XiaomiPCManager\6.0.2.47\XiaomiPcHost.exe",
            12,
        ),
        proc_known(
            71,
            61,
            "OSDLauncher.exe",
            1,
            730 * 10_000_000,
            r"C:\Program Files\MI\XiaomiPCManager\6.0.2.47\modules\svrc\OSDLauncher.exe",
            6,
        ),
    ];
    let mut os = MockRuntimeOs::new(procs);
    os.services.insert(
        "handoff_service".to_string(),
        ServiceQueryState::Installed {
            state: ServiceRunState::Running,
            start_mode: "auto".to_string(),
            pid: None,
            image_path: Some(PathBuf::from(
                r"C:\Program Files\MI\XiaomiPCManager\6.0.2.47\MiSmartShare\handoff\handoff_svc.exe",
            )),
            marked_for_delete: false,
        },
    );

    // 1. 未提权受保护保险箱不可读 -> 严禁误报“复活”，必须使用中性“可选组件仍在运行/待核实”
    let mut unpriv_target = sample_target();
    unpriv_target.vault = VaultInspectSummary::AccessDeniedUnElevated;
    let rep_unpriv = run_inspect(&unpriv_target, &os).unwrap();
    assert!(
        rep_unpriv.contains("可选组件仍在运行/待核实"),
        "未提权无法对照策略时应输出中性待核实表述: {rep_unpriv}"
    );
    assert!(
        !rep_unpriv.contains("⚠ XiaomiPcHost.exe") && !rep_unpriv.contains("⚠ 疑似复活"),
        "未提权无法对照策略时不得误报复活: {rep_unpriv}"
    );
    assert!(
        rep_unpriv.contains(
            "应停用仍运行（疑似复活）0 项 | 按策略保留/允许 0 项 | 策略未知/待核实仍在运行 2 项"
        ),
        "{rep_unpriv}"
    );
    assert!(
        rep_unpriv.contains("若选择保留 OSD 亦属正常策略"),
        "{rep_unpriv}"
    );

    // 2. 刻意按策略保留插件宿主、接力服务与 OSD（Keep）-> 标为按策略保留，属正常策略
    let mut kept_cfg = SlimmerConfig::recommended_remove();
    kept_cfg.services.aux_plugins_task = ServiceMode::Keep;
    kept_cfg.services.dist_handoff = ServiceMode::Keep;
    kept_cfg.services.osd = ServiceMode::Keep;
    let mut kept_target = sample_target();
    kept_target.vault = VaultInspectSummary::Accessible {
        applied_config: Some(kept_cfg),
        has_prune_state: true,
        vault_item_count: 5,
        pruned_services: Default::default(),
        pruned_exes: Default::default(),
    };
    let rep_kept = run_inspect(&kept_target, &os).unwrap();
    assert!(
        rep_kept.contains("按策略保留（已应用策略: Keep，属正常策略）"),
        "{rep_kept}"
    );
    assert!(
        rep_kept.contains("按策略保留运行（已应用策略: Keep，属正常策略）"),
        "{rep_kept}"
    );
    assert!(rep_kept.contains("OSD 保留属正常策略"), "{rep_kept}");
    assert!(
        !rep_kept.contains("⚠ XiaomiPcHost.exe") && !rep_kept.contains("⚠ 疑似复活"),
        "刻意保留项不得误报复活: {rep_kept}"
    );
    assert!(
        rep_kept.contains(
            "应停用仍运行（疑似复活）0 项 | 按策略保留/允许 2 项 | 策略未知/待核实仍在运行 0 项"
        ),
        "{rep_kept}"
    );

    // 3. aux_plugins_task=B2 且 disable_pchost=false 且无旧 IFEO：
    //    OSD(B2) 与 handoff_service(B2) 标为疑似复活，但 XiaomiPcHost.exe 仅移除了任务与其他插件，宿主仍可运行！
    let rep_b2_allow = run_inspect(&sample_target(), &os).unwrap();
    assert!(
        !rep_b2_allow.contains("⚠ XiaomiPcHost.exe"),
        "B2 且 disable_pchost=false 不应把 XiaomiPcHost 标为复活: {rep_b2_allow}"
    );
    assert!(
        rep_b2_allow.contains("按策略允许运行（aux_plugins_task=B2 且 disable_pchost=false：仅移除了开机计划任务与其他插件，未要求停用宿主，宿主仍可运行，非复活）"),
        "{rep_b2_allow}"
    );
    assert!(rep_b2_allow.contains("⚠ OSDLauncher.exe"), "{rep_b2_allow}");
    assert!(
        rep_b2_allow.contains("⚠ 疑似复活（已应用策略: B2 物理移除"),
        "{rep_b2_allow}"
    );
    assert!(
        rep_b2_allow.contains(
            "应停用仍运行（疑似复活）1 项 | 按策略保留/允许 1 项 | 策略未知/待核实仍在运行 0 项"
        ),
        "{rep_b2_allow}"
    );

    // 4. 显式启用 background_opt.disable_pchost=true -> XiaomiPcHost.exe 标为要求停用/疑似复活
    let mut disable_pchost_target = sample_target();
    let mut cfg = SlimmerConfig::recommended_remove();
    cfg.background_opt.disable_pchost = true;
    disable_pchost_target.vault = VaultInspectSummary::Accessible {
        applied_config: Some(cfg),
        has_prune_state: true,
        vault_item_count: 12,
        pruned_services: Default::default(),
        pruned_exes: Default::default(),
    };
    let rep_disable_pchost = run_inspect(&disable_pchost_target, &os).unwrap();
    assert!(
        rep_disable_pchost.contains("⚠ XiaomiPcHost.exe"),
        "{rep_disable_pchost}"
    );
    assert!(
        rep_disable_pchost.contains("background_opt.disable_pchost=true"),
        "{rep_disable_pchost}"
    );
    assert!(
        rep_disable_pchost.contains(
            "应停用仍运行（疑似复活）2 项 | 按策略保留/允许 0 项 | 策略未知/待核实仍在运行 0 项"
        ),
        "{rep_disable_pchost}"
    );
}

#[test]
fn pchost_policy_handles_b1_registered_ifeo_b2_and_saved_json() {
    use crate::config::{ServiceMode, SlimmerConfig};
    use std::collections::BTreeSet;

    // 1. 旧 aux_plugins_task=B1（即使 disable_pchost=false）-> 要求停用
    let mut b1_cfg = SlimmerConfig::all_keep();
    b1_cfg.services.aux_plugins_task = ServiceMode::DisableB1;
    let vault_b1 = VaultInspectSummary::Accessible {
        applied_config: Some(b1_cfg),
        has_prune_state: true,
        vault_item_count: 1,
        pruned_services: BTreeSet::new(),
        pruned_exes: BTreeSet::new(),
    };
    assert!(matches!(
        vault_b1.exe_policy("XiaomiPcHost.exe", PolicyGroupKey::AuxPluginsTask),
        PolicyExpectation::ShouldBeStopped(ref msg) if msg.contains("aux_plugins_task=B1")
    ));

    // 2. 保险箱 service_prune_state.json 真实登记了旧 IFEO（即使 B2 且 disable_pchost=false 或无 applied_config）-> 要求停用
    let mut ifeo_set = BTreeSet::new();
    ifeo_set.insert("xiaomipchost.exe".to_string());
    let vault_ifeo_with_b2 = VaultInspectSummary::Accessible {
        applied_config: Some(SlimmerConfig::recommended_remove()),
        has_prune_state: true,
        vault_item_count: 2,
        pruned_services: BTreeSet::new(),
        pruned_exes: ifeo_set.clone(),
    };
    assert!(matches!(
        vault_ifeo_with_b2.exe_policy("XiaomiPcHost.exe", PolicyGroupKey::AuxPluginsTask),
        PolicyExpectation::ShouldBeStopped(ref msg) if msg.contains("旧 IFEO")
    ));
    let vault_ifeo_only = VaultInspectSummary::Accessible {
        applied_config: None,
        has_prune_state: true,
        vault_item_count: 1,
        pruned_services: BTreeSet::new(),
        pruned_exes: ifeo_set,
    };
    assert!(matches!(
        vault_ifeo_only.exe_policy("XiaomiPcHost.exe", PolicyGroupKey::AuxPluginsTask),
        PolicyExpectation::ShouldBeStopped(ref msg) if msg.contains("旧 IFEO")
    ));

    // 3. aux_plugins_task=B2 且 disable_pchost=false 且无旧 IFEO -> 允许运行（说明只移除了任务与插件）
    let vault_b2_no_disable = VaultInspectSummary::Accessible {
        applied_config: Some(SlimmerConfig::recommended_remove()),
        has_prune_state: true,
        vault_item_count: 5,
        pruned_services: BTreeSet::new(),
        pruned_exes: BTreeSet::new(),
    };
    assert!(matches!(
        vault_b2_no_disable.exe_policy("XiaomiPcHost.exe", PolicyGroupKey::AuxPluginsTask),
        PolicyExpectation::AllowedWithNote(msg) if msg.contains("仅移除了开机计划任务") && msg.contains("宿主仍可运行")
    ));
    // 其他组件（如 MissingDlls.exe）不受影响，B2 仍按 ShouldBeStopped 判定
    assert!(matches!(
        vault_b2_no_disable.exe_policy("MissingDlls.exe", PolicyGroupKey::AuxPluginsTask),
        PolicyExpectation::ShouldBeStopped(ref msg) if msg.contains("B2")
    ));

    // 4. 离线磁盘夹具：同时验证含 `background_opt.disable_pchost` JSON 与 `service_prune_state.json` 真实加载
    let tmp = std::env::temp_dir().join(format!("bettermipc_rt_pchost_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let ver = tmp.join("6.0.2.47");
    std::fs::create_dir_all(&ver).unwrap();
    let vault_dir = crate::infra::backup::vault_root_for(&ver);
    std::fs::create_dir_all(&vault_dir).unwrap();

    // 4a. 应用配置：aux_plugins_task=removeb2 + background_opt.disable_pchost=true
    let mut base_json: serde_json::Value =
        serde_json::to_value(SlimmerConfig::recommended_remove()).unwrap();
    base_json["background_opt"] = serde_json::json!({
        "disable_pchost": true,
        "disable_gesture": false,
        "disable_remote_desk": false,
        "disable_ai_service": false,
        "osd_quiet": false
    });
    std::fs::write(
        vault_dir.join("applied_config.json"),
        serde_json::to_vec_pretty(&base_json).unwrap(),
    )
    .unwrap();
    let loaded_true = super::inspect_vault_for_runtime(&ver, false).unwrap();
    assert!(matches!(
        loaded_true.exe_policy("XiaomiPcHost.exe", PolicyGroupKey::AuxPluginsTask),
        PolicyExpectation::ShouldBeStopped(ref msg) if msg.contains("disable_pchost=true")
    ));

    // 4b. 应用配置：aux_plugins_task=removeb2 + background_opt.disable_pchost=false（无 IFEO）
    base_json["background_opt"]["disable_pchost"] = serde_json::json!(false);
    std::fs::write(
        vault_dir.join("applied_config.json"),
        serde_json::to_vec_pretty(&base_json).unwrap(),
    )
    .unwrap();
    let loaded_false = super::inspect_vault_for_runtime(&ver, false).unwrap();
    assert!(matches!(
        loaded_false.exe_policy("XiaomiPcHost.exe", PolicyGroupKey::AuxPluginsTask),
        PolicyExpectation::AllowedWithNote(msg) if msg.contains("宿主仍可运行")
    ));

    // 4c. 同目录下若 service_prune_state.json 真实登记了旧 IFEO -> 仍判为要求停用
    let prune_state = crate::patches::services::ServicePruneState {
        ifeo_blocked_exes: vec!["XiaomiPcHost.exe".to_string()],
        ..Default::default()
    };
    std::fs::write(
        vault_dir.join("service_prune_state.json"),
        serde_json::to_vec_pretty(&prune_state).unwrap(),
    )
    .unwrap();
    let loaded_ifeo = super::inspect_vault_for_runtime(&ver, false).unwrap();
    assert!(matches!(
        loaded_ifeo.exe_policy("XiaomiPcHost.exe", PolicyGroupKey::AuxPluginsTask),
        PolicyExpectation::ShouldBeStopped(ref msg) if msg.contains("旧 IFEO")
    ));

    // 4d. background_opt.disable_pchost 字段类型损坏 -> fail-closed 拒绝
    base_json["background_opt"]["disable_pchost"] = serde_json::json!("yes");
    std::fs::write(
        vault_dir.join("applied_config.json"),
        serde_json::to_vec_pretty(&base_json).unwrap(),
    )
    .unwrap();
    assert!(super::inspect_vault_for_runtime(&ver, false).is_err());

    let _ = std::fs::remove_dir_all(&tmp);
}

// =========================================================================
// 6. MiDeviceService OSD 日志解析（近期次数、时效、旧日志、缺日志、不泄露原文）
// =========================================================================

#[test]
fn osd_log_parser_counts_recent_detects_stale_and_never_leaks_raw_lines() {
    let now = ts(2026, 12, 30, 1, 0, 0);
    let sample_log = "\
2026-12-28 10:00:00,100 WARNING 100 osd_monitor.cpp 374: OSD is not running! SECRET_OLD_LINE
2026-12-29 20:00:00,200 WARNING 100 osd_monitor.cpp 374: OSD is not running! SECRET_24H_LINE
2026-12-30 00:30:00,300 WARNING 100 osd_monitor.cpp 374: OSD is not running! SECRET_1H_LINE
2026-12-30 00:55:00,400 WARNING 100 osd_monitor.cpp 374: OSD is not running! SECRET_10M_1
2026-12-30 00:59:50,500 WARNING 100 osd_monitor.cpp 374: OSD is not running! SECRET_10M_2
2026-12-30 00:59:55,000 INFO 100 other.cpp 12: normal heartbeat line
";

    let analysis = analyze_osd_log_text(
        sample_log,
        now,
        Some(ts(2026, 12, 30, 0, 59, 55)),
        Some(ts(2026, 12, 30, 0, 40, 0)),
        false,
        sample_log.len() as u64,
        r"C:\ProgramData\MI\MiDeviceService\log\MiDeviceService_log.txt".to_string(),
    );
    assert_eq!(analysis.total_osd_hits, 5);
    assert_eq!(analysis.recent_10m_hits, 2);
    assert_eq!(analysis.recent_1h_hits, 3);
    assert_eq!(analysis.recent_24h_hits, 4);
    assert_eq!(
        analysis.latest_osd_hit_ts,
        Some(ts(2026, 12, 30, 0, 59, 50))
    );
    assert_eq!(analysis.latest_osd_hit_age_secs, Some(10));
    assert_eq!(analysis.freshness, OsdLogFreshness::ActiveRecent);
    assert!(!analysis.earlier_than_current_service_start);

    // 确认最终中文报告绝不包含任何日志原文片段
    let mut os = MockRuntimeOs::new(Vec::new());
    os.osd_log = OsdLogStatus::Analyzed(analysis);
    let report = run_inspect(&sample_target(), &os).unwrap();
    assert!(
        report.contains("近 10 分钟 2 次 | 近 1 小时 3 次 | 近 24 小时 4 次 | 扫描窗口累计 5 次"),
        "{report}"
    );
    assert!(report.contains("2026-12-30 00:59:50"), "{report}");
    assert!(!report.contains("SECRET_10M_2"), "严禁打印日志原文");
    assert!(!report.contains("osd_monitor.cpp"), "严禁打印日志原文");

    // 旧日志判定 1：命中超过 24 小时
    let old_text = "2026-12-27 12:00:00,000 WARNING 10 osd_monitor.cpp 374: OSD is not running!\n";
    let old_analysis = analyze_osd_log_text(
        old_text,
        now,
        Some(ts(2026, 12, 27, 12, 0, 0)),
        None,
        false,
        old_text.len() as u64,
        "log".to_string(),
    );
    assert_eq!(old_analysis.freshness, OsdLogFreshness::StaleOldLog);
    assert_eq!(old_analysis.recent_24h_hits, 0);

    // 旧日志判定 2：命中虽在 20 分钟前，但早于当前 MiDeviceService 启动时间（5 分钟前）
    let before_restart_text =
        "2026-12-30 00:40:00,000 WARNING 10 osd_monitor.cpp 374: OSD is not running!\n";
    let stale_before_svc = analyze_osd_log_text(
        before_restart_text,
        now,
        Some(ts(2026, 12, 30, 0, 40, 0)),
        Some(ts(2026, 12, 30, 0, 55, 0)),
        false,
        before_restart_text.len() as u64,
        "log".to_string(),
    );
    assert!(stale_before_svc.earlier_than_current_service_start);
    assert_eq!(stale_before_svc.freshness, OsdLogFreshness::StaleOldLog);

    // 24 小时内静默（3 小时前命中，10 分钟内无新增）
    let silent_text =
        "2026-12-29 22:00:00,000 WARNING 10 osd_monitor.cpp 374: OSD is not running!\n";
    let silent_analysis = analyze_osd_log_text(
        silent_text,
        now,
        Some(ts(2026, 12, 30, 0, 59, 0)),
        Some(ts(2026, 12, 29, 20, 0, 0)),
        false,
        silent_text.len() as u64,
        "log".to_string(),
    );
    assert_eq!(silent_analysis.freshness, OsdLogFreshness::RecentSilent);

    // 无时间戳或时钟超前 -> TimestampUncertain（不得判为正常）
    let bad_ts_text = "WARNING osd_monitor: OSD is not running!\n";
    let bad_ts_analysis = analyze_osd_log_text(
        bad_ts_text,
        now,
        None,
        None,
        false,
        bad_ts_text.len() as u64,
        "log".to_string(),
    );
    assert_eq!(bad_ts_analysis.hits_without_valid_ts, 1);
    assert_eq!(
        bad_ts_analysis.freshness,
        OsdLogFreshness::TimestampUncertain
    );

    // 磁盘文件端到端测试：缺失、空文件与正常文件
    let default_log = default_mideviceservice_log_path();
    assert!(
        default_log
            .to_string_lossy()
            .to_ascii_lowercase()
            .ends_with(r"mi\mideviceservice\log\mideviceservice_log.txt")
    );

    // 不可访问日志必须在报告中显式标记为“不可访问/未知”，绝不伪装正常
    let mut os_inacc = MockRuntimeOs::new(Vec::new());
    os_inacc.osd_log = OsdLogStatus::Inaccessible {
        path_display: r"C:\ProgramData\MI\MiDeviceService\log\MiDeviceService_log.txt".to_string(),
        reason: "权限不足（拒绝访问）".to_string(),
    };
    let rep_inacc = run_inspect(&sample_target(), &os_inacc).unwrap();
    assert!(
        rep_inacc.contains("MiDeviceService 日志: 不可访问"),
        "{rep_inacc}"
    );
    assert!(
        rep_inacc.contains("状态未知，不可视为无异常"),
        "{rep_inacc}"
    );

    // 回收后内存未下降或轻微波动必须如实报告，不虚报收益
    assert_eq!(
        format_signed_byte_delta(10 * 1024 * 1024, 10 * 1024 * 1024),
        "无变化 (0 B)"
    );
    assert!(
        format_signed_byte_delta(10 * 1024 * 1024, 12 * 1024 * 1024)
            .contains("+2.0 MiB（回收后即时波动）")
    );

    let tmp_root = std::env::temp_dir().join(format!("bettermipc_rt_osd_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_root);
    std::fs::create_dir_all(&tmp_root).unwrap();

    let missing_path = tmp_root.join("missing.txt");
    assert!(matches!(
        inspect_osd_log_file(&missing_path, "missing".to_string(), now, None, |_| None),
        OsdLogStatus::Missing { .. }
    ));

    let empty_path = tmp_root.join("empty.txt");
    std::fs::write(&empty_path, b"").unwrap();
    assert!(matches!(
        inspect_osd_log_file(&empty_path, "empty".to_string(), now, None, |_| None),
        OsdLogStatus::Empty { .. }
    ));

    let real_path = tmp_root.join("MiDeviceService_log.txt");
    std::fs::write(&real_path, sample_log.as_bytes()).unwrap();
    match inspect_osd_log_file(&real_path, "real".to_string(), now, None, |_| {
        Some(ts(2026, 12, 30, 0, 59, 55))
    }) {
        OsdLogStatus::Analyzed(a) => {
            assert_eq!(a.total_osd_hits, 5);
            assert_eq!(a.recent_10m_hits, 2);
            assert!(!a.scanned_tail_only);
        }
        other => panic!("期望 Analyzed，实际 {other:?}"),
    }
    let _ = std::fs::remove_dir_all(&tmp_root);
}

// =========================================================================
// 7. 入口守卫校验（拒绝离线副本 / 未登记路径 / .. 穿越）与 Win32 结构只读自检
// =========================================================================

#[test]
fn vault_files_only_gate_rejects_files_only_and_corrupt_config() {
    let tmp = std::env::temp_dir().join(format!("bettermipc_rt_fo_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let ver = tmp.join("6.0.2.47");
    std::fs::create_dir_all(&ver).unwrap();

    // 1. 无保险箱时放行，并标记为无配置
    let empty_res = super::inspect_vault_for_runtime(&ver, false).unwrap();
    assert_eq!(
        empty_res,
        VaultInspectSummary::Accessible {
            applied_config: None,
            has_prune_state: false,
            vault_item_count: 0,
            pruned_services: Default::default(),
            pruned_exes: Default::default(),
        }
    );

    // 2. applied_config.json 标记 files_only = true -> 强制拒绝
    let vault = crate::infra::backup::vault_root_for(&ver);
    std::fs::create_dir_all(&vault).unwrap();
    let mut cfg = crate::config::SlimmerConfig::all_keep();
    cfg.files_only = true;
    cfg.save_to_file(&vault.join("applied_config.json"))
        .unwrap();
    let err_fo = super::inspect_vault_for_runtime(&ver, false).unwrap_err();
    assert!(format!("{err_fo:#}").contains("files_only"), "{err_fo:#}");

    // 3. applied_config.json 损坏 -> 强制拒绝（防止伪造/损坏绕过 files_only 检查）
    std::fs::write(vault.join("applied_config.json"), b"{bad json").unwrap();
    assert!(super::inspect_vault_for_runtime(&ver, false).is_err());

    // 4. applied_config.json 标记 files_only = false -> 正常放行
    cfg.files_only = false;
    cfg.save_to_file(&vault.join("applied_config.json"))
        .unwrap();
    let ok_res = super::inspect_vault_for_runtime(&ver, false).unwrap();
    assert_eq!(
        ok_res,
        VaultInspectSummary::Accessible {
            applied_config: Some(cfg),
            has_prune_state: false,
            vault_item_count: 0,
            pruned_services: Default::default(),
            pruned_exes: Default::default(),
        }
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[cfg(windows)]
#[test]
fn entry_guards_reject_unregistered_copy_and_parent_traversal() {
    let tmp = std::env::temp_dir().join(format!("bettermipc_rt_guard_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let fake_ver = tmp.join("6.0.2.47");
    std::fs::create_dir_all(&fake_ver).unwrap();
    std::fs::write(fake_ver.join("XiaomiPCManager.exe"), b"fake").unwrap();
    std::fs::write(fake_ver.join("XiaomiPCManager.dll"), b"fake").unwrap();

    assert!(
        super::inspect(&fake_ver).is_err(),
        "未登记副本路径必须被 inspect 拒绝"
    );
    assert!(
        super::trim_webview(&fake_ver).is_err(),
        "未登记副本路径必须被 trim_webview 拒绝"
    );
    assert!(
        super::inspect(Path::new(
            r"C:\Program Files\MI\..\MI\XiaomiPCManager\6.0.2.47"
        ))
        .is_err(),
        "包含 .. 的路径必须被拒绝"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

#[cfg(windows)]
#[test]
fn win32_struct_offsets_and_readonly_self_probe() {
    use super::win32::{ProcessBasicInformation, SystemProcessInformation, Win32RuntimeOs};

    #[cfg(target_pointer_width = "64")]
    {
        assert_eq!(
            std::mem::offset_of!(SystemProcessInformation, working_set_private_size),
            8
        );
        assert_eq!(
            std::mem::offset_of!(SystemProcessInformation, create_time),
            32
        );
        assert_eq!(
            std::mem::offset_of!(SystemProcessInformation, unique_process_id),
            80
        );
        assert_eq!(
            std::mem::offset_of!(SystemProcessInformation, inherited_from_unique_process_id),
            88
        );
        assert_eq!(
            std::mem::offset_of!(SystemProcessInformation, session_id),
            100
        );
        assert_eq!(
            std::mem::offset_of!(SystemProcessInformation, working_set_size),
            144
        );
        assert_eq!(
            std::mem::offset_of!(ProcessBasicInformation, unique_process_id),
            32
        );
        assert_eq!(
            std::mem::offset_of!(ProcessBasicInformation, inherited_from_unique_process_id),
            40
        );
    }

    // 只读核验当前测试进程自身信息（绝不调用 empty_working_set）
    let os = Win32RuntimeOs;
    let self_pid = std::process::id();
    let sess = os.current_session_id().expect("应能读取当前会话 ID");
    let snap = os
        .snapshot_processes()
        .expect("应能拉取 NtQuerySystemInformation 进程快照");
    let me = snap
        .processes
        .iter()
        .find(|p| p.pid == self_pid)
        .expect("进程快照应包含当前测试进程");
    assert_eq!(me.session_id, Some(sess));
    assert!(me.create_time_100ns.is_some());
    assert!(
        me.memory.private_working_set_bytes.unwrap_or(0) > 0,
        "当前测试进程私有工作集应大于 0"
    );

    let handle = os
        .open_process_for_query(self_pid)
        .expect("应能只读打开当前测试进程句柄");
    assert_eq!(
        handle.query_create_time_100ns().unwrap(),
        me.create_time_100ns.unwrap()
    );
    assert_eq!(handle.query_parent_pid().unwrap(), me.parent_pid);
    assert_eq!(handle.query_session_id().unwrap(), sess);
    let self_exe = std::env::current_exe().unwrap();
    assert!(paths_equal_ci(
        &handle.query_image_path().unwrap(),
        &self_exe
    ));
}

#[cfg(windows)]
#[test]
#[ignore = "仅用于本机只读 inspect 验收（不修改任何状态，绝不执行 trim）"]
fn readonly_live_machine_inspect_smoke() {
    let (dir, _) =
        crate::infra::process::resolve_version_dir(None).expect("本机未检测到已登记小米电脑管家");
    let report = super::inspect(&dir).expect("本机只读 inspect 应成功返回");
    println!("{report}");
    assert!(report.contains("BetterMiPC 运行时进程与服务复查报告"));
    assert!(report.contains("【一、分组汇总】"));
    assert!(report.contains("【二、保留核心服务与核心互联状态】"));
    assert!(report.contains("【三、管家专属 WebView2 子树"));
    assert!(report.contains("【四、可选与精简目标组件复查"));
    assert!(report.contains("【五、OSD 实际进程与 MiDeviceService 日志复查】"));
    assert!(report.contains("【六、扩展与独立组件归属"));
    if !crate::elevate::is_elevated() && report.contains("隔离保险箱受管理员 DACL 保护")
    {
        assert!(
            !report.contains("⚠ 疑似复活"),
            "未提权无法读取保险箱策略时不得误报复活: {report}"
        );
    }
}
