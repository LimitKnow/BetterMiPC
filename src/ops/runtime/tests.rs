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
    alive: Result<bool, TrimOsError>,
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
    fn is_alive(&self) -> Result<bool, TrimOsError> {
        self.spec.alive.clone()
    }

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
                    alive: Ok(true),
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

struct WinFlags {
    visible: bool,
    iconic: bool,
    owned: bool,
    tool: bool,
}

fn win_snap(
    pid: u32,
    flags: WinFlags,
    ex_style: u32,
    class_name: &str,
    title_len: usize,
    rect_wh: Option<(i32, i32)>,
) -> WindowSnapshot {
    WindowSnapshot {
        pid,
        is_visible: flags.visible,
        is_iconic: flags.iconic,
        has_owner: flags.owned,
        is_tool_window: flags.tool,
        ex_style,
        class_name: class_name.to_string(),
        title_len,
        rect_wh,
    }
}

#[test]
fn window_visibility_policy_protects_visible_frameless_minimized_and_allows_hidden_tray() {
    let main_cls = "HwndWrapper[XiaomiPCManager.dll;;12345678]";
    // 隐藏托盘窗口：放行且不武装
    let hidden_main = win_snap(
        100,
        WinFlags {
            visible: false,
            iconic: false,
            owned: false,
            tool: false,
        },
        0x40100,
        main_cls,
        10,
        Some((1160, 756)),
    );
    assert!(!is_blocking_visible_window(&hidden_main));
    assert!(!is_arming_main_window(&hidden_main));

    // 实机 6.0.2.47 可见主窗口（HwndWrapper[XiaomiPCManager 开头, 1160x756, exStyle 0x40100）：阻断且武装
    let visible_main = win_snap(
        100,
        WinFlags {
            visible: true,
            iconic: false,
            owned: false,
            tool: false,
        },
        0x40100,
        main_cls,
        0,
        Some((1160, 756)),
    );
    assert!(is_blocking_visible_window(&visible_main));
    assert!(is_arming_main_window(&visible_main));

    // 小屏 runner 约束后的 1044x756 主窗与生产 600x400 门槛回归：阻断且武装；
    // 宽或高刚低于 600x400 门槛时仍阻断可见回收，但绝不武装主窗周期。
    let main_at_size = |wh: (i32, i32)| {
        win_snap(
            100,
            WinFlags {
                visible: true,
                iconic: false,
                owned: false,
                tool: false,
            },
            0x40100,
            main_cls,
            0,
            Some(wh),
        )
    };
    for wh in [(1044, 756), (600, 400)] {
        let win = main_at_size(wh);
        assert!(is_blocking_visible_window(&win), "尺寸 {wh:?} 应阻断回收");
        assert!(
            is_arming_main_window(&win),
            "尺寸 {wh:?} 应满足主窗武装门槛"
        );
    }
    for wh in [(599, 400), (600, 399)] {
        let win = main_at_size(wh);
        assert!(
            is_blocking_visible_window(&win),
            "尺寸 {wh:?} 仍应阻断可见回收"
        );
        assert!(
            !is_arming_main_window(&win),
            "尺寸 {wh:?} 刚低于门槛绝不武装主窗"
        );
    }

    // 实机 136x39 同类辅助窗：可见时阻断回收，但绝不武装主窗周期！
    let aux_136 = win_snap(
        100,
        WinFlags {
            visible: true,
            iconic: false,
            owned: false,
            tool: false,
        },
        0x40100,
        main_cls,
        0,
        Some((136, 39)),
    );
    assert!(is_blocking_visible_window(&aux_136));
    assert!(!is_arming_main_window(&aux_136));

    // 实机 Cicero / 0x0 窗口：绝不武装主窗周期
    let cicero = win_snap(
        100,
        WinFlags {
            visible: true,
            iconic: false,
            owned: false,
            tool: true,
        },
        0x80,
        "CiceroUIWndFrame",
        0,
        Some((0, 0)),
    );
    assert!(!is_blocking_visible_window(&cicero));
    assert!(!is_arming_main_window(&cicero));

    // 无标题、工具窗口样式、有尺寸的控制中心浮窗：阻断，但不武装主窗周期！
    let floating_cc = win_snap(
        100,
        WinFlags {
            visible: true,
            iconic: false,
            owned: true,
            tool: true,
        },
        0x80,
        main_cls,
        0,
        Some((360, 560)),
    );
    assert!(is_blocking_visible_window(&floating_cc));
    assert!(!is_arming_main_window(&floating_cc));

    // 最小化到任务栏的窗口：阻断，但不武装主窗显示！
    let minimized = win_snap(
        100,
        WinFlags {
            visible: true,
            iconic: true,
            owned: false,
            tool: false,
        },
        0x40100,
        main_cls,
        0,
        Some((0, 0)),
    );
    assert!(is_blocking_visible_window(&minimized));
    assert!(!is_arming_main_window(&minimized));

    // 无法读取尺寸的可见窗口：保守阻断！
    assert!(is_blocking_visible_window(&win_snap(
        100,
        WinFlags {
            visible: true,
            iconic: false,
            owned: false,
            tool: true,
        },
        0x80,
        main_cls,
        0,
        None,
    )));
    // 0x0 无标题非最小化工具辅助占位窗：不误判为可见界面
    assert!(!is_blocking_visible_window(&win_snap(
        100,
        WinFlags {
            visible: true,
            iconic: false,
            owned: false,
            tool: true,
        },
        0x80,
        "HiddenHelper",
        0,
        Some((0, 0)),
    )));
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
    os_vis.set_windows(vec![win_snap(
        100,
        WinFlags {
            visible: true,
            iconic: false,
            owned: false,
            tool: false,
        },
        0x40100,
        "HwndWrapper[XiaomiPCManager.dll;;1]",
        6,
        Some((1024, 720)),
    )]);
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

    // 场景 C：TOCTOU —— 初筛时窗口隐藏，二次核实回收前窗口突然显示 -> 立即 break 拦截整批！
    let os_toctou = MockRuntimeOs::new(procs);
    os_toctou.set_window_sequence(vec![
        Ok(vec![win_snap(
            100,
            WinFlags {
                visible: false,
                iconic: false,
                owned: false,
                tool: false,
            },
            0x40100,
            "HwndWrapper[XiaomiPCManager.dll;;1]",
            6,
            Some((1024, 720)),
        )]),
        Ok(vec![win_snap(
            100,
            WinFlags {
                visible: true,
                iconic: false,
                owned: false,
                tool: false,
            },
            0x40100,
            "HwndWrapper[XiaomiPCManager.dll;;1]",
            6,
            Some((1024, 720)),
        )]),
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
    os.set_windows(vec![win_snap(
        100,
        WinFlags {
            visible: false,
            iconic: false,
            owned: false,
            tool: false,
        },
        0x40100,
        "HwndWrapper[XiaomiPCManager.dll;;1]",
        6,
        Some((1160, 756)),
    )]);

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
    os.osd_log = OsdLogStatus::Analyzed(Box::new(analysis));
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

// =========================================================================
// 8. WebView2 归属、多主进程、取消与误回收边界测试
// =========================================================================

#[test]
fn webview2_path_whitelist_rejects_forged_subdir_traversal_and_standalone_edge() {
    let reg = Path::new(REG_DIR);
    assert!(is_legitimate_webview2_path(Path::new(WV2_EXE), reg));
    assert!(is_legitimate_webview2_path(
        Path::new(
            r"D:\Program Files\Microsoft\EdgeWebView\Application\155.0.0.1\msedgewebview2.exe"
        ),
        reg
    ));
    assert!(is_legitimate_webview2_path(
        Path::new(r"C:\Program Files\MI\XiaomiPCManager\6.0.2.47\msedgewebview2.exe"),
        reg
    ));
    // 非锚定伪造目录必须被拒绝
    assert!(!is_legitimate_webview2_path(
        Path::new(r"C:\Temp\Microsoft\EdgeWebView\Application\155.0\msedgewebview2.exe"),
        reg
    ));
    // 路径穿越 .. 必须被拒绝
    assert!(!is_legitimate_webview2_path(
        Path::new(
            r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\..\Edge\msedgewebview2.exe"
        ),
        reg
    ));
    // 独立 Edge 浏览器绝不可命中
    assert!(!is_legitimate_webview2_path(
        Path::new(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
        reg
    ));
    assert!(!is_legitimate_webview2_path(
        Path::new(r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\155.0\msedge.exe"),
        reg
    ));
}

#[test]
fn trim_blocks_multi_main_process_zero_create_time_and_zombie_handles() {
    // 1) 同会话双已登记主进程 -> 拒绝绑定且手动/自动均拦截 0 次回收
    let multi_procs = vec![
        proc_known(100, 10, MAIN_APP_EXE, 1, 1000, REG_MAIN_EXE, 50),
        proc_known(101, 100, WEBVIEW2_EXE, 1, 1100, WV2_EXE, 40),
        proc_known(200, 10, MAIN_APP_EXE, 1, 1050, REG_MAIN_EXE, 50),
        proc_known(201, 200, WEBVIEW2_EXE, 1, 1150, WV2_EXE, 40),
    ];
    let os_multi = MockRuntimeOs::new(multi_procs);
    assert!(
        find_unique_bound_main_root(&sample_target(), &os_multi).is_err(),
        "同会话多主进程必须拒绝绑定"
    );
    let out_manual = run_trim_webview_detailed(
        &sample_target(),
        &os_multi,
        TrimInvocationMode::ManualOnce,
        &|| None,
    )
    .unwrap();
    assert_eq!(
        out_manual.kind,
        TrimOutcomeKind::BlockedAmbiguousOrMultiMain
    );
    assert!(os_multi.trimmed_pids().is_empty());

    let out_auto = run_trim_webview_detailed(
        &sample_target(),
        &os_multi,
        TrimInvocationMode::AutoOnHide {
            bound_root_pid: 100,
            bound_root_create_time_100ns: 1000,
            stable_hidden_secs: 10,
        },
        &|| None,
    )
    .unwrap();
    assert_eq!(out_auto.kind, TrimOutcomeKind::BlockedAmbiguousOrMultiMain);
    assert!(os_multi.trimmed_pids().is_empty());

    // 2) create_time_100ns == Some(0) 视为不可用歧义 -> 拦截
    let mut zero_ct_procs = vec![
        proc_known(100, 10, MAIN_APP_EXE, 1, 1000, REG_MAIN_EXE, 50),
        proc_known(101, 100, WEBVIEW2_EXE, 1, 0, WV2_EXE, 40),
    ];
    zero_ct_procs[1].create_time_100ns = Some(0);
    let os_zero = MockRuntimeOs::new(zero_ct_procs);
    let out_zero = run_trim_webview_detailed(
        &sample_target(),
        &os_zero,
        TrimInvocationMode::ManualOnce,
        &|| None,
    )
    .unwrap();
    assert!(os_zero.trimmed_pids().is_empty());
    assert!(out_zero.report.contains("启动时间"), "{}", out_zero.report);

    // 3) 僵尸祖先句柄（alive = false）与僵尸目标句柄（alive = false）均须拦截
    let zombie_procs = vec![
        proc_known(100, 10, MAIN_APP_EXE, 1, 1000, REG_MAIN_EXE, 50),
        proc_known(101, 100, WEBVIEW2_EXE, 1, 1100, WV2_EXE, 40),
        proc_known(102, 101, WEBVIEW2_EXE, 1, 1200, WV2_EXE, 80),
    ];
    let mut os_zombie_root = MockRuntimeOs::new(zombie_procs.clone());
    if let Some(Ok(spec)) = os_zombie_root.query_handles.get_mut(&100) {
        spec.alive = Ok(false);
    }
    let _ = run_trim_webview_detailed(
        &sample_target(),
        &os_zombie_root,
        TrimInvocationMode::ManualOnce,
        &|| None,
    )
    .unwrap();
    assert!(
        os_zombie_root.trimmed_pids().is_empty(),
        "祖先进程已退出（僵尸句柄）绝不可回收后代"
    );

    let mut os_zombie_leaf = MockRuntimeOs::new(zombie_procs);
    if let Some(Ok(spec)) = os_zombie_leaf.trim_handles.get_mut(&102) {
        spec.alive = Ok(false);
    }
    let _ = run_trim_webview_detailed(
        &sample_target(),
        &os_zombie_leaf,
        TrimInvocationMode::ManualOnce,
        &|| None,
    )
    .unwrap();
    assert_eq!(os_zombie_leaf.trimmed_pids(), vec![101]);
}

#[test]
fn auto_trim_binds_exact_root_cancels_mid_batch_and_separates_report_wording() {
    let procs = vec![
        proc_known(100, 10, MAIN_APP_EXE, 1, 1000, REG_MAIN_EXE, 50),
        proc_known(101, 100, WEBVIEW2_EXE, 1, 1100, WV2_EXE, 40),
        proc_known(102, 101, WEBVIEW2_EXE, 1, 1200, WV2_EXE, 60),
        proc_known(103, 101, WEBVIEW2_EXE, 1, 1300, WV2_EXE, 80),
    ];

    // 1) AutoOnHide 绑定的 PID/create_time 不匹配 -> BoundRootExited，0 次回收
    let os_mismatch = MockRuntimeOs::new(procs.clone());
    let out_mismatch = run_trim_webview_detailed(
        &sample_target(),
        &os_mismatch,
        TrimInvocationMode::AutoOnHide {
            bound_root_pid: 100,
            bound_root_create_time_100ns: 9999,
            stable_hidden_secs: 10,
        },
        &|| None,
    )
    .unwrap();
    assert_eq!(out_mismatch.kind, TrimOutcomeKind::BoundRootExited);
    assert!(out_mismatch.bound_root_exited);
    assert!(os_mismatch.trimmed_pids().is_empty());

    // 2) 批内中途：初筛隐藏 + 101 前隐藏 + 102 前某 WebView2 (PID=101) 突然可见 -> 立即 break 取消 102 与 103
    let os_mid_vis = MockRuntimeOs::new(procs.clone());
    os_mid_vis.set_window_sequence(vec![
        Ok(vec![]), // 初筛
        Ok(vec![]), // 101 二次核实
        Ok(vec![win_snap(
            101,
            WinFlags {
                visible: true,
                iconic: false,
                owned: false,
                tool: false,
            },
            0x40100,
            "Chrome_WidgetWin_1",
            4,
            Some((800, 600)),
        )]), // 102 二次核实触发整批中断
        Ok(vec![]), // 若错误地 continue，103 会被回收；正确 break 绝不消费此处
    ]);
    let out_mid_vis = run_trim_webview_detailed(
        &sample_target(),
        &os_mid_vis,
        TrimInvocationMode::AutoOnHide {
            bound_root_pid: 100,
            bound_root_create_time_100ns: 1000,
            stable_hidden_secs: 10,
        },
        &|| None,
    )
    .unwrap();
    assert_eq!(
        os_mid_vis.trimmed_pids(),
        vec![101],
        "中途窗口可见必须立即 break 取消剩余全部候选"
    );
    assert!(
        out_mid_vis.report.contains("已中止剩余"),
        "{}",
        out_mid_vis.report
    );

    // 3) 批内外部停止信号 -> 立即中止并标记 cancelled_by_stop
    let os_stop = MockRuntimeOs::new(procs.clone());
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let out_stop = run_trim_webview_detailed(
        &sample_target(),
        &os_stop,
        TrimInvocationMode::AutoOnHide {
            bound_root_pid: 100,
            bound_root_create_time_100ns: 1000,
            stable_hidden_secs: 10,
        },
        &|| {
            // 第 1、2 次检查放行（入口与 101 前），第 3 次（102 前）返回停止信号
            if calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= 2 {
                Some(TrimCancelReason::StopRequested)
            } else {
                None
            }
        },
    )
    .unwrap();
    assert!(out_stop.cancelled_by_stop);
    assert!(os_stop.trimmed_pids().len() <= 1);

    // 4) 文案区分 ManualOnce vs AutoOnHide，避免旧版「不设监控」自相矛盾
    let os_wording = MockRuntimeOs::new(procs);
    let manual_out = run_trim_webview_detailed(
        &sample_target(),
        &os_wording,
        TrimInvocationMode::ManualOnce,
        &|| None,
    )
    .unwrap();
    assert!(
        manual_out
            .report
            .contains("本次为手动一次性 EmptyWorkingSet"),
        "{}",
        manual_out.report
    );
    assert!(
        manual_out.report.contains("自动回收需在后台优化页单独开启"),
        "{}",
        manual_out.report
    );
    assert!(!manual_out.report.contains("不设后台监控"));

    let auto_out = run_trim_webview_detailed(
        &sample_target(),
        &os_wording,
        TrimInvocationMode::AutoOnHide {
            bound_root_pid: 100,
            bound_root_create_time_100ns: 1000,
            stable_hidden_secs: 10,
        },
        &|| None,
    )
    .unwrap();
    assert_eq!(auto_out.kind, TrimOutcomeKind::Trimmed);
    assert!(
        auto_out.report.contains("主窗退托盘稳定隐藏触发"),
        "{}",
        auto_out.report
    );
    assert!(!auto_out.report.contains("不设后台监控"));
}

// =========================================================================
// 9. 退托盘自动回收纯事件驱动状态机（6.0.2.47 实机窗口特征夹具，零真实回收）
// =========================================================================

#[test]
fn auto_trim_machine_matches_60247_window_profile_and_prevents_false_triggers() {
    use super::auto_trim::{AutoTrimMachine, AutoTrimPhase, MachineAction};

    const MAIN_CLS: &str = "HwndWrapper[XiaomiPCManager.dll;;60247]";
    let main_vis = || {
        win_snap(
            100,
            WinFlags {
                visible: true,
                iconic: false,
                owned: false,
                tool: false,
            },
            0x40100,
            MAIN_CLS,
            8,
            Some((1160, 756)),
        )
    };
    let main_hidden = || {
        win_snap(
            100,
            WinFlags {
                visible: false,
                iconic: false,
                owned: false,
                tool: false,
            },
            0x40100,
            MAIN_CLS,
            8,
            Some((1160, 756)),
        )
    };
    let main_min = || {
        win_snap(
            100,
            WinFlags {
                visible: true,
                iconic: true,
                owned: false,
                tool: false,
            },
            0x40100,
            MAIN_CLS,
            8,
            Some((0, 0)),
        )
    };
    let aux_136_vis = || {
        win_snap(
            100,
            WinFlags {
                visible: true,
                iconic: false,
                owned: false,
                tool: false,
            },
            0x40100,
            MAIN_CLS,
            0,
            Some((136, 39)),
        )
    };
    let aux_136_hidden = || {
        win_snap(
            100,
            WinFlags {
                visible: false,
                iconic: false,
                owned: false,
                tool: false,
            },
            0x40100,
            MAIN_CLS,
            0,
            Some((136, 39)),
        )
    };
    let cicero_vis = || {
        win_snap(
            100,
            WinFlags {
                visible: true,
                iconic: false,
                owned: false,
                tool: true,
            },
            0x80,
            "CiceroUIWndFrame",
            0,
            Some((0, 0)),
        )
    };
    let zero_other = || {
        win_snap(
            100,
            WinFlags {
                visible: true,
                iconic: false,
                owned: false,
                tool: true,
            },
            0x80,
            "MSCTFIME UI",
            0,
            Some((0, 0)),
        )
    };
    let float_cc = || {
        win_snap(
            100,
            WinFlags {
                visible: true,
                iconic: false,
                owned: true,
                tool: true,
            },
            0x80,
            MAIN_CLS,
            0,
            Some((360, 560)),
        )
    };

    let delay_ms = 10_000u64;

    // 1) 首次扫描主窗口已退托盘 + 多个隐藏辅助窗/Cicero/0x0 -> WaitingMainShow，绝不误触发
    let init_wins = vec![main_hidden(), aux_136_hidden(), cicero_vis(), zero_other()];
    let mut m = AutoTrimMachine::new(Ok(summarize_windows(&init_wins)), delay_ms);
    assert_eq!(m.phase, AutoTrimPhase::WaitingMainShow);
    assert_eq!(m.remaining_wait_ms(60_000), None);

    // 2) 辅助窗 136x39 / Cicero / 0x0 / 控制中心浮窗 单独显示再隐藏 -> 绝不武装也不触发
    assert_eq!(
        m.on_window_observation(
            100,
            Ok(summarize_windows(&[
                main_hidden(),
                aux_136_vis(),
                cicero_vis()
            ]))
        ),
        MachineAction::Idle
    );
    assert_eq!(m.phase, AutoTrimPhase::WaitingMainShow);
    assert_eq!(
        m.on_window_observation(
            200,
            Ok(summarize_windows(&[
                main_hidden(),
                aux_136_hidden(),
                zero_other()
            ]))
        ),
        MachineAction::Idle
    );
    assert_eq!(m.phase, AutoTrimPhase::WaitingMainShow);
    assert_eq!(
        m.on_window_observation(300, Ok(summarize_windows(&[main_hidden(), float_cc()]))),
        MachineAction::Idle
    );
    assert_eq!(m.phase, AutoTrimPhase::WaitingMainShow);

    // 3) 真实 1160x756 主窗口显示 -> 武装进入 MainVisible；随后最小化 -> 维持阻断绝不触发
    assert_eq!(
        m.on_window_observation(
            1_000,
            Ok(summarize_windows(&[main_vis(), aux_136_hidden()]))
        ),
        MachineAction::Idle
    );
    assert_eq!(m.phase, AutoTrimPhase::MainVisible);
    assert_eq!(
        m.on_window_observation(
            2_000,
            Ok(summarize_windows(&[main_min(), aux_136_hidden()]))
        ),
        MachineAction::Idle
    );
    assert_eq!(m.phase, AutoTrimPhase::MainVisible);

    // 4) 主窗口隐藏但控制中心浮窗仍可见 -> 不开始倒计时；浮窗隐藏后才进入 PendingHiddenStable
    assert_eq!(
        m.on_window_observation(3_000, Ok(summarize_windows(&[main_hidden(), float_cc()]))),
        MachineAction::Idle
    );
    assert_eq!(m.phase, AutoTrimPhase::MainVisible);
    assert_eq!(
        m.on_window_observation(
            4_000,
            Ok(summarize_windows(&[
                main_hidden(),
                aux_136_hidden(),
                cicero_vis()
            ]))
        ),
        MachineAction::WaitUntilMs(14_000)
    );
    assert!(matches!(
        m.phase,
        AutoTrimPhase::PendingHiddenStable {
            deadline_ms: 14_000,
            ..
        }
    ));

    // 5) 倒计时 4 秒时主窗口重开 -> 立即取消倒计时回到 MainVisible
    assert_eq!(
        m.on_window_observation(8_000, Ok(summarize_windows(&[main_vis()]))),
        MachineAction::Idle
    );
    assert_eq!(m.phase, AutoTrimPhase::MainVisible);
    assert_eq!(
        m.on_timer_check(20_000, Ok(summarize_windows(&[main_vis()]))),
        MachineAction::Idle
    );

    // 6) 再次退托盘，中途 136x39 辅助窗弹出 -> 立即取消并退回 WaitingMainShow，辅助窗再隐藏绝不触发
    assert_eq!(
        m.on_window_observation(21_000, Ok(summarize_windows(&[main_hidden()]))),
        MachineAction::WaitUntilMs(31_000)
    );
    assert_eq!(
        m.on_window_observation(
            25_000,
            Ok(summarize_windows(&[main_hidden(), aux_136_vis()]))
        ),
        MachineAction::Idle
    );
    assert_eq!(m.phase, AutoTrimPhase::WaitingMainShow);
    assert_eq!(
        m.on_window_observation(
            26_000,
            Ok(summarize_windows(&[main_hidden(), aux_136_hidden()]))
        ),
        MachineAction::Idle
    );
    assert_eq!(m.phase, AutoTrimPhase::WaitingMainShow);

    // 7) 再次主窗口显示 -> 退托盘 -> 倒计时期间 EnumWindows 失败 -> 立即取消并退回 WaitingMainShow
    assert_eq!(
        m.on_window_observation(30_000, Ok(summarize_windows(&[main_vis()]))),
        MachineAction::Idle
    );
    assert_eq!(
        m.on_window_observation(31_000, Ok(summarize_windows(&[main_hidden()]))),
        MachineAction::WaitUntilMs(41_000)
    );
    assert_eq!(
        m.on_window_observation(35_000, Err(())),
        MachineAction::Idle
    );
    assert_eq!(m.phase, AutoTrimPhase::WaitingMainShow);

    // 8) 完整隐藏周期：主窗口显示 -> 退托盘 -> 满 10 秒触发唯一一次 -> 之后绝不重复，直到再次打开并关闭
    assert_eq!(
        m.on_window_observation(40_000, Ok(summarize_windows(&[main_vis()]))),
        MachineAction::Idle
    );
    assert_eq!(
        m.on_window_observation(
            41_000,
            Ok(summarize_windows(&[main_hidden(), aux_136_hidden()]))
        ),
        MachineAction::WaitUntilMs(51_000)
    );
    assert_eq!(
        m.on_timer_check(50_999, Ok(summarize_windows(&[main_hidden()]))),
        MachineAction::WaitUntilMs(51_000)
    );
    assert_eq!(
        m.on_timer_check(
            51_000,
            Ok(summarize_windows(&[main_hidden(), cicero_vis()]))
        ),
        MachineAction::ExecuteTrim
    );
    m.on_trim_finished(
        TrimOutcomeKind::Trimmed,
        Some(summarize_windows(&[main_hidden()])),
    );
    assert_eq!(m.phase, AutoTrimPhase::TrimmedWhileHidden);
    assert_eq!(m.trim_count, 1);
    // 同一隐藏周期内辅助窗闪现或长时间静默均不再重复触发
    assert_eq!(
        m.on_window_observation(
            60_000,
            Ok(summarize_windows(&[main_hidden(), aux_136_vis()]))
        ),
        MachineAction::Idle
    );
    assert_eq!(
        m.on_window_observation(
            61_000,
            Ok(summarize_windows(&[main_hidden(), aux_136_hidden()]))
        ),
        MachineAction::Idle
    );
    assert_eq!(m.remaining_wait_ms(120_000), None);
    assert_eq!(m.phase, AutoTrimPhase::TrimmedWhileHidden);

    // 第 2 轮重新打开再关闭退托盘满 10 秒 -> 触发第 2 次
    assert_eq!(
        m.on_window_observation(130_000, Ok(summarize_windows(&[main_vis()]))),
        MachineAction::Idle
    );
    assert_eq!(
        m.on_window_observation(131_000, Ok(summarize_windows(&[main_hidden()]))),
        MachineAction::WaitUntilMs(141_000)
    );
    assert_eq!(
        m.on_timer_check(141_000, Ok(summarize_windows(&[main_hidden()]))),
        MachineAction::ExecuteTrim
    );
    m.on_trim_finished(
        TrimOutcomeKind::Trimmed,
        Some(summarize_windows(&[main_hidden()])),
    );
    assert_eq!(m.trim_count, 2);
}

// =========================================================================
// 10. OSD 诊断细化（单条/重复缺失、wait INFINITE、Exit! 推翻、跨会话与非根目录拒绝）
// =========================================================================

#[test]
fn osd_diagnostics_distinguishes_single_vs_repeated_wait_infinite_exit_and_live_process() {
    let now = ts(2026, 12, 30, 1, 0, 0);
    let svc_start = Some(ts(2026, 12, 30, 0, 30, 0));

    // 1) 近 10 分钟仅 1 条缺失 -> 不可写成持续轮询
    let single_missing =
        "2026-12-30 00:58:00,000 WARNING 10 osd_monitor.cpp 374: OSD is not running! SECRET_1\n";
    let a_single = analyze_osd_log_text(
        single_missing,
        now,
        Some(ts(2026, 12, 30, 0, 58, 0)),
        svc_start,
        false,
        single_missing.len() as u64,
        "log".to_string(),
    );
    assert_eq!(a_single.recent_10m_hits, 1);
    assert_eq!(
        a_single.latest_signal,
        OsdMonitorLatestSignal::MissingCurrentRun
    );
    let mut os_single = MockRuntimeOs::new(Vec::new());
    os_single.osd_log = OsdLogStatus::Analyzed(Box::new(a_single));
    let rep_single = run_inspect(&sample_target(), &os_single).unwrap();
    assert!(rep_single.contains("单条缺失"), "{rep_single}");
    assert!(rep_single.contains("尚不足以判定持续轮询"), "{rep_single}");
    assert!(!rep_single.contains("SECRET_1"));

    // 2) 缺失后紧跟本轮服务的 MonitorOSDUtility wait INFINITE
    let wait_log = "\
2026-12-30 00:55:00,100 WARNING 10 osd_monitor.cpp 374: OSD is not running! SECRET_MISS
2026-12-30 00:55:05,200 INFO 10 osd_monitor.cpp 410: osd is running. MonitorOSDUtility wait INFINITE ! SECRET_WAIT
";
    let a_wait = analyze_osd_log_text(
        wait_log,
        now,
        Some(ts(2026, 12, 30, 0, 55, 5)),
        svc_start,
        false,
        wait_log.len() as u64,
        "log".to_string(),
    );
    assert_eq!(
        a_wait.latest_signal,
        OsdMonitorLatestSignal::WaitInfiniteCurrentRun
    );
    assert_eq!(a_wait.total_wait_infinite_hits, 1);

    let osd_root_exe = format!(r"{REG_DIR}\OSDUtility.exe");
    let osd_sub_exe = format!(r"{REG_DIR}\modules\svrc\OSDUtility.exe");
    let osd_launcher_exe = format!(r"{REG_DIR}\OSDLauncher.exe");
    let svc_proc = proc_known(
        900,
        4,
        "MiDeviceService.exe",
        0,
        18_000_000_000, // 00:30:00
        r"C:\Program Files\Timi Personal Computing\MiService\MiDeviceService.exe",
        10,
    );

    // 2a) 当前会话 S1 + 登记版本根目录 OSDUtility.exe 存活 -> 有依据的等待提示且不夸大断言线程仍阻塞
    let mut os_ok = MockRuntimeOs::new(vec![
        svc_proc.clone(),
        proc_known(
            901,
            10,
            "OSDUtility.exe",
            1,
            19_000_000_000,
            &osd_root_exe,
            5,
        ),
    ]);
    os_ok.osd_log = OsdLogStatus::Analyzed(Box::new(a_wait.clone()));
    let rep_ok = run_inspect(&sample_target(), &os_ok).unwrap();
    assert!(
        rep_ok.contains("曾进入 MonitorOSDUtility wait INFINITE"),
        "{rep_ok}"
    );
    assert!(
        rep_ok.contains("当前会话存在登记版本根目录 OSDUtility.exe"),
        "{rep_ok}"
    );
    assert!(rep_ok.contains("不直接断言当前线程仍阻塞"), "{rep_ok}");
    assert!(!rep_ok.contains("SECRET_WAIT"));

    // 2b) 仅存在 OSDLauncher.exe -> 不可视为持续等待或已停轮询
    let mut os_launcher = MockRuntimeOs::new(vec![
        svc_proc.clone(),
        proc_known(
            902,
            10,
            "OSDLauncher.exe",
            1,
            19_000_000_000,
            &osd_launcher_exe,
            3,
        ),
    ]);
    os_launcher.osd_log = OsdLogStatus::Analyzed(Box::new(a_wait.clone()));
    let rep_launcher = run_inspect(&sample_target(), &os_launcher).unwrap();
    assert!(
        rep_launcher.contains("当前仅见 OSDLauncher.exe"),
        "{rep_launcher}"
    );
    assert!(
        rep_launcher.contains("不可视为持续等待或已停止轮询"),
        "{rep_launcher}"
    );

    // 2c) 跨会话 S2 的 OSDUtility.exe -> 不可视为当前会话持续等待
    let mut os_cross = MockRuntimeOs::new(vec![
        svc_proc.clone(),
        proc_known(
            903,
            10,
            "OSDUtility.exe",
            2,
            19_000_000_000,
            &osd_root_exe,
            5,
        ),
    ]);
    os_cross.osd_log = OsdLogStatus::Analyzed(Box::new(a_wait.clone()));
    let rep_cross = run_inspect(&sample_target(), &os_cross).unwrap();
    assert!(rep_cross.contains("位于其他 Windows 会话"), "{rep_cross}");

    // 2d) 子目录伪造/非根目录 modules\svrc\OSDUtility.exe -> 拒绝
    let mut os_sub = MockRuntimeOs::new(vec![
        svc_proc.clone(),
        proc_known(
            904,
            10,
            "OSDUtility.exe",
            1,
            19_000_000_000,
            &osd_sub_exe,
            5,
        ),
    ]);
    os_sub.osd_log = OsdLogStatus::Analyzed(Box::new(a_wait));
    let rep_sub = run_inspect(&sample_target(), &os_sub).unwrap();
    assert!(rep_sub.contains("不属于登记版本根目录"), "{rep_sub}");

    // 3) 更晚的 MonitorOSDUtility Exit! 推翻先前的 wait INFINITE（即便进程仍在）
    let exit_log = "\
2026-12-30 00:55:05,200 INFO 10 osd_monitor.cpp 410: osd is running. MonitorOSDUtility wait INFINITE !
2026-12-30 00:57:00,300 INFO 10 osd_monitor.cpp 425: MonitorOSDUtility Exit! SECRET_EXIT
";
    let a_exit = analyze_osd_log_text(
        exit_log,
        now,
        Some(ts(2026, 12, 30, 0, 57, 0)),
        svc_start,
        false,
        exit_log.len() as u64,
        "log".to_string(),
    );
    assert_eq!(
        a_exit.latest_signal,
        OsdMonitorLatestSignal::MonitorExitedCurrentRun
    );
    assert_eq!(a_exit.total_wait_exit_hits, 1);
    let mut os_exit = MockRuntimeOs::new(vec![
        svc_proc.clone(),
        proc_known(
            905,
            10,
            "OSDUtility.exe",
            1,
            19_000_000_000,
            &osd_root_exe,
            5,
        ),
    ]);
    os_exit.osd_log = OsdLogStatus::Analyzed(Box::new(a_exit));
    let rep_exit = run_inspect(&sample_target(), &os_exit).unwrap();
    assert!(
        rep_exit.contains("已推翻先前的 wait INFINITE 状态"),
        "{rep_exit}"
    );
    assert!(!rep_exit.contains("SECRET_EXIT"));

    // 4) 早于当前 MiDeviceService 启动时间的历史 wait INFINITE -> 明确拒绝为历史记录
    let old_wait_log = "2026-12-30 00:10:00,000 INFO 10 osd_monitor.cpp 410: osd is running. MonitorOSDUtility wait INFINITE !\n";
    let a_old_wait = analyze_osd_log_text(
        old_wait_log,
        now,
        Some(ts(2026, 12, 30, 0, 10, 0)),
        svc_start,
        false,
        old_wait_log.len() as u64,
        "log".to_string(),
    );
    assert!(a_old_wait.wait_earlier_than_service_start);
    assert_eq!(
        a_old_wait.latest_signal,
        OsdMonitorLatestSignal::WaitInfiniteHistoricalOrUnverified
    );

    // 5) 缺少时间戳的 wait INFINITE -> TimestampUncertain，绝不误判为已等待
    let bad_wait =
        "INFO osd_monitor: osd is running. MonitorOSDUtility wait INFINITE ! SECRET_BAD\n";
    let a_bad = analyze_osd_log_text(
        bad_wait,
        now,
        None,
        svc_start,
        false,
        bad_wait.len() as u64,
        "log".to_string(),
    );
    assert_eq!(
        a_bad.latest_signal,
        OsdMonitorLatestSignal::TimestampUncertain
    );
    assert_eq!(a_bad.wait_without_valid_ts, 1);
}

// =========================================================================
// 11. Windows 本进程隔离自测（真实 EnumWindows / WinEvent 无回收回调 / IPC / 防管道继承）
// =========================================================================

#[cfg(windows)]
#[test]
fn win32_allowed_watcher_exe_names_bounded_handshake_and_o1_private_ws() {
    use super::auto_trim::read_bounded_handshake_ack;
    use super::win32::{
        current_process_identity, is_allowed_watcher_exe_name, query_verified_watcher_private_ws,
    };

    // 标准开发名与待发布带版本号标准名均受认可，伪造名一律拒绝
    assert!(is_allowed_watcher_exe_name("BetterMiPC_GUI.exe", &[]));
    assert!(is_allowed_watcher_exe_name("BetterMiPC_CLI.exe", &[]));
    assert!(is_allowed_watcher_exe_name(
        "BetterMiPC_GUI_v1.0.7.exe",
        &[]
    ));
    assert!(is_allowed_watcher_exe_name(
        "BetterMiPC_CLI_v1.0.7.exe",
        &[]
    ));
    assert!(is_allowed_watcher_exe_name(
        "bettermipc_gui_v2.10.3.exe",
        &[]
    ));
    assert!(!is_allowed_watcher_exe_name(
        "BetterMiPC_GUI_v1.0.7_evil.exe",
        &[]
    ));
    assert!(!is_allowed_watcher_exe_name("BetterMiPC_GUI_v.exe", &[]));
    assert!(!is_allowed_watcher_exe_name("powershell.exe", &[]));
    assert!(!is_allowed_watcher_exe_name("msedge.exe", &[]));

    // 握手确认读取严格有界（上限 16 字节），拒绝空、异常及超大无限流
    assert!(read_bounded_handshake_ack(&mut std::io::Cursor::new(b"OK\n")).is_ok());
    assert!(read_bounded_handshake_ack(&mut std::io::Cursor::new(b"OK\r\n")).is_ok());
    assert!(read_bounded_handshake_ack(&mut std::io::Cursor::new(b"OK")).is_ok());
    assert!(read_bounded_handshake_ack(&mut std::io::Cursor::new(b"")).is_err());
    assert!(read_bounded_handshake_ack(&mut std::io::Cursor::new(b"OKAY\n")).is_err());
    let big = vec![b'A'; 1024 * 1024];
    let mut big_cursor = std::io::Cursor::new(big);
    assert!(read_bounded_handshake_ack(&mut big_cursor).is_err());
    assert!(
        big_cursor.position() <= 16,
        "握手读取必须严格有界，实际读取 {} 字节",
        big_cursor.position()
    );

    // O(1) 单句柄 EX2 私有工作集查询在本进程自测可返回有效 >0 字节数，错误 create_time 被拒绝
    let (self_pid, self_ct, self_sess) = current_process_identity().unwrap();
    let ws = query_verified_watcher_private_ws(self_pid, self_ct, self_sess, &[]);
    assert!(
        ws.unwrap_or(0) > 0,
        "当前测试进程应能读取私有工作集: {ws:?}"
    );
    assert!(
        query_verified_watcher_private_ws(self_pid, self_ct.wrapping_add(1), self_sess, &[])
            .is_none(),
        "启动时间不匹配必须拒绝读取"
    );
}

#[cfg(windows)]
#[test]
fn win32_ipc_single_instance_shared_state_mutex_and_fast_stop() {
    use super::auto_trim::{
        AutoTrimIpcNames, AutoTrimPhase, CrossProcessTrimGuard, SharedStatePublisher,
        query_status_with_ipc, read_shared_state_untrusted, stop_watcher_with_ipc,
    };
    use super::win32::{
        NamedMutexProbe, create_and_reset_named_event, current_process_identity, probe_named_mutex,
        try_acquire_named_mutex,
    };

    let ipc = AutoTrimIpcNames::for_test("ipc_full");
    assert!(matches!(
        probe_named_mutex(&ipc.watcher_mutex).unwrap(),
        NamedMutexProbe::NotRunning
    ));

    // CrossProcessTrimGuard 独占互斥（Windows 命名互斥体对同线程可重入，需用另一线程验证跨线程/跨进程争用，并用 use_in_process 验证进程内原子互斥）
    let g1 = CrossProcessTrimGuard::acquire_for(&ipc.trim_mutex, true).unwrap();
    assert!(CrossProcessTrimGuard::acquire_for(&ipc.trim_mutex, true).is_err());
    let trim_name_other = ipc.trim_mutex.clone();
    let other_res = std::thread::spawn(move || {
        CrossProcessTrimGuard::acquire_for(&trim_name_other, false).is_err()
    })
    .join()
    .unwrap();
    assert!(other_res, "另一线程竞争同一命名互斥体必须被拒绝");
    drop(g1);
    let _g2 = CrossProcessTrimGuard::acquire_for(&ipc.trim_mutex, false).unwrap();
    drop(_g2);

    // 后台线程持有测试单实例互斥体 + 共享状态区，等待停止事件
    let ipc_bg = ipc.clone();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<()>();
    let bg = std::thread::spawn(move || {
        let _wm = try_acquire_named_mutex(&ipc_bg.watcher_mutex)
            .unwrap()
            .expect("测试互斥体应可独占");
        let stop_ev = create_and_reset_named_event(&ipc_bg.stop_event).unwrap();
        let (pid, ct, sess) = current_process_identity().unwrap();
        let mut pub_state = SharedStatePublisher::create(
            &ipc_bg.state_mapping,
            &ipc_bg.state_lock,
            pid,
            ct,
            pid,
            ct,
            sess,
            10,
        )
        .unwrap();
        pub_state.update_phase(
            AutoTrimPhase::MainVisible,
            "2026-12-30 01:00:00",
            Some("自测待命"),
        );
        ready_tx.send(()).unwrap();
        let start = std::time::Instant::now();
        while !stop_ev.is_signaled() && start.elapsed() < std::time::Duration::from_secs(5) {
            std::thread::sleep(std::time::Duration::from_millis(15));
        }
        assert!(stop_ev.is_signaled(), "应由停止事件唤醒退出");
    });

    ready_rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .unwrap();

    // 另一线程（当前主测试线程）尝试竞争单实例监听互斥体必须失败
    assert!(
        try_acquire_named_mutex(&ipc.watcher_mutex)
            .unwrap()
            .is_none(),
        "单实例监听互斥体被后台线程持有时，其他线程必须无法重复获取"
    );

    // 状态查询可核实单实例与本进程真实私有工作集，且跨会话读取返回 None
    let (_, _, sess) = current_process_identity().unwrap();
    assert!(
        read_shared_state_untrusted(&ipc.state_mapping, &ipc.state_lock, sess.wrapping_add(1))
            .is_none(),
        "跨会话共享状态必须被拒绝"
    );
    let view = query_status_with_ipc(&ipc, None);
    assert!(view.running);
    assert!(view.watcher_private_ws_bytes.unwrap_or(0) > 0);
    assert!(
        view.status_text.contains("监听内存"),
        "{}",
        view.status_text
    );

    // 快速协作停止：在 1 秒内完成停止并核实互斥体释放
    let t0 = std::time::Instant::now();
    let (stopped, after_view) = stop_watcher_with_ipc(&ipc, 2_000).unwrap();
    assert!(stopped);
    assert!(!after_view.running);
    assert!(t0.elapsed() < std::time::Duration::from_secs(2));
    bg.join().unwrap();
    assert!(matches!(
        probe_named_mutex(&ipc.watcher_mutex).unwrap(),
        NamedMutexProbe::NotRunning
    ));
}

#[cfg(windows)]
#[test]
fn win32_real_enum_windows_and_win_event_loop_no_trim_callback() {
    use super::auto_trim::{
        AutoTrimIpcNames, AutoTrimPhase, LoopTriggerControl, run_win32_event_loop,
    };
    use super::win32::{
        Win32RuntimeOs, create_and_reset_named_event, current_process_identity,
        open_bound_main_process, signal_named_event,
    };
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, GetWindowRect, RegisterClassW, SW_HIDE,
        SW_SHOWNOACTIVATE, ShowWindowAsync, UnregisterClassW, WNDCLASSW, WS_EX_APPWINDOW,
        WS_EX_NOACTIVATE, WS_EX_WINDOWEDGE, WS_OVERLAPPEDWINDOW, WS_POPUP,
    };

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetModuleHandleW(lp_module_name: *const u16) -> *mut c_void;
    }

    unsafe extern "system" fn test_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    fn wide(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    struct WindowGuard(HWND);
    impl Drop for WindowGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = DestroyWindow(self.0);
                }
            }
        }
    }
    struct ClassGuard {
        name: Vec<u16>,
        hinst: *mut c_void,
    }
    impl Drop for ClassGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = UnregisterClassW(self.name.as_ptr(), self.hinst);
            }
        }
    }
    struct StopSignalGuard(String);
    impl Drop for StopSignalGuard {
        fn drop(&mut self) {
            let _ = signal_named_event(&self.0);
        }
    }

    let (self_pid, self_ct, self_sess) = current_process_identity().unwrap();
    let self_exe = std::env::current_exe().unwrap();
    let bound_handle = open_bound_main_process(self_pid, self_ct, &self_exe, self_sess).unwrap();

    let cls_str = format!("HwndWrapper[XiaomiPCManager_SelfTest_{self_pid}]");
    let cls_wide = wide(&cls_str);
    let hinst = unsafe { GetModuleHandleW(ptr::null()) };
    let wc = WNDCLASSW {
        style: 0,
        lpfnWndProc: Some(test_wnd_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinst,
        hIcon: ptr::null_mut(),
        hCursor: ptr::null_mut(),
        hbrBackground: ptr::null_mut(),
        lpszMenuName: ptr::null(),
        lpszClassName: cls_wide.as_ptr(),
    };
    assert!(unsafe { RegisterClassW(&wc) } != 0, "RegisterClassW 失败");
    let _cls_guard = ClassGuard {
        name: cls_wide.clone(),
        hinst,
    };

    let main_title = wide("BetterMiPC SelfTest Main");
    let aux_title = wide("");
    // 放置在屏幕外且带 WS_EX_NOACTIVATE，绝不干扰桌面或抢占焦点
    let main_hwnd = unsafe {
        CreateWindowExW(
            WS_EX_APPWINDOW | WS_EX_WINDOWEDGE | WS_EX_NOACTIVATE,
            cls_wide.as_ptr(),
            main_title.as_ptr(),
            WS_OVERLAPPEDWINDOW,
            -32000,
            -32000,
            1160,
            756,
            ptr::null_mut(),
            ptr::null_mut(),
            hinst,
            ptr::null(),
        )
    };
    assert!(!main_hwnd.is_null(), "创建主测试窗失败");
    let _main_guard = WindowGuard(main_hwnd);

    let aux_hwnd = unsafe {
        CreateWindowExW(
            WS_EX_NOACTIVATE,
            cls_wide.as_ptr(),
            aux_title.as_ptr(),
            WS_POPUP,
            -32000,
            -32000,
            136,
            39,
            ptr::null_mut(),
            ptr::null_mut(),
            hinst,
            ptr::null(),
        )
    };
    assert!(!aux_hwnd.is_null(), "创建辅助测试窗失败");
    let _aux_guard = WindowGuard(aux_hwnd);

    // 小屏 runner 上 Windows 可能将请求的 1160x756 WS_OVERLAPPEDWINDOW 约束为较小尺寸（如 1044x756）；
    // 以 main_hwnd 的真实 GetWindowRect 尺寸为准并核实其满足生产主窗最小门槛。
    let mut main_rect = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    assert_ne!(
        unsafe { GetWindowRect(main_hwnd, &mut main_rect) },
        0,
        "GetWindowRect 读取主测试窗尺寸失败"
    );
    let main_actual_wh = (
        main_rect.right - main_rect.left,
        main_rect.bottom - main_rect.top,
    );
    assert!(
        main_actual_wh.0 >= MAIN_WINDOW_MIN_WIDTH && main_actual_wh.1 >= MAIN_WINDOW_MIN_HEIGHT,
        "主测试窗实际尺寸 {main_actual_wh:?} 低于生产最小门槛 ({MAIN_WINDOW_MIN_WIDTH}x{MAIN_WINDOW_MIN_HEIGHT})"
    );

    // 验证真实 Win32 EnumWindows 能准确读取类名、APPWINDOW 标识、隐藏状态与实际尺寸
    let initial_wins = Win32RuntimeOs.list_top_level_windows(&[self_pid]).unwrap();
    assert!(
        initial_wins.iter().any(|w| {
            w.class_name == cls_str
                && (w.ex_style & super::model::WS_EX_APPWINDOW) != 0
                && !w.is_visible
                && w.rect_wh == Some(main_actual_wh)
        }),
        "真实 EnumWindows 应检出隐藏测试主窗（期望实际尺寸 {main_actual_wh:?}）: {initial_wins:?}"
    );
    assert!(
        initial_wins
            .iter()
            .any(|w| w.class_name == cls_str && w.rect_wh == Some((136, 39)) && !w.is_visible),
        "真实 EnumWindows 应检出隐藏 136x39 辅助窗: {initial_wins:?}"
    );

    let ipc = AutoTrimIpcNames::for_test("win_event_loop");
    let stop_event = create_and_reset_named_event(&ipc.stop_event).unwrap();
    let trigger_count = Arc::new(AtomicUsize::new(0));
    let triggers_bg = Arc::clone(&trigger_count);
    let stop_name_bg = ipc.stop_event.clone();
    let main_usize = main_hwnd as usize;
    let aux_usize = aux_hwnd as usize;
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<()>();

    let driver = std::thread::spawn(move || {
        let stop_guard = StopSignalGuard(stop_name_bg);
        ready_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("事件循环应就绪");

        let main_h = main_usize as HWND;
        let aux_h = aux_usize as HWND;

        // 1) 136x39 辅助窗显示再隐藏 -> 绝不触发
        unsafe {
            let _ = ShowWindowAsync(aux_h, SW_SHOWNOACTIVATE);
        }
        std::thread::sleep(std::time::Duration::from_millis(80));
        unsafe {
            let _ = ShowWindowAsync(aux_h, SW_HIDE);
        }
        std::thread::sleep(std::time::Duration::from_millis(320));
        assert_eq!(
            triggers_bg.load(Ordering::SeqCst),
            0,
            "辅助窗显隐绝不可误触发"
        );

        // 2) 主窗显示 -> 隐藏 -> 70ms 后重开（小于 180ms 延迟）-> 必须取消，0 次触发
        unsafe {
            let _ = ShowWindowAsync(main_h, SW_SHOWNOACTIVATE);
        }
        std::thread::sleep(std::time::Duration::from_millis(80));
        unsafe {
            let _ = ShowWindowAsync(main_h, SW_HIDE);
        }
        std::thread::sleep(std::time::Duration::from_millis(70));
        unsafe {
            let _ = ShowWindowAsync(main_h, SW_SHOWNOACTIVATE);
        }
        std::thread::sleep(std::time::Duration::from_millis(320));
        assert_eq!(
            triggers_bg.load(Ordering::SeqCst),
            0,
            "重开主窗必须取消待触发回收"
        );

        // 3) 主窗隐藏并稳定超过 180ms -> 精确触发 1 次（无操作计数回调，零真实回收）
        unsafe {
            let _ = ShowWindowAsync(main_h, SW_HIDE);
        }
        let wait_start = std::time::Instant::now();
        while triggers_bg.load(Ordering::SeqCst) == 0
            && wait_start.elapsed() < std::time::Duration::from_secs(3)
        {
            std::thread::sleep(std::time::Duration::from_millis(30));
        }
        assert_eq!(
            triggers_bg.load(Ordering::SeqCst),
            1,
            "稳定隐藏到期后应仅触发 1 次"
        );

        // 4) 同一隐藏周期内辅助窗再次闪现并等待 -> 绝不重复触发
        unsafe {
            let _ = ShowWindowAsync(aux_h, SW_SHOWNOACTIVATE);
        }
        std::thread::sleep(std::time::Duration::from_millis(60));
        unsafe {
            let _ = ShowWindowAsync(aux_h, SW_HIDE);
        }
        std::thread::sleep(std::time::Duration::from_millis(320));
        assert_eq!(
            triggers_bg.load(Ordering::SeqCst),
            1,
            "同一隐藏周期绝不可重复触发"
        );

        // 5) 触发停止事件，通知事件循环快速退出（正常返回与断言 panic 均由 Drop guard 通知）
        drop(stop_guard);
    });

    run_win32_event_loop(
        self_pid,
        &bound_handle,
        &stop_event,
        &Win32RuntimeOs,
        180,
        None,
        || {
            ready_tx.send(()).unwrap();
            Ok(())
        },
        |machine, _| {
            // 仅计数并推进状态机，绝不调用任何真实 EmptyWorkingSet API
            trigger_count.fetch_add(1, Ordering::SeqCst);
            machine.on_trim_finished(TrimOutcomeKind::Trimmed, None);
            assert_eq!(machine.phase, AutoTrimPhase::TrimmedWhileHidden);
            LoopTriggerControl::Continue
        },
    )
    .unwrap();

    driver.join().unwrap();
    assert_eq!(trigger_count.load(Ordering::SeqCst), 1);
}

#[cfg(windows)]
#[test]
fn win32_spawn_detached_does_not_inherit_parent_redirected_pipes() {
    use super::auto_trim::{AutoTrimIpcNames, read_bounded_handshake_ack, stop_watcher_with_ipc};
    use super::win32::{
        NamedMutexProbe, create_and_reset_named_event, probe_named_mutex,
        spawn_detached_with_explicit_pipes, try_acquire_named_mutex,
    };
    use std::io::{BufRead, BufReader, Read, Write};
    use std::process::{Command, Stdio};

    const ROLE_ENV: &str = "BETTERMIPC_PIPE_INHERIT_TEST_ROLE";
    const TAG_ENV: &str = "BETTERMIPC_PIPE_INHERIT_TEST_TAG";
    const TEST_NAME: &str =
        "ops::runtime::tests::win32_spawn_detached_does_not_inherit_parent_redirected_pipes";

    if let Ok(role) = std::env::var(ROLE_ENV) {
        let tag = std::env::var(TAG_ENV).expect("缺少测试 IPC 标签");
        let ipc = AutoTrimIpcNames {
            watcher_mutex: format!(r"Local\BetterMiPC_PipeTest_{tag}_Watcher"),
            stop_event: format!(r"Local\BetterMiPC_PipeTest_{tag}_Stop"),
            trim_mutex: format!(r"Local\BetterMiPC_PipeTest_{tag}_Trim"),
            state_mapping: format!(r"Local\BetterMiPC_PipeTest_{tag}_State"),
            state_lock: format!(r"Local\BetterMiPC_PipeTest_{tag}_StateLock"),
        };

        if role == "child" {
            let _wm = try_acquire_named_mutex(&ipc.watcher_mutex)
                .unwrap()
                .expect("测试子进程应独占互斥体");
            let stop_ev = create_and_reset_named_event(&ipc.stop_event).unwrap();
            {
                let mut out = std::io::stdout().lock();
                writeln!(out, "READY").unwrap();
                out.flush().unwrap();
            }
            let mut stdin = std::io::stdin().lock();
            read_bounded_handshake_ack(&mut stdin).unwrap();
            let start = std::time::Instant::now();
            while !stop_ev.is_signaled() && start.elapsed() < std::time::Duration::from_secs(10) {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            return;
        }

        if role == "parent" {
            // 仅在此单线程测试子进程内切换角色环境变量以拉起脱离孙进程
            unsafe {
                std::env::set_var(ROLE_ENV, "child");
            }
            let exe = std::env::current_exe().unwrap();
            let mut detached =
                spawn_detached_with_explicit_pipes(&exe, &["--exact", TEST_NAME, "--nocapture"])
                    .unwrap();
            let mut child_in = detached.stdin_w.take().unwrap();
            let child_out = detached.stdout_r.take().unwrap();
            // libtest 会在测试输出前先打印 "running 1 test" 等行，因此有界逐行读取直至见到 READY
            let mut reader = BufReader::new(child_out.take(4096));
            let mut found_ready = false;
            for _ in 0..32 {
                let mut line = String::new();
                let n = reader.read_line(&mut line).unwrap();
                if n == 0 {
                    break;
                }
                if line.trim() == "READY" {
                    found_ready = true;
                    break;
                }
            }
            assert!(found_ready, "应在孙进程标准输出管道中读到 READY 握手行");
            writeln!(child_in, "OK").unwrap();
            child_in.flush().unwrap();
            drop(child_in);
            drop(reader);
            drop(detached);
            println!("PARENT_EXITED_CLEANLY");
            eprintln!("PARENT_STDERR_CLEAN");
            return;
        }
    }

    // 外层协调者：使用 piped stdout/stderr 拉起 "parent"（等价 Python subprocess.run(capture_output=True)）
    let tag = format!("{}_pipe", std::process::id());
    let ipc = AutoTrimIpcNames {
        watcher_mutex: format!(r"Local\BetterMiPC_PipeTest_{tag}_Watcher"),
        stop_event: format!(r"Local\BetterMiPC_PipeTest_{tag}_Stop"),
        trim_mutex: format!(r"Local\BetterMiPC_PipeTest_{tag}_Trim"),
        state_mapping: format!(r"Local\BetterMiPC_PipeTest_{tag}_State"),
        state_lock: format!(r"Local\BetterMiPC_PipeTest_{tag}_StateLock"),
    };

    let exe = std::env::current_exe().unwrap();
    let mut parent = Command::new(&exe)
        .args(["--exact", TEST_NAME, "--nocapture"])
        .env(ROLE_ENV, "parent")
        .env(TAG_ENV, &tag)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut parent_stdout = parent.stdout.take().unwrap();
    let mut parent_stderr = parent.stderr.take().unwrap();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<(String, String)>();
    std::thread::spawn(move || {
        let mut so = String::new();
        let mut se = String::new();
        let _ = parent_stdout.read_to_string(&mut so);
        let _ = parent_stderr.read_to_string(&mut se);
        let _ = done_tx.send((so, se));
    });

    // 若孙进程错误继承了外层重定向管道，此处将在 4 秒内超时失败；正确白名单隔离后应立即读到 EOF！
    let recv = done_rx.recv_timeout(std::time::Duration::from_secs(4));
    let status = parent.wait().unwrap();
    let (stopped, _) = stop_watcher_with_ipc(&ipc, 3_000)
        .unwrap_or((false, super::auto_trim::AutoTrimStatusView::stopped(None)));

    let (so, se) = recv.expect(
        "父进程退出后 stdout/stderr 必须立即到达 EOF，绝不可被脱离监听进程持有管道导致阻塞",
    );
    assert!(
        status.success(),
        "父进程应正常返回 0: stdout={so} stderr={se}"
    );
    assert!(so.contains("PARENT_EXITED_CLEANLY"), "stdout={so}");
    assert!(se.contains("PARENT_STDERR_CLEAN"), "stderr={se}");
    assert!(
        stopped,
        "父进程读到 EOF 返回时脱离孙进程仍应存活，并由本测试安全停止"
    );
    assert!(matches!(
        probe_named_mutex(&ipc.watcher_mutex).unwrap(),
        NamedMutexProbe::NotRunning
    ));
}
