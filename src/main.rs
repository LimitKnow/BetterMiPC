use anyhow::Result;
use bettermipc::config::{ServiceMode, SlimmerConfig, UiAction};
use bettermipc::ops::upgrade::{self, Action};
use bettermipc::patches::services::PoisonedBackupRecoveryMode;
use bettermipc::{elevate, ops};
use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "BetterMiPC_CLI",
    version,
    about = "BetterMiPC - 小米电脑管家 6.0.0.39 / 6.0.2.30 / 6.0.2.47 界面精简、后台优化与互联维护工具"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum PresetArg {
    /// 推荐：推荐界面项设为「移除」(A1美化+A2源码+A3控制中心/IL)，冗余服务 B2 永久移除
    Recommended,
    /// 保守：隐藏推荐界面项，其余后台组以 B1 为主，OSD 默认 B2 移除
    Hide,
    /// 全部保留
    Keep,
}

#[derive(Clone, Copy, ValueEnum)]
enum UiActionArg {
    Keep,
    Hide,
    Remove,
}

impl From<UiActionArg> for UiAction {
    fn from(v: UiActionArg) -> Self {
        match v {
            UiActionArg::Keep => UiAction::Keep,
            UiActionArg::Hide => UiAction::Hide,
            UiActionArg::Remove => UiAction::Remove,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum ServiceModeArg {
    Keep,
    B1,
    B2,
}

impl From<ServiceModeArg> for ServiceMode {
    fn from(v: ServiceModeArg) -> Self {
        match v {
            ServiceModeArg::Keep => ServiceMode::Keep,
            ServiceModeArg::B1 => ServiceMode::DisableB1,
            ServiceModeArg::B2 => ServiceMode::RemoveB2,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum RecoveryModeArg {
    Drop,
    Rebuild,
}

impl From<RecoveryModeArg> for PoisonedBackupRecoveryMode {
    fn from(v: RecoveryModeArg) -> Self {
        match v {
            RecoveryModeArg::Drop => PoisonedBackupRecoveryMode::Drop,
            RecoveryModeArg::Rebuild => PoisonedBackupRecoveryMode::Rebuild,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// 6.0.0.39 / 6.0.2.30 → 6.0.2.47 升级助手（兼容 6.0.0.39 → 6.0.2.30）。先用 check 核对，不运行安装程序
    Upgrade {
        #[command(subcommand)]
        step: UpgradeStep,
    },
    /// 查看当前安装路径与各层补丁状态
    Status {
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// 应用界面精简与后台服务移除配置
    Apply {
        /// 指定目标目录（默认自动探测 C:\Program Files\MI\XiaomiPCManager 最新版）
        #[arg(long)]
        dir: Option<PathBuf>,
        /// 基础预设方案
        #[arg(long, value_enum, default_value = "recommended")]
        preset: PresetArg,
        /// 从 JSON 配置文件加载（优先于 --preset）
        #[arg(long)]
        config: Option<PathBuf>,
        /// 仅处理离线副本的文件，必须用 --dir 指定副本版本目录
        #[arg(long)]
        files_only: bool,
        /// 不自动关闭运行中进程
        #[arg(long)]
        no_kill: bool,
        /// 确认自动结束目标目录内与本轮操作相关的后台/托盘/插件宿主进程以释放句柄与文件占用（保留受保护核心互联进程）
        #[arg(long, conflicts_with_all = ["no_kill", "files_only", "kill_all"])]
        kill_resident: bool,
        /// 确认按当前版本目录经 SCM 尝试临时停止匹配服务并结束目录内管家进程（含 XiaomiHost/剪贴板/投屏/OSD 及执行期间新启动对象，可能短暂中断设备互联；完成后按配置尝试恢复原运行服务）
        #[arg(long, conflicts_with_all = ["no_kill", "files_only", "kill_resident"])]
        kill_all: bool,

        /// 仅当 --dir 指向已登记的产品根且启用磁盘 B2 时，额外隔离核验过的旧版本
        #[arg(long, requires = "dir", conflicts_with = "files_only")]
        cleanup_old_versions: bool,

        // 13 处界面的逐项覆盖开关
        #[arg(long, value_enum)]
        top_app_store: Option<UiActionArg>,
        #[arg(long, value_enum)]
        top_migrate: Option<UiActionArg>,
        #[arg(long, value_enum)]
        nav_feedback: Option<UiActionArg>,
        #[arg(long, value_enum)]
        home_banner: Option<UiActionArg>,
        #[arg(long, value_enum)]
        home_cleaner: Option<UiActionArg>,
        #[arg(long, value_enum)]
        home_boot_boost: Option<UiActionArg>,
        #[arg(long, value_enum)]
        home_driver: Option<UiActionArg>,
        #[arg(long, value_enum)]
        home_perf_mode: Option<UiActionArg>,
        /// 首页顶部「电池状态 / 电量进度」整张卡片（台式机适合设为 remove）
        #[arg(long, value_enum)]
        home_battery: Option<UiActionArg>,
        #[arg(long, value_enum)]
        cc_perf_mode: Option<UiActionArg>,
        #[arg(long, value_enum)]
        tool_display: Option<UiActionArg>,
        #[arg(long, value_enum)]
        tool_cleaner: Option<UiActionArg>,
        #[arg(long, value_enum)]
        tool_boot_boost: Option<UiActionArg>,

        /// 统一覆盖除 OSD 外的全部冗余服务组模式
        #[arg(long, value_enum)]
        services: Option<ServiceModeArg>,
        /// 单独设置 OSD。推荐和保守预设均默认 b2，同时移除工具页 OSD 设置及其逻辑
        #[arg(long, value_enum)]
        osd: Option<ServiceModeArg>,
        /// 单独覆盖双层局域网互联修复开关（true / false）
        #[arg(long)]
        lan_continuity_fix: Option<bool>,
        /// 后台优化：禁止目标目录内 XiaomiPcHost.exe 后台自启（true / false）
        #[arg(long)]
        disable_pchost: Option<bool>,
        /// 后台优化：单独停用 Plugins\PluginGesture.dll 手势插件（true / false）
        #[arg(long)]
        disable_gesture: Option<bool>,
        /// 后台优化：独立停用/恢复 MiRemoteDeskService 远程桌面服务（true / false）
        #[arg(long)]
        disable_remote_desk: Option<bool>,
        /// 后台优化：独立停用/恢复小米 AIService 服务（true / false）
        #[arg(long)]
        disable_ai_service: Option<bool>,
        /// 后台优化：启用 OSD 静默等待模式（仅本机 6.0.2.47，须配合 --osd keep）
        #[arg(long)]
        osd_quiet: Option<bool>,
    },
    /// 单独应用或还原双层局域网互联自愈修复（delayed-auto 依赖链 + 登录自愈守护任务）
    Continuity {
        #[command(subcommand)]
        action: ContinuityAction,
    },
    /// 一键完整还原所有前端、DLL、服务、计划任务与保险箱文件
    Revert {
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        files_only: bool,
        #[arg(long)]
        no_kill: bool,
    },
    /// 检测并一键修复/优化核心互联服务 micont_service（解决官方安装超时自删 1060 及开机竞态）
    RepairMicont {
        #[arg(long)]
        dir: Option<PathBuf>,
        /// 修复待删锁定时不自动关闭管家/互联宿主进程
        #[arg(long)]
        no_kill: bool,
    },
    /// 清理保险箱中含 DeleteFlag=1 的异常服务 .reg 毒备份并解除孤儿待删键
    RecoverServiceBackup {
        #[arg(long)]
        dir: Option<PathBuf>,
        /// drop=清理孤儿键并隔离毒备份；rebuild=通过已核验小米二进制重建 Win32 服务后隔离毒备份
        #[arg(long, value_enum, default_value = "drop")]
        mode: RecoveryModeArg,
    },
    /// 预览或显式确认无损修复旧版中断遗留的 Plugins\data 半移入状态（不覆盖现有文件、不改动其余备份）
    RecoverPartialVault {
        #[arg(long)]
        dir: Option<PathBuf>,
        /// 仅处理离线副本，必须与 --dir 同时使用
        #[arg(long, requires = "dir")]
        files_only: bool,
        /// 显式确认码（不传时仅只读预览恢复计划并输出确认码）
        #[arg(long)]
        confirm: Option<String>,
    },
    /// 预览可清理的保险箱备份。永久清理需 --confirm 和交互确认
    PurgeVault {
        #[arg(long)]
        confirm: bool,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// 导出预设 JSON 配置文件供精细编辑
    ExportConfig {
        #[arg(long, value_enum, default_value = "recommended")]
        preset: PresetArg,
        out: PathBuf,
    },
    /// 按需启停、查询或前台运行「退托盘自动回收 WebView2」监听（默认关闭，不装自启/服务/任务，保留核心互联）
    AutoTrim {
        #[command(subcommand)]
        action: AutoTrimAction,
    },
}

#[derive(Subcommand, Clone)]
enum AutoTrimAction {
    /// 按需在后台启动事件驱动自动回收监听（绑定当前会话唯一已验签管家，主窗稳定隐藏 10 秒后仅触发一次）
    Start,
    /// 快速停止当前会话中的 WebView2 自动回收监听并核实退出
    Stop,
    /// 查看当前会话 WebView2 自动回收监听状态、绑定主进程与监听自身真实私有工作集
    Status,
    /// 显式前台事件驱动监听模式（不接受未校验路径或 PID 参数，管家退出即自动结束）
    Watch {
        /// 内部启动握手标志（仅由 start 双向管道模式使用）
        #[arg(long, hide = true)]
        handshake: bool,
    },
    /// 手动执行一次已隐藏管家 WebView2 工作集回收（一次性，不启动监听，绝不结束进程）
    Once,
}

#[derive(Subcommand, Clone)]
enum ContinuityAction {
    /// 应用双层局域网互联修复（delayed-auto 依赖链 + 登录自愈守护任务）
    Apply {
        #[arg(long)]
        dir: Option<PathBuf>,
        /// 仅修改服务与计划任务，不立即重启服务
        #[arg(long)]
        no_restart: bool,
    },
    /// 还原 BetterMiPC 施加的局域网互联服务配置并移除登录守护任务
    Revert {
        #[arg(long)]
        dir: Option<PathBuf>,
        /// 仅还原配置，不重启服务
        #[arg(long)]
        no_restart: bool,
    },
}

#[derive(clap::Args)]
struct UpgradeTarget {
    /// 本机默认使用已登记的安装，副本请直接选择版本目录
    #[arg(long)]
    dir: Option<PathBuf>,
    /// 仅处理独立副本，不查询或修改系统服务
    #[arg(long, requires = "dir")]
    files_only: bool,
}

#[derive(Subcommand)]
enum UpgradeStep {
    /// 只读检查版本、保险箱、服务与登录守护，并列出可选快照
    Check(UpgradeTarget),
    /// 在旧版本上保存快照，不还原、不安装
    Prepare {
        #[command(flatten)]
        target: UpgradeTarget,
        /// 上一次 check 显示的完整确认码
        #[arg(long)]
        confirm: String,
    },
    /// 覆盖安装后归档旧保险箱并启用新版独立保险箱
    Archive {
        #[command(flatten)]
        target: UpgradeTarget,
        /// 上一次 check 显示的完整确认码
        #[arg(long)]
        confirm: String,
        /// 当检测到已核实的旧 B1 残留时，显式允许先解除旧 B1 再归档切换
        #[arg(long, conflicts_with = "files_only")]
        clean_b1: bool,
    },
    /// 只输出旧版所选的界面和后台配置 JSON，互联自愈关闭，不直接应用
    Config {
        #[command(flatten)]
        target: UpgradeTarget,
        /// check 列出的完整快照编号
        #[arg(long)]
        snapshot: String,
        /// 直接写入无 BOM UTF-8 JSON 文件（目标已存在时拒绝覆盖）
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

fn powershell_path(path: &std::path::Path) -> String {
    format!("'{}'", path.to_string_lossy().replace('\'', "''"))
}

impl UpgradeStep {
    fn target(&self) -> &UpgradeTarget {
        match self {
            Self::Check(target)
            | Self::Prepare { target, .. }
            | Self::Archive { target, .. }
            | Self::Config { target, .. } => target,
        }
    }

    fn run(&self) -> Result<()> {
        let target = self.target();
        let dir = target.dir.as_deref();
        let offline = target.files_only;
        match self {
            Self::Check(_) => {
                let review = upgrade::inspect(dir, offline)?;
                println!("{}", review.summary());
                for profile in &review.profiles {
                    println!("{}  --snapshot {}", profile.title(), profile.id);
                }
                if let Some(action) = review.action {
                    let verb = match action {
                        Action::Prepare => "prepare",
                        Action::SwitchVault | Action::Isolate => "archive",
                        Action::CleanB1AndIsolate => "archive --clean-b1",
                    };
                    let mode = if offline { " --files-only" } else { "" };
                    println!(
                        "确认后在 PowerShell 运行\n& {} upgrade {verb} --dir {}{mode} --confirm {}",
                        powershell_path(&std::env::current_exe()?),
                        powershell_path(&review.dir),
                        review.confirmation
                    );
                }
                anyhow::ensure!(review.blockers.is_empty(), "升级检查未通过，未写入任何更改");
            }
            Self::Prepare { confirm, .. } => {
                for line in upgrade::execute(dir, offline, Action::Prepare, confirm)? {
                    println!("{line}");
                }
            }
            Self::Archive {
                confirm, clean_b1, ..
            } => {
                for line in upgrade::execute_archive(dir, offline, *clean_b1, confirm)? {
                    println!("{line}");
                }
            }
            Self::Config { snapshot, out, .. } => {
                let cfg = upgrade::load_choices(dir, offline, snapshot)?;
                let json = serde_json::to_string_pretty(&cfg)?;
                if let Some(path) = out {
                    let abs = std::path::absolute(path)?;
                    bettermipc::infra::backup::create_file_atomic(&abs, json.as_bytes())?;
                    println!("✓ 已写入配置（无 BOM UTF-8）: {}", abs.display());
                } else {
                    println!("{json}");
                }
            }
        }
        Ok(())
    }
}

fn preset_to_config(preset: PresetArg) -> SlimmerConfig {
    match preset {
        PresetArg::Recommended => SlimmerConfig::recommended_remove(),
        PresetArg::Hide => SlimmerConfig::conservative_hide(),
        PresetArg::Keep => SlimmerConfig::all_keep(),
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    let needs_admin = matches!(
        cli.command,
        Commands::Apply {
            files_only: false,
            ..
        } | Commands::Revert {
            files_only: false,
            ..
        } | Commands::Continuity { .. }
            | Commands::RepairMicont { .. }
            | Commands::RecoverServiceBackup { .. }
            | Commands::RecoverPartialVault {
                files_only: false,
                confirm: Some(_),
                ..
            }
            | Commands::PurgeVault { confirm: true, .. }
    );
    let needs_admin =
        needs_admin || matches!(&cli.command, Commands::Upgrade{step} if !step.target().files_only);
    if needs_admin && elevate::try_relaunch_elevated()? {
        return Ok(());
    }

    match cli.command {
        Commands::Upgrade { step } => step.run()?,
        Commands::Status { dir } => {
            let st = ops::detect_status(dir.as_deref())?;
            println!(
                "模式        : {}",
                if st.files_only {
                    "离线文件"
                } else {
                    "已核验安装"
                }
            );
            if let Some(warning) = &st.vault_warning {
                println!("⚠ 恢复提示：{warning}");
            }
            println!(
                "安装版本目录: {} ({})",
                st.version_dir.display(),
                st.version_name
            );
            println!(
                "旧版本候选  : {}",
                if st.older_versions.is_empty() {
                    "未列出（仅选择产品根时扫描）".into()
                } else {
                    st.older_versions.join(", ")
                }
            );
            println!(
                "A1 前端美化 : {}",
                if st.a1_active {
                    "已启用"
                } else {
                    "未启用"
                }
            );
            println!(
                "A2 源码剔除 : {}",
                if st.a2_active {
                    "已应用"
                } else {
                    "未确认有修改"
                }
            );
            println!(
                "A3 控制中心 : {}",
                if st.a3_active {
                    "已应用"
                } else {
                    "未确认有修改"
                }
            );
            println!(
                "B1/B2 服务  : {} (保险箱留档 {} 项)",
                if st.b1_b2_active {
                    "已精简"
                } else {
                    "未确认有修改"
                },
                st.vaulted_items
            );
            println!(
                "后台优化    : {}",
                if st.background_opt_active {
                    "已启用"
                } else {
                    "未启用"
                }
            );
            println!(
                "OSD 静默等待: {} ({})",
                if st.osd_quiet_supported {
                    "可用"
                } else {
                    "不可用"
                },
                st.osd_quiet_hint
            );
            println!("核心互联保护: 妙享桌面 / 小米互传 / 跨端剪贴板 [已锁定保护]");
            println!(
                "互联服务状态: micont_service — {}",
                st.micont_health.summary_text()
            );
            println!("局域网互联  : {}", st.continuity_summary);
            if !st.all_running_processes.is_empty() || !st.running_subtree_services.is_empty() {
                let proc_text = if st.all_running_processes.is_empty() {
                    "无".to_string()
                } else {
                    st.all_running_processes.join(", ")
                };
                let svc_note = if st.running_subtree_services.is_empty() {
                    String::new()
                } else {
                    format!(
                        "；运行中目录服务: {}",
                        st.running_subtree_services.join(", ")
                    )
                };
                println!(
                    "运行中管家  : {proc_text}{svc_note}（应用遇占用可使用 apply --kill-all 尝试临时停服并结束当前版本目录全部管家进程[可能短暂中断互联，完成后按配置尝试恢复服务]，或 apply --kill-resident 仅结束非核心进程）"
                );
            }
            if !st.files_only && st.micont_health.is_broken() {
                println!("修复建议    : 运行 BetterMiPC_CLI repair-micont 一键修复并配置延迟启动");
            }
        }
        Commands::Apply {
            dir,
            preset,
            config,
            files_only,
            no_kill,
            kill_resident,
            kill_all,
            cleanup_old_versions,
            top_app_store,
            top_migrate,
            nav_feedback,
            home_banner,
            home_cleaner,
            home_boot_boost,
            home_driver,
            home_perf_mode,
            home_battery,
            cc_perf_mode,
            tool_display,
            tool_cleaner,
            tool_boot_boost,
            services,
            osd,
            lan_continuity_fix,
            disable_pchost,
            disable_gesture,
            disable_remote_desk,
            disable_ai_service,
            osd_quiet,
        } => {
            let mut cfg = if let Some(path) = config {
                SlimmerConfig::load_from_file(&path)?
            } else {
                preset_to_config(preset)
            };
            if files_only {
                cfg.files_only = true;
            }
            if let Some(v) = top_app_store {
                cfg.ui.top_app_store = v.into();
            }
            if let Some(v) = top_migrate {
                cfg.ui.top_migrate = v.into();
            }
            if let Some(v) = nav_feedback {
                cfg.ui.nav_feedback = v.into();
            }
            if let Some(v) = home_banner {
                cfg.ui.home_banner = v.into();
            }
            if let Some(v) = home_cleaner {
                cfg.ui.home_cleaner = v.into();
            }
            if let Some(v) = home_boot_boost {
                cfg.ui.home_boot_boost = v.into();
            }
            if let Some(v) = home_driver {
                cfg.ui.home_driver = v.into();
            }
            if let Some(v) = home_perf_mode {
                cfg.ui.home_perf_mode = v.into();
            }
            if let Some(v) = home_battery {
                cfg.ui.home_battery = v.into();
            }
            if let Some(v) = cc_perf_mode {
                cfg.ui.cc_perf_mode = v.into();
            }
            if let Some(v) = tool_display {
                cfg.ui.tool_display = v.into();
            }
            if let Some(v) = tool_cleaner {
                cfg.ui.tool_cleaner = v.into();
            }
            if let Some(v) = tool_boot_boost {
                cfg.ui.tool_boot_boost = v.into();
            }
            if let Some(m) = services {
                let mode: ServiceMode = m.into();
                cfg.services.cleaner_boost = mode;
                cfg.services.net_protect = mode;
                cfg.services.app_store_bundle = mode;
                cfg.services.aux_plugins_task = mode;
                cfg.services.audio_cast = mode;
                cfg.services.camera_stream = mode;
                cfg.services.dist_handoff = mode;
                cfg.services.anti_resurrect = mode;
                cfg.services.disk_cleanup = if mode == ServiceMode::RemoveB2 {
                    ServiceMode::RemoveB2
                } else {
                    ServiceMode::Keep
                };
            }
            if let Some(m) = osd {
                cfg.services.osd = m.into();
            }
            if let Some(enabled) = lan_continuity_fix {
                cfg.lan_continuity_fix = enabled;
            }
            if let Some(enabled) = disable_pchost {
                cfg.background_opt.disable_pchost = enabled;
            }
            if let Some(enabled) = disable_gesture {
                cfg.background_opt.disable_gesture = enabled;
            }
            if let Some(enabled) = disable_remote_desk {
                cfg.background_opt.disable_remote_desk = enabled;
            }
            if let Some(enabled) = disable_ai_service {
                cfg.background_opt.disable_ai_service = enabled;
            }
            if let Some(enabled) = osd_quiet {
                cfg.background_opt.osd_quiet = enabled;
                if enabled && osd.is_none() {
                    cfg.services.osd = ServiceMode::Keep;
                }
            }

            let process_mode = if kill_all {
                ops::ApplyProcessMode::KillAllInVersionDir
            } else if kill_resident {
                ops::ApplyProcessMode::KillResidentProtected
            } else {
                ops::ApplyProcessMode::KeepRunning
            };
            for line in ops::apply_all_with_process_mode(
                dir.as_deref(),
                &cfg,
                no_kill,
                process_mode,
                None,
                cleanup_old_versions,
            )? {
                println!("{line}");
            }
        }
        Commands::Continuity { action } => match action {
            ContinuityAction::Apply { dir, no_restart } => {
                for line in ops::apply_continuity_only(dir.as_deref(), no_restart)? {
                    println!("{line}");
                }
            }
            ContinuityAction::Revert { dir, no_restart } => {
                for line in ops::revert_continuity_only(dir.as_deref(), no_restart)? {
                    println!("{line}");
                }
            }
        },
        Commands::Revert {
            dir,
            files_only,
            no_kill,
        } => {
            for line in ops::revert_all(dir.as_deref(), files_only, no_kill)? {
                println!("{line}");
            }
        }
        Commands::RepairMicont { dir, no_kill } => {
            for line in ops::repair_micont_service(dir.as_deref(), no_kill)? {
                println!("{line}");
            }
        }
        Commands::RecoverServiceBackup { dir, mode } => {
            for line in ops::recover_poisoned_service_backups(dir.as_deref(), mode.into())? {
                println!("{line}");
            }
        }
        Commands::RecoverPartialVault {
            dir,
            files_only,
            confirm,
        } => {
            let Some(plan) = ops::preview_partial_vault_recovery(dir.as_deref(), files_only)?
            else {
                println!(
                    "未检测到待修复的 Plugins\\data 半移入状态（其余保险箱异常请运行 status 核对，本命令仅处理经核验的 Plugins\\data 半移入）。"
                );
                return Ok(());
            };
            match confirm {
                None => {
                    println!("{}", plan.summary());
                    let mode = if files_only { " --files-only" } else { "" };
                    println!(
                        "\n核对无误后在 PowerShell 运行以下命令确认仅执行上述无损修复：\n& {} recover-partial-vault --dir {}{mode} --confirm {}",
                        powershell_path(&std::env::current_exe()?),
                        powershell_path(&plan.version_dir),
                        plan.confirmation
                    );
                }
                Some(code) => {
                    if !code.trim().eq_ignore_ascii_case(&plan.confirmation) {
                        anyhow::bail!(
                            "确认码不匹配（收到 `{}`，当前校验码 `{}`），已取消修复，未修改任何文件。请重新运行不带 --confirm 的命令预览核对。",
                            code.trim(),
                            plan.confirmation
                        );
                    }
                    for line in ops::confirm_partial_vault_recovery(&plan, files_only)? {
                        println!("{line}");
                    }
                }
            }
        }
        Commands::PurgeVault { dir, confirm } => {
            let plan = ops::preview_purge(dir.as_deref())?;
            println!("{}", plan.summary());
            if !confirm || plan.is_empty() {
                return Ok(());
            }
            use std::io::IsTerminal;
            if !std::io::stdin().is_terminal() {
                anyhow::bail!("永久清理需要在交互式终端确认")
            }
            println!("输入 PURGE 确认永久清理清单中的全部备份，其他输入取消。");
            let mut answer = String::new();
            std::io::stdin().read_line(&mut answer)?;
            if answer.trim() != "PURGE" {
                anyhow::bail!("已取消，本次未删除文件")
            }
            for line in ops::confirm_purge(&plan)? {
                println!("{line}");
            }
        }
        Commands::ExportConfig { preset, out } => {
            let cfg = preset_to_config(preset);
            cfg.save_to_file(&out)?;
            println!("✓ 已导出配置文件: {}", out.display());
        }
        Commands::AutoTrim { action } => match action {
            AutoTrimAction::Start => {
                let st = ops::start_auto_trim_watcher(
                    None,
                    false,
                    ops::WatcherSpawnKind::CliSubcommand,
                )?;
                println!("{}", st.detail_report);
            }
            AutoTrimAction::Stop => {
                let st = ops::stop_auto_trim_watcher()?;
                println!("{}", st.detail_report);
            }
            AutoTrimAction::Status => {
                let st = ops::auto_trim_status();
                println!("{}", st.detail_report);
            }
            AutoTrimAction::Watch { handshake } => {
                ops::run_auto_trim_watcher_blocking(handshake)?;
            }
            AutoTrimAction::Once => {
                let report = ops::trim_webview_runtime(None, false)?;
                println!("{report}");
            }
        },
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn upgrade_cli_requires_confirmation_id_and_explicit_offline_target() {
        assert_eq!(
            powershell_path(std::path::Path::new(r"D:\副本 O'Brien\6.0.2.30")),
            r"'D:\副本 O''Brien\6.0.2.30'"
        );
        for action in ["archive", "prepare", "config"] {
            assert!(Cli::try_parse_from(["cli", "upgrade", action]).is_err());
        }
        assert!(Cli::try_parse_from(["cli", "upgrade", "check", "--files-only"]).is_err());
        assert!(Cli::try_parse_from(["cli", "upgrade", "check", "--confirm", "yes"]).is_err());
        assert!(
            Cli::try_parse_from([
                "cli",
                "upgrade",
                "archive",
                "--confirm",
                "abc",
                "--clean-b1",
                "--dir",
                "example",
                "--files-only"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "cli",
                "upgrade",
                "archive",
                "--confirm",
                "abc",
                "--clean-b1"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "cli",
                "upgrade",
                "config",
                "--snapshot",
                "abc",
                "--out",
                "out.json"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "cli",
                "upgrade",
                "check",
                "--dir",
                "example",
                "--files-only"
            ])
            .is_ok()
        );
    }
    #[test]
    fn osd_removal_defaults_and_explicit_keep() {
        assert_eq!(SlimmerConfig::default().services.osd, ServiceMode::RemoveB2);
        for preset in [PresetArg::Recommended, PresetArg::Hide] {
            assert_eq!(preset_to_config(preset).services.osd, ServiceMode::RemoveB2);
        }
        assert_eq!(
            preset_to_config(PresetArg::Keep).services.osd,
            ServiceMode::Keep
        );
    }

    #[test]
    fn purge_and_cleanup_require_explicit_flags() {
        let cli = Cli::try_parse_from(["bm", "purge-vault"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::PurgeVault { confirm: false, .. }
        ));
        assert!(Cli::try_parse_from(["bm", "apply", "--cleanup-old-versions"]).is_err());
        assert!(
            Cli::try_parse_from([
                "bm",
                "apply",
                "--dir",
                "copy",
                "--files-only",
                "--cleanup-old-versions"
            ])
            .is_err()
        );
    }

    #[test]
    fn resident_kill_and_recover_service_backup_cli_flags() {
        let cli = Cli::try_parse_from(["bm", "apply", "--kill-resident"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Apply {
                kill_resident: true,
                kill_all: false,
                ..
            }
        ));
        assert!(Cli::try_parse_from(["bm", "apply", "--kill-resident", "--no-kill"]).is_err());
        assert!(
            Cli::try_parse_from([
                "bm",
                "apply",
                "--dir",
                "copy",
                "--files-only",
                "--kill-resident"
            ])
            .is_err()
        );

        // 新增显式 apply --kill-all 及与 --files-only / --no-kill / --kill-resident 的冲突约束
        let cli_all = Cli::try_parse_from(["bm", "apply", "--kill-all"]).unwrap();
        assert!(matches!(
            cli_all.command,
            Commands::Apply {
                kill_all: true,
                kill_resident: false,
                no_kill: false,
                files_only: false,
                ..
            }
        ));
        assert!(Cli::try_parse_from(["bm", "apply", "--kill-all", "--no-kill"]).is_err());
        assert!(
            Cli::try_parse_from(["bm", "apply", "--dir", "copy", "--files-only", "--kill-all"])
                .is_err()
        );
        assert!(Cli::try_parse_from(["bm", "apply", "--kill-all", "--kill-resident"]).is_err());
        // 还原命令绝不可提供或接受 --kill-all
        assert!(Cli::try_parse_from(["bm", "revert", "--kill-all"]).is_err());

        let rec_default = Cli::try_parse_from(["bm", "recover-service-backup"]).unwrap();
        assert!(matches!(
            rec_default.command,
            Commands::RecoverServiceBackup {
                mode: RecoveryModeArg::Drop,
                ..
            }
        ));
        let rec_rebuild =
            Cli::try_parse_from(["bm", "recover-service-backup", "--mode", "rebuild"]).unwrap();
        assert!(matches!(
            rec_rebuild.command,
            Commands::RecoverServiceBackup {
                mode: RecoveryModeArg::Rebuild,
                ..
            }
        ));
    }

    #[test]
    fn recover_partial_vault_cli_flags() {
        let preview = Cli::try_parse_from(["bm", "recover-partial-vault"]).unwrap();
        assert!(matches!(
            preview.command,
            Commands::RecoverPartialVault {
                dir: None,
                files_only: false,
                confirm: None,
            }
        ));
        assert!(Cli::try_parse_from(["bm", "recover-partial-vault", "--files-only"]).is_err());
        let offline_preview = Cli::try_parse_from([
            "bm",
            "recover-partial-vault",
            "--dir",
            "copy",
            "--files-only",
        ])
        .unwrap();
        assert!(matches!(
            offline_preview.command,
            Commands::RecoverPartialVault {
                dir: Some(_),
                files_only: true,
                confirm: None,
            }
        ));
        let confirm = Cli::try_parse_from([
            "bm",
            "recover-partial-vault",
            "--dir",
            "copy",
            "--files-only",
            "--confirm",
            "ABCD1234EF567890",
        ])
        .unwrap();
        assert!(matches!(
            confirm.command,
            Commands::RecoverPartialVault {
                dir: Some(_),
                files_only: true,
                confirm: Some(ref code),
            } if code == "ABCD1234EF567890"
        ));
    }

    #[test]
    fn background_opt_cli_flags() {
        let cli = Cli::try_parse_from([
            "bm",
            "apply",
            "--disable-pchost",
            "true",
            "--disable-gesture",
            "true",
            "--disable-remote-desk",
            "false",
            "--disable-ai-service",
            "true",
            "--osd-quiet",
            "true",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Commands::Apply {
                disable_pchost: Some(true),
                disable_gesture: Some(true),
                disable_remote_desk: Some(false),
                disable_ai_service: Some(true),
                osd_quiet: Some(true),
                ..
            }
        ));
    }

    #[test]
    fn auto_trim_cli_subcommands_reject_unvalidated_extra_args() {
        for sub in ["start", "stop", "status", "watch", "once"] {
            assert!(
                Cli::try_parse_from(["bm", "auto-trim", sub]).is_ok(),
                "auto-trim {sub} 应可解析"
            );
            assert!(
                Cli::try_parse_from(["bm", "auto-trim", sub, "--dir", r"C:\Temp\Fake"]).is_err(),
                "auto-trim {sub} 绝不可接受未校验 --dir 参数"
            );
            assert!(
                Cli::try_parse_from(["bm", "auto-trim", sub, "--pid", "1234"]).is_err(),
                "auto-trim {sub} 绝不可接受未校验 --pid 参数"
            );
        }
        assert!(Cli::try_parse_from(["bm", "auto-trim", "watch", "--handshake"]).is_ok());
    }
}
