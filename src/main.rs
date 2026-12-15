use anyhow::Result;
use bettermipc::config::{ServiceMode, SlimmerConfig, UiAction};
use bettermipc::{elevate, ops};
use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "BetterMiPC_CLI",
    version,
    about = "BetterMiPC - 小米电脑管家 6.0.0.39 界面精简美化与后台服务永久移除工具 (A1+A2+A3+B1+B2)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum PresetArg {
    /// 推荐：全部 12 处界面设为「移除」(A1美化+A2源码+A3控制中心/IL)，冗余服务 B2 永久移除
    Recommended,
    /// 保守：全部 12 处界面设为「隐藏」(A1+A3-BAML)，冗余服务 B1 逻辑禁用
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

#[derive(Subcommand)]
enum Commands {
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
        /// 仅处理文件补丁，跳过 sc/schtasks/注册表（用于离线目录测试）
        #[arg(long)]
        files_only: bool,
        /// 不自动关闭运行中进程
        #[arg(long)]
        no_kill: bool,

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
        /// 单独设置桌面 OSD 提示模式
        #[arg(long, value_enum)]
        osd: Option<ServiceModeArg>,
        /// 单独覆盖双层局域网互联修复开关（true / false）
        #[arg(long)]
        lan_continuity_fix: Option<bool>,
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
    /// 彻底清空隔离保险箱中备份的冗余文件以释放磁盘空间（不可逆）
    PurgeVault {
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// 导出预设 JSON 配置文件供精细编辑
    ExportConfig {
        #[arg(long, value_enum, default_value = "recommended")]
        preset: PresetArg,
        out: PathBuf,
    },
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
        Commands::Apply { files_only: false, .. }
            | Commands::Revert { files_only: false, .. }
            | Commands::Continuity { .. }
            | Commands::RepairMicont { .. }
            | Commands::PurgeVault { .. }
    );
    if needs_admin && elevate::try_relaunch_elevated()? {
        return Ok(());
    }

    match cli.command {
        Commands::Status { dir } => {
            let st = ops::detect_status(dir.as_deref())?;
            println!("安装版本目录: {} ({})", st.version_dir.display(), st.version_name);
            println!(
                "旧版本残留  : {}",
                if st.older_versions.is_empty() {
                    "无".into()
                } else {
                    st.older_versions.join(", ")
                }
            );
            println!("A1 前端美化 : {}", if st.a1_active { "已启用" } else { "未启用" });
            println!("A2 源码剔除 : {}", if st.a2_active { "已应用" } else { "原版" });
            println!("A3 控制中心 : {}", if st.a3_active { "已应用" } else { "原版" });
            println!(
                "B1/B2 服务  : {} (保险箱留档 {} 项)",
                if st.b1_b2_active { "已精简" } else { "原版" },
                st.vaulted_items
            );
            println!("核心互联保护: 妙享桌面 / 小米互传 / 跨端剪贴板 [已锁定保护]");
            println!("互联服务状态: micont_service — {}", st.micont_health.summary_text());
            println!("局域网互联  : {}", st.continuity_summary);
            if st.micont_health.is_broken() {
                println!("修复建议    : 运行 BetterMiPC_CLI repair-micont 一键修复并配置延迟启动");
            }
        }
        Commands::Apply {
            dir,
            preset,
            config,
            files_only,
            no_kill,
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

            for line in ops::apply_all(dir.as_deref(), &cfg, no_kill)? {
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
        Commands::PurgeVault { dir } => {
            for line in ops::purge_vault(dir.as_deref())? {
                println!("{line}");
            }
        }
        Commands::ExportConfig { preset, out } => {
            let cfg = preset_to_config(preset);
            cfg.save_to_file(&out)?;
            println!("✓ 已导出配置文件: {}", out.display());
        }
    }

    Ok(())
}
