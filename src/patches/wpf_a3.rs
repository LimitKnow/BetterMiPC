//! A3: .NET 8 WPF 托管壳 `XiaomiPCManager.dll` 精准改造。
//!
//! 1. **图2 控制中心「电池性能模式」卡片（Hide 与 Remove 均生效的 BAML + 窗口高度收紧）**：
//!    - 在 `mainviewpage.baml` 中将 `GlassCardBorder` 的 30 字节 Visibility 绑定
//!      等长替换为 `Visibility="Collapsed"` (16B) + `MaxHeight="0.00000"` (14B)，零偏移漂移。
//!    - 将控制中心窗口高度从 `568` 精准收紧为 `468`（恰好减去 84px 卡片 + 16px 顶边距），
//!      覆盖 `controlcenterwindow.baml` (3 处 ASCII "568") + 5 处 IL `ldc.r8 568.0` + 1 处 `#Blob` 常量。
//! 2. **图2 控制中心「电池性能模式」设为 `Remove` 时（额外 IL 桩）**：
//!    - 禁用 `MainViewPage::OnPerformanceModePageLoaded`、`ControlCenterViewModel::EnsurePerformanceModeInitialized`、
//!      `ControlCenterViewModel::RebuildPerformanceModeOptions`、`ControlCenterViewModel::get_IsPerformanceModeAvailable`、
//!      `ControlCenterViewModel::RefreshPerformanceModeAsync`、`App::RunPrivacyAgreePerformancePresetOnceAsync`。
//! 3. **后台冗余扫描与自动更新防复活 IL 桩**：
//!    - 首页垃圾清理移除 / 防复活：`SendCleanHomePageStartupValueOnce`、`StartAutoRunDiskSpaceReminderCheck` -> `ret`
//!    - 首页开机加速移除：`HandleAccHomePageValueSubscription` -> `return false`
//!    - 首页驱动管理移除：`HandleDriverHomePageValueSubscription` -> `return false`
//!    - 防自动更新覆盖补丁：`TryStartCheckUpdateAfterMiServicePrivacyAcceptedAsync` -> `Task.CompletedTask`

use crate::config::{ServiceConfig, ServiceMode, UiAction, UiConfig};
use crate::infra::{
    bytes,
    dotnet::{self, MethodPatchSpec, StubBehavior},
    file_plan, pe,
};
use anyhow::{Result, bail};
use std::path::Path;

pub const TARGET_DLL: &str = "XiaomiPCManager.dll";

/// `mainviewpage.baml` 中 `GlassCardBorder`（性能模式卡片）开头锚点（紧接 `Height="84"` + `Margin="0,16,0,0"`）。
const BAML_PERF_CARD_ANCHOR: &[u8] = b"XiaomiPCManager2.ControlCenter.Controls.GlassCardBorder\x03\x05\x00\x00\x24\x08\xd1\xff\x0284\xa4\xfe\x24\x0e\xcf\xff\x080,16,0,0";

/// 性能模式卡片内 30 字节 Visibility="{Binding IsEditing, Converter={StaticResource InverseBoolToVis}}"。
const BAML_VIS_BINDING_30B: &[u8] = &[
    0x07, 0x79, 0xff, // PropertyComplexStart Visibility
    0x03, 0xec, 0xff, 0x00, // ElementStart Binding
    0x2a, // ConstructorParametersStart
    0x10, 0x0b, 0x09, b'I', b's', b'E', b'd', b'i', b't', b'i', b'n',
    b'g', // Text "IsEditing"
    0x2b, // ConstructorParametersEnd
    0x23, 0x0f, 0x00, 0x5b, 0x02, 0x0a, 0x00, // Converter={StaticResource InverseBoolToVis}
    0x04, // ElementEnd Binding
    0x08, // PropertyComplexEnd Visibility
];

/// 等长 30 字节替代：`Visibility="Collapsed"` (16B) + `MaxHeight="0.00000"` (14B)。
const BAML_VIS_COLLAPSED_30B: &[u8] = &[
    // PropertyWithConverter: UIElement.Visibility = "Collapsed" (16 bytes)
    0x24, 0x0f, 0x79, 0xff, 0x09, b'C', b'o', b'l', b'l', b'a', b'p', b's', b'e', b'd', 0x3d, 0xff,
    // PropertyWithConverter: FrameworkElement.MaxHeight = "0.00000" (14 bytes)
    0x24, 0x0d, 0xce, 0xff, 0x07, b'0', b'.', b'0', b'0', b'0', b'0', b'0', 0xa4, 0xfe,
];

/// `controlcenterwindow.baml` 尺寸属性块：Width=328, Height=568, MinW=328, MaxW=328, MinH=568, MaxH=568。
const BAML_CC_WINDOW_SIZE_568: &[u8] = &[
    0x24, 0x09, 0xc7, 0xff, 0x03, b'3', b'2', b'8', 0xa4, 0xfe, 0x24, 0x09, 0xd1, 0xff, 0x03, b'5',
    b'6', b'8', 0xa4, 0xfe, 0x24, 0x09, 0xcb, 0xff, 0x03, b'3', b'2', b'8', 0xa4, 0xfe, 0x24, 0x09,
    0xcd, 0xff, 0x03, b'3', b'2', b'8', 0xa4, 0xfe, 0x24, 0x09, 0xcc, 0xff, 0x03, b'5', b'6', b'8',
    0xa4, 0xfe, 0x24, 0x09, 0xce, 0xff, 0x03, b'5', b'6', b'8', 0xa4, 0xfe,
];

const BAML_CC_WINDOW_SIZE_468: &[u8] = &[
    0x24, 0x09, 0xc7, 0xff, 0x03, b'3', b'2', b'8', 0xa4, 0xfe, 0x24, 0x09, 0xd1, 0xff, 0x03, b'4',
    b'6', b'8', 0xa4, 0xfe, 0x24, 0x09, 0xcb, 0xff, 0x03, b'3', b'2', b'8', 0xa4, 0xfe, 0x24, 0x09,
    0xcd, 0xff, 0x03, b'3', b'2', b'8', 0xa4, 0xfe, 0x24, 0x09, 0xcc, 0xff, 0x03, b'4', b'6', b'8',
    0xa4, 0xfe, 0x24, 0x09, 0xce, 0xff, 0x03, b'4', b'6', b'8', 0xa4, 0xfe,
];

/// `#Blob` 中紧邻的 `const double 328.0` + `const double 568.0`。
const BLOB_CC_CONST_568: &[u8] = &[
    0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x74, 0x40, // 328.0
    0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x81, 0x40, // 568.0
];

const BLOB_CC_CONST_468: &[u8] = &[
    0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x74, 0x40, // 328.0
    0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x7d, 0x40, // 468.0
];

/// IL 指令 `ldc.r8 568.0`（opcode 0x23 + IEEE-754 LE double）。
const IL_LDCR8_568: &[u8] = &[0x23, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x81, 0x40];
const IL_LDCR8_468: &[u8] = &[0x23, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x7d, 0x40];

pub fn needs_patch(ui: &UiConfig, services: &ServiceConfig) -> bool {
    ui.cc_perf_mode.is_active()
        || services.osd == ServiceMode::RemoveB2
        || ui.home_cleaner == UiAction::Remove
        || ui.home_boot_boost == UiAction::Remove
        || ui.home_driver == UiAction::Remove
        || services.anti_resurrect.is_active()
}

pub fn is_patched(version_dir: &Path) -> bool {
    file_plan::is_active(version_dir, file_plan::Layer::A3)
}

/// 纯内存补丁函数，可直接用于真实 DLL 副本自动化验证。
pub fn patch_dll_bytes(
    data: &mut Vec<u8>,
    ui: &UiConfig,
    services: &ServiceConfig,
) -> Result<Vec<String>> {
    let mut logs = Vec::new();
    let mut modified = false;

    // --- 1. 控制中心 BAML 折叠 + 窗口高度收紧 568→468 (Hide 与 Remove 均执行) ---
    if ui.cc_perf_mode.is_active() {
        let anchor = bytes::locate_unique(
            data,
            BAML_PERF_CARD_ANCHOR,
            "控制中心性能模式卡片 BAML 锚点",
        )?;
        let search_end = (anchor + 420).min(data.len());
        let rel_vis = bytes::find_bytes(&data[anchor..search_end], BAML_VIS_BINDING_30B)
            .ok_or_else(|| {
                anyhow::anyhow!("未在性能模式卡片 BAML 锚点后找到 30 字节 Visibility 绑定")
            })?;
        let vis_pos = anchor + rel_vis;
        data[vis_pos..vis_pos + 30].copy_from_slice(BAML_VIS_COLLAPSED_30B);
        logs.push(
            "✓ [A3] BAML: 已将控制中心「电池性能模式」卡片设为 Visibility=Collapsed（自然零占高）"
                .into(),
        );

        bytes::replace_unique_equal_len(
            data,
            BAML_CC_WINDOW_SIZE_568,
            BAML_CC_WINDOW_SIZE_468,
            "控制中心窗口 BAML 高度 568→468",
        )?;
        bytes::replace_unique_equal_len(
            data,
            BLOB_CC_CONST_568,
            BLOB_CC_CONST_468,
            "控制中心窗口常量高度 568.0→468.0",
        )?;

        // 替换 IL 中所有 `ldc.r8 568.0`（6.0.0.39 / 6.0.2.30 / 6.0.2.47 中精确有 5 处，全部属于 ControlCenter 窗口尺寸控制）
        let mut il_hits = 0usize;
        let mut pos = 0usize;
        // 仅扫描 CLR 元数据前方的 IL 代码区，不误触资源区
        let scan_limit = data.len().min(0x20_0000);
        while pos + IL_LDCR8_568.len() <= scan_limit {
            if let Some(rel) = bytes::find_bytes(&data[pos..scan_limit], IL_LDCR8_568) {
                let at = pos + rel;
                data[at..at + IL_LDCR8_568.len()].copy_from_slice(IL_LDCR8_468);
                il_hits += 1;
                pos = at + IL_LDCR8_568.len();
            } else {
                break;
            }
        }
        if il_hits != 5 {
            bail!("控制中心 IL 高度指令应有 5 处，实际 {il_hits} 处，已中止");
        }
        logs.push(format!(
            "✓ [A3] 布局收紧: 控制中心窗口高度已从 568px 同步收紧为 468px（BAML + 常量 + {il_hits} 处 IL）"
        ));
        modified = true;
    }

    // --- 2. 按需收集 .NET 8 IL 桩补丁 ---
    let mut specs: Vec<MethodPatchSpec> = Vec::new();

    if ui.cc_perf_mode == UiAction::Remove {
        specs.push(MethodPatchSpec {
            type_name: "MainViewPage",
            method_name: "OnPerformanceModePageLoaded",
            behavior: StubBehavior::ReturnVoid,
        });
        specs.push(MethodPatchSpec {
            type_name: "ControlCenterViewModel",
            method_name: "EnsurePerformanceModeInitialized",
            behavior: StubBehavior::ReturnVoid,
        });
        specs.push(MethodPatchSpec {
            type_name: "ControlCenterViewModel",
            method_name: "RebuildPerformanceModeOptions",
            behavior: StubBehavior::ReturnVoid,
        });
        specs.push(MethodPatchSpec {
            type_name: "ControlCenterViewModel",
            method_name: "get_IsPerformanceModeAvailable",
            behavior: StubBehavior::ReturnFalse,
        });
        specs.push(MethodPatchSpec {
            type_name: "ControlCenterViewModel",
            method_name: "RefreshPerformanceModeAsync",
            behavior: StubBehavior::ReturnCompletedTask,
        });
        specs.push(MethodPatchSpec {
            type_name: "App",
            method_name: "RunPrivacyAgreePerformancePresetOnceAsync",
            behavior: StubBehavior::ReturnCompletedTask,
        });
    }

    if ui.home_cleaner == UiAction::Remove || services.anti_resurrect.is_active() {
        specs.push(MethodPatchSpec {
            type_name: "WebViewService",
            method_name: "SendCleanHomePageStartupValueOnce",
            behavior: StubBehavior::ReturnVoid,
        });
        specs.push(MethodPatchSpec {
            type_name: "WebViewService",
            method_name: "StartAutoRunDiskSpaceReminderCheck",
            behavior: StubBehavior::ReturnVoid,
        });
    }

    if ui.home_boot_boost == UiAction::Remove {
        specs.push(MethodPatchSpec {
            type_name: "WebViewService",
            method_name: "HandleAccHomePageValueSubscription",
            behavior: StubBehavior::ReturnFalse,
        });
    }

    if ui.home_driver == UiAction::Remove {
        specs.push(MethodPatchSpec {
            type_name: "WebViewService",
            method_name: "HandleDriverHomePageValueSubscription",
            behavior: StubBehavior::ReturnFalse,
        });
    }

    if services.anti_resurrect.is_active() {
        specs.push(MethodPatchSpec {
            type_name: "WebViewService",
            method_name: "TryStartCheckUpdateAfterMiServicePrivacyAcceptedAsync",
            behavior: StubBehavior::ReturnCompletedTask,
        });
    }

    if services.osd == ServiceMode::RemoveB2 {
        // 与 A2 的工具页联动。只断开 OSD 专用 JS 请求，不改变通用分发、托盘或快捷键指南。
        specs.push(MethodPatchSpec {
            type_name: "WebViewService",
            method_name: "TryHandleOsdRequest",
            behavior: StubBehavior::ReturnFalse,
        });
    }

    if !specs.is_empty() {
        let il_logs = dotnet::apply_method_stubs(data, &specs)?;
        for line in il_logs {
            logs.push(format!("✓ [A3] {line}"));
        }
    } else if modified {
        // 仅改了 BAML（如控制中心选了「隐藏」模式）：同样剥离失效签名并重算 PE CheckSum
        pe::strip_authenticode(data)?;
        pe::update_pe_checksum(data)?;
    }

    Ok(logs)
}

pub fn apply(version_dir: &Path, ui: &UiConfig, services: &ServiceConfig) -> Result<Vec<String>> {
    file_plan::single(version_dir, file_plan::Layer::A3, ui, Some(services))
}

pub fn revert(version_dir: &Path) -> Result<Vec<String>> {
    file_plan::single(
        version_dir,
        file_plan::Layer::A3,
        &UiConfig::all_keep(),
        None,
    )
}
