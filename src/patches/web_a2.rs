//! A2: 前端 `dist/static/js/main.js` 源码级定向剔除补丁。
//!
//! 对配置为 `UiAction::Remove` 的 Web 界面项和 B2 移除的 OSD 设置生效。
//! 彻底从 React 路由/导航数组/首页渲染树和自动扫描 useEffect 中移除，
//! 避免隐藏后仍在后台触发垃圾扫描、开机加速扫描、驱动服务器请求和应用商店查询。
//! 所有操作均从不可变 `.orig.bak` 干净基线执行，任意切换 保留↔隐藏↔移除 均可幂等重打。

use crate::config::{UiAction, UiConfig};
use crate::infra::{bytes, file_plan};
use anyhow::{Result, bail};
use sha2::{Digest, Sha256};
use std::path::Path;

mod v60230;
mod v60247;

pub const MAIN_JS_REL: &str = "dist/static/js/main.js";

// 1. 左侧栏「反馈」导航（含「互联」的 divider:!0 → divider:!1，保持索引 0/1/2 不变）
const SIG_NAV_FEEDBACK: &[u8] = br#",divider:!0},{id:Ym.ServiceAndFeedback,label:"\u53cd\u9988",path:Km.Service,icon:"nav_service",trackInfo:{value:"\u53cd\u9988tab"},divider:!1}"#;
const REPL_NAV_FEEDBACK_REMOVED: &[u8] = br#",divider:!1}"#;

// 2. 右上角「应用商店」「换机助手」按钮数组与状态初始化 useEffect
const SIG_TOP_APP_STORE_ITEM: &[u8] = br#"{key:"app-store",label:"\u5e94\u7528\u5546\u5e97",icon:"nav_app_store",iconNode:y,loading:u,onClick:async()=>{x("app-store");try{Nv("\u5e94\u7528\u5546\u5e97"),await r()}finally{x(null)}}}"#;
const SIG_TOP_MIGRATE_ITEM: &[u8] = br#"{key:"replacement-assistant",label:"\u6362\u673a\u52a9\u624b",icon:"nav_right_service",iconNode:w,loading:g,onClick:async()=>{x("replacement-assistant");try{Nv("\u6362\u673a\u52a9\u624b"),await f()}finally{x(null)}}}"#;
const SIG_TOP_APP_STORE_EFFECT: &[u8] = br#"Object(a.useEffect)((()=>{ji().then((({state:e})=>{L(`\u5e94\u7528\u5546\u5e97\u9996\u6b21\u8fdb\u5165\u83b7\u53d6\u4e00\u6b21\u72b6\u6001: ${e}`),t(e)}))}),[])"#;
const REPL_NOOP_EFFECT_EMPTY: &[u8] = br#"Object(a.useEffect)((()=>{}),[])"#;

// 3. 首页顶行三卡（换机助手轮播 QD、垃圾清理 JD、电池 sB）
const SIG_HOME_TOP: &[u8] = br#"Object(c.jsxs)("div",{className:IT.a["home-content__top"],children:[Object(c.jsx)(QD,{}),Object(c.jsx)(JD,{}),Object(c.jsx)(sB,{})]})"#;

// 4. 首页底行四卡数组 z（开机加速 fB、驱动管理 mB、小米互传 wB、妙享桌面 CB）
const SIG_HOME_BOTTOM_Z: &[u8] = br#"z=Object(a.useMemo)((()=>[{key:"speedup",component:Object(c.jsx)(fB,{})},{key:"driver",component:Object(c.jsx)(mB,{})},{key:"fileTrans",component:Object(c.jsx)(wB,{})},{key:"shareDesktop",component:Object(c.jsx)(CB,{})}]),[])"#;

// 5. 首页电池卡片内「性能模式」四按钮区与两个性能模式轮询 useEffect
const SIG_BATTERY_EFFECTS: &[u8] = br#"Object(a.useEffect)((()=>{Mh((e=>{v(e.result)}),(e=>{console.log("error",e)}))}),[]),Object(a.useEffect)((()=>{t&&Eh().then((({enable:e})=>{b(e)})).catch((e=>{console.error("error",e)}))}),[t]);"#;
const REPL_BATTERY_EFFECTS_NOOP: &[u8] =
    br#"Object(a.useEffect)((()=>{}),[]),Object(a.useEffect)((()=>{}),[t]);"#;
const SIG_BATTERY_MODE_LIST_START: &[u8] = br#",Object(c.jsx)("div",{className:Me()(UD.a["mode-list"],{[UD.a["mode-list--three"]]:3===y.length,[UD.a["mode-list--four"]]:4===y.length}),children:h?"#;
const SIG_BATTERY_MODE_LIST_TAIL: &[u8] =
    br#"Object(c.jsx)("div",{className:UD.a["mode-loading-item"]})]})})]}),u]})"#;
const REPL_BATTERY_MODE_LIST_TAIL_KEEP: &[u8] = br#"]}),u]})"#;

// 6. 「工具」页左侧分组导航 tV 中的「屏幕与显示」「电脑清理」「开机加速」
const SIG_TOOL_DISPLAY: &[u8] = br#",tab:ob.Touchpad}},{value:"show",label:"\u5c4f\u5e55\u4e0e\u663e\u793a",kind:"component",icon:"setting_show",render:()=>Object(c.jsx)(S$,{})}]}"#;
const REPL_TOOL_DISPLAY_REMOVED: &[u8] = br#",tab:ob.Touchpad}}]}"#;
const SIG_TOOL_CLEANUP_ITEM: &[u8] = br#"{value:"cleanup",label:"\u7535\u8111\u6e05\u7406",kind:"component",icon:"cleanup",render:()=>Object(c.jsx)(yL,{})}"#;
const SIG_TOOL_SPEEDUP_ITEM: &[u8] = br#"{value:"speedup",label:"\u5f00\u673a\u52a0\u901f",kind:"component",icon:"speedup",render:()=>Object(c.jsx)(eV,{})}"#;

const OSD_MENU: &[u8] = br#"{value:"osd",label:"OSD\u8bbe\u7f6e",kind:"component",icon:"osd",render:()=>Object(c.jsx)(sX,{})},"#;
const OSD_PAGE: &[u8] = b"var aX=n(67),iX=n.n(aX);const oX=[zv.P58],sX=()=>{";
const OSD_ART: &[u8] = b"const Ob={headerIcon:mg,illustration:";

/// 6.0.0.39 的独立设置页。只动专属代码，不删快捷键指南用的 osdPageRef、
/// MiDeviceService 状态订阅或共享的 webpack 模块。旧 tab 会由工具页自行回退。
pub(crate) fn remove_osd_settings(data: &mut Vec<u8>) -> Result<()> {
    // 先验证全部编辑位置，再从末尾向前拼接。组件含内联 SVG，必须核实整段内容。
    let mut edits: Vec<(usize, usize, &[u8])> = Vec::new();
    for (marker, len, expected) in [
        (
            OSD_PAGE,
            8441,
            "4bd6671d8feb11f1de25b567c088fec8121d1e453380bbccf83ae66c1fe8c09c",
        ),
        (
            OSD_ART,
            868,
            "f33dd9d35fa54655da48e9063c7e4d4091d1b2510734e447c5b15e610346753d",
        ),
    ] {
        let pos = bytes::locate_unique(data, marker, "OSD 设置组件")?;
        let end = pos + len;
        if !data
            .get(pos..end)
            .is_some_and(|part| format!("{:x}", Sha256::digest(part)) == expected)
        {
            bail!("OSD 设置组件与支持的 6.0.0.39 不符，已停止移除");
        }
        edits.push((pos, end, b""));
    }
    for (from, to) in [
        (OSD_MENU, b"".as_slice()),
        (br#"e.Osd="osd","#, b""),
        (
            b"ob.Speedup,ob.Osd].includes(t)",
            b"ob.Speedup].includes(t)",
        ),
        (br#"var mg=n.p+"static/media/osd_icon.png",vg="#, b"var vg="),
    ] {
        let pos = bytes::locate_unique(data, from, "OSD 设置入口和路由")?;
        edits.push((pos, pos + from.len(), to));
    }
    edits.sort_unstable_by_key(|e| e.0);
    if edits.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        bail!("OSD 设置组件位置重叠，已停止移除");
    }
    for (start, end, to) in edits.into_iter().rev() {
        data.splice(start..end, to.iter().copied());
    }
    Ok(())
}

const A2_REMOVAL_SIGNATURES: &[&[u8]] = &[
    OSD_MENU,
    OSD_PAGE,
    SIG_NAV_FEEDBACK,
    SIG_TOP_APP_STORE_ITEM,
    SIG_TOP_MIGRATE_ITEM,
    SIG_TOP_APP_STORE_EFFECT,
    SIG_HOME_TOP,
    SIG_HOME_BOTTOM_Z,
    SIG_BATTERY_EFFECTS,
    SIG_BATTERY_MODE_LIST_START,
    SIG_TOOL_DISPLAY,
    SIG_TOOL_CLEANUP_ITEM,
    SIG_TOOL_SPEEDUP_ITEM,
];

pub(crate) fn lost_signature(current: &[u8], baseline: &[u8]) -> bool {
    // 新版只在原版脚本上执行删除和缩短，识别候选后仍须完整重放并逐字节核对。
    if is_v60230(baseline) || is_v60247(baseline) {
        return current.len() < baseline.len();
    }
    A2_REMOVAL_SIGNATURES.iter().any(|sig| {
        bytes::find_bytes(baseline, sig).is_some() && bytes::find_bytes(current, sig).is_none()
    })
}

pub fn is_patched(version_dir: &Path) -> bool {
    file_plan::is_active(version_dir, file_plan::Layer::A2)
}

/// 纯内存补丁函数（便于离线单元测试与真实文件校验）。
pub fn patch_main_js_bytes(data: &mut Vec<u8>, ui: &UiConfig) -> Result<Vec<String>> {
    patch_with_osd(data, ui, false)
}

pub(crate) fn is_v60230(data: &[u8]) -> bool {
    data.len() == 3_217_727 && format!("{:x}", Sha256::digest(data)) == v60230::SHA256
}

pub(crate) fn is_v60247(data: &[u8]) -> bool {
    data.len() == v60247::LEN && format!("{:x}", Sha256::digest(data)) == v60247::SHA256
}

pub(crate) fn patch_with_osd(data: &mut Vec<u8>, ui: &UiConfig, osd: bool) -> Result<Vec<String>> {
    let mut logs = if is_v60247(data) {
        v60247::render(data, ui, osd)?
    } else if is_v60230(data) {
        v60230::render(data, ui, osd)?
    } else {
        let logs = patch_v60039(data, ui)?;
        if osd {
            remove_osd_settings(data)?;
        }
        logs
    };
    if osd {
        logs.push(
            "✓ [A2] 已移除工具页「OSD 设置」、页面组件及 CapsLock / NumLock 通知读写和订阅".into(),
        );
    }
    Ok(logs)
}

fn patch_v60039(data: &mut Vec<u8>, ui: &UiConfig) -> Result<Vec<String>> {
    let mut logs = Vec::new();

    // 1. 左侧栏「反馈」移除
    if ui.nav_feedback == UiAction::Remove {
        bytes::replace_unique(
            data,
            SIG_NAV_FEEDBACK,
            REPL_NAV_FEEDBACK_REMOVED,
            "左侧栏反馈导航",
        )?;
        logs.push("✓ [A2] main.js: 已移除左侧栏「反馈」路由与上方分割线".into());
    }

    // 2. 右上角「应用商店」「换机助手」移除
    if ui.top_app_store == UiAction::Remove || ui.top_migrate == UiAction::Remove {
        let orig_arr = [
            b"j=[".as_slice(),
            SIG_TOP_APP_STORE_ITEM,
            b",".as_slice(),
            SIG_TOP_MIGRATE_ITEM,
            b"]".as_slice(),
        ]
        .concat();

        let mut kept: Vec<&[u8]> = Vec::new();
        if ui.top_app_store != UiAction::Remove {
            kept.push(SIG_TOP_APP_STORE_ITEM);
        }
        if ui.top_migrate != UiAction::Remove {
            kept.push(SIG_TOP_MIGRATE_ITEM);
        }
        let mut repl_arr = Vec::new();
        repl_arr.extend_from_slice(b"j=[");
        for (i, item) in kept.iter().enumerate() {
            if i > 0 {
                repl_arr.push(b',');
            }
            repl_arr.extend_from_slice(item);
        }
        repl_arr.push(b']');

        bytes::replace_unique(data, &orig_arr, &repl_arr, "右上角快捷按钮数组")?;

        if ui.top_app_store == UiAction::Remove {
            bytes::replace_unique(
                data,
                SIG_TOP_APP_STORE_EFFECT,
                REPL_NOOP_EFFECT_EMPTY,
                "应用商店启动查询 useEffect",
            )?;
            logs.push("✓ [A2] main.js: 已移除右上角「应用商店」入口及启动状态查询".into());
        }
        if ui.top_migrate == UiAction::Remove {
            logs.push("✓ [A2] main.js: 已移除右上角「换机助手」入口".into());
        }
    }

    // 3. 首页顶行（换机助手轮播 QD / 垃圾清理 JD / 电池状态卡 sB）移除
    if ui.home_banner == UiAction::Remove
        || ui.home_cleaner == UiAction::Remove
        || ui.home_battery == UiAction::Remove
    {
        let qd = if ui.home_banner == UiAction::Remove {
            "null"
        } else {
            "Object(c.jsx)(QD,{})"
        };
        let jd = if ui.home_cleaner == UiAction::Remove {
            "null"
        } else {
            "Object(c.jsx)(JD,{})"
        };
        let sb = if ui.home_battery == UiAction::Remove {
            "null"
        } else {
            "Object(c.jsx)(sB,{})"
        };
        let repl = format!(
            r#"Object(c.jsxs)("div",{{className:IT.a["home-content__top"],children:[{qd},{jd},{sb}]}})"#
        );
        bytes::replace_unique(data, SIG_HOME_TOP, repl.as_bytes(), "首页顶行卡片容器")?;
        if ui.home_banner == UiAction::Remove {
            logs.push("✓ [A2] main.js: 已彻底移除首页「换机助手轮播」组件及定时器".into());
        }
        if ui.home_cleaner == UiAction::Remove {
            logs.push("✓ [A2] main.js: 已彻底移除首页「垃圾清理」组件及自动扫描订阅".into());
        }
        if ui.home_battery == UiAction::Remove {
            logs.push(
                "✓ [A2] main.js: 已彻底移除首页「电池状态与充电进度」整张卡片（含电量订阅）".into(),
            );
        }
    }

    // 4. 首页底行（开机加速 fB / 驱动管理 mB）移除 —— 永远保留「小米互传 wB」「妙享桌面 CB」
    if ui.home_boot_boost == UiAction::Remove || ui.home_driver == UiAction::Remove {
        let mut items: Vec<&str> = Vec::new();
        if ui.home_boot_boost != UiAction::Remove {
            items.push(r#"{key:"speedup",component:Object(c.jsx)(fB,{})}"#);
        }
        if ui.home_driver != UiAction::Remove {
            items.push(r#"{key:"driver",component:Object(c.jsx)(mB,{})}"#);
        }
        // 核心必保功能：小米互传 & 妙享桌面
        items.push(r#"{key:"fileTrans",component:Object(c.jsx)(wB,{})}"#);
        items.push(r#"{key:"shareDesktop",component:Object(c.jsx)(CB,{})}"#);

        let repl = format!("z=Object(a.useMemo)((()=>[{}]),[])", items.join(","));
        bytes::replace_unique(
            data,
            SIG_HOME_BOTTOM_Z,
            repl.as_bytes(),
            "首页底行卡片数组 z",
        )?;
        if ui.home_boot_boost == UiAction::Remove {
            logs.push("✓ [A2] main.js: 已彻底移除首页「开机加速」组件及自动扫描".into());
        }
        if ui.home_driver == UiAction::Remove {
            logs.push("✓ [A2] main.js: 已彻底移除首页「驱动管理」组件及服务器查询".into());
        }
    }

    // 5. 首页电池卡片内「性能模式」四按钮移除（保留电池电量与进度条）
    if ui.home_perf_mode == UiAction::Remove {
        bytes::replace_unique(
            data,
            SIG_BATTERY_EFFECTS,
            REPL_BATTERY_EFFECTS_NOOP,
            "首页性能模式轮询 useEffect",
        )?;

        let start =
            bytes::locate_unique(data, SIG_BATTERY_MODE_LIST_START, "首页性能模式列表起点")?;
        let search_end_limit = (start + 2500).min(data.len());
        let rel_tail =
            bytes::find_bytes(&data[start..search_end_limit], SIG_BATTERY_MODE_LIST_TAIL)
                .ok_or_else(|| anyhow::anyhow!("未找到首页性能模式列表结束锚点"))?;
        let end = start + rel_tail + SIG_BATTERY_MODE_LIST_TAIL.len();
        if end - start > 2200 || end - start < 900 {
            bail!("首页性能模式列表区间长度异常 ({})，已中止", end - start);
        }
        data.splice(start..end, REPL_BATTERY_MODE_LIST_TAIL_KEEP.iter().copied());
        logs.push("✓ [A2] main.js: 已移除首页电池卡片内「性能模式」四按钮与轮询".into());
    }

    // 6. 「工具」页左侧「屏幕与显示」移除
    if ui.tool_display == UiAction::Remove {
        bytes::replace_unique(
            data,
            SIG_TOOL_DISPLAY,
            REPL_TOOL_DISPLAY_REMOVED,
            "工具页屏幕与显示入口",
        )?;
        logs.push("✓ [A2] main.js: 已从工具页导航移除「屏幕与显示」".into());
    }

    // 7. 「工具」页左侧「电脑清理」「开机加速」移除（同属一个 nav-group，两者都移除时连同空分组一起消除）
    if ui.tool_cleaner == UiAction::Remove || ui.tool_boot_boost == UiAction::Remove {
        let orig_group = [
            b",{items:[".as_slice(),
            SIG_TOOL_CLEANUP_ITEM,
            b",".as_slice(),
            SIG_TOOL_SPEEDUP_ITEM,
            b"]}".as_slice(),
        ]
        .concat();

        let mut kept: Vec<&[u8]> = Vec::new();
        if ui.tool_cleaner != UiAction::Remove {
            kept.push(SIG_TOOL_CLEANUP_ITEM);
        }
        if ui.tool_boot_boost != UiAction::Remove {
            kept.push(SIG_TOOL_SPEEDUP_ITEM);
        }

        let mut repl_group = Vec::new();
        if !kept.is_empty() {
            repl_group.extend_from_slice(b",{items:[");
            for (i, item) in kept.iter().enumerate() {
                if i > 0 {
                    repl_group.push(b',');
                }
                repl_group.extend_from_slice(item);
            }
            repl_group.extend_from_slice(b"]}");
        }

        bytes::replace_unique(
            data,
            &orig_group,
            &repl_group,
            "工具页电脑清理与开机加速分组",
        )?;
        if ui.tool_cleaner == UiAction::Remove {
            logs.push("✓ [A2] main.js: 已从工具页导航移除「电脑清理」".into());
        }
        if ui.tool_boot_boost == UiAction::Remove {
            logs.push("✓ [A2] main.js: 已从工具页导航移除「开机加速」".into());
        }
    }

    Ok(logs)
}

pub fn apply(version_dir: &Path, ui: &UiConfig) -> Result<Vec<String>> {
    file_plan::single(version_dir, file_plan::Layer::A2, ui, None)
}

pub fn revert(version_dir: &Path) -> Result<Vec<String>> {
    apply(version_dir, &UiConfig::all_keep())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::infra::backup;

    #[test]
    fn rejects_changed_or_truncated_osd_before_editing() {
        let mut data = [OSD_MENU, OSD_PAGE, &[0; 8441]].concat();
        let before = data.clone();
        assert!(remove_osd_settings(&mut data).is_err());
        assert_eq!(data, before);
        let mut short = OSD_PAGE.to_vec();
        assert!(remove_osd_settings(&mut short).is_err());
        assert_eq!(short, OSD_PAGE);
    }

    #[test]
    fn non_a2_modified_main_js_with_backup_is_not_clobbered_by_hide_or_revert() {
        let ver = std::env::temp_dir().join(format!("bettermipc_a2_own_{}", std::process::id()));
        if ver.exists() {
            let _ = std::fs::remove_dir_all(&ver);
        }
        let js_path = ver.join(MAIN_JS_REL);
        std::fs::create_dir_all(js_path.parent().unwrap()).unwrap();

        let baseline = [
            b"prefix,".as_slice(),
            SIG_NAV_FEEDBACK,
            b",middle,".as_slice(),
            SIG_HOME_TOP,
            b",suffix".as_slice(),
        ]
        .concat();
        let non_a2_modified = [baseline.as_slice(), b"/*unrelated*/"].concat();
        std::fs::write(&js_path, &non_a2_modified).unwrap();
        std::fs::write(backup::backup_path(&js_path), &baseline).unwrap();

        assert!(!is_patched(&ver), "非 A2 修改不应被识别为已启用 A2");

        apply(&ver, &UiConfig::recommended_hide()).unwrap();
        assert_eq!(std::fs::read(&js_path).unwrap(), non_a2_modified);
        assert!(backup::backup_path(&js_path).is_file());

        revert(&ver).unwrap();
        assert_eq!(std::fs::read(&js_path).unwrap(), non_a2_modified);
        assert!(backup::backup_path(&js_path).is_file());

        let _ = std::fs::remove_dir_all(&ver);
    }
}
