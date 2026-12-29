//! 6.0.2.47 的前端规则。只处理已核实的原版 main.js。
//! 在原始文本上定位全部改动，最后一次性重建；保留的按钮、卡片直接沿用原文。
use crate::config::UiConfig;
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::ops::Range;

pub(super) const LEN: usize = 3_222_023;
pub(super) const SHA256: &str = "d962d21d7af52cc762ee0c73dd4297a8eae7df84f41fbe0c43303a3a6d6f52f1";
const OSD_ART_SHA256: &str = "8a914db15be38cdcb30c370968f43132bf8dca3350316df0cb215fb343d3ecbd";
const OSD_PAGE_SHA256: &str = "e2fa87fc9ca57dd3877fb95fd8bc99ecb096990fd4210349d56c3ecc7e39498f";

struct Edits<'a> {
    src: &'a str,
    changes: Vec<(Range<usize>, &'static str)>,
}

impl Edits<'_> {
    fn at(&self, marker: &str) -> Result<usize> {
        let mut hits = self.src.match_indices(marker);
        let (pos, _) = hits
            .next()
            .with_context(|| format!("6.0.2.47 缺少前端特征 {marker}"))?;
        ensure!(hits.next().is_none(), "6.0.2.47 前端特征不唯一 {marker}");
        Ok(pos)
    }

    fn replace(&mut self, marker: &str, replacement: &'static str) -> Result<()> {
        let i = self.at(marker)?;
        self.changes.push((i..i + marker.len(), replacement));
        Ok(())
    }

    // 右边界是下一段的开头，不属于待替换内容。
    fn before(&mut self, start: &str, next: &str, replacement: &'static str) -> Result<()> {
        let range = self.at(start)?..self.at(next)?;
        ensure!(range.len() >= start.len(), "前端特征顺序异常 {start}");
        self.changes.push((range, replacement));
        Ok(())
    }

    fn finish(mut self) -> Result<Vec<u8>> {
        self.changes.sort_unstable_by_key(|(range, _)| range.start);
        let mut out = Vec::with_capacity(self.src.len());
        let mut pos = 0;
        for (range, replacement) in self.changes {
            ensure!(range.start >= pos, "前端修改范围重叠");
            out.extend_from_slice(&self.src.as_bytes()[pos..range.start]);
            out.extend_from_slice(replacement.as_bytes());
            pos = range.end;
        }
        out.extend_from_slice(&self.src.as_bytes()[pos..]);
        Ok(out)
    }
}

pub(super) fn render(data: &mut Vec<u8>, ui: &UiConfig, osd: bool) -> Result<Vec<String>> {
    let mut edits = Edits {
        src: std::str::from_utf8(data)?,
        changes: Vec::new(),
    };
    let mut logs = Vec::new();
    if ui.nav_feedback.is_remove() {
        edits.before(
            ",divider:!0},{id:ov.ServiceAndFeedback",
            ",divider:!1}]},reducers",
            "",
        )?;
        logs.push("✓ [A2] 已移除左侧反馈入口与分割线".into());
    }

    // 处理按钮间的逗号。保留应用商店 hook 的卸载清理函数和依赖项。
    let store = ui.top_app_store.is_remove();
    let migrate = ui.top_migrate.is_remove();
    let store_start = r#"{key:"app-store",label:"#;
    let migrate_start = r#"{key:"replacement-assistant",label:"#;
    let after_buttons = r#"];return Object(c.jsxs)("div",{className:Me()(AD.a["header-actions"]"#;
    match (store, migrate) {
        (true, true) => edits.before(store_start, after_buttons, "")?,
        (true, false) => edits.before(store_start, migrate_start, "")?,
        (false, true) => {
            edits.before(r#",{key:"replacement-assistant",label:"#, after_buttons, "")?
        }
        (false, false) => {}
    }
    if store {
        edits.before(
            "const e=d.current;return Oi().then(",
            "()=>{d.current+=1;const e=f.current",
            "return ",
        )?;
        logs.push("✓ [A2] 已移除应用商店按钮及启动状态查询".into());
    }
    if migrate {
        logs.push("✓ [A2] 已移除换机助手按钮".into());
    }

    for (action, component, label) in [
        (ui.home_banner, "Object(c.jsx)(IB,{})", "换机助手轮播"),
        (ui.home_cleaner, "Object(c.jsx)(VB,{})", "垃圾清理"),
        (ui.home_battery, "Object(c.jsx)($B,{})", "电池状态"),
    ] {
        if action.is_remove() {
            edits.replace(component, "null")?;
            logs.push(format!("✓ [A2] 已移除首页{label}卡片"));
        }
    }
    // 底行始终保留小米互传（fR）和妙享桌面（hR）。
    for (action, item, label) in [
        (
            ui.home_boot_boost,
            r#"{key:"speedup",component:Object(c.jsx)(aR,{})},"#,
            "开机加速",
        ),
        (
            ui.home_driver,
            r#"{key:"driver",component:Object(c.jsx)(sR,{})},"#,
            "驱动管理",
        ),
    ] {
        if action.is_remove() {
            edits.replace(item, "")?;
            logs.push(format!("✓ [A2] 已移除首页{label}卡片"));
        }
    }
    if ui.home_perf_mode.is_remove() {
        // 保留电池卡片首个续航时间同步 useEffect，仅停用性能模式的两处后台查询（依赖 [] 与 [s,n]）。
        edits.before(
            "Object(a.useEffect)((()=>{Gh((e=>{y(e.result)}",
            "const O=Object(a.useMemo)((()=>{if(!v)return[];const e=b||Eg.includes(m)",
            "Object(a.useEffect)((()=>{}),[]),Object(a.useEffect)((()=>{}),[s,n]);",
        )?;
        edits.before(
            r#",Object(c.jsx)("div",{className:Me()(NB.a["mode-list"]"#,
            "]}),h]})}var eR=n.p+",
            "",
        )?;
        logs.push("✓ [A2] 已移除首页性能模式按钮和两处状态查询".into());
    }

    if ui.tool_display.is_remove() {
        edits.before(
            r#",{value:"show",label:"#,
            r#"]},{items:[{value:"cleanup""#,
            "",
        )?;
        logs.push("✓ [A2] 已移除工具页屏幕与显示入口".into());
    }
    let cleanup = ui.tool_cleaner.is_remove();
    let speedup = ui.tool_boot_boost.is_remove();
    let after_group = r#"]},{items:[{value:"meetingAssistant""#;
    match (cleanup, speedup) {
        (true, true) => edits.before(
            r#",{items:[{value:"cleanup""#,
            r#",{items:[{value:"meetingAssistant""#,
            "",
        )?,
        (true, false) => edits.before(
            r#"{value:"cleanup",label:"#,
            r#"{value:"speedup",label:"#,
            "",
        )?,
        (false, true) => edits.before(r#",{value:"speedup",label:"#, after_group, "")?,
        (false, false) => {}
    }
    if cleanup {
        logs.push("✓ [A2] 已移除工具页电脑清理入口".into());
    }
    if speedup {
        logs.push("✓ [A2] 已移除工具页开机加速入口".into());
    }
    if osd {
        // 独立设置页与图标。快捷键指南 osdPageRef、设备状态和剪贴板订阅由其他模块共用。
        edits.before(
            r#"{value:"osd",label:"#,
            r#"{value:"anomalyRepair",label:"#,
            "",
        )?;
        edits.replace(r#"e.Osd="osd","#, "")?;
        edits.replace("Cb.Speedup,Cb.Osd].includes(t)", "Cb.Speedup].includes(t)")?;
        edits.replace(r#"var Mg=n.p+"static/media/osd_icon.png",Ng="#, "var Ng=")?;
        let artwork =
            edits.at("const Lb={headerIcon:Mg,illustration:")?..edits.at("};ag.N56S,ag.N57S")? + 2;
        ensure!(
            artwork.len() == 868
                && format!(
                    "{:x}",
                    Sha256::digest(&edits.src.as_bytes()[artwork.clone()])
                ) == OSD_ART_SHA256,
            "6.0.2.47 OSD 图标资源与已核验基线不符"
        );
        edits.changes.push((artwork, ""));
        let osd_page = edits.at("var q$=n(68),X$=n.n(q$);const $$=[ag.P58],e1=")?
            ..edits.at("var t1=n(240),n1=n.n(t1);function r1()")?;
        ensure!(
            osd_page.len() == 8441
                && format!(
                    "{:x}",
                    Sha256::digest(&edits.src.as_bytes()[osd_page.clone()])
                ) == OSD_PAGE_SHA256,
            "6.0.2.47 OSD 设置页面组件与已核验基线不符"
        );
        edits.changes.push((osd_page, ""));
    }
    *data = edits.finish()?;
    Ok(logs)
}
