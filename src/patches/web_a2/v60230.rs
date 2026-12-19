//! 6.0.2.30 的前端规则。只处理已核实的原版 main.js。
//! 在原始文本上定位全部改动，最后一次性重建；保留的按钮、卡片直接沿用原文。
use crate::config::UiConfig;
use anyhow::{Context, Result, ensure};
use std::ops::Range;

pub(super) const SHA256: &str = "e7c09afbc31638166cc6b12829a46ddeda9ea529aad743ef9aaed2a85ee1c047";

struct Edits<'a> {
    src: &'a str,
    changes: Vec<(Range<usize>, &'static str)>,
}

impl Edits<'_> {
    fn at(&self, marker: &str) -> Result<usize> {
        let mut hits = self.src.match_indices(marker);
        let (pos, _) = hits
            .next()
            .with_context(|| format!("6.0.2.30 缺少前端特征 {marker}"))?;
        ensure!(hits.next().is_none(), "6.0.2.30 前端特征不唯一 {marker}");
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
            ",divider:!0},{id:lv.ServiceAndFeedback",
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
    let after_buttons = r#"];return Object(c.jsxs)("div",{className:Me()(OD.a["header-actions"]"#;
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
            "const e=d.current;return ki().then(",
            "()=>{d.current+=1;const e=f.current",
            "return ",
        )?;
        logs.push("✓ [A2] 已移除应用商店按钮及启动状态查询".into());
    }
    if migrate {
        logs.push("✓ [A2] 已移除换机助手按钮".into());
    }

    for (action, component, label) in [
        (ui.home_banner, "Object(c.jsx)(MB,{})", "换机助手轮播"),
        (ui.home_cleaner, "Object(c.jsx)(DB,{})", "垃圾清理"),
        (ui.home_battery, "Object(c.jsx)(KB,{})", "电池状态"),
    ] {
        if action.is_remove() {
            edits.replace(component, "null")?;
            logs.push(format!("✓ [A2] 已移除首页{label}卡片"));
        }
    }
    // 底行始终保留小米互传和妙享桌面。
    for (action, item, label) in [
        (
            ui.home_boot_boost,
            r#"{key:"speedup",component:Object(c.jsx)(eR,{})},"#,
            "开机加速",
        ),
        (
            ui.home_driver,
            r#"{key:"driver",component:Object(c.jsx)(rR,{})},"#,
            "驱动管理",
        ),
    ] {
        if action.is_remove() {
            edits.replace(item, "")?;
            logs.push(format!("✓ [A2] 已移除首页{label}卡片"));
        }
    }
    if ui.home_perf_mode.is_remove() {
        edits.before(
            "Object(a.useEffect)((()=>{Zh((e=>{v(e.result)}",
            "const y=Object(a.useMemo)((()=>{if(!h)return[];const e=m||Ng.includes(f)",
            "Object(a.useEffect)((()=>{}),[]),Object(a.useEffect)((()=>{}),[t]);",
        )?;
        edits.before(
            r#",Object(c.jsx)("div",{className:Me()(_B.a["mode-list"]"#,
            "]}),u]})}var JB=n.p+",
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
        edits.replace("jb.Speedup,jb.Osd].includes(t)", "jb.Speedup].includes(t)")?;
        edits.replace(r#"var Pg=n.p+"static/media/osd_icon.png",Fg="#, "var Fg=")?;
        let artwork =
            edits.at("const Hb={headerIcon:Pg,illustration:")?..edits.at("};og.N56S,og.N57S")? + 2;
        ensure!(artwork.len() == 868, "OSD 图标资源长度不符");
        edits.changes.push((artwork, ""));
        edits.before(
            "var Q$=n(68),G$=n.n(Q$);const Z$=[og.P58],Y$=",
            "var W$=n(240),K$=n.n(W$);function J$()",
            "",
        )?;
    }
    *data = edits.finish()?;
    Ok(logs)
}
