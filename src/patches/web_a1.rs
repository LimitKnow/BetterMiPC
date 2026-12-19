//! A1: Web 入口微注入（dist/index.html + bettermipc.css + bettermipc.js）。
//!
//! 无论对应元素选的是「隐藏」还是「移除」，只要有任一 Web 界面项被启用，
//! 都会注入自适应布局外挂，确保剩余卡片在深浅双主题下自然对称重排、零空洞。

use crate::config::UiConfig;
use crate::infra::file_plan;
use anyhow::{Result, bail};
use std::path::Path;

pub(crate) const ASSET_CSS: &str = include_str!("../../assets/bettermipc.css");
const ASSET_JS: &str = include_str!("../../assets/bettermipc.js");

pub const CSS_FILENAME: &str = "bettermipc.css";
pub const JS_FILENAME: &str = "bettermipc.js";
const INJECT_START: &str = "<!-- bettermipc:start -->";
const INJECT_END: &str = "<!-- bettermipc:end -->";
const LEGACY_INJECT_START: &str = "<!-- mipcm-slimmer:start -->";

fn config_line(ui: &UiConfig) -> String {
    let cfg_json = serde_json::json!({
        "top_app_store": ui.top_app_store.as_str(),
        "top_migrate": ui.top_migrate.as_str(),
        "nav_feedback": ui.nav_feedback.as_str(),
        "home_banner": ui.home_banner.as_str(),
        "home_cleaner": ui.home_cleaner.as_str(),
        "home_boot_boost": ui.home_boot_boost.as_str(),
        "home_driver": ui.home_driver.as_str(),
        "home_perf_mode": ui.home_perf_mode.as_str(),
        "home_battery": ui.home_battery.as_str(),
        "tool_display": ui.tool_display.as_str(),
        "tool_cleaner": ui.tool_cleaner.as_str(),
        "tool_boot_boost": ui.tool_boot_boost.as_str(),
    });
    format!("window.__BETTERMIPC_CONFIG__ = {cfg_json};\n")
}

pub(crate) fn build_js_with_config(ui: &UiConfig) -> String {
    config_line(ui) + ASSET_JS
}

/// 旧版没有清单时，配置行须能从已知配置重现，正文只接受当前脚本或旧版固定摘要。
pub(crate) fn matches_legacy_script(data: &[u8], ui: &UiConfig) -> bool {
    use sha2::{Digest, Sha256};
    let Some(body) = data.strip_prefix(config_line(ui).as_bytes()) else {
        return false;
    };
    body == ASSET_JS.as_bytes()
        || matches!(
            format!("{:x}", Sha256::digest(body)).as_str(),
            // v1.0.4 前端脚本，分别为 LF 和 CRLF 检出。
            "2969a599a34e46e9a56133fd21bc0d032f0a576714e3467e8932fae6ba277366"
                | "db241781552ca6458a042637f97618a05b763c710758c75994dd1c67579b927c"
        )
}

pub(crate) fn has_injection(html: &str) -> bool {
    html.contains(INJECT_START) || html.contains(LEGACY_INJECT_START)
}

pub(crate) fn inject_index_html(clean: &str) -> Result<String> {
    let snippet = format!(
        "{INJECT_START}<link rel=\"stylesheet\" href=\"./{CSS_FILENAME}\"><script src=\"./{JS_FILENAME}\" defer></script>{INJECT_END}"
    );
    if has_injection(clean) {
        bail!("入口基线已有补丁标记，请先核实原始备份，已保留现有文件");
    }
    if let Some(pos) = clean.rfind("</body>") {
        let mut out = String::with_capacity(clean.len() + snippet.len());
        out.push_str(&clean[..pos]);
        out.push_str(&snippet);
        out.push_str(&clean[pos..]);
        Ok(out)
    } else {
        bail!("dist/index.html 缺少 </body> 标签，无法安全注入 A1 外挂")
    }
}

pub fn is_applied(version_dir: &Path) -> bool {
    file_plan::is_active(version_dir, file_plan::Layer::A1)
}

pub fn apply(version_dir: &Path, ui: &UiConfig) -> Result<Vec<String>> {
    file_plan::single(version_dir, file_plan::Layer::A1, ui, None)
}

pub fn revert(version_dir: &Path) -> Result<Vec<String>> {
    apply(version_dir, &UiConfig::all_keep())
}
