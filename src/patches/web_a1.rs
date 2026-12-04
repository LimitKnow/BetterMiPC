//! A1: Web 入口微注入（dist/index.html + bettermipc.css + bettermipc.js）。
//!
//! 无论对应元素选的是「隐藏」还是「移除」，只要有任一 Web 界面项被启用，
//! 都会注入自适应布局外挂，确保剩余卡片在深浅双主题下自然对称重排、零空洞。

use crate::config::UiConfig;
use crate::infra::backup;
use anyhow::{Context, Result, bail};
use std::fs;
use std::path::Path;

const ASSET_CSS: &str = include_str!("../../assets/bettermipc.css");
const ASSET_JS: &str = include_str!("../../assets/bettermipc.js");

pub const CSS_FILENAME: &str = "bettermipc.css";
pub const JS_FILENAME: &str = "bettermipc.js";
const LEGACY_CSS_FILENAME: &str = "mipcm_slimmer.css";
const LEGACY_JS_FILENAME: &str = "mipcm_slimmer.js";
const INJECT_START: &str = "<!-- bettermipc:start -->";
const INJECT_END: &str = "<!-- bettermipc:end -->";
const LEGACY_INJECT_START: &str = "<!-- mipcm-slimmer:start -->";
const LEGACY_INJECT_END: &str = "<!-- mipcm-slimmer:end -->";

fn build_js_with_config(ui: &UiConfig) -> String {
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
    format!(
        "window.__BETTERMIPC_CONFIG__ = {};\n{}",
        cfg_json, ASSET_JS
    )
}

fn inject_index_html(orig_html: &str) -> Result<String> {
    let snippet = format!(
        "{INJECT_START}<link rel=\"stylesheet\" href=\"./{CSS_FILENAME}\"><script src=\"./{JS_FILENAME}\" defer></script>{INJECT_END}"
    );
    // 先清理可能已存在的标记块，保证幂等
    let clean = strip_injection(orig_html);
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

fn strip_range(html: &str, start_marker: &str, end_marker: &str) -> String {
    if let (Some(s), Some(e)) = (html.find(start_marker), html.find(end_marker)) {
        let end_after = e + end_marker.len();
        if s < end_after {
            let mut out = String::with_capacity(html.len());
            out.push_str(&html[..s]);
            out.push_str(&html[end_after..]);
            return out;
        }
    }
    html.to_string()
}

fn strip_injection(html: &str) -> String {
    let s1 = strip_range(html, INJECT_START, INJECT_END);
    strip_range(&s1, LEGACY_INJECT_START, LEGACY_INJECT_END)
}

pub fn is_applied(version_dir: &Path) -> bool {
    let index_path = version_dir.join("dist").join("index.html");
    fs::read_to_string(index_path)
        .map(|s| s.contains(INJECT_START) || s.contains(LEGACY_INJECT_START))
        .unwrap_or(false)
}

pub fn apply(version_dir: &Path, ui: &UiConfig) -> Result<Vec<String>> {
    let dist = version_dir.join("dist");
    let index_path = dist.join("index.html");
    let css_path = dist.join(CSS_FILENAME);
    let js_path = dist.join(JS_FILENAME);

    if !index_path.is_file() {
        bail!("未找到前端入口文件: {}", index_path.display());
    }

    if !ui.any_web_active() {
        return revert(version_dir);
    }

    let baseline_bytes = backup::read_clean_baseline(&index_path)?;
    let baseline_html = String::from_utf8(baseline_bytes)
        .with_context(|| format!("{} 不是合法 UTF-8", index_path.display()))?;
    let patched_html = inject_index_html(&baseline_html)?;

    backup::write_file_atomic(&css_path, ASSET_CSS.as_bytes())?;
    backup::write_file_atomic(&js_path, build_js_with_config(ui).as_bytes())?;
    backup::write_file_atomic(&index_path, patched_html.as_bytes())?;

    // 顺带清理早期测试版残留外挂文件
    for legacy in [dist.join(LEGACY_CSS_FILENAME), dist.join(LEGACY_JS_FILENAME)] {
        if legacy.exists() {
            let _ = fs::remove_file(legacy);
        }
    }

    Ok(vec![
        format!("✓ [A1] 已写入自适应样式与布局控制器: {}, {}", CSS_FILENAME, JS_FILENAME),
        format!("✓ [A1] 已更新入口文件: {}", index_path.display()),
    ])
}

pub fn revert(version_dir: &Path) -> Result<Vec<String>> {
    let dist = version_dir.join("dist");
    let index_path = dist.join("index.html");
    let css_path = dist.join(CSS_FILENAME);
    let js_path = dist.join(JS_FILENAME);
    let legacy_css = dist.join(LEGACY_CSS_FILENAME);
    let legacy_js = dist.join(LEGACY_JS_FILENAME);
    let mut logs = Vec::new();

    if backup::restore_backup_if_exists(&index_path)? {
        logs.push(format!("✓ [A1] 已从 .orig.bak 还原: {}", index_path.display()));
    } else if index_path.is_file() {
        let cur = fs::read_to_string(&index_path)?;
        if cur.contains(INJECT_START) || cur.contains(LEGACY_INJECT_START) {
            let cleaned = strip_injection(&cur);
            backup::write_file_atomic(&index_path, cleaned.as_bytes())?;
            logs.push(format!("✓ [A1] 已移除入口注入标签: {}", index_path.display()));
        }
    }

    for extra in [&css_path, &js_path, &legacy_css, &legacy_js] {
        if extra.exists() {
            fs::remove_file(extra)?;
            logs.push(format!("✓ [A1] 已删除外挂文件: {}", extra.display()));
        }
    }
    Ok(logs)
}
