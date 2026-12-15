# 贡献指南 (Contributing)

欢迎提交 Issue 或 Pull Request 帮助适配小米电脑管家 6.0.x 后续版本或优化界面样式。

## 开发与校验要求

1. **环境**：Windows x64 + Rust (Edition 2024) + MSVC 构建工具链。
2. **提交前必跑检查**：
   ```powershell
   cargo clippy --locked --all-targets -- -D warnings
   cargo test --locked
   ```
3. **代码与安全底线**：
   - 严禁向仓库提交任何小米官方二进制文件、图标、受版权保护资源或个人隐私/凭据信息。
   - 任何新增的前端/BAML 字节特征必须通过 `infra::bytes::locate_unique` 校验唯一性，避免跨版本误改。
   - 任何新增的服务/文件移除规则必须先核查核心可执行文件（尤其是 `MiSmartShareDLL.dll`）的 PE 静态导入表，严禁破坏核心互联白名单（妙享桌面 / 小米互传 / 跨端剪贴板）。
   - 所有修改必须保持可逆与幂等（从 `.orig.bak` 干净基线重打，并完整支持 `revert`）。
   - 涉及 `micont_service` / 双层局域网互联或隔离保险箱改动时，必须遵守：`MiService` 禁用或缺失时严禁写入/保留 `depend= MiService`，服务变更须留存可回滚前后配置并校验归属，保险箱须绑定 `source_version` 防跨版本覆盖并执行 NTFS 重解析点校验。

## 适配 6.0.x 新版本提示

- **前端 (`web_a2.rs`)**：若新版本重新混淆了 `main.js` 局部变量名，请更新特征常量并确保 `node --check` 语法校验通过；A1 外挂（`bettermipc.css` / `bettermipc.js`）优先使用 `data-value`、稳定类名前缀与中文文案匹配，通常无需改动。
- **控制中心与托管壳 (`wpf_a3.rs`)**：若新版本变更了 `mainviewpage.baml` 或 `controlcenterwindow.baml` 中的卡片高度/绑定字节，请确保等长替换或校验 BAML 完整记录平衡后再提交。
