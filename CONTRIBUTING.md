# 贡献指南 (Contributing)

欢迎提交 Issue 或 Pull Request 帮助适配小米电脑管家 6.0.x 后续版本或优化界面样式。

## 开发与校验要求

使用 Windows x64、Rust `1.100.0`（Edition 2024）和 MSVC 工具链。提交前运行常规检查。

```powershell
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
```

常规测试使用临时文件和模拟器，个别 Windows 测试会只读查询本机状态。需要真实安装或样本的测试标为 `ignored`。请分别报告通过、失败和跳过的数量。

验证旧版真实样本时，请确认受控 Windows 环境已安装 `6.0.0.39`，并准备测试要求的 `dist/index.html`、`dist/static/js/main.js` 和 `XiaomiPCManager.dll` 的原始基线。`tests/file_cases.rs` 的真实副本用例会优先读取 `C:\Program Files\MI\XiaomiPCManager\6.0.0.39` 下各原件旁的 `.orig.bak`；若目录未打过补丁且不存在 `.bettermipc-patches.json`，也可直接读取原版文件。不要为凑齐样本覆盖现有备份或把修改后的文件当成原件。

新版测试使用 `BETTERMIPC_SAMPLE_60230` 指向已验签安装包解出的原始版本目录。保留原目录结构，目录名须为 `6.0.2.30`，与本机实际安装分开。请在独立父目录下只放这一份样本。除了三份补丁原件，还需主程序、剪贴板、OSD 两个程序及 `MiSmartShare` 核心文件。Node.js 用于语法检查和模拟顶栏测试，不运行厂商脚本。

```powershell
$env:BETTERMIPC_SAMPLE_60230 = 'D:\MiPC-test\6.0.2.30'
node --test tests/header_actions.cjs
cargo test --locked --test real_6_0_2_30_verification -- --ignored
cargo test --locked --test upgrade_cases -- --ignored

# 仅当两个版本样本与已登记安装均就绪时执行
cargo test --locked --all-targets -- --include-ignored
```

真实文件用例在副本或内存中验证补丁。服务待删、系统重启、登录守护及手机互联效果仍需在可恢复的测试机上单独验证。请在发布前说明实际覆盖范围。

## 代码与数据保护

- 不提交厂商二进制文件、图标、受版权保护的资源、原始日志、保险箱、个人信息或凭据。使用最小化的合成样本复现问题。
- 新增前端或 BAML 特征须校验唯一性。文件变更先预检并核对原件和输出摘要，覆盖备份损坏、外部编辑、文件缺失和写入中断后的重试场景。
- 新增服务或文件移除规则前，核对核心文件（尤其是 `MiSmartShareDLL.dll`）的 PE 静态导入表。保留核心互联排除项。离线用例应验证同级无关目录和系统状态保持不变。
- 区分服务缺失、禁用、查询失败和待重启。查询服务时即便 `sc qc` 成功也须交叉核查注册表 `DeleteFlag` 并拒收含 `DeleteFlag=1` 的 `.reg` 备份。依赖状态未知时不要据此删改依赖或停止运行中的核心服务。应用与还原前置系统预检必须保持只读并在任何文件写入前中止；同卷保险箱还原目录须以初始化空 `ACL` + `UNPROTECTED_DACL_SECURITY_INFORMATION`（严禁 `NULL` DACL）恢复父目录继承权限。服务和任务变更先记录意图，再核对结果。覆盖执行到一半直接还原、还原中断后重试及同名任务被外部重建。
- 保险箱要核对 `source_version`、路径和重解析点。永久操作需单独确认，覆盖清单变化、文件占用及部分成功后的状态记录。

## 适配 6.0.x 新版本提示

- **前端 (`web_a2.rs`)**：`6.0.2.30` 的规则位于 `src/patches/web_a2/v60230.rs`，原件校验还涉及 `src/infra/file_plan.rs`。若新版本重新混淆了 `main.js` 局部变量名，请更新特征常量并确保 `node --check` 语法校验通过；A1 外挂（`bettermipc.css` / `bettermipc.js`）优先使用 `data-value`、稳定类名前缀与中文文案匹配，通常无需改动。
- **控制中心与托管壳 (`wpf_a3.rs`)**：若新版本变更了 `mainviewpage.baml` 或 `controlcenterwindow.baml` 中的卡片高度/绑定字节，请确保等长替换或校验 BAML 完整记录平衡后再提交。
