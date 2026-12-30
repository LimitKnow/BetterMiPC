# 贡献指南 (Contributing)

欢迎提交 Issue 或 Pull Request 帮助适配小米电脑管家 6.0.x 后续版本或优化界面样式。

## 开发与校验要求

使用 Windows x64、Rust `1.100.0`（Edition 2024）和 MSVC 工具链。提交前运行常规检查。

```powershell
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
```

常规测试使用临时文件和模拟器，个别 Windows 测试会只读查询本机状态。需要真实安装或样本的测试标为 `ignored`。请分别报告通过、失败和跳过的数量。

验证旧版真实样本时，可设置 `BETTERMIPC_SAMPLE_60039` 指向独立解包的 `6.0.0.39` 版本目录（2710 个文件），未设置时测试读取本机已登记的 `6.0.0.39` 安装。准备测试要求的 `dist/index.html`、`dist/static/js/main.js` 和 `XiaomiPCManager.dll` 原始基线；`tests/file_cases.rs` 的真实副本用例优先读取 `C:\Program Files\MI\XiaomiPCManager\6.0.0.39` 下各原件旁的 `.orig.bak`，若目录未打过补丁且不存在 `.bettermipc-patches.json`，也可直接读取原版文件。不要为凑齐样本覆盖现有备份或把修改后的文件当成原件。

新版测试使用 `BETTERMIPC_SAMPLE_60230` / `BETTERMIPC_SAMPLE_60247` 分别指向已验签安装包解出的原始版本目录（`6.0.2.47` 目录含 2723 个文件）。保留原目录结构，目录名须分别为 `6.0.2.30` / `6.0.2.47`，与本机实际安装分开，并各自放在独立父目录中。除三份补丁原件外，请按测试需要准备主程序、剪贴板、OSD 两个程序、`MiSmartShare` 核心文件、`MiDeviceService` 相关文件与 `Plugins\data` 原始静态文件；`6.0.2.47` 的后台优化、OSD 静默与半移入恢复用例还依赖对应原件摘要。Node.js 用于语法检查和模拟顶栏测试，不运行厂商脚本。

```powershell
$env:BETTERMIPC_SAMPLE_60039 = 'D:\MiPC-copy\6.0.0.39'   # 示例路径，请替换为实际独立解包目录
$env:BETTERMIPC_SAMPLE_60230 = 'D:\MiPC-copy\6.0.2.30'   # 示例路径，请替换为实际独立副本
$env:BETTERMIPC_SAMPLE_60247 = 'D:\MiPC-copy\6.0.2.47'
node --test tests/header_actions.cjs
cargo test --locked --test real_6_0_0_39_verification -- --ignored
cargo test --locked --test real_6_0_2_30_verification -- --ignored
cargo test --locked --test real_6_0_2_47_verification -- --ignored
cargo test --locked --test upgrade_cases -- --ignored

# 仅当所需版本样本与已登记安装均就绪时执行
cargo test --locked --all-targets -- --include-ignored
```

真实文件用例在副本或内存中验证补丁；`6.0.2.30` 仅使用关键文件样本，`6.0.0.39`（2710 个文件）与 `6.0.2.47`（2723 个文件）独立解包原始样本覆盖逐文件还原。完整验证范围、样本限制与已知未测项见[README 验证范围](README.md#验证范围)；请按该范围如实说明覆盖情况，不要将未验证项目写为已实机确认。

## 提交前隐私核对

- 推送前逐一检查每个待推提交和附注标签：核对作者、提交者、标签人的姓名与邮箱，检查提交说明、改动路径与完整差异，不要只看最新提交；发现意外信息应先修正本地历史再推送。
- 官方 GitHub noreply 邮箱（示例格式：`ID+USERNAME@users.noreply.github.com`）可隐藏提交与标签中的私人邮箱，但公开账号、用户名、头像和贡献记录仍然可见，也不会自动改写已公开的历史；不能保证匿名。
- 对每个待推提交检查路径、隐私与密钥：禁止提交账号密码、令牌、Cookie、登录信息、私钥、个人路径与用户名、真实设备或机器信息、SID、IP/MAC、真实日志、本机证据路径、保险箱、升级快照及厂商二进制；同时查看二进制和构建产物的文件路径与内嵌路径，不要提交 `target/`、安装包或非预期的 `dist/` 改动。
- 提交、Issue、PR、文档、测试和截图中禁止写入任何真实设备信息、私人标识或本机证据路径；截图与排障材料分享前请按[安全与隐私说明](SECURITY.md)脱敏，不要上传完整保险箱、升级快照或原始日志。

## 代码与数据保护

- 不提交厂商二进制文件、图标、受版权保护的资源、原始日志、保险箱、个人信息或凭据。使用最小化的合成样本复现问题。
- 新增前端或 BAML 特征须校验唯一性。文件变更先预检并核对原件和输出摘要，覆盖备份损坏、外部编辑、文件缺失和写入中断后的重试场景。
- 新增服务或文件移除规则前，核对核心文件（尤其是 `MiSmartShareDLL.dll`）的 PE 静态导入表。保留核心互联排除项。离线用例应验证同级无关目录和系统状态保持不变。
- 区分服务缺失、禁用、查询失败和待重启。查询服务时即便 `sc qc` 成功也须交叉核查注册表 `DeleteFlag` 并拒收含 `DeleteFlag=1` 的 `.reg` 备份。依赖状态未知时不要据此删改依赖或停止运行中的核心服务。应用与还原前置系统预检必须保持只读并在任何文件写入前中止；同卷保险箱还原目录须以初始化空 `ACL` + `UNPROTECTED_DACL_SECURITY_INFORMATION`（严禁 `NULL` DACL）恢复父目录继承权限。服务和任务变更先记录意图，再核对结果。覆盖执行到一半直接还原、还原中断后重试及同名任务被外部重建。
- 保险箱要核对 `source_version`、路径和重解析点。永久操作需单独确认，覆盖清单变化、文件占用及部分成功后的状态记录。
- 后台优化只允许操作受控名单（`XiaomiPcHost.exe`、`Plugins\PluginGesture.dll`、`MiRemoteDeskService`、`AIService` 与 OSD 静默状态），禁止触碰核心服务与互联文件。`XiaomiPcHost.exe` / `Plugins\PluginGesture.dll` 仅在本机模式核验发布者签名，离线 `--files-only` 副本不验签；服务停用/恢复前须核验路径与发布者签名，保留原启动类型、`DelayedAutostart` 与运行态，外部修改、依赖方、内核驱动或待删态一律拒绝覆盖。`OSD 静默兼容` 必须保持 fail-closed，先原子落盘当前用户 HKCU 原值备份再写入 `0`，还原时恢复原值（含原键/值缺失）并读回复核；不得弱化门禁或将未知当作正常，该功能不关闭监控线程，也不是零进程方案。`Plugins\data` 半移入恢复只按已核实静态文件摘要补缺失、绝不覆盖现用 `rubbish.db`。升级配置迁移不得自动迁移后台优化五开关等敏感优化，须由用例持续锁定默认关闭。退托盘自动回收为独立会话开关，首次默认关闭，不写入配置或 `background_opt_state.json`，已有监听重开窗口仍可管理；不得安装自启、计划任务、服务或持久化路径；监听仅在已登记本机安装且当前会话唯一已核验主进程时启动，`status` 与 `stop` 不依赖管家正在运行，仅本机应用或还原前先停止监听；必须保持事件驱动、先见真实主窗且稳定隐藏 10 秒后每周期仅一次 `EmptyWorkingSet`、重开立即取消、最小化与可见浮窗阻断、PID 复用防护，不得放宽门禁。发布产物保留管理员权限清单，启动时会请求 UAC。

## 适配 6.0.x 新版本提示

- **版本名单与原件校验**：受支持版本集中在 `src/infra/process.rs` 与 `src/infra/file_plan.rs`。`6.0.2.30` / `6.0.2.47` 的入口 HTML、主脚本与管家 DLL 均按精确长度与 SHA-256 校验，未知版本必须零写入阻断；不要把不同版本或不同构建的原件放进接受的基线。
- **前端 (`web_a2.rs`)**：`6.0.2.30` / `6.0.2.47` 的规则分别位于 `src/patches/web_a2/v60230.rs` 与 `v60247.rs`。若新版本重新混淆了 `main.js` 局部变量名，请更新特征常量并确保 `node --check` 语法校验通过；A1 外挂（`bettermipc.css` / `bettermipc.js`）优先使用 `data-value`、稳定类名前缀与中文文案匹配，通常无需改动。
- **控制中心与托管壳 (`wpf_a3.rs`)**：若新版本变更了 `mainviewpage.baml` 或 `controlcenterwindow.baml` 中的卡片高度/绑定字节，请确保等长替换或校验 BAML 完整记录平衡后再提交。
- **后台优化与运行时模块**：新增优化项须同步 `src/patches/background_opt.rs` 的受控白名单、状态/WAL 对账、预检、清空保护与回归用例；`src/patches/osd_quiet.rs` 的版本/哈希/签名/会话门禁与失败路径不得放宽；`src/ops/runtime/model.rs` 的窗口隐藏与进程身份门禁须保持保守，未知即跳过或拒绝。自动回收监听的单实例互斥、快速停止事件、跨进程回收锁与共享内存状态区须校验监听进程存活与 PID/启动时间且不落盘；GUI 后台优化页的自动回收开关作为第 8 项首次默认关闭，已有监听重开窗口仍可管理，不改动五个持久开关、现有预设或 `SlimmerConfig`。
