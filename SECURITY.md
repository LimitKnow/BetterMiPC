# 安全与隐私说明 (Security Policy)

## 1. 隐私与网络行为承诺

- **100% 本地离线运行**：本工具源码中不包含任何 HTTP/HTTPS 客户端、Socket 网络通信、遥测上报或自动联网检查更新逻辑。
- **不收集任何用户数据**：不读取、不上传您的账号信息、设备标识、剪贴板内容或无关系统日志；可选启用的 `\BetterMiPC_ContinuityLogonGuard` 仅在本地按当前 `micont_service` PID 及进程启动时间对 `C:\ProgramData\MI\Lyra\Log\micont_service_micont_*.log` 执行只读关键字匹配（识别 `account_id=0000` / 区域超时），绝不提取隐私字段或传出本机。
- **可复现离线构建**：仓库内附带完整的 `Cargo.lock`，支持通过 `cargo build --release --locked` 进行透明、可复现的本地编译，并通过 `SHA256SUMS.txt` 核验二进制完整性。

## 2. 内置安全护栏

1. **不可变首次基线备份与归属校验**：对 `dist/index.html`、`dist/static/js/main.js`、`XiaomiPCManager.dll` 首次修改前自动保存 `.orig.bak`，后续所有重复应用与模式切换均只读取 `.orig.bak`，绝不覆盖原始文件；A2 检测与还原会比对特征差异确认自身修改归属，避免误覆盖第三方改动过的脚本。
2. **唯一特征校验**：所有前端字符串替换与 BAML 字节替换均强制要求全文件**唯一命中（count == 1）**，0 处或多处命中时立即报错中止，避免跨版本误改。
3. **ECMA-335 返回类型校验**：对 `.NET 8` 方法注入 IL 桩前，解析 `#Blob` 方法签名校验返回类型（`Void` / `Bool` / `Task`），防止堆栈不平衡或异步任务空引用崩溃。
4. **核心互联硬编码白名单与安全修复护栏**：在执行服务停止/删除、注册表服务键改写/删除、IFEO 拦截与文件移出前，运行时强制校验 `PROTECTED_SERVICES` 与 `PROTECTED_RELATIVE_FILES`，拒绝触碰妙享桌面、小米互传、跨端剪贴板及 `MiSmartShareDLL.dll` 的任何静态导入 DLL。执行 `micont_service` 重建/优化或双层局域网互联修复前强制校验目标 `MiSmartShare\micont_service.exe` 为常规非重解析点文件，绝不删除任何受保护服务注册表键；**当 `MiService` 已禁用（`DISABLED`）或不存在时严禁写入或保留 `depend= MiService` 强依赖**（避免核心服务无法启动），同时记录服务配置归属，还原绝不复活 B1/B2 或外部工具已禁用的服务。
5. **跨版本隔离、冲突保护、写前日志（WAL）与失败保留**：状态文件绑定 `source_version` 并随 WAL 预先落盘，Apply/Revert 前先预检阻止跨版本或缺少来源标记的旧版保险箱自动覆盖新版；保险箱移入先写入独立暂存目录并执行全字节校验，B1 `.disabled` 与保险箱/WAL 检测到同名内容冲突时均停止并保留双方副本；B2/B1 在 `sc qc` 返回 `1060` 时同步核查注册表以处理 `RegistryOnly` 与 `DeleteFlag` 竞态；每次变更与还原均通过 `ReplaceFileW` 同卷原子替换，`purge_vault` 先严校验状态文件与重解析点再删备份并保留永久清理记录，配合 GUI 二次确认锁目标与跨进程互斥锁确保强退后可安全对账。
6. **管理员信任边界加固**：所有系统命令严格通过 `GetSystemDirectoryW` 解析 `%SystemRoot%\System32\*.exe` 绝对路径执行；隔离保险箱拒绝符号链接/NTFS 重解析点并在管理员权限下加固为仅 `SYSTEM` / `Administrators` 可写 DACL；还原路径禁止目录穿越；`.reg` 校验全部节头仅属于目标服务键、`.xml` 拒绝 `DOCTYPE`/`ENTITY` 与编码冲突；`\BetterMiPC_ContinuityLogonGuard` 任务 XML 严格绑定 System32 下 powershell.exe 绝对路径并在内嵌唤醒逻辑中通过 `Global\` 互斥锁与停服前复核防误伤。
7. **发布产物路径脱敏**：Release 编译启用 `--remap-path-prefix`（`CARGO_ENCODED_RUSTFLAGS`）剥离构建机用户目录与 Cargo 缓存路径，并在打包前执行二进制字节扫描门禁确保 0 宿主机路径泄露。

## 3. 安全问题反馈

如果您在源码或补丁逻辑中发现安全缺陷、权限提升风险或潜在数据损坏问题，请勿直接公开传播恶意利用方式，建议通过仓库 Issue（标记 Security）或私密安全通告渠道（GitHub Security Advisories）提交复现步骤与环境版本，维护者将尽快核实并修复。
