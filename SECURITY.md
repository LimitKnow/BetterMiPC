# 安全与隐私说明 (Security Policy)

## 1. 隐私与网络行为承诺

- **100% 本地离线运行**：本工具源码中不包含任何 HTTP/HTTPS 客户端、Socket 网络通信、遥测上报或自动联网检查更新逻辑。
- **不收集任何用户数据**：不读取、不上传您的账号信息、设备标识、剪贴板内容或系统日志。
- **可复现离线构建**：仓库内附带完整的 `Cargo.lock`，支持通过 `cargo build --release --locked` 进行透明、可复现的本地编译，并通过 `SHA256SUMS.txt` 核验二进制完整性。

## 2. 内置安全护栏

1. **不可变首次基线备份**：对 `dist/index.html`、`dist/static/js/main.js`、`XiaomiPCManager.dll` 首次修改前自动保存 `.orig.bak`，后续所有重复应用与模式切换均只读取 `.orig.bak`，绝不覆盖原始文件。
2. **唯一特征校验**：所有前端字符串替换与 BAML 字节替换均强制要求全文件**唯一命中（count == 1）**，0 处或多处命中时立即报错中止，避免跨版本误改。
3. **ECMA-335 返回类型校验**：对 `.NET 8` 方法注入 IL 桩前，解析 `#Blob` 方法签名校验返回类型（`Void` / `Bool` / `Task`），防止堆栈不平衡或异步任务空引用崩溃。
4. **核心互联硬编码白名单与安全修复护栏**：在执行服务停止/删除、注册表服务键改写/删除、IFEO 拦截与文件移出前，运行时强制校验 `PROTECTED_SERVICES` 与 `PROTECTED_RELATIVE_FILES`，拒绝触碰妙享桌面、小米互传、跨端剪贴板及 `MiSmartShareDLL.dll` 的任何静态导入 DLL。执行 `micont_service` 互联修复前强制校验目标 `MiSmartShare\micont_service.exe` 为非符号链接/非 NTFS 重解析点的常规文件，仅执行 `sc create` / `sc config` / `sc failure` / `sc start`，绝不删除任何受保护服务注册表键（若处于待重启态则直接中止并提示重启）。
5. **分组门禁、注册表一致性检查、写前日志（WAL）与失败状态保留**：B2/B1 分组在 `sc qc` 返回 `1060` 时同步核查 `HKLM\SYSTEM\CurrentControlSet\Services\<svc>` 注册表键，精确区分「确认不存在」「待重启注册表残留（`RegistryOnly`）」「待删（`DeleteFlag`）」与「查询失败」；完成全组 `.reg` / UTF-16LE+BOM `.xml` 备份验证后才停服/删除，仅确认实际删除（非待删/失败）后才移出同组文件，且暂跳过无回滚路径的 `pnputil` 驱动存储卸载；每次变更与还原均先落盘写前日志并通过 `ReplaceFileW` 同卷覆盖替换，配合 GUI/CLI 跨进程互斥锁确保强退重启后可对账重试不丢记录、不重复执行。
6. **管理员信任边界加固**：所有系统命令严格通过 `GetSystemDirectoryW` 解析 `%SystemRoot%\System32\*.exe` 绝对路径执行；隔离保险箱拒绝符号链接/NTFS 重解析点并在管理员权限下加固为仅 `SYSTEM` / `Administrators` 可写 DACL；还原路径禁止目录穿越；`.reg` 校验全部节头仅属于目标服务键、`.xml` 拒绝 `DOCTYPE`/`ENTITY` 与编码冲突。
7. **发布产物路径脱敏**：Release 编译启用 `--remap-path-prefix`（`CARGO_ENCODED_RUSTFLAGS`）剥离构建机用户目录与 Cargo 缓存路径，并在打包前执行二进制字节扫描门禁确保 0 宿主机路径泄露。

## 3. 安全问题反馈

如果您在源码或补丁逻辑中发现安全缺陷、权限提升风险或潜在数据损坏问题，请勿直接公开传播恶意利用方式，建议通过仓库 Issue（标记 Security）或私密安全通告渠道（GitHub Security Advisories）提交复现步骤与环境版本，维护者将尽快核实并修复。
