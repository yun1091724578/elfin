# 变更记录

## 未发布

### 使用变化

- CLI 新增 `--access` 四档访问控制。可在会话中通过 `/permissions` 切换，用 `/permissions save` 保存项目选择和授权目录。详见[访问档位与审批模式](docs/cli-reference.md)。
- 新增 `web@1` 插件，提供 `web_search` 和 `web_fetch`。可用 `--no-web` 关闭。
- 交互终端显示长任务的等待时间、后台进程状态和最近收到的输出量。普通 CLI 将进度写入 stderr，`--json` 保留原有事件格式。

### 修复

- 权限切换会校验实际执行状态。更新失败时尝试回滚，回滚失败时阻止继续执行并避免重复报错。
- 后台轮询会为读取输出和返回结果预留时间，减少长等待与外层调用同时超时的情况。
- 修复 Windows 控制台代码页影响终端清理测试的问题。测试直接向标准输出写入 UTF-8 字节。
- 更新 Tokio 和 serde_json，修复依赖检查报告的安全问题。

### 升级提示

- Windows GNU 源码构建请先按[构建指南](docs/release.md)准备 Rust LLVM 工具和依赖缓存。
- 将 `elfin` 和 `elfin-tools-worker` 一起升级。自定义工具服务需实现 `ToolsContract::release_session` 并支持执行作用域，见[集成说明](CONTRIBUTING.md)。
