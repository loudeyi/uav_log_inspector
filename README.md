# UAV 日志查错工具 2.0

参照 **klogg** 极简上下分栏设计，底层直接复用 **GNU `grep` / `ripgrep`** 极速检索与官方 **`Drain3`** 模板稀有度聚类。代码相比 1.0 瘦身约 85%，只保留最实用的核心功能。

## 启动方式

```bash
# 图形界面（支持直接拖入文件夹或 .zip 压缩包，拖入后自动检错）
/home/hzh/hzh/工具/uav_log_inspector/run.sh

# 启动时直接打开
/home/hzh/hzh/工具/uav_log_inspector/run.sh "/path/to/log_dir_or_zip"

# 命令行分析 / 检索 / 缓存管理
./run.sh --analyze "/path/to/uav.zip"
./run.sh --search "/path/to/uav.zip" --module app_planner --query "RTL|TR360" --regex
./run.sh --cache-info
./run.sh --clear-cache
```

## 核心特性

- **极简 2+1 布局**：左侧可折叠模块树 + 上半区原始日志上下文（仿 klogg）+ 下半区唯一结果区（一键切换 `异常列表` / `查找结果`）+ 底部大字详析条（默认 `13pt`，支持 `A-/A+` 及 `Ctrl + 滚轮` 缩放并记住偏好）。
- **快捷键**：`Ctrl+F` 聚焦统一搜索、`F8` / `Shift+F8` 在异常间上下跳转、`Ctrl+G` 跳转行号、`Ctrl + 滚轮` 缩放日志或详情字号。
- **动态零硬编码**：自动识别 `app_brain`、`app_planner`、`app_fpv`、`app_forward_video`、`sr75_can`、`snapshot` 及任意新增模块目录（含外层日期目录与嵌套诊断包 `*diagnostics*.tar.gz`）。
- **严格 1 GiB LRU 缓存**：`.zip` 仅解压文本日志到 `~/.cache/uav_log_inspector`，超 1 GiB 自动优先清理最早访问的早期日志。
- **开源内核**：
  - 检索：自动优先调用 `rg`，未安装时使用系统 GNU `grep -a -n -H`。
  - 突兀异常：官方 `drain3.TemplateMiner`（按 `ERR`/`WARN`/`OTHER` 分桶 + 掩码去重加速，不会把 `INFO success` 和 `ERROR failed` 混在一起）。
  - 规则配置见 `config/rules.yaml`。
