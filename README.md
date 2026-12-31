# SkillGuard

轻量级 **Skill 安全检测与防护工具**，参考 [anthropics/skills PR #83](https://github.com/anthropics/skills/pull/83) 的检测思路，适配 macOS / Windows，单文件零第三方依赖（发布二进制仅需系统 Python 运行脚本模式）。

当前发布版本：**v0.0.1**（macOS 与 Windows 安装包统一版本）。

## 功能特性

- **执行前检测**：调用 Skill 或执行其脚本前自动扫描，快速给出安全 / 注意 / 危险判定
- **Skill Vetter**：0-100 风险评分、能力清单（命令执行、联网、外传、凭据、持久化、隐私、提示词、混淆、破坏、供应链）、外部域名与可疑外传域名识别
- **插件化防护**：一条 `plugin install` 接入 Trae / WorkBuddy / CodeBuddy / Claude Code，通过 PreToolUse Hook 核查：
  - 危险：阻止操作（退出码 2）并弹窗警告
  - 注意：弹窗提醒并由宿主询问是否继续
  - 安全：静默放行
- **按需守护**：无常驻开机启动项；Hook 触发时按需拉起守护进程，连续约 10 秒检测不到 Trae / WorkBuddy 等宿主后自动退出
- **自适应策略**：连续确认自动信任、频繁拦截自动升级严格模式、误报豁免、静默规则；状态保存在 `~/.skillguard/policy.json`
- **自动进化**：定期学习 anthropics/skills PR #83 的检测思路，候选规则需通过编译与误报校验后生效
- **跨平台**：macOS 通用二进制（x86_64 + arm64）；Windows 一键 `install.bat`，无需管理员权限

## 下载安装 v0.0.1

前往 Releases 页面下载：

- **macOS**：`SkillGuard-v0.0.1-macOS-universal.pkg`（通用二进制）
- **Windows**：`SkillGuard-v0.0.1-Windows.zip`（解压后双击 `install.bat`）

安装后命令位于 `/usr/local/bin/skillguard`（macOS）或 `%LOCALAPPDATA%\Programs\SkillGuard`（Windows）。

## 快速开始

    skillguard vet ./my-skill         # Vetter 审查：评分、能力清单与结论
    skillguard scan ./my-skill        # 规则扫描
    skillguard run -- python3 ./my-skill/scripts/main.py   # 执行前检测，危险时阻止
    skillguard plugin install         # 接入 Trae / WorkBuddy 等工具
    skillguard plugin status          # 查看钩子、守护与策略状态
    skillguard policy show           # 查看自适应策略
    skillguard evolve status          # 查看 PR #83 学习状态
    skillguard guard --once           # 手动执行一次巡检

退出码：`0` 安全 · `1` 注意（需复核/已取消）· `2` 危险（已阻止）· `3` 参数或路径错误

## 测试截图

v0.0.1 真实测试截图（位于 tests/screenshots/，随仓库一起发布）：

![Vetter 危险检测](tests/screenshots/01-vet-danger.png)

![Hook 拦截与弹窗提醒](tests/screenshots/02-hook-blocked-popup.png)

![安全与危险 Skill 扫描对比](tests/screenshots/03-scan-safe-vs-danger.png)

## 目录结构

    skillguard.py                 主程序（单文件，仅标准库）
    tests/screenshots/            v0.0.1 测试截图（Vetter / Hook 拦截 / 扫描对比）
    release/v0.0.1/               本地构建的 v0.0.1 安装包（不提交仓库，随 Release 上传）
    LICENSE / README.md / .gitignore

## 安全与隐私

- 所有检测与策略数据仅保存在本机 `~/.skillguard/`
- 自动进化仅访问 GitHub API 获取 PR #83 的检测思路文件，不读取用户 Skill 内容外传
- 发布脚本的 Token 仅在内存中使用，不写入配置、日志或 git 远端
- 弹窗提醒可通过 `SKILLGUARD_NO_POPUP=1` 关闭

## 许可证

MIT License，详见 [LICENSE](LICENSE)。
