# SFguard v1.3.5 人工检验清单

生成时间：2026-12-10 20:30　作者：SiberianFores

## 一、包位置与指纹

| 位置 | 路径 |
|---|---|
| 工作区 | `C:\Users\78102\Documents\deepseek-harness\default-workspace\sfguard-build\SFguard-v1.3.5.zip` |
| 仓库根 | `C:\Users\78102\OneDrive\문서\GitHub\Virus protection tool for DDU infections\SFguard-v1.3.5.zip` |
| 桌面 | `C:\Users\78102\Desktop\SFguard-v1.3.5.zip` |

```
SHA-256  604489652D6CEDBA33F82EBC97EEBE6EF1EEC53FA847C331C1E2F2CCFBC67C6E
大小     11,049,175 字节（39 个条目）
```

校验命令：

```powershell
Get-FileHash .\SFguard-v1.3.5.zip -Algorithm SHA256
```

## 二、包内结构（39 项）

```
SFguard-v1.3.5/
  SFguard.exe                  ← 主程序（1.3.5.0）
  更新日志.md                   ← 顶部新增 v1.3.5 条目
  使用说明.md / README.md / 原创声明.md / ORIGINALITY-STATEMENT.md
  IoC清单.json                 ← 新增 remote_access 段
  校验和.txt                    ← 38 个文件的 SHA-256
  Run-SFguard.bat / LICENSE.md / 中毒自查与上报指南.md / 无法访问或下载解决工具.md
  界面截图*.png（4 张）
  生成校验信息.ps1
  源码/                         ← 完整源码（可复现构建）
    main.py / build.ps1 / version_info.txt / assets/
    sfguard/{ioc,scanner,guardcheck,fixer,gui,...}.py
```

## 三、快速核验（5 分钟）

1. **解压**到任意目录；
2. 打开 `SFguard.exe` 属性 → 详细信息，确认：
   - 文件版本 `1.3.5.0`
   - 产品版本 `1.3.5.0`
3. 命令行运行：
   ```
   SFguard.exe --selftest
   ```
   应输出「自检全部通过」，共 35 项。
4. 打开 `校验和.txt`，用 `Get-FileHash` 抽查 `SFguard.exe` 是否一致。
5. 打开 `更新日志.md`，确认第一条是 **v1.3.5（2026-12-10）**。

## 四、代码核验点（与 v1.3.4 的差异）

本次只改了 3 个 Python 文件、版本号与文档，**`gui.py` 未改动**：

| 文件 | 变化 |
|---|---|
| `sfguard/ioc.py` | 新增 `SCREENCONNECT_PORT=8041`、`BAD_IPS=("198.23.185.44",)`、`BAD_SERVICE_NAMES=("14.16.27012.6",)`、`DISGUISED_RUNTIME_DIR="Microsoft Visual C++ 2017"`；`BAD_DOMAINS` 加 `442.bot-ports.com` / `bot-ports.com`；`SUSPICIOUS_PATH_PATTERNS` 加 `\microsoft visual c++ 2017\` |
| `sfguard/scanner.py` | 服务检查新增 ScreenConnect 判定；新增 `_check_screenconnect()`（目录检查）；网络检查新增 8041 / 198.23.185.44 外连判定；任务 XML 关键词新增 `screenconnect`/`bot-ports`/`8041` |
| `sfguard/guardcheck.py` | 服务落点检查新增 ScreenConnect 判定（服务名、路径、版本号伪装）；新增伪装目录残留检查 |
| `sfguard/__init__.py` | `APP_VERSION = "1.3.5"` |
| `源码/version_info.txt` | 1.3.5.0 |
| `更新日志.md` / `README.md` / `IoC清单.json` | 新增本次事件记录与 IoC |

> 注意：**没有**加入"下载目录出现 ddu-* 就告警"的规则（DDU 版本更新频繁，按你的要求不加）。

## 五、功能检验（建议在虚拟机或确认可回滚的环境做）

### 用例 1：伪装服务应被判定为严重

```powershell
# 1) 造一个假的伪装目录与文件（0 字节即可）
$d = "C:\Program Files (x86)\Microsoft Visual C++ 2017"
New-Item -ItemType Directory -Force -Path $d | Out-Null
New-Item -ItemType File -Force -Path "$d\ScreenConnect.ClientService.exe" | Out-Null

# 2) 注册一个伪装成版本号的服务
sc.exe create 14.16.27012.6 binPath= "$d\ScreenConnect.ClientService.exe" start= auto

# 3) 运行 SFguard，开始安全检查
#    预期：出现 critical「发现 ScreenConnect 远程控制后门服务「14.16.27012.6」」
#          或「发现伪装成 VC++ 运行库的远程控制目录」
#    一键修复预期：服务被停止并禁用 + 目录被移入隔离区
```

清理测试残留：

```powershell
sc.exe delete 14.16.27012.6
Remove-Item "C:\Program Files (x86)\Microsoft Visual C++ 2017" -Recurse -Force
```

### 用例 2：正常服务不应误报

扫描结果中 NVIDIA、Defender、OneDrive 相关服务不应出现"ScreenConnect"或"伪装目录"告警。

### 用例 3：目录兜底（不依赖文件名）

把上面目录里的 exe 改名成 `RuntimeBroker.exe`，再扫描，仍应命中"伪装目录"（因为该目录出现任何 exe/dll 都会被判定）。

## 六、已知边界

- 若攻击者把 ScreenConnect 装到**别的目录**、且服务名不含版本号样式，则依赖"镜像含 screenconnect"这一条；改名又换目录的组合需要靠外连 8041 或哈希库补充。
- 外连判定依赖运行时 `netstat` 快照，需在连接建立时扫描才命中。
- 本包只针对**本次事件特征**，不替代杀毒软件全盘扫描。

## 七、如需我继续

- 要对比 v1.3.4 与 v1.3.5 的逐行 diff：告诉我，我可以生成 patch 文件；
- 要 GitHub Release 的发布说明（Markdown）：可直接把 `更新日志.md` 的 v1.3.5 段落贴过去；
- 要调整判定强度（例如把"目录出现任何 exe"从 critical 降为 high）也可以改。
