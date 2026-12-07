"""中英双语支持：界面文案、分类/等级、报告标题。

默认中文；语言设置保存在数据目录 settings.json，切换后立即生效并持久化。
"""

from __future__ import annotations

import json
import os
import threading

from .util import data_root

SUPPORTED = ("zh", "en")
DEFAULT = "zh"

_lock = threading.Lock()
_lang: str | None = None

# key: (中文, English)
_STRINGS = {
    # 头部
    "app_subtitle": ("系统安全体检", "Security Checkup"),
    "badge_admin": ("● 管理员权限", "● Administrator"),
    "badge_user": ("● 普通权限（只读体检）", "● Standard user (read-only scan)"),
    "badge_elevated": ("已提权", "Elevated"),
    "btn_elevate": ("以管理员身份运行", "Run as administrator"),
    "btn_lang": ("中 / EN", "中 / EN"),

    # 评分
    "score_title": ("安全评分", "Security score"),
    "score_none": ("尚未检查", "Not scanned yet"),
    "score_pending": ("待检查", "Pending"),
    "score_of": ("/ 100", "/ 100"),

    # 主按钮
    "btn_scan": ("🔍  开始安全检查", "🔍  Start scan"),
    "btn_fix_all": ("🛠  一键修复全部问题", "🛠  Fix all issues"),
    "btn_export": ("📄  导出检查报告", "📄  Export report"),
    "btn_quarantine": ("隔离区", "Quarantine"),
    "btn_rundir": ("运行目录", "Data folder"),

    # 环境
    "env_title": ("运行环境", "Environment"),
    "btn_fill": ("补齐", "Fix"),
    "env_admin": ("管理员权限", "Administrator"),
    "env_defender_svc": ("Defender 服务", "Defender service"),
    "env_defender_policy": ("Defender 策略", "Defender policy"),
    "env_exposure": ("外网暴露", "Internet exposure"),
    "env_vault": ("密钥保险库", "Key vault"),
    "status_pending": ("待检测", "Pending"),

    # 标签页
    "tab_overview": ("总览", "Overview"),
    "tab_issues": ("问题列表", "Findings"),
    "tab_env": ("环境自检", "Environment"),
    "tab_log": ("运行日志", "Log"),
    "tab_ioc": ("IoC 数据库", "IoC database"),
    "tab_vault": ("密钥保险库", "Key vault"),

    # 表格
    "col_sev": ("等级", "Severity"),
    "col_cat": ("类别", "Category"),
    "col_title": ("问题", "Issue"),
    "col_status": ("状态", "Status"),
    "col_name": ("检查项", "Check"),
    "col_state": ("状态", "State"),
    "col_detail": ("说明", "Details"),
    "detail_title": ("详情与证据", "Details & evidence"),
    "btn_fix_item": ("修复此项", "Fix this"),

    # 保险库
    "vault_status": ("保险库：{n} 个条目 · {state} · 仅本机 · {path}",
                     "Vault: {n} entries · {state} · local only · {path}"),
    "vault_state_on": ("已加密", "encrypted"),
    "vault_state_off": ("未创建", "not created"),
    "btn_vault_add": ("＋ 添加密钥", "＋ Add key"),
    "btn_vault_check": ("检查泄露", "Check leaks"),
    "btn_vault_remove": ("删除选中", "Remove selected"),
    "btn_vault_open": ("打开目录", "Open folder"),
    "vault_note": (
        "保险库仅保存在本机 %LOCALAPPDATA%\\SFguardVault，使用 Windows DPAPI 按当前用户加密；"
        "不联网、不上传，打包程序目录不会带走它。查杀时会自动排除库中的密钥。",
        "The vault lives only in %LOCALAPPDATA%\\SFguardVault and is encrypted with Windows DPAPI "
        "for the current user. It never goes online, is never uploaded, and is not included when "
        "the program folder is packaged. Keys in the vault are excluded from malware removal."),
    "col_label": ("名称", "Label"),
    "col_kind": ("类型", "Type"),
    "col_value": ("值（掩码）", "Value (masked)"),
    "col_added": ("加入时间", "Added"),

    # 状态栏 / 运行
    "ready": ("就绪", "Ready"),
    "scan_running": ("正在体检……", "Scanning…"),
    "scan_done": ("体检完成：{score} 分（{level}）", "Scan complete: {score}/100 ({level})"),
    "fix_running": ("正在修复……", "Fixing…"),
    "fix_done": ("修复完成：成功 {ok}，失败 {failed}，正在复检……",
                 "Fix complete: {ok} succeeded, {failed} failed. Rescanning…"),
    "env_fixing": ("正在补齐运行环境……", "Repairing environment…"),

    # 等级 / 状态
    "level_safe": ("安全", "Safe"),
    "level_notice": ("注意", "Attention"),
    "level_danger": ("危险", "Danger"),
    "level_severe": ("严重", "Critical"),
    "status_handled": ("已处理", "Resolved"),
    "support_author": ("作者", "Author"),
    "support_tag": ("赞助与联系方式", "Sponsorship & contact"),
    "support_title_short": ("支持作者", "Support the author"),
    "support_title": ("支持作者 · SFguard", "Support the author · SFguard"),
    "status_todo": ("待处理", "Pending"),

    # 总览
    "ov_welcome": (
        "\n  SFguard 正在准备体检……\n\n"
        "  本工具针对「假 DDU 安装包 → 隐藏挖矿木马」及新出现的 Quantus 寄生挖矿：\n"
        "  会检测挖矿端口、外网暴露、密钥窃取痕迹，并提供本地加密的密钥保险库。\n\n"
        "  检查项：进程 · 文件哈希 · 计划任务 · 注册表启动项 · 服务 · WMI ·\n"
        "           Defender 状态与排除项 · hosts · 代理 · 防火墙 · 网络端口 · 密钥\n",
        "\n  SFguard is getting ready…\n\n"
        "  This tool targets the fake-DDU mining trojan and the newer Quantus parasitic\n"
        "  miner: mining ports, internet exposure, key-theft traces, plus a local\n"
        "  encrypted key vault.\n\n"
        "  Checks: processes · file hashes · scheduled tasks · Run keys · services · WMI ·\n"
        "          Defender status/exclusions · hosts · proxy · firewall · ports · keys\n"),
    "ov_done": ("\n  体检完成：{score} 分（{level}）\n", "\n  Scan complete: {score}/100 ({level})\n"),
    "ov_counts": ("  严重 {c}   高危 {h}   中危 {m}   低危 {l}   提示 {i}\n",
                  "  Critical {c}   High {h}   Medium {m}   Low {l}   Info {i}\n"),
    "ov_clean": ("  ✅ 未发现木马残留与系统异常。\n", "  ✅ No malware leftovers or system anomalies found.\n"),
    "ov_clean_tip": ("  建议保持 Defender 实时保护开启并定期更新病毒库。\n",
                     "  Keep Defender real-time protection on and update signatures regularly.\n"),
    "ov_priority": ("  需要优先处理：\n", "  Priority items:\n"),
    "ov_only_low": ("   • 仅有中低风险项，可在「问题列表」中查看。\n",
                    "   • Only low/medium risk items; see the Findings tab.\n"),
    "ov_fix_hint": ("\n  提示：点击左侧「一键修复全部问题」可自动处置；\n"
                    "        修复完成后会自动复检并更新评分。\n",
                    "\n  Tip: use “Fix all issues” on the left; the app rescans automatically\n"
                    "       and refreshes the score when done.\n"),
    "ov_stats": ("  扫描：进程 {p} · 任务 {t} · 服务 {s} · 文件 {f}（哈希 {h}）· {sec} 秒\n",
                 "  Scan: {p} processes · {t} tasks · {s} services · {f} files ({h} hashed) · {sec}s\n"),
    "ov_time": ("  时间：{time}\n", "  Time: {time}\n"),
}

_CATEGORY = {
    "进程": "Process",
    "文件": "File",
    "持久化": "Persistence",
    "防御": "Defense",
    "网络": "Network",
    "残留": "Residue",
    "环境": "Environment",
    "密钥": "Key",
}

_SEVERITY = {
    "critical": ("严重", "Critical"),
    "high": ("高危", "High"),
    "medium": ("中危", "Medium"),
    "low": ("低危", "Low"),
    "info": ("提示", "Info"),
}

# 生成式文案的常见句式（英文渲染用）
_TEXT_RULES = [
    (r"发现已知恶意进程 (.+?) \(PID (\d+)\)", r"Known malicious process \1 (PID \2)"),
    (r"进程命令行含挖矿特征 \(PID (\d+)\)", r"Mining command line detected (PID \1)"),
    (r"进程从系统伪装目录运行 \(PID (\d+)\)", r"Process running from a masquerading folder (PID \1)"),
    (r"系统组件名出现在非系统目录 \(PID (\d+)\)", r"System component name outside System32 (PID \1)"),
    (r"发现挖矿程序进程 (.+?)（(\d+) 个实例）", r"Mining process found: \1 (\2 instances)"),
    (r"发现恶意计划任务「(.+?)」", r"Malicious scheduled task “\1”"),
    (r"计划任务包含木马特征「(.+?)」", r"Scheduled task with malware indicators “\1”"),
    (r"高频自启任务从可疑目录运行「(.+?)」", r"High-frequency autostart from a suspicious folder “\1”"),
    (r"可疑开机启动项 (.+?)（(.+?)）", r"Suspicious startup entry \1 (\2)"),
    (r"启动目录快捷方式指向可疑目录", "Startup shortcut points to a suspicious folder"),
    (r"可疑系统服务 (.+)", r"Suspicious service \1"),
    (r"发现可疑 WMI 永久事件订阅 (.+)", r"Suspicious WMI permanent subscription \1"),
    (r"映像劫持：(.+?) 的调试器被替换", r"Image hijack: debugger replaced for \1"),
    (r"Winlogon (.+?) 被篡改", r"Winlogon \1 tampered"),
    (r"AppInit_DLLs 已启用并注入 DLL", "AppInit_DLLs enabled with injected DLLs"),
    (r"无法读取 Defender 状态", "Cannot read Defender status"),
    (r"Microsoft Defender 反病毒服务未运行", "Microsoft Defender antivirus service is not running"),
    (r"Defender 实时保护已关闭", "Defender real-time protection is off"),
    (r"Defender 病毒库已 (\d+) 天未更新", r"Defender signatures are \1 days old"),
    (r"Defender 存在高危排除项", "High-risk Defender exclusions found"),
    (r"Defender 策略注册表被写入排除项", "Defender policy exclusions injected"),
    (r"Defender 被策略强制关闭", "Defender disabled by policy"),
    (r"UAC 提权提示已被关闭", "UAC elevation prompts disabled"),
    (r"UAC 安全桌面被关闭", "UAC secure desktop disabled"),
    (r"hosts 文件存在可疑条目", "Suspicious hosts entries"),
    (r"系统代理指向已失效的本地端口", "System proxy points to a dead local port"),
    (r"防火墙规则引用了可疑目录程序", "Firewall rule references a suspicious program"),
    (r"本机监听木马专用端口 (\d+)", r"Local trojan port \1 is listening"),
    (r"可疑进程外连矿池端口 (\d+)", r"Suspicious process connects to mining port \1"),
    (r"本机在挖矿端口 (\d+) 上监听（(.+?)）", r"Listening on mining port \1 (\2)"),
    (r"连接到挖矿端口 (\d+)（(.+?)）", r"Connected to mining port \1 (\2)"),
    (r"DNS 缓存中存在矿池/Quantus 域名（(\d+) 个）", r"Mining/Quantus domains in DNS cache (\1)"),
    (r"历史连接记录：曾连接挖矿端口 (\d+)（(.+?)）", r"History: previously connected to mining port \1 (\2)"),
    (r"环境存在外网暴露风险（(.+?)）", r"Internet exposure risk (\1)"),
    (r"发现木马载荷目录 (.+)", r"Malware payload folder \1"),
    (r"ProgramData 下发现随机命名目录 (.+)", r"Randomly named folder under ProgramData: \1"),
    (r"Caches 下发现八位随机子目录 (.+)", r"8-hex random folder under Caches: \1"),
    (r"发现木马配置特征文件（.src/.o/.p/wsc）", "Malware config artifacts (.src/.o/.p/wsc)"),
    (r"文件哈希命中已知恶意样本：(.+)", r"Known malicious sample hash: \1"),
    (r"可疑文件（不在已知哈希库）：(.+)", r"Suspicious file (not in hash DB): \1"),
    (r"发现假 DDU 投毒包内的安装器", "Installer from a fake-DDU package"),
    (r"下载目录存在假 DDU 安装包：(.+)", r"Fake DDU package in Downloads: \1"),
    (r"发现 WinRing0x64.sys 内核漏洞驱动", "WinRing0x64.sys vulnerable driver found"),
    (r"Defender 历史检测记录：(.+)", r"Defender detection history: \1"),
    (r"保险库无法解密", "Vault cannot be decrypted"),
    (r"未启用虚拟保险库", "Key vault is not enabled"),
    (r"程序目录中发现保险库副本，打包会一起带走", "Vault copy inside the program folder (would be packaged)"),
    (r"保险库密钥出现在明文文件中（(\d+) 处）", r"Vault key found in plaintext files (\1)"),
    (r"密钥出现在 (\d+) 个进程的命令行中", r"Key appears in \1 process command lines"),
    (r"含保险库密钥，已排除查杀：(.+)", r"Excluded from scan (contains a vault key): \1"),
    (r"虚拟保险库已启用：(\d+) 个条目（DPAPI 加密，仅本机）",
     r"Key vault enabled: \1 entries (DPAPI, local only)"),
    (r"该进程名属于本次「假 DDU」木马家族（本地代理或改名矿工内核）。",
     "This process name belongs to the fake-DDU family (local proxy or renamed miner)."),
    (r"命中特征：(.+)", r"Matched indicator: \1"),
    (r"任务动作/参数命中 IoC：(.+)", r"Task action/arguments match IoC: \1"),
    (r"当前外泄的是钱包\*\*地址\*\*，属于公开信息，被看到不会直接损失资产；"
     r"但私钥/助记词一旦明文保存务必尽快清理。",
     "The leaked value is a wallet address (public); exposing it does not directly "
     "lose funds, but private keys or seed phrases in plaintext must be cleaned up."),
]


# --------------------------------------------------------------------------- 语言状态

def settings_path() -> str:
    return os.path.join(data_root(), "settings.json")


def load_lang() -> str:
    global _lang
    with _lock:
        if _lang:
            return _lang
        try:
            with open(settings_path(), "r", encoding="utf-8") as f:
                data = json.load(f)
            code = str(data.get("lang") or DEFAULT).lower()
        except Exception:
            code = DEFAULT
        _lang = code if code in SUPPORTED else DEFAULT
        return _lang


def set_lang(code: str, persist: bool = False) -> str:
    global _lang
    code = (code or DEFAULT).lower()
    if code not in SUPPORTED:
        code = DEFAULT
    with _lock:
        _lang = code
    if persist:
        try:
            os.makedirs(os.path.dirname(settings_path()), exist_ok=True)
            data = {}
            try:
                with open(settings_path(), "r", encoding="utf-8") as f:
                    data = json.load(f) or {}
            except Exception:
                data = {}
            data["lang"] = code
            with open(settings_path(), "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
        except Exception:
            pass
    return code


def lang() -> str:
    return load_lang()


def is_en() -> bool:
    return lang() == "en"


def t(key: str, **kwargs) -> str:
    zh_en = _STRINGS.get(key)
    if not zh_en:
        return key
    text = zh_en[1] if is_en() else zh_en[0]
    if kwargs:
        try:
            text = text.format(**kwargs)
        except Exception:
            pass
    return text


def category(name: str) -> str:
    if not is_en():
        return name
    return _CATEGORY.get(name, name)


def severity(code: str) -> str:
    zh, en = _SEVERITY.get(code, (code, code))
    return en if is_en() else zh


def level_label(score: int) -> str:
    if score >= 95:
        key = "level_safe"
    elif score >= 80:
        key = "level_notice"
    elif score >= 55:
        key = "level_danger"
    else:
        key = "level_severe"
    return t(key)


def status_label(status: str) -> str:
    if status in ("已处理", "Resolved"):
        return t("status_handled")
    return t("status_todo")


def localize_text(text: str) -> str:
    """把生成式中文文案里的常见句式换成英文（仅在英文模式）。"""
    if not is_en() or not text:
        return text
    import re

    out = text
    for pattern, repl in _TEXT_RULES:
        try:
            out = re.sub(pattern, repl, out)
        except Exception:
            continue
    # 常见字段名
    for a, b in (("路径:", "Path:"), ("命令行:", "Command line:"), ("远端 ", "Remote "),
                 ("进程路径：", "Process path: "), ("命中：", "Matched: "),
                 ("任务:", "Task:"), ("状态:", "State:"), ("动作:", "Action:"),
                 ("证据", "Evidence"), ("排除路径:", "Excluded path:"),
                 ("排除进程:", "Excluded process:"), ("服务:", "Service:"),
                 ("入站端口：", "Inbound ports: "), ("命中特征", "Matched indicator")):
        out = out.replace(a, b)
    return out


# --------------------------------------------------------------------------- 静态界面文案映射

UI_MAP = {
    "系统安全体检": "Security Checkup",
    "● 管理员权限": "● Administrator",
    "● 普通权限（只读体检）": "● Standard user (read-only scan)",
    "已提权": "Elevated",
    "以管理员身份运行": "Run as administrator",
    "安全评分": "Security score",
    "尚未检查": "Not scanned yet",
    "待检查": "Pending",
    "🔍  开始安全检查": "🔍  Start scan",
    "🛠  一键修复全部问题": "🛠  Fix all issues",
    "📄  导出检查报告": "📄  Export report",
    "隔离区": "Quarantine",
    "运行目录": "Data folder",
    "运行环境": "Environment",
    "补齐": "Repair",
    "管理员权限": "Administrator",
    "Defender 服务": "Defender service",
    "Defender 策略": "Defender policy",
    "外网暴露": "Internet exposure",
    "密钥保险库": "Key vault",
    "待检测": "Pending",
    "总览": "Overview",
    "问题列表": "Findings",
    "环境自检": "Environment",
    "运行日志": "Log",
    "IoC 数据库": "IoC database",
    "等级": "Severity",
    "类别": "Category",
    "问题": "Issue",
    "状态": "State",
    "检查项": "Check",
    "说明": "Details",
    "详情与证据": "Details & evidence",
    "修复此项": "Fix this",
    "名称": "Label",
    "类型": "Type",
    "值（掩码）": "Value (masked)",
    "加入时间": "Added",
    "＋ 添加密钥": "＋ Add key",
    "检查泄露": "Check leaks",
    "删除选中": "Remove selected",
    "打开目录": "Open folder",
    "就绪": "Ready",
    "正常": "OK",
    "注意": "Warn",
    "异常": "Fail",
    "已处理": "Resolved",
    "待处理": "Pending",
    "安全": "Safe",
    "危险": "Danger",
    "严重": "Critical",
    "提示": "Info",
    "高危": "High",
    "中危": "Medium",
    "低危": "Low",
    "支持作者": "Support the author",
    "作者": "Author",
    "赞助与联系方式": "Sponsorship & contact",
    "支持作者 入口": "Support the author",
    "赞助与联系方式": "Sponsorship & contact",
    "联系作者  ›": "Contact  ›",
    "复制地址": "Copy address",
    "已复制": "Copied",
    "区块浏览器 ›": "Explorer ›",
    "联系作者": "Contact",
    "邮箱": "Email",
    "公众号": "WeChat",
}

UI_MAP["保险库仅保存在本机 %LOCALAPPDATA%\\SFguardVault，使用 Windows DPAPI 按当前用户加密；"
       "不联网、不上传，打包程序目录不会带走它。查杀时会自动排除库中的密钥。"] = (
    "The vault lives only in %LOCALAPPDATA%\\SFguardVault and is encrypted with Windows DPAPI "
    "for the current user. It never goes online, is never uploaded, and is not included when the "
    "program folder is packaged. Keys in the vault are excluded from malware removal.")

STATUS_MAP = {"ok": ("正常", "OK"), "warn": ("注意", "Warn"), "fail": ("异常", "Fail")}


def env_status(code: str) -> str:
    zh, en = STATUS_MAP.get(code, (code, code))
    return en if is_en() else zh


def translate_widgets(widget) -> None:
    """递归把控件上的中文静态文案替换成英文（仅英文模式）。"""
    if not is_en():
        return
    try:
        children = widget.winfo_children()
    except Exception:
        return
    for child in children:
        try:
            text = child.cget("text")
        except Exception:
            text = None
        if isinstance(text, str):
            mapped = UI_MAP.get(text)
            if mapped is None:
                mapped = text
                for zh, en in UI_MAP.items():
                    if zh in mapped and len(zh) >= 2:
                        mapped = mapped.replace(zh, en)
            if mapped is not None and mapped != text:
                try:
                    child.configure(text=mapped)
                except Exception:
                    pass
        translate_widgets(child)


def translate_tabs(nb) -> None:
    if not is_en():
        return
    try:
        for tab_id in nb.tabs():
            text = nb.tab(tab_id, "text")
            mapped = UI_MAP.get(text)
            if mapped:
                nb.tab(tab_id, text=mapped)
    except Exception:
        pass


def install_messagebox_localization() -> None:
    """让 messagebox/对话框自动走翻译（中文键 -> 英文）。"""
    from tkinter import messagebox as mb

    def wrap(func):
        def inner(title=None, message=None, **kw):
            if title is not None:
                title = localize_text(str(title))
            if message is not None:
                message = localize_text(str(message))
            return func(title, message, **kw)

        return inner

    for name in ("showinfo", "showwarning", "showerror", "askyesno", "askokcancel"):
        if hasattr(mb, name):
            setattr(mb, name, wrap(getattr(mb, name)))