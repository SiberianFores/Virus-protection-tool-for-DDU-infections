"""本地虚拟保险库：DPAPI 加密保存钱包地址 / 私钥 / 助记词，并提供误杀排除与泄露检查。

安全约束：
1. 保险库固定存放在 %LOCALAPPDATA%\\SFguardVault，绝不在程序目录内，
   因此把程序文件夹打包/上传不会带走任何密钥；
2. 整个库用 Windows DPAPI（当前用户）加密，复制到别的机器/别的用户无法解密；
3. 日志与报告只出现掩码值（如 qzoN2…UnvvG），不出现明文。
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import json
import os
import re
import secrets
import time
from ctypes import wintypes
from datetime import datetime

from .util import Logger, run_cmd


class VaultError(Exception):
    pass


# --------------------------------------------------------------------------- DPAPI

class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _blob(data: bytes):
    buf = ctypes.create_string_buffer(data, len(data))
    return _DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf


def _dpapi_protect(data: bytes) -> bytes:
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    blob_in, _keep = _blob(data)
    blob_out = _DATA_BLOB()
    CRYPTPROTECT_UI_FORBIDDEN = 0x1
    ok = crypt32.CryptProtectData(
        ctypes.byref(blob_in), None, None, None, None,
        CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(blob_out))
    if not ok:
        raise VaultError(f"CryptProtectData 失败：{ctypes.GetLastError()}")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def _dpapi_unprotect(data: bytes) -> bytes:
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    blob_in, _keep = _blob(data)
    blob_out = _DATA_BLOB()
    CRYPTPROTECT_UI_FORBIDDEN = 0x1
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(blob_in), None, None, None, None,
        CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(blob_out))
    if not ok:
        raise VaultError("CryptUnprotectData 失败（可能不是同一用户/同一台机器）")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


# --------------------------------------------------------------------------- 识别

BASE58 = set("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")
_ETH_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SEED_RE = re.compile(r"^[a-zA-Z]{3,10}(?:[ \t]+[a-zA-Z]{3,10}){11,23}$")

# --- 财税类凭证（税号 / 统一社会信用代码 / 账号密码）
# 统一社会信用代码字符集：数字 + 大写字母（不含 I O S V Z），共 18 位，第 18 位为校验码
_TAXID_RE = re.compile(r"^[0-9A-HJ-NPQRTUWXY]{2}\d{6}[0-9A-HJ-NPQRTUWXY]{10}$")
_TAXID_LOOSE_RE = re.compile(r"^[0-9A-HJ-NPQRTUWXY]{18}$")
# 老 15 位纳税人识别号
_TAXID15_RE = re.compile(r"^[0-9A-HJ-NPQRTUWXY]{15}$")

_USCC_CHARS = "0123456789ABCDEFGHJKLMNPQRTUWXY"
_USCC_WEIGHTS = (1, 3, 9, 27, 19, 26, 16, 17, 20, 29, 25, 13, 8, 24, 10, 30, 28)


def valid_uscc(code: str) -> bool:
    """按 GB 32100-2015 校验统一社会信用代码（校验码 = 31 - sum mod 31）。

    纯 18 位数字（例如身份证号）通常无法通过校验，可据此排除误判。
    """
    s = (code or "").strip().upper()
    if len(s) != 18:
        return False
    if any(c not in _USCC_CHARS for c in s):
        return False
    total = 0
    for ch, w in zip(s[:17], _USCC_WEIGHTS):
        total += _USCC_CHARS.index(ch) * w
    rem = 31 - (total % 31)
    if rem == 31:
        rem = 0
    return _USCC_CHARS[rem] == s[17]

# 敏感类别：一旦明文泄露，等级直接拉满
SENSITIVE_KINDS = {"seed", "hex64", "base58", "tax_id", "tax_cert", "secret"}
# 财税类凭据：需要额外保护与单独展示
TAX_KINDS = {"tax_id", "tax_cert"}

KIND_LABEL = {
    "seed": "助记词",
    "hex64": "私钥 / 哈希",
    "base58": "Base58 密钥",
    "eth_address": "EVM 地址",
    "btc_address": "BTC 地址",
    "qtc_address": "QTC 地址",
    "tax_id": "财税税号",
    "tax_cert": "财税账号/密码",
    "text": "自定义文本",
}


def is_sensitive(kind: str) -> bool:
    return kind in SENSITIVE_KINDS


def is_tax(kind: str) -> bool:
    return kind in TAX_KINDS


def kind_label(kind: str) -> str:
    """密钥类型显示名（跟随界面语言）。"""
    from . import i18n

    key = "kind_" + (kind or "unknown")
    try:
        if key in getattr(i18n, "_STRINGS", {}):
            return i18n.t(key)
    except Exception:
        pass
    return KIND_LABEL.get(kind, kind or "未分类")



def classify(value: str) -> tuple[str, str, str]:
    """返回 (kind, normalized, note)。kind 为空表示无法识别。"""
    v = (value or "").strip().strip('"').strip("'")
    if not v:
        return "", "", "空值"

    if _SEED_RE.match(v):
        words = v.split()
        if len(words) in (12, 15, 18, 21, 24):
            return "seed", " ".join(words), f"助记词（{len(words)} 词）"

    # 财税税号 / 统一社会信用代码：必须排在 Base58 之前，否则 18 位会误判成钱包。
    # 用 GB32100 校验码判定，纯 18 位数字（身份证号）会被排除。
    if _TAXID_LOOSE_RE.match(v) and valid_uscc(v):
        return "tax_id", v.upper(), f"统一社会信用代码（{len(v)} 位，校验通过）"
    if _TAXID15_RE.match(v):
        return "tax_id", v.upper(), "纳税人识别号（15 位）"

    if v.startswith("qz") and 45 <= len(v) <= 55 and set(v) <= BASE58:
        return "qtc_address", v, f"Quantus (QTC) 地址（{len(v)} 字符，Base58）"

    if _ETH_RE.match(v):
        return "eth_address", v, "EVM 地址（0x + 40 hex）"

    if _HEX64_RE.match(v):
        return "hex64", v.lower(), "64 位十六进制（私钥 / 哈希）"

    if v[:3].lower() == "bc1" and set(v.lower()) <= BASE58 | {"1"}:
        return "btc_address", v.lower(), "比特币 Bech32 地址"

    if 26 <= len(v) <= 62 and set(v) <= BASE58:
        return "base58", v, "Base58 字符串（钱包 / 密钥）"

    return "", v, "无法识别的密钥格式"


def mask(value: str, head: int = 6, tail: int = 4) -> str:
    v = value or ""
    if len(v) <= head + tail + 2:
        return v[:2] + "***"
    return f"{v[:head]}…{v[-tail:]}"


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------- 保险库

def vault_dir() -> str:
    base = os.environ.get("LOCALAPPDATA") or os.path.join(os.path.expanduser("~"), "AppData", "Local")
    return os.path.join(base, "SFguardVault")


def vault_path() -> str:
    return os.path.join(vault_dir(), "vault.dat")


def _is_inside_app_dir(path: str) -> bool:
    try:
        import sys

        app_dir = os.path.dirname(os.path.abspath(sys.executable)).lower().rstrip("\\")
        p = os.path.abspath(path).lower()
        return p.startswith(app_dir + "\\")
    except Exception:
        return False


class Vault:
    def __init__(self, logger: Logger | None = None):
        self.logger = logger
        self.path = vault_path()
        self._data: dict | None = None

    # ---- 读写
    def exists(self) -> bool:
        return os.path.isfile(self.path)

    def load(self) -> dict:
        if self._data is not None:
            return self._data
        if not self.exists():
            self._data = {"version": 1, "created": datetime.now().isoformat(timespec="seconds"),
                          "entries": []}
            return self._data
        try:
            with open(self.path, "rb") as f:
                raw = f.read()
            if raw[:5] != b"SFGV1":
                raise VaultError("保险库文件头不匹配")
            payload = _dpapi_unprotect(raw[5:])
            data = json.loads(payload.decode("utf-8"))
            if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
                raise VaultError("保险库结构损坏")
            self._data = data
            return data
        except VaultError as exc:
            if self.logger:
                self.logger.error(f"读取保险库失败：{exc}")
            raise
        except Exception as exc:
            if self.logger:
                self.logger.error(f"读取保险库失败：{exc}")
            raise VaultError(str(exc))

    def save(self) -> None:
        data = self.load()
        os.makedirs(vault_dir(), exist_ok=True)
        payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
        blob = b"SFGV1" + _dpapi_protect(payload)
        tmp = self.path + f".tmp{os.getpid()}"
        with open(tmp, "wb") as f:
            f.write(blob)
        os.replace(tmp, self.path)
        self._harden_permissions()

    def _harden_permissions(self) -> None:
        try:
            user = os.environ.get("USERNAME", "")
            run_cmd(["icacls", vault_dir(), "/inheritance:r",
                     "/grant:r", f"{user}:(OI)(CI)F"], timeout=30)
            run_cmd(["icacls", self.path, "/inheritance:r",
                     "/grant:r", f"{user}:F"], timeout=30)
        except Exception:
            pass

    # ---- 内容操作
    def entries(self, masked: bool = False) -> list[dict]:
        result = []
        for e in self.load().get("entries", []):
            item = dict(e)
            if masked:
                item["value"] = mask(e.get("value", ""))
            result.append(item)
        return result

    def values(self) -> list[str]:
        return [e.get("value", "") for e in self.load().get("entries", []) if e.get("value")]

    # ---- 财税凭据 / 受保护条目
    def tax_entries(self) -> list[dict]:
        return [e for e in self.entries() if is_tax(e.get("kind", ""))]

    def sensitive_entries(self) -> list[dict]:
        return [e for e in self.entries() if is_sensitive(e.get("kind", ""))]

    def protection_summary(self) -> dict:
        entries = self.entries()
        return {
            "total": len(entries),
            "tax": len([e for e in entries if is_tax(e.get("kind", ""))]),
            "sensitive": len([e for e in entries if is_sensitive(e.get("kind", ""))]),
        }

    def add(self, value: str, label: str = "", source: str = "",
            kind_hint: str = "") -> tuple[bool, str]:
        kind, normalized, note = classify(value)
        if not kind and kind_hint:
            # 用户明确指定了类别（例如财税账号/密码），按用户选择保存
            kind = kind_hint
            normalized = (value or "").strip()
            note = kind_label(kind_hint)
        if not kind:
            return False, f"无法识别该密钥：{note}"
        data = self.load()
        digest = _digest(normalized)
        for e in data["entries"]:
            if _digest(e.get("value", "")) == digest:
                return False, f"保险库中已存在：{mask(normalized)}（{e.get('label') or '未命名'}）"
        entry = {
            "id": secrets.token_hex(6),
            "label": (label or "").strip() or note,
            "kind": kind,
            "value": normalized,
            "note": note,
            "source": source,
            "added": datetime.now().isoformat(timespec="seconds"),
        }
        data["entries"].append(entry)
        self.save()
        if self.logger:
            self.logger.ok(f"已加入保险库：{entry['label']}  {mask(normalized)}（{note}）")
        return True, f"已加入保险库：{entry['label']} {mask(normalized)}"

    def remove(self, identifier: str) -> tuple[bool, str]:
        data = self.load()
        ident = (identifier or "").strip()
        keep, removed = [], None
        for e in data["entries"]:
            if removed is None and (e["id"] == ident or e.get("value") == ident
                                    or e.get("id", "").startswith(ident)):
                removed = e
                continue
            keep.append(e)
        if not removed:
            return False, "未找到匹配的条目（可用 ID 前缀或掩码匹配）"
        data["entries"] = keep
        self.save()
        return True, f"已移除：{removed.get('label')} {mask(removed.get('value', ''))}"

    # ---- 排除（防误杀）
    def contains_text(self, text: str) -> bool:
        if not text:
            return False
        for value in self.values():
            if value and value in text:
                return True
        return False

    def contains_file(self, path: str, max_bytes: int = 2 * 1024 * 1024) -> bool:
        try:
            size = os.path.getsize(path)
            if size == 0 or size > max_bytes:
                return False
            with open(path, "rb") as f:
                head = f.read(max_bytes)
            if b"\x00" in head[:4096]:
                return False
            return self.contains_text(head.decode("utf-8", "ignore"))
        except Exception:
            return False


    def contains_any(self, path: str, max_files: int = 300) -> bool:
        """文件或目录（递归，限量）中是否含保险库密钥。"""
        if os.path.isfile(path):
            return self.contains_file(path)
        if os.path.isdir(path):
            count = 0
            for dirpath, _, filenames in os.walk(path):
                for name in filenames:
                    if self.contains_file(os.path.join(dirpath, name)):
                        return True
                    count += 1
                    if count >= max_files:
                        return False
        return False
    def expected_dirs(self, processes: list[dict]) -> set[str]:
        """运行中的进程命令行里出现保险库密钥，其所在目录视为“正常使用位置”。"""
        dirs = set()
        values = [v for v in self.values() if v]
        if not values:
            return dirs
        for p in processes or []:
            cmd = p.get("CommandLine") or ""
            path = p.get("ExecutablePath") or ""
            if not cmd or not path:
                continue
            if any(v in cmd for v in values):
                dirs.add(os.path.dirname(os.path.abspath(path)).lower().rstrip("\\"))
        return dirs

    def fingerprint(self) -> str:
        if not self.exists():
            return ""
        try:
            with open(self.path, "rb") as f:
                return hashlib.sha256(f.read()).hexdigest()
        except Exception:
            return ""

    # ---- 泄露检查
    def scan_plaintext(self, roots: list[tuple[str, int]], expected_dirs: set[str],
                       max_files: int = 1500, max_bytes: int = 4 * 1024 * 1024) -> list[dict]:
        values = [v for v in self.values() if v]
        if not values:
            return []
        allowed_ext = {".txt", ".json", ".bat", ".cmd", ".ps1", ".cfg", ".conf", ".ini",
                       ".yaml", ".yml", ".toml", ".md", ".log", ".env", ".sh", ".py", ".js"}
        hits = []
        seen = 0
        for root, depth in roots:
            if not os.path.isdir(root):
                continue
            base_depth = root.rstrip("\\").count("\\")
            for dirpath, dirnames, filenames in os.walk(root):
                if dirpath.count("\\") - base_depth >= depth:
                    dirnames[:] = []
                if os.path.abspath(dirpath).lower().rstrip("\\") in expected_dirs:
                    dirnames[:] = []
                    continue
                for name in filenames:
                    if seen >= max_files:
                        return hits
                    ext = os.path.splitext(name)[1].lower()
                    if ext not in allowed_ext:
                        continue
                    path = os.path.join(dirpath, name)
                    try:
                        if os.path.getsize(path) > max_bytes:
                            continue
                    except Exception:
                        continue
                    seen += 1
                    found = None
                    try:
                        with open(path, "rb") as f:
                            head = f.read(max_bytes)
                        if b"\x00" in head[:4096]:
                            continue
                        text = head.decode("utf-8", "ignore")
                        for v in values:
                            if v in text:
                                found = v
                                break
                    except Exception:
                        continue
                    if found:
                        kind = ""
                        for e in self.entries():
                            if e.get("value") == found:
                                kind = e.get("kind", "")
                                break
                        hits.append({
                            "path": path,
                            "masked": mask(found),
                            "kind": kind,
                            "expected": False,
                        })
        return hits
