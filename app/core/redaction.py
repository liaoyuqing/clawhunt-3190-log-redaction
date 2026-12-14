"""日志脱敏：键名替换、值内掩码、嵌套结构递归。

实现要点：
  * 值规则按「触发字符」拆分：无 @ 不做邮箱匹配、无点不做 JWT 匹配、无数字不做
    身份证/手机号/银行卡匹配；避免一个巨型交替正则在每个字符串上全量回扫；
  * 各正则都带数字/字母边界，身份证号优先于手机号、手机号优先于银行卡号，避免互相截断；
  * 对外只返回新对象，不修改调用方传入的 dict/list；
  * 深度受限（默认 6 层）并带环检测，超限或成环时返回 [REDACTED]，保证不会递归爆炸。
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from app.core.redaction_rules import (
    BANK_CARD_PATTERN,
    EMAIL_PATTERN,
    ID_CARD_PATTERN,
    JWT_MARK,
    JWT_PATTERN,
    KEY_VALUE_PATTERN,
    PHONE_PATTERN,
    REDACTED,
    is_sensitive_key,
    luhn_ok,
    mask_bank_card,
    mask_email,
    mask_id_card,
    mask_phone,
)

# 值规则各自预编译，redact_text 按字符串里实际存在的字符决定跑哪几个。
_JWT_RE = re.compile(JWT_PATTERN)
_EMAIL_RE = re.compile(EMAIL_PATTERN)
# 候选数字串：11~19 位连续数字（身份证允许末位 X），两侧不能紧邻字母/数字。
_DIGIT_RUN_RE = re.compile(r"(?<![0-9A-Za-z])[0-9]{11,19}[Xx]?(?![0-9A-Za-z])")
_QUICK_DIGIT = re.compile(r"[0-9]")
_KEY_VALUE = re.compile(KEY_VALUE_PATTERN)
# 提示用正则不带 (?i)：先 lower() 再扫，避免非 ASCII 文本逐字符大小写折叠的开销。
_KEY_VALUE_HINT = re.compile(
    r"password|passwd|secret|token|authorization|cookie|totp|otp_code|id_card|bank_card"
)


def _mask_digit_run(raw: str) -> str:
    """按需求顺序判定一个候选数字串：身份证 → 手机号 → 银行卡；不命中原样返回。"""
    body = raw[:-1] if raw[-1] in "Xx" else raw
    length = len(body)
    if length == 17 and raw[-1] in "Xx":
        return mask_id_card(raw)
    if length == 18 and len(raw) == 18:
        return mask_id_card(raw)
    if length == 11 and raw[0] == "1" and raw[1] in "3456789":
        return mask_phone(raw)
    if 16 <= length <= 19 and len(raw) == length and luhn_ok(raw):
        return mask_bank_card(raw)
    return raw

def _replace_email(match: re.Match[str]) -> str:
    return mask_email(match.group(0))


def _replace_key_value(match: re.Match[str]) -> str:
    return match.group(1) + "=" + REDACTED


class Redactor:
    """可复用的脱敏器；构造一次即可重复使用（正则已编译）。"""

    __slots__ = ("max_depth",)

    def __init__(self, max_depth: int = 6) -> None:
        self.max_depth = max_depth

    def redact_text(self, text: str) -> str:
        """对单个字符串做值规则脱敏；按触发字符跳过不可能命中的规则。"""
        if not text:
            return text
        masked = text
        # JWT 一定有两段分隔点；只有一个点的时间戳、版本号、路由无需进入 JWT 正则。
        if masked.count(".") >= 2:
            masked = _JWT_RE.sub(JWT_MARK, masked)
        if "@" in masked:
            masked = _EMAIL_RE.sub(_replace_email, masked)
        if _QUICK_DIGIT.search(masked) is not None:
            masked = _DIGIT_RUN_RE.sub(lambda m: _mask_digit_run(m.group(0)), masked)
        # k=v 是主要形态；冒号分隔只在出现敏感词提示时才多扫一遍。
        if "=" in masked:
            masked = _KEY_VALUE.sub(_replace_key_value, masked)
        elif ":" in masked and _KEY_VALUE_HINT.search(masked.lower()) is not None:
            masked = _KEY_VALUE.sub(_replace_key_value, masked)
        return masked

    def redact(self, value: Any, depth: int = 0, seen: set[int] | None = None) -> Any:
        """递归脱敏任意 JSON 结构并返回同构的新对象。"""
        if value is None or isinstance(value, (bool, int, float)):
            return value
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, (bytes, bytearray)):
            return self.redact_text(bytes(value).decode("utf-8", "replace"))
        if depth >= self.max_depth:
            return REDACTED
        if seen is None:
            seen = set()
        if isinstance(value, Mapping):
            marker = id(value)
            if marker in seen:
                return REDACTED
            seen.add(marker)
            result: dict[str, Any] = {}
            for key, item in value.items():
                name = key if isinstance(key, str) else str(key)
                if is_sensitive_key(name):
                    result[name] = REDACTED
                elif type(item) is str:
                    result[name] = self.redact_text(item)
                elif item is None or type(item) in (bool, int, float):
                    result[name] = item
                else:
                    result[name] = self.redact(item, depth + 1, seen)
            seen.discard(marker)
            return result
        if isinstance(value, (list, tuple)):
            marker = id(value)
            if marker in seen:
                return REDACTED
            seen.add(marker)
            items = [self.redact(item, depth + 1, seen) for item in value]
            seen.discard(marker)
            return items if isinstance(value, list) else tuple(items)
        if isinstance(value, (set, frozenset)):
            return [self.redact(item, depth + 1, seen) for item in value]
        return self.redact_text(str(value))


DEFAULT_REDACTOR = Redactor()


def redact(value: Any) -> Any:
    """模块级便捷函数，复用默认脱敏器。"""
    return DEFAULT_REDACTOR.redact(value)


def redact_text(text: str) -> str:
    return DEFAULT_REDACTOR.redact_text(text)