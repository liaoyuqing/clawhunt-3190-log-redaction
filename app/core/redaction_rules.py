"""脱敏规则配置：键名、值模式、掩码样式与请求/响应体白名单。

规则的每一条都能对应到需求中的编号：
  ① 键名命中 SENSITIVE_KEY_TERMS → 整个值替换为 [REDACTED]（嵌套 dict/list 递归）；
  ② 值内按 JWT / 邮箱 / 身份证号 / 手机号 / 银行卡顺序匹配并掩码；
  ③ 请求体与响应体默认不记录，只有 LOG_BODY_ALLOWLIST 声明的「方法 + 路径」记录，
     记录时同样走本文的脱敏规则。

这里只放数据与纯函数，日志装配见 app/core/logging.py，递归遍历见 app/core/redaction.py。
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache

REDACTED = "[REDACTED]"
JWT_MARK = "[JWT]"

# ① 键名规则：大小写不敏感，同时命中 user_password / password_hash 这类复合键。
SENSITIVE_KEY_TERMS: tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "authorization",
    "cookie",
    "totp",
    "otp_code",
    "id_card",
    "bank_card",
)

# ② 值规则。交替顺序即优先级，见 _VALUE_PATTERN 的拼接顺序。
JWT_PATTERN = r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])"
EMAIL_PATTERN = r"[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}"
ID_CARD_PATTERN = r"(?<![0-9A-Za-z])[0-9]{17}[0-9Xx](?![0-9A-Za-z])"
PHONE_PATTERN = r"(?<![0-9A-Za-z])1[3-9][0-9]{9}(?![0-9A-Za-z])"
BANK_CARD_PATTERN = r"(?<![0-9A-Za-z])[0-9]{16,19}(?![0-9A-Za-z])"

# 自由文本里的口令对（例如 msg="login password=..."）；只处理敏感键名的 k=v 片段。
KEY_VALUE_PATTERN = (
    r"(?i)\b(password|passwd|secret|access_token|refresh_token|token|authorization|cookie|"
    r"otp_code|totp|id_card|bank_card)\b\s*[=:]\s*(\"[^\"]*\"|'[^']*'|[^\s,;&]+)"
)

# 请求/响应体最多记录多少字节（超出部分不记录，只留字节数）。
MAX_LOG_BODY_BYTES = 4096

_SENSITIVE_EXACT = frozenset(SENSITIVE_KEY_TERMS)
_SENSITIVE_PREFIXES = tuple(term + "_" for term in SENSITIVE_KEY_TERMS)
_SENSITIVE_SUFFIXES = tuple("_" + term for term in SENSITIVE_KEY_TERMS)


def normalize_key(key: str) -> str:
    return key.strip().lower().replace("-", "_")


@lru_cache(maxsize=1024)
def is_sensitive_key(key: str) -> bool:
    """键名是否命中规则①（保守匹配：password_hash、user_password 同样命中）。

    日志字段名是小词表，缓存后避免每条日志重复做 normalize 与前后缀匹配。
    """
    if not key:
        return False
    norm = normalize_key(key)
    # 预展开前缀/后缀元组，交给 C 层 startswith/endswith，避免每次调用拼字符串。
    return (
        norm in _SENSITIVE_EXACT
        or norm.startswith(_SENSITIVE_PREFIXES)
        or norm.endswith(_SENSITIVE_SUFFIXES)
    )


def mask_phone(value: str) -> str:
    """11 位手机号：保留前 3 后 4。"""
    return value[:3] + "****" + value[-4:]


def mask_id_card(value: str) -> str:
    """18 位身份证号：只保留首尾各 1 位，其余 16 位替换为 *。"""
    return value[0] + "*" * 16 + value[-1]


def mask_email(value: str) -> str:
    """邮箱：保留首字符与域名。"""
    local, _, domain = value.partition("@")
    return (local[:1] or "*") + "***@" + domain


def mask_bank_card(value: str) -> str:
    """银行卡号：只保留后 4 位。"""
    return "*" * (len(value) - 4) + value[-4:]


def luhn_ok(value: str) -> bool:
    """Luhn 校验；只有校验通过的 16~19 位数字才按银行卡号掩码。"""
    digits = [int(ch) for ch in value if ch.isdigit()]
    if len(digits) < 16:
        return False
    checksum = 0
    parity = len(digits) % 2
    for index, digit in enumerate(digits):
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


@dataclass(frozen=True)
class BodyLogRule:
    """请求/响应体白名单规则：METHOD + 路径（prefix=True 时按前缀匹配）。"""

    method: str
    path: str
    prefix: bool = False


def parse_body_allowlist(raw: str | None) -> tuple[BodyLogRule, ...]:
    """解析 LOG_BODY_ALLOWLIST，例如 "POST /api/v1/members/lookup,GET /api/v1/demo/*"。"""
    if not raw:
        return ()
    rules: list[BodyLogRule] = []
    for item in raw.split(","):
        part = item.strip()
        if not part:
            continue
        method, _, path = part.partition(" ")
        method = method.strip().upper()
        path = path.strip()
        if not method or not path:
            continue
        if path.endswith("*"):
            rules.append(BodyLogRule(method=method, path=path[:-1], prefix=True))
        else:
            rules.append(BodyLogRule(method=method, path=path, prefix=False))
    return tuple(rules)


def body_allowed(rules: tuple[BodyLogRule, ...], method: str, path: str) -> bool:
    method = (method or "").upper()
    for rule in rules:
        if rule.method != method:
            continue
        if rule.prefix:
            if path.startswith(rule.path):
                return True
        elif path == rule.path:
            return True
    return False
