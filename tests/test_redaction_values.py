"""AC1：虚构的手机号、身份证号、邮箱、JWT、口令样本，输出全部被脱敏。"""

from __future__ import annotations

import json
import logging

import pytest

from app.core.redaction import Redactor
from app.core.redaction_rules import REDACTED, is_sensitive_key
from tests.samples import (
    BANK_CARD,
    BANK_CARD_MASKED,
    EMAIL,
    EMAIL_MASKED,
    ID_CARD,
    ID_CARD_MASKED,
    JWT,
    PASSWORD,
    PHONE,
    PHONE_MASKED,
)
from tests.support import LogCapture

REDACTOR = Redactor()


def test_phone_keeps_first_three_and_last_four() -> None:
    masked = REDACTOR.redact_text(f"联系人手机 {PHONE}，请回拨")
    assert PHONE not in masked
    assert "1234" not in masked
    assert masked == f"联系人手机 {PHONE_MASKED}，请回拨"


def test_id_card_keeps_only_first_and_last_character() -> None:
    masked = REDACTOR.redact_text(f"证件号 {ID_CARD}")
    assert ID_CARD not in masked
    assert ID_CARD[1:17] not in masked
    assert masked == f"证件号 {ID_CARD_MASKED}"
    assert len(ID_CARD_MASKED) == 18


def test_email_keeps_first_character_and_domain() -> None:
    masked = REDACTOR.redact_text(f"邮箱 {EMAIL}")
    assert EMAIL not in masked
    assert "lin.xiao" not in masked
    assert masked == f"邮箱 {EMAIL_MASKED}"


def test_jwt_replaced_as_a_whole() -> None:
    masked = REDACTOR.redact_text(f"payload {JWT} end")
    assert JWT not in masked
    assert masked == "payload [JWT] end"


def test_bank_card_keeps_last_four_with_luhn_check() -> None:
    assert REDACTOR.redact_text(f"卡号 {BANK_CARD}") == f"卡号 {BANK_CARD_MASKED}"
    # 16 位但不是合法 Luhn 的数字串不当成卡号，避免误伤订单号等普通数字。
    not_a_card = "1234567890123456"
    assert REDACTOR.redact_text(not_a_card) == not_a_card


def test_ordinary_numbers_and_dates_are_untouched() -> None:
    for text in ("订单号 A-2026-0001", "日期 2026-12-14", "数量 12345", "编号 12345678901"):
        assert REDACTOR.redact_text(text) == text


@pytest.mark.parametrize(
    "key",
    [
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
        "user_password",
        "password_hash",
        "client_secret",
        "Id-Card",
    ],
)
def test_sensitive_key_names_are_matched(key: str) -> None:
    assert is_sensitive_key(key) is True
    assert REDACTOR.redact({key: PASSWORD})[key] == REDACTED


def test_key_value_pairs_inside_free_text_are_redacted() -> None:
    masked = REDACTOR.redact_text(f"login password={PASSWORD}&user=member-001")
    assert PASSWORD not in masked
    assert masked == "login password=[REDACTED]&user=member-001"


def test_emitted_log_line_contains_no_plaintext() -> None:
    """从 logging 到 JSON 行的整条链路：stdout 里找不到任何明文样本。"""
    with LogCapture() as capture:
        logging.getLogger("app.test.redaction").info(
            "member.login",
            extra={
                "phone": PHONE,
                "id_card": ID_CARD,
                "email": EMAIL,
                "bank_card": BANK_CARD,
                "authorization": f"Bearer {JWT}",
                "password": PASSWORD,
                "payload_preview": JWT,
                "note": f"客户来电 {PHONE}，邮箱 {EMAIL}",
            },
        )
    lines = capture.lines()
    assert len(lines) == 1, lines
    line = lines[0]
    for secret in (PHONE, ID_CARD, EMAIL, JWT, PASSWORD, BANK_CARD):
        assert secret not in line, f"明文泄漏: {secret}"
    payload = json.loads(line)
    assert payload["phone"] == PHONE_MASKED
    assert payload["id_card"] == REDACTED
    assert payload["email"] == EMAIL_MASKED
    assert payload["bank_card"] == REDACTED
    assert payload["authorization"] == REDACTED
    assert payload["password"] == REDACTED
    assert payload["payload_preview"] == "[JWT]"
    assert payload["note"] == f"客户来电 {PHONE_MASKED}，邮箱 {EMAIL_MASKED}"


def test_log_message_with_jwt_is_masked() -> None:
    with LogCapture() as capture:
        logging.getLogger("app.test.redaction").info("verify token %s", JWT)
    line = capture.lines()[0]
    assert JWT not in line
    assert json.loads(line)["msg"] == "verify token [JWT]"
