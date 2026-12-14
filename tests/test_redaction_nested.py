"""AC2：嵌套 dict 与 list 中的敏感键/敏感值同样被递归处理。"""

from __future__ import annotations

import json
import logging

from app.core.redaction import Redactor
from app.core.redaction_rules import REDACTED
from tests.samples import (
    BANK_CARD,
    EMAIL,
    EMAIL_MASKED,
    ID_CARD,
    PASSWORD,
    PHONE,
    PHONE_MASKED,
)
from tests.support import LogCapture

REDACTOR = Redactor()


def sample_document() -> dict:
    return {
        "member": {
            "member_no": "M-2026-0001",
            "profile": {
                "id_card": ID_CARD,
                "phones": [PHONE, {"contact": {"email": EMAIL}}],
            },
            "credentials": {
                "password": PASSWORD,
                "refresh_token": "refresh-demo-value",
            },
        },
        "sessions": [
            {"access_token": "access-demo-value", "device": "demo-client"},
            [{"otp_code": "123456", "phone": PHONE}],
            ({"bank_card": BANK_CARD},),
        ],
    }


def test_nested_sensitive_keys_become_redacted() -> None:
    redacted = REDACTOR.redact(sample_document())
    assert redacted["member"]["profile"]["id_card"] == REDACTED
    assert redacted["member"]["credentials"]["password"] == REDACTED
    assert redacted["member"]["credentials"]["refresh_token"] == REDACTED
    assert redacted["sessions"][0]["access_token"] == REDACTED
    assert redacted["sessions"][1][0]["otp_code"] == REDACTED
    assert redacted["sessions"][2][0]["bank_card"] == REDACTED


def test_nested_values_are_masked_inside_lists_and_dicts() -> None:
    redacted = REDACTOR.redact(sample_document())
    assert redacted["member"]["profile"]["phones"][0] == PHONE_MASKED
    assert redacted["member"]["profile"]["phones"][1]["contact"]["email"] == EMAIL_MASKED
    assert redacted["sessions"][1][0]["phone"] == PHONE_MASKED


def test_original_document_is_not_mutated() -> None:
    document = sample_document()
    REDACTOR.redact(document)
    assert document["member"]["profile"]["id_card"] == ID_CARD
    assert document["member"]["credentials"]["password"] == PASSWORD
    assert document["sessions"][0]["access_token"] == "access-demo-value"


def test_deep_nesting_beyond_limit_is_redacted_instead_of_leaking() -> None:
    nested: dict = {"value": PHONE}
    for _ in range(8):
        nested = {"child": nested}
    redacted = REDACTOR.redact(nested)
    flat = json.dumps(redacted, ensure_ascii=False)
    assert PHONE not in flat
    assert REDACTED in flat


def test_cyclic_structure_does_not_recurse_forever() -> None:
    node: dict = {"password": PASSWORD}
    node["self"] = node
    redacted = REDACTOR.redact(node)
    assert redacted["password"] == REDACTED
    assert redacted["self"] == REDACTED


def test_log_line_contains_no_nested_plaintext() -> None:
    with LogCapture() as capture:
        logging.getLogger("app.test.nested").info("member.sync", extra=sample_document())
    lines = capture.lines()
    assert len(lines) == 1, lines
    line = lines[0]
    for secret in (PHONE, ID_CARD, EMAIL, PASSWORD, BANK_CARD):
        assert secret not in line, f"明文泄漏: {secret}"
    payload = json.loads(line)
    assert payload["member"]["profile"]["phones"][0] == PHONE_MASKED
    assert payload["member"]["credentials"]["password"] == REDACTED
    assert payload["sessions"][1][0]["otp_code"] == REDACTED
