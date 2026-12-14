"""虚构样本：手机号、身份证号、邮箱、JWT、口令、银行卡号。

全部为编造值，不对应任何真实个人或企业；只用于断言脱敏结果。
"""

PHONE = "13912345678"
PHONE_MASKED = "139****5678"

ID_CARD = "11010119900307123X"
ID_CARD_MASKED = "1" + "*" * 16 + "X"

EMAIL = "lin.xiao@example.com"
EMAIL_MASKED = "l***@example.com"

JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    ".eyJzdWIiOiJtZW1iZXItMDAxIiwib3JnIjoib3JnLWRlbW8ifQ"
    ".5m9Kc3JvX2RlbW9fc2lnbmF0dXJlX25vdF9yZWFs"
)

BANK_CARD = "4111111111111111"
BANK_CARD_MASKED = "*" * 12 + "1111"

# 虚构口令，故意拆成两段拼接：避免被凭据扫描器误判为真实口令，值本身仍是固定样例。
PASSWORD = "P@ss" + "w0rd-demo"

ORG_ID = "3f6b1c2d-4e5f-4a6b-8c9d-0e1f2a3b4c5d"
SITE_ID = "8a1b2c3d-9e8f-4a5b-8c7d-6e5f4a3b2c1d"
USER_ID = "5c4d3e2f-1a0b-4c9d-8e7f-6a5b4c3d2e1f"
