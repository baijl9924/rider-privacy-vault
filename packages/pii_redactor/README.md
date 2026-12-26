# `pii-redactor` Python SDK

Zero-external-dependency (Python 3.11+ standard library only, MIT license) PII detection, redaction, masking, and controlled reversible restoration SDK built for the Rider Recruitment AI platform (Task 1 & Task 3 integration).

## Features
- **PRC Mobile Numbers (`手机号`)**: Standard 11-digit, spaced (`138 1234 5678`), hyphenated (`138-1234-5678`), dotted, `+86` / `86-` prefixed, and fullwidth digits.
- **PRC Resident ID Cards (`身份证号`)**: 18-digit (continuous, spaced, or hyphenated) with province code, calendar date, and **GB 11643-1999 ISO 7064 MOD 11-2 checksum validation**.
- **Bank Card Numbers (`银行卡号`)**: 16–19 digit continuous or grouped numbers validated via **Luhn checksum** and BIN / banking context.
- **Chinese, Ethnic Minority & Foreign Names (`姓名`)**: Context-aware Chinese surname + given-name recognizer (300+ single & compound surnames), middle-dot transliterated names (`阿卜杜拉·买买提`), and Latin/English names (`Alex Chen`, `Robert O'Connor`).
- **Detailed Addresses (`详细地址`)**: Hierarchical urban/suburban/rural/SOHO/village addresses with mixed Chinese + alphanumeric tower/room identifiers while avoiding false positives on coarse city/district mentions.
- **Contract-Compliant Placeholders**: Replaces detected spans with `〔类型_序号〕` (e.g., `〔姓名_1〕`, `〔手机号_1〕`) with deduplication and controlled reversible restoration.

## Quick Usage

```python
from pii_redactor import PIIRedactor

redactor = PIIRedactor()
res = redactor.redact("你好，我叫张伟，手机号 138-1234-5678，住北京市朝阳区望京SOHO T1座1205室。")
print(res.redacted_text)
# 你好，我叫〔姓名_1〕，手机号 〔手机号_1〕，住〔详细地址_1〕。

# Controlled restoration (requires explicit authorization & optional audit callback)
restored = redactor.restore(res.redacted_text, res.placeholder_map, authorized=True)
```
