# WebSec-AI Privacy v1

ကိုယ်ရေးအချက်အလက် ဖုံးကွယ်ခြင်းကို စမ်းသပ်ဖို့ ဖန်တီးထားတဲ့ မြန်မာနဲ့ အင်္ဂလိပ် နမူနာ ၁၀,၀၀၀ ပါဝင်ပါတယ်။ လူကိုယ်တိုင် အတည်ပြုထားတဲ့ လက်တွေ့မှတ်တမ်းတွေ မပါပါ။ လေ့ကျင့်ဖို့ train.jsonl ကိုသာ သုံးပြီး နောက်ဆုံးစစ်ဆေးဖို့ test.jsonl ကို ချန်ထားပါ။

## Scope

These are original synthetic support notes and event messages. No private logs, model outputs, review keys or existing project datasets were used. The only task is replacing six types of private values while preserving all other text. This corpus has its own schema and does not change any existing evaluation or readiness gate.

| Split | English | Burmese | Template pairs | Unchanged targets |
| --- | ---: | ---: | ---: | ---: |
| train | 4,000 | 4,000 | 40 | 1,600 |
| validation | 500 | 500 | 5 | 200 |
| test | 500 | 500 | 5 | 200 |

## Local use

The [ready-to-use splits](../../datasets/privacy_v1/) are checked into the repository. From WebSec-AI run `python scripts/privacy_v1/build.py datasets/privacy_v1 --verify`.

Each UTF-8 JSONL row has a messages array with system, user and assistant turns. Only the first two turns are input. The assistant turn is the answer. Use only train.jsonl for fitting, validation.jsonl for development and test.jsonl once for final evaluation. Keep the provided split assignments. A loader expecting source-code labels or a different chat schema needs a separate mapping.

The spans array uses zero-based Unicode code point offsets into the user turn, with an exclusive end. Slice the original string before normalization. The id is SHA-256 of the UTF-8 user text. Language identifies the surrounding sentence. Burmese messages may include English field names. The family number groups both languages for one scenario.

| Label | Synthetic format |
| --- | --- |
| EMAIL | Example domains |
| PHONE | North American fictional 555-01xx range |
| ACCOUNT | AC- followed by eight digits |
| SESSION | demo_ followed by 16 hexadecimal characters |
| IP | IPv6 documentation prefix |
| HANDLE | @ followed by letters, underscore and digits |

For example, the expected output for `Email=test42@example.org | Status=200` is `Email=[EMAIL] | Status=200`. Keep dates, ticket references, error codes, punctuation and whitespace intact.

## Verify and reproduce

Run these commands from the unzipped folder using Python 3.12. No external packages or network are needed. Use a new destination when rebuilding.

```sh
python build.py . --verify
python build.py rebuilt
python build.py rebuilt --verify
```

In the repository use `python scripts/privacy_v1/build.py datasets/processed/privacy_v1` from WebSec-AI. Run the generator tests with `python -m pytest tests/test_privacy_v1.py`. The manifest contains SHA-256 hashes of the released JSONL bytes. Preserve LF line endings.

## Quality and limits

The generator constructs the expected output from the selected fields. A separate regex pass checks masks, spans and unchanged text. The audit checks exact duplicate inputs and split overlap by template family and sensitive value, including normalized phone numbers. Related messages within each family share phrasing. Field formats are shared across splits and deliberately predictable. A rule-based baseline can solve these formats, so a high score cannot establish real-world privacy protection.

Measure exact output accuracy by language, missed private values, and unnecessary changes on unchanged examples. Review Burmese wording and measure performance on independently authorized examples before any deployment. This set omits free-form names, physical addresses, local phone formats and many other identifiers. Human-reviewed count is zero. Distributed with the project MIT license.
