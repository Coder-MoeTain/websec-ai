# WebSec-AI Privacy v1

အသင့်သုံး မြန်မာ၊ အင်္ဂလိပ် နမူနာ ၁၀,၀၀၀ ပါဝင်ပါတယ်။ အချက်အလက်အားလုံးကို စမ်းသပ်ဖို့ ဖန်တီးထားပြီး လူကိုယ်တိုင် အတည်ပြုထားခြင်း မရှိသေးပါ။

| Split | Rows | Use |
| --- | ---: | --- |
| [train.jsonl](train.jsonl) | 8,000 | Training |
| [validation.jsonl](validation.jsonl) | 1,000 | Development |
| [test.jsonl](test.jsonl) | 1,000 | Final evaluation |

See the [dataset card](../../scripts/privacy_v1/README.md) for the redaction task, chat schema and limitations. To check the files against [the manifest](manifest.json), run this from WebSec-AI with Python 3.12.

```sh
python scripts/privacy_v1/build.py datasets/privacy_v1 --verify
```
