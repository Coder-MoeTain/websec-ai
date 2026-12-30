"""Write a stand-alone page on which a person checks the answer key. Shows no model answers."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

CLASS_MM = {
    "SQL_INJECTION": "SQL ထဲ user စာ တိုက်ရိုက်ထည့်",
    "XSS": "user စာကို မစစ်ဘဲ စာမျက်နှာမှာ ပြ",
    "SSRF": "user ပေးတဲ့ link ကို server က သွားဖွင့်",
    "BROKEN_ACCESS_CONTROL": "ခွင့်ပြုချက် မစစ် / ကျော်လို့ရ",
    "INFO_EXPOSURE": "လျှို့ဝှက်အချက်အလက် ပေါက်ကြား",
    "WEAK_CRYPTO": "စကားဝှက် သိမ်းပုံ အားနည်း",
    "WEAK_AUTHENTICATION": "ဝင်ခွင့်စနစ် အားနည်း",
    "BUSINESS_LOGIC": "ဈေး / လျှော့ဈေး / အရေအတွက်ကို user ပြောတိုင်း ယုံ",
    "INSECURE_CONFIG": "setting မလုံခြုံ",
    "OPEN_REDIRECT": "user ပေးတဲ့ နေရာကို မစစ်ဘဲ လွှဲပို့",
}
KIND_MM = {"vulnerable": "အားနည်းချက် ရှိ", "repaired": "ပြင်ပြီးသား၊ အားနည်းချက် မရှိ", "clean": "အားနည်းချက် မရှိ"}

PAGE = """<!doctype html><html lang="my"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>အဖြေမှန် စစ်ဆေးစာရွက်</title>
<style>
body{font:16px/1.75 "Pyidaungsu","Myanmar Text",system-ui,sans-serif;color:#1d2a26;background:#f6f8f7;margin:0}
main{max-width:900px;margin:auto;padding:20px 16px 80px}
h1{font-size:1.5rem}
article{background:#fff;border:1px solid #d6dfdb;border-radius:8px;padding:14px 16px;margin:16px 0}
article.done{border-color:#2b7a5b}
pre{background:#13201c;color:#e3eee9;padding:12px;border-radius:6px;overflow:auto;font:13px/1.5 Consolas,monospace}
.key{background:#eef4f1;padding:8px 12px;border-radius:6px}
label{display:inline-block;margin:6px 18px 6px 0;cursor:pointer}
input[type=text],textarea{width:100%;box-sizing:border-box;font:inherit;padding:8px;border:1px solid #b9c7c1;border-radius:6px}
.bar{position:sticky;top:0;background:#1f5f47;color:#fff;padding:10px 16px;display:flex;gap:14px;align-items:center;flex-wrap:wrap;z-index:1}
button{font:inherit;padding:6px 14px;border:0;border-radius:6px;background:#fff;color:#1f5f47;cursor:pointer}
</style>
<div class="bar"><span id="count"></span><button id="save">ရလဒ် သိမ်းမယ်</button></div>
<main><h1>အဖြေမှန် စစ်ဆေးစာရွက်</h1>
<p>ဒီစာရွက်က AI ကို စစ်ဖို့ သုံးတဲ့ အဖြေမှန်တွေ တကယ်မှန်မမှန် <b>လူက အတည်ပြုဖို့</b> ပါ။ Code တစ်ခုချင်း ဖတ်ပြီး အောက်က အဖြေနဲ့ သဘောတူ မတူ ရွေးပါ။ မသေချာရင် "မသေချာ" ရွေးပါ။ AI တွေ ဘယ်လိုဖြေခဲ့လဲ ဆိုတာ မပြထားပါဘူး။</p>
<p>ဖြေထားတာတွေကို ဒီ browser မှာ အလိုအလျောက် မှတ်ထားပါတယ်။ ပြီးရင် "ရလဒ် သိမ်းမယ်" နှိပ်ပြီး ဖိုင်ကို ပြန်ပေးပါ။</p>
<p><label style="display:block">စစ်ဆေးသူ အမည် <input type="text" id="who"></label></p>
<div id="list"></div></main>
<script>
const ITEMS=__ITEMS__,SHA="__SHA__",KEY="keyreview_"+SHA.slice(0,12);
let state={who:"",a:{}};try{state=JSON.parse(localStorage.getItem(KEY))||state}catch{}
const keep=()=>{try{localStorage.setItem(KEY,JSON.stringify(state))}catch{}count.textContent=Object.values(state.a).filter(x=>x.v).length+" / "+ITEMS.length+" စစ်ပြီး"};
const el=(t,p={},...c)=>{const e=Object.assign(document.createElement(t),p);e.append(...c);return e};
who.value=state.who;who.oninput=()=>{state.who=who.value;keep()};
ITEMS.forEach((it,n)=>{const s=state.a[it.id]??={v:"",note:""};
const box=el("article",{className:s.v?"done":""},el("b",{textContent:(n+1)+"။ "+it.unit}),el("pre",{textContent:it.text}),el("p",{className:"key",textContent:"အဖြေမှန်လို့ ယူဆထားတာ: "+it.key}));
for(const [v,t] of [["agree","သဘောတူ"],["disagree","သဘောမတူ"],["unsure","မသေချာ"]]){const r=el("input",{type:"radio",name:it.id,checked:s.v===v});r.onchange=()=>{s.v=v;box.className="done";keep()};box.append(el("label",{},r," "+t))}
const note=el("textarea",{rows:2,placeholder:"မှတ်ချက် (သဘောမတူရင် ဘာကြောင့်လဲ)",value:s.note});note.oninput=()=>{s.note=note.value;keep()};box.append(note);list.append(box)});
save.onclick=()=>{const out={schema:"lab_code_review_key_check_v1",items_sha256:SHA,reviewer:state.who,saved_at:new Date().toISOString(),answers:state.a};
const a=el("a",{href:URL.createObjectURL(new Blob([JSON.stringify(out,null,1)],{type:"application/json"})),download:"key_check.json"});a.click()};
keep();
</script></html>"""


def main(items_path: str, out_path: str) -> None:
    raw = Path(items_path).read_bytes()
    rows = [json.loads(line) for line in raw.decode("utf-8").splitlines() if line]
    rows.sort(key=lambda r: (r["unit"], r["kind"] != "vulnerable"))
    shown = [
        {
            "id": r["item_id"],
            "unit": r["unit"],
            "text": "\n".join(ln for ln in r["text"].splitlines() if not ln.startswith("```")),
            "key": KIND_MM[r["kind"]] + (" — " + ", ".join(f"{c} ({CLASS_MM[c]})" for c in r["must"]) if r["must"] else ""),
        }
        for r in rows
    ]
    data = json.dumps(shown, ensure_ascii=False).replace("</", "<\\/")
    page = PAGE.replace("__SHA__", hashlib.sha256(raw).hexdigest()).replace("__ITEMS__", data)
    Path(out_path).write_text(page, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
