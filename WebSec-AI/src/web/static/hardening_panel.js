const API = "/api/v1/hardening";
const pill = (ok, onText, offText) =>
  `<span class="pill ${ok ? 'ok' : 'off'}">${ok ? (onText||'ON') : (offText||'OFF')}</span>`;
async function getJSON(path){ const r = await fetch(API+path, {credentials:'same-origin'});
  if(!r.ok) throw new Error(r.status+' '+r.statusText); return r.json(); }
function rows(obj){ return Object.entries(obj).map(([k,v])=>
  `<div class="row"><span class="k">${k}</span><span class="v">${
    typeof v==='boolean' ? pill(v) : v}</span></div>`).join(''); }

async function loadStatus(){
  try { const d = await getJSON('/status');
    const c = d.clusters || {};
    document.querySelector('#status .body').innerHTML =
      rows(c) + `<div class="row"><span class="k">jepa.mode</span><span class="v">${d.jepa.mode}</span></div>`
      + `<div class="row"><span class="k">jepa.model</span><span class="v">${pill(d.jepa.model_available,'TORCH','NONE')}</span></div>`;
  } catch(e){ document.querySelector('#status .body').innerHTML = `<span class="err">${e}</span>`; }
}
async function loadOffensive(){
  try { const d = await getJSON('/offensive/status');
    const tools = (d.tools||[]).map(t=>`<div class="tool"><b>${t.name}</b> <span class="impact">${t.impact}</span></div>`).join('');
    document.querySelector('#offensive .body').innerHTML =
      `<div class="row"><span class="k">enabled</span><span class="v">${
        d.enabled ? '<span class="pill warn">ON</span>' : '<span class="pill ok">OFF (default)</span>'}</span></div>`
      + `<div class="row"><span class="k">default_deny</span><span class="v">${pill(d.default_deny)}</span></div>`
      + `<div class="row"><span class="k">lab_target</span><span class="v">${d.lab_target}</span></div>` + tools;
  } catch(e){ document.querySelector('#offensive .body').innerHTML = `<span class="err">${e}</span>`; }
}
async function loadContainment(){
  try { const d = await getJSON('/containment/policy');
    document.querySelector('#containment .body').innerHTML = `<pre>${JSON.stringify(d,null,2)}</pre>`;
  } catch(e){ document.querySelector('#containment .body').innerHTML = `<span class="err">${e}</span>`; }
}
async function loadCoverage(){
  try { const d = await getJSON('/coverage/summary');
    document.querySelector('#coverage .body').innerHTML = `<pre>${JSON.stringify(d,null,2)}</pre>`;
  } catch(e){ document.querySelector('#coverage .body').innerHTML = `<span class="err">${e}</span>`; }
}
document.getElementById('egress-form').addEventListener('submit', async (ev)=>{
  ev.preventDefault();
  const t = document.getElementById('egress-target').value.trim();
  const out = document.getElementById('egress-result');
  if(!t){ out.innerHTML=''; return; }
  try { const d = await getJSON('/egress/check?target='+encodeURIComponent(t));
    out.innerHTML = `<div class="row"><span class="k">${d.host}:${d.port}</span><span class="v">${
      d.allowed ? '<span class="pill ok">ALLOWED</span>' : '<span class="pill bad">DENIED</span>'}</span></div>`
      + `<div class="row"><span class="k">reason</span><span class="v">${d.reason}</span></div>`;
  } catch(e){ out.innerHTML = `<span class="err">${e}</span>`; }
});
loadStatus(); loadOffensive(); loadContainment(); loadCoverage();
