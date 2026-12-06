// Minimal approval inbox. All values are inserted with textContent, never as HTML.
export const INBOX_HTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SAMPSN approvals</title>
<style>
 body{font:15px/1.45 system-ui,sans-serif;max-width:880px;margin:32px auto;padding:0 16px;color:#1d1d1f}
 h1{font-size:22px} .card{border:1px solid #ddd;border-radius:8px;padding:14px 16px;margin:12px 0}
 .meta{color:#666;font-size:13px} .amt{font-weight:600} button{margin-right:8px;padding:6px 12px;border-radius:6px;border:1px solid #888;background:#fff;cursor:pointer}
 button.ok{background:#0b6;border-color:#0b6;color:#fff} input{padding:6px;border:1px solid #bbb;border-radius:6px;width:260px}
 .err{color:#b00}
</style></head><body>
<h1>SAMPSN: pending approvals</h1>
<p id="who" class="meta"></p>
<p id="tokrow"><label>Your approver token <input id="tok" type="password" autocomplete="off"></label></p>
<div id="list"></div><p class="err" id="err"></p>
<script>
const $ = (t, c, txt) => { const e = document.createElement(t); if (c) e.className = c; if (txt != null) e.textContent = txt; return e; };
// Company sign-in (OIDC) when the service has it: a session cookie replaces the token field.
async function whoami() {
  const res = await fetch('/auth/me');
  if (res.status === 404) return; // sign-in not configured: token field
  document.getElementById('tokrow').hidden = true;
  const who = document.getElementById('who'); who.replaceChildren();
  if (res.ok) {
    const me = await res.json();
    who.append('Signed in as ' + me.id + ' (' + (me.groups.join(', ') || 'no approver groups') + ') · ');
    const out = $('a', null, 'Sign out'); out.href = '/auth/logout'; who.append(out);
  } else {
    const a = $('a', null, 'Sign in with your company account'); a.href = '/auth/login'; who.append(a);
  }
}
async function load() {
  const res = await fetch('/v0/approvals?status=pending'); const { approvals } = await res.json();
  const list = document.getElementById('list'); list.replaceChildren();
  if (!approvals.length) list.append($('p', 'meta', 'Nothing waiting.'));
  for (const a of approvals) {
    const card = $('div', 'card'); card.id = a.id;
    const amt = a.amount ? a.amount.currency + ' ' + a.amount.value.toLocaleString() : '';
    card.append($('div', null, a.action + ' on ' + a.resource + ' (' + a.system + ')'));
    card.append($('div', 'amt', amt));
    card.append($('div', null, 'Reason given: ' + (a.justification || 'none')));
    card.append($('div', 'meta', 'Requested for ' + (a.requester || '-') + ' by agent ' + a.agent + ' · needs ' + a.group + ' · ' + (a.message || '')));
    const ok = $('button', 'ok', 'Approve'), no = $('button', null, 'Reject');
    ok.onclick = () => act(a.id, 'approve'); no.onclick = () => act(a.id, 'reject');
    card.append(ok, no); list.append(card);
  }
}
async function act(id, verb) {
  const comment = verb === 'reject' ? prompt('Why reject?') : null;
  const res = await fetch('/v0/approvals/' + id + '/' + verb, { method: 'POST',
    headers: Object.assign({ 'content-type': 'application/json', 'x-requested-with': 'approvals-inbox' },
      document.getElementById('tok').value ? { authorization: 'Bearer ' + document.getElementById('tok').value } : {}),
    body: JSON.stringify(comment ? { comment } : {}) });
  const body = await res.json(); document.getElementById('err').textContent = res.ok ? '' : body.error; load();
}
whoami(); load(); setInterval(load, 5000);
</script></body></html>`;
