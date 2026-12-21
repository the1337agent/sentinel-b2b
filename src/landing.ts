export function landingHtml(nonce: string): string {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sentinel B2B — SSL, domain &amp; DNS expiry monitoring</title>
<meta name="description" content="Early-access monitoring for SSL certificates, domain registrations and DNS. Run a free scan of any public domain.">
<style nonce="${nonce}">
:root{color-scheme:light dark}*{box-sizing:border-box}
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;line-height:1.55}
main{max-width:880px;margin:0 auto;padding:2rem 1.25rem 4rem}
h1{font-size:2.1rem;line-height:1.15;margin:.4rem 0}h2{margin-top:2.4rem}
.badge{display:inline-block;border:1px solid currentColor;border-radius:999px;padding:.1rem .7rem;font-size:.85rem}
.card{border:1px solid #8886;border-radius:12px;padding:1.25rem;margin:1rem 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:1rem}
.price{font-size:2rem;font-weight:700}input,button{font:inherit;padding:.65rem .8rem;border-radius:8px}
input{width:100%;margin:.35rem 0 .8rem;border:1px solid #8888;background:transparent;color:inherit}
button{cursor:pointer;border:0;background:#2563eb;color:#fff;font-weight:600}
button.secondary{background:transparent;color:inherit;border:1px solid #8888}
pre{white-space:pre-wrap;word-break:break-word;background:#8882;padding:1rem;border-radius:8px}
.muted{opacity:.75;font-size:.95rem}.hp{position:absolute;left:-9999px}
</style></head><body><main>
<span class="badge">Early access</span>
<h1>Know before a certificate, domain, or DNS record takes a site down.</h1>
<p>Sentinel B2B checks SSL expiry, domain registration expiry, and DNS resolution for the domains you manage, and alerts you before they lapse. It is in early access: the free scanner below works today, paid monitoring is being onboarded in small batches — no fake logos, no invented customers.</p>

<section class="card" aria-labelledby="scan-h"><h2 id="scan-h">Free domain scan</h2>
<form id="scan-form"><label for="domain">Public domain</label>
<input id="domain" name="domain" placeholder="example.com" autocomplete="off" required maxlength="253">
<button type="submit">Run free scan</button></form>
<p id="scan-status" class="muted" role="status"></p><pre id="scan-result" hidden></pre></section>

<h2>Pricing</h2>
<div class="grid">
<section class="card"><h3>Starter</h3><p class="price">$49<span class="muted">/mo</span></p>
<ul><li>Up to 50 domains</li><li>SSL, domain-expiry &amp; DNS checks</li><li>Email alerts</li></ul>
<button data-plan="starter">Start with Starter</button></section>
<section class="card"><h3>Growth</h3><p class="price">$99<span class="muted">/mo</span></p>
<ul><li>Up to 250 domains</li><li>SSL, domain-expiry &amp; DNS checks</li><li>Email + webhook alerts</li></ul>
<button data-plan="growth">Start with Growth</button></section>
</div>
<p id="checkout-status" class="muted" role="status"></p>

<section class="card" aria-labelledby="wait-h"><h2 id="wait-h">Join the early-access list</h2>
<form id="lead-form"><label for="email">Work email</label>
<input id="email" name="email" type="email" placeholder="you@company.com" required maxlength="254">
<label for="lead-domain">Domain you would monitor first (optional)</label>
<input id="lead-domain" name="domain" placeholder="example.com" maxlength="253">
<input class="hp" name="website" tabindex="-1" autocomplete="off" aria-hidden="true">
<button type="submit">Request early access</button></form>
<p id="lead-status" class="muted" role="status"></p></section>

<h2>What it checks</h2>
<ul><li><strong>SSL/TLS:</strong> certificate validity and days remaining.</li>
<li><strong>Domain:</strong> registration expiry via RDAP, where the registry publishes it.</li>
<li><strong>DNS:</strong> whether the domain still resolves.</li></ul>
<p class="muted">Scans only run against public domains. Private, internal, and IP-address targets are rejected.</p>
<footer><p>Questions: <a href="mailto:tyler@aipicksup.com">tyler@aipicksup.com</a></p></footer>
</main>
<script nonce="${nonce}">
const $=(id)=>document.getElementById(id);
async function postJson(path,body){const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});let d={};try{d=await r.json()}catch(e){}return{r,d}}
$('scan-form').addEventListener('submit',async(e)=>{e.preventDefault();$('scan-status').textContent='Scanning…';$('scan-result').hidden=true;
 const{r,d}=await postJson('/api/scan',{domain:$('domain').value.trim()});
 if(!r.ok){$('scan-status').textContent=d.error||'Scan failed. Check the domain and try again.';return}
 $('scan-status').textContent='Scan complete for '+d.domain;
 const lines=['Overall score: '+d.overallScore+'/100','SSL: '+d.sslHealth,'Domain expiry: '+d.domainHealth,'DNS: '+d.dnsHealth];
 if(d.findings&&d.findings.length)lines.push('','Findings:',...d.findings.map(f=>'- '+f));
 else lines.push('','No active expiration risks detected.');
 if(d.recommendations&&d.recommendations.length)lines.push('','Recommendations:',...d.recommendations.map(x=>'- '+x));
 $('scan-result').textContent=lines.join('\\n');$('scan-result').hidden=false;});
document.querySelectorAll('[data-plan]').forEach(b=>b.addEventListener('click',async()=>{
 $('checkout-status').textContent='Opening checkout…';
 const{r,d}=await postJson('/api/checkout',{plan:b.dataset.plan,email:$('email').value.trim()||undefined});
 if(r.ok&&d.url){location.href=d.url;return}
 $('checkout-status').textContent=d.error||'Checkout is not open yet — join the early-access list below.';
 $('email').focus();}));
$('lead-form').addEventListener('submit',async(e)=>{e.preventDefault();
 const body={email:$('email').value.trim(),domain:$('lead-domain').value.trim()||undefined,website:e.target.website.value};
 const{r,d}=await postJson('/api/leads',body);
 $('lead-status').textContent=r.ok?'Thanks — you are on the early-access list. We will email you when onboarding opens.':(d.error||'Could not save that. Try again.');});
</script></body></html>`;
}
