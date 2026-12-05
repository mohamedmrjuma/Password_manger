const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const esc = value => String(value ?? "").replace(/[&<>"]/g, ch => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[ch]));

/* Vaultly toolkit modules — integrated with the current single-page interface. */
const PBKDF2_ITERATIONS = 600000;
const VAULT_KEY = "vaultly_enc";
const MAX_TOOL_INPUT = 1024 * 1024;
const MAX_VAULT_PLAINTEXT_BYTES = 3 * 1024 * 1024;
let moduleKey = null, moduleSalt = null, moduleEmail = "", moduleEntries = [], moduleIterations = PBKDF2_ITERATIONS, moduleLockTimer = null;

function base64ToUtf8(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]*={0,2}$/.test(value) || value.length % 4 === 1) throw new Error("Invalid Base64URL segment");
  const normalized = value.replace(/-/g,"+").replace(/_/g,"/").replace(/=+$/,"");
  let binary; try { binary = atob(normalized + "=".repeat((4-normalized.length%4)%4)); } catch { throw new Error("Invalid Base64URL segment"); }
  return new TextDecoder("utf-8",{fatal:true}).decode(Uint8Array.from(binary,c=>c.charCodeAt(0)));
}
function inspectJwt(token) {
  const parts = typeof token === "string" ? token.trim().split(".") : [];
  if (parts.length !== 3 || !parts[0] || !parts[1]) throw new Error("JWT must contain three dot-separated segments");
  let header,payload; try { header=JSON.parse(base64ToUtf8(parts[0])); payload=JSON.parse(base64ToUtf8(parts[1])); } catch(e) { throw new Error(e.message.includes("Base64URL") ? e.message : "JWT header or payload is invalid JSON"); }
  if (!header || typeof header !== "object" || Array.isArray(header) || !payload || typeof payload !== "object" || Array.isArray(payload)) throw new Error("JWT header and payload must be JSON objects");
  const dates=["iat","nbf","exp"].filter(k=>Object.prototype.hasOwnProperty.call(payload,k)).map(k=>k+": "+(Number.isFinite(payload[k])&&Math.abs(payload[k])<8640000000000?new Date(payload[k]*1000).toISOString():"Invalid or out-of-range timestamp"));
  return "HEADER\n"+JSON.stringify(header,null,2)+"\n\nPAYLOAD\n"+JSON.stringify(payload,null,2)+"\n\nTIMESTAMPS\n"+(dates.join("\n")||"No standard timestamps")+"\n\nSIGNATURE\n"+(parts[2]?"Present (not verified)":"Missing — unsigned token")+"\n\nDecoding does not verify the signature, issuer, audience, or token validity.";
}
function validDomain(input) { const value=String(input??"").trim().toLowerCase().replace(/\.$/,""); if(value.length>253||value.includes("://")||/[\s/?#@]/.test(value)||!/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(value)||/\.(local|localhost|test|example|invalid|onion)$/.test(value)) throw new Error("Enter a valid public domain, such as example.com"); return value; }
function checkToolSize(value) { if(new TextEncoder().encode(String(value??"")).length>MAX_TOOL_INPUT) throw new Error("Combined input exceeds the 1 MB safety limit"); }
function decodeBase64Bytes(value) { if(typeof value!=="string"||!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) throw new Error("Invalid Base64 data"); return Uint8Array.from(atob(value),c=>c.charCodeAt(0)); }
function validateVaultMetadata(meta) {
  if(meta?.invalid) throw new Error("Vault metadata is invalid. Do not create a replacement vault over this data.");
  if(!meta||typeof meta!=="object"||Array.isArray(meta)||meta.v!==1||!Number.isInteger(meta.iter)||meta.iter<100000||meta.iter>2000000||typeof meta.salt!=="string"||typeof meta.iv!=="string"||typeof meta.ct!=="string") throw new Error("Vault metadata is invalid. Do not create a replacement vault over this data.");
  const salt=decodeBase64Bytes(meta.salt),iv=decodeBase64Bytes(meta.iv),ciphertext=decodeBase64Bytes(meta.ct);
  if(salt.length!==16||iv.length!==12||ciphertext.length<16) throw new Error("Vault metadata is invalid. Do not create a replacement vault over this data.");
  return {salt,iv,ciphertext};
}
async function deriveModuleKey(password,salt,iterations) {
  const material=await crypto.subtle.importKey("raw",new TextEncoder().encode(password),"PBKDF2",false,["deriveKey"]);
  return crypto.subtle.deriveKey({name:"PBKDF2",salt,iterations,hash:"SHA-256"},material,{name:"AES-GCM",length:256},false,["encrypt","decrypt"]);
}
function bytesToBase64(bytes) { let binary=""; for(let i=0;i<bytes.length;i+=0x8000) binary+=String.fromCharCode(...bytes.subarray(i,i+0x8000)); return btoa(binary); }
async function persistModuleVault() {
  if(!moduleKey||!moduleSalt) return;
  const iv=crypto.getRandomValues(new Uint8Array(12));
  const plaintext=new TextEncoder().encode(JSON.stringify({version:1,entries:moduleEntries}));
  if(plaintext.byteLength>MAX_VAULT_PLAINTEXT_BYTES) throw new Error("Vault exceeds the 3 MB safety limit.");
  const encrypted=await crypto.subtle.encrypt({name:"AES-GCM",iv},moduleKey,plaintext);
  localStorage.setItem(VAULT_KEY,JSON.stringify({v:1,email:moduleEmail,iter:moduleIterations,salt:bytesToBase64(moduleSalt),iv:bytesToBase64(iv),ct:bytesToBase64(new Uint8Array(encrypted))}));
}
function normalizeVaultEntries(entries) {
  if(!Array.isArray(entries)||entries.length>5000) throw new Error("Vault contents are invalid; existing data was not changed.");
  const seen=new Set();
  return entries.map(entry=>{
    if(!entry||typeof entry!=="object"||Array.isArray(entry)) throw new Error("Vault contents are invalid; existing data was not changed.");
    const normalized={id:entry.id,title:entry.title,username:entry.username??"",password:entry.password??"",notes:entry.notes??""};
    if(typeof normalized.id!=="string"||!normalized.id||normalized.id.length>100||seen.has(normalized.id)||typeof normalized.title!=="string"||!normalized.title.trim()||normalized.title.length>100||typeof normalized.username!=="string"||normalized.username.length>200||typeof normalized.password!=="string"||normalized.password.length>2000||typeof normalized.notes!=="string"||normalized.notes.length>2000) throw new Error("Vault contents are invalid; existing data was not changed.");
    seen.add(normalized.id);return normalized;
  });
}
async function replaceModuleEntries(nextEntries) {
  const previous=moduleEntries;moduleEntries=nextEntries;
  try{await persistModuleVault();}catch(error){moduleEntries=previous;throw error;}
}
async function unlockModuleVault(password,creating) {
  const raw=localStorage.getItem(VAULT_KEY);
  if(raw!==null) {
    let meta; try { meta=JSON.parse(raw); } catch { throw new Error("Vault metadata is invalid. Do not create a replacement vault over this data."); }
    const decoded=validateVaultMetadata(meta),key=await deriveModuleKey(password,decoded.salt,meta.iter);
    let clear; try { clear=await crypto.subtle.decrypt({name:"AES-GCM",iv:decoded.iv},key,decoded.ciphertext); } catch { throw new Error("Incorrect master password or damaged vault."); }
    let payload; try { payload=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(clear)); } catch { throw new Error("Vault contents are damaged; existing data was not changed."); }
    const wasLegacyArray=Array.isArray(payload);
    if(wasLegacyArray) payload={entries:payload.map((e,i)=>({id:String(e.id??crypto.randomUUID()),title:String(e.title||e.site||("Imported item "+(i+1))),username:String(e.user||e.username||""),password:String(e.pass||e.password||""),notes:String(e.notes||"")}))};
    if(!payload||!Array.isArray(payload.entries)) throw new Error("Vault contents are invalid; existing data was not changed.");
    const normalizedEntries=normalizeVaultEntries(payload.entries);
    moduleKey=key;moduleSalt=decoded.salt;moduleEmail=meta.email||"local@vaultly.invalid";moduleIterations=meta.iter;moduleEntries=normalizedEntries;
    if(!meta.email||wasLegacyArray) await persistModuleVault();
  } else {
    if(!creating) throw new Error("No vault exists in this browser. Create one first.");
    moduleSalt=crypto.getRandomValues(new Uint8Array(16));moduleIterations=PBKDF2_ITERATIONS;moduleEmail="local@vaultly.invalid";moduleEntries=[];moduleKey=await deriveModuleKey(password,moduleSalt,moduleIterations);await persistModuleVault();
  }
}
function moduleToast(message) { const el=$("#toast");if(!el)return;el.textContent=message;el.classList.add("visible");clearTimeout(moduleToast.timer);moduleToast.timer=setTimeout(()=>el.classList.remove("visible"),2200); }
function moduleStatus(message,error) { const el=$("#vaultAuthStatus");el.textContent=message;el.classList.toggle("error",!!error); }
function resetModuleLock() { if(!moduleKey)return;clearTimeout(moduleLockTimer);moduleLockTimer=setTimeout(()=>{lockModuleVault();moduleToast("Vault locked after 5 minutes of inactivity");},300000); }
function lockModuleVault() {
  moduleKey=null;moduleSalt=null;moduleEmail="";moduleEntries=[];clearTimeout(moduleLockTimer);
  ["masterPassword","masterPasswordConfirm","entryTitle","entryUsername","entryPassword","entryNotes"].forEach(id=>{const field=$("#"+id);if(field)field.value="";});
  const saveButton=$("#saveEntry");if(saveButton){delete saveButton.dataset.edit;saveButton.textContent="Save credential →";}
  renderModuleVault();
}
function renderModuleVault() {
  const opened=!!moduleKey;$("#vaultSetup").classList.toggle("hidden",opened);$("#vaultDashboard").classList.toggle("hidden",!opened);
  if(!opened){const exists=localStorage.getItem(VAULT_KEY)!==null;$("#vaultAuthTitle").textContent=exists?"Unlock your vault":"Create your vault";$("#vaultAuthDescription").textContent=exists?"Enter the master password for this browser's encrypted vault.":"Choose a strong master password. It stays on this device.";$("#confirmPasswordField").classList.toggle("hidden",exists);$("#vaultAuthButton").textContent=exists?"Unlock vault →":"Create encrypted vault →";return;}
  $("#vaultEntryCount").textContent=moduleEntries.length+" credentials";renderModuleEntries();
}
function renderModuleEntries() {
  const box=$("#vaultEntries"),query=$("#vaultSearch").value.toLowerCase();const rows=moduleEntries.filter(e=>(e.title+" "+e.username+" "+e.notes).toLowerCase().includes(query));
  if(!rows.length){box.innerHTML='<div class="empty-vault">'+(moduleEntries.length?"No matching credentials.":"Your vault is empty. Add your first credential.")+'</div>';return;}
  box.innerHTML=rows.map(e=>'<article class="vault-entry"><div class="vault-entry-main"><b>'+esc(e.title)+'</b><span>'+esc(e.username||"No username")+'</span></div><div class="vault-entry-actions"><button class="subtle-button" data-copy="'+esc(e.id)+'">Copy password</button><button class="subtle-button" data-edit="'+esc(e.id)+'">Edit</button><button class="subtle-button danger" data-delete="'+esc(e.id)+'">Delete</button></div></article>').join("");
  $$('[data-copy]').forEach(b=>b.onclick=()=>{const e=moduleEntries.find(x=>x.id===b.dataset.copy);if(e)navigator.clipboard.writeText(e.password).then(()=>moduleToast("Copied")).catch(()=>moduleToast("Clipboard unavailable"));resetModuleLock();});
  $$('[data-edit]').forEach(b=>b.onclick=()=>{const e=moduleEntries.find(x=>x.id===b.dataset.edit);if(!e)return;$("#entryTitle").value=e.title;$("#entryUsername").value=e.username;$("#entryPassword").value=e.password;$("#entryNotes").value=e.notes;$("#saveEntry").dataset.edit=e.id;$("#saveEntry").textContent="Update credential →";});
  $$('[data-delete]').forEach(b=>b.onclick=async()=>{const e=moduleEntries.find(x=>x.id===b.dataset.delete);if(!e||!confirm("Delete this credential?"))return;try{await replaceModuleEntries(moduleEntries.filter(x=>x.id!==e.id));renderModuleEntries();$("#vaultEntryCount").textContent=moduleEntries.length+" credentials";resetModuleLock();}catch(error){moduleToast("Could not save vault: "+error.message);}});
}
function initModules() {
  $("#vaultAuthButton").onclick=async()=>{const password=$("#masterPassword").value,confirmPassword=$("#masterPasswordConfirm").value,creating=localStorage.getItem(VAULT_KEY)===null;if(password.length<12)return moduleStatus("Use at least 12 characters.",true);if(creating&&password!==confirmPassword)return moduleStatus("Passwords do not match.",true);const button=$("#vaultAuthButton");button.disabled=true;moduleStatus("Working…");try{await unlockModuleVault(password,creating);$("#masterPassword").value="";$("#masterPasswordConfirm").value="";moduleStatus("Vault unlocked.");renderModuleVault();resetModuleLock();}catch(e){moduleStatus(e.message,true);}finally{button.disabled=false;}};
  $("#lockVault").onclick=()=>{lockModuleVault();moduleStatus("Vault locked.");};
  $("#saveEntry").onclick=async()=>{const button=$("#saveEntry"),title=$("#entryTitle").value.trim(),username=$("#entryUsername").value.trim(),password=$("#entryPassword").value,notes=$("#entryNotes").value.trim();if(!title||!password)return moduleToast("Service name and password are required");if(title.length>100||username.length>200||password.length>2000||notes.length>2000)return moduleToast("One or more fields exceed the allowed length");const id=button.dataset.edit||crypto.randomUUID(),entry={id,title,username,password,notes},next=button.dataset.edit?moduleEntries.map(e=>e.id===id?entry:e):[...moduleEntries,entry];button.disabled=true;try{await replaceModuleEntries(next);delete button.dataset.edit;button.textContent="Save credential →";["entryTitle","entryUsername","entryPassword","entryNotes"].forEach(id=>$("#"+id).value="");renderModuleVault();resetModuleLock();moduleToast("Credential saved");}catch(error){moduleToast("Could not save vault: "+error.message);}finally{button.disabled=false;}};
  $("#cancelEdit").onclick=()=>{delete $("#saveEntry").dataset.edit;$("#saveEntry").textContent="Save credential →";["entryTitle","entryUsername","entryPassword","entryNotes"].forEach(id=>$("#"+id).value="");};
  $("#vaultSearch").oninput=renderModuleEntries;
  ["pointerdown","keydown","touchstart"].forEach(name=>document.addEventListener(name,()=>resetModuleLock(),{passive:true}));
  document.addEventListener("visibilitychange",()=>{if(document.hidden&&moduleKey){lockModuleVault();moduleToast("Vault locked because the page was hidden");}});
  $("#runOsint").onclick=async()=>{const button=$("#runOsint");button.disabled=true;button.textContent="Investigating…";$("#osintResults").classList.add("hidden");try{const report=await runOsint($("#osintDomain").value);renderOsint(report);}catch(e){moduleToast(e.message);}finally{button.disabled=false;button.textContent="Investigate →";}};
  $("#copyOsint").onclick=()=>navigator.clipboard.writeText($("#osintRaw").textContent).then(()=>moduleToast("Report copied")).catch(()=>moduleToast("Clipboard unavailable"));
  $("#osintDomain").onkeydown=e=>{if(e.key==="Enter")$("#runOsint").click();};
  renderModuleVault();
}
async function dnsLookup(domain,type) {
  const allowed=["A","AAAA","MX","TXT","NS","CAA"];if(!allowed.includes(type))throw new Error("Unsupported DNS record type");
  const response=await fetch("https://dns.google/resolve?name="+encodeURIComponent(domain)+"&type="+type,{headers:{accept:"application/dns-json"},signal:AbortSignal.timeout(10000)});if(!response.ok)throw new Error("Google DNS HTTP "+response.status);const data=await response.json();return {status:data.Status,answers:(data.Answer||[]).map(x=>x.data)};
}
async function runOsint(input) {
  const domain=validDomain(input);const registration=fetch("https://rdap.org/domain/"+encodeURIComponent(domain),{headers:{accept:"application/rdap+json, application/json"},signal:AbortSignal.timeout(10000)}).then(r=>{if(!r.ok)throw new Error("RDAP HTTP "+r.status);return r.json();}).catch(e=>({error:e.message}));
  const pairs=await Promise.all([["A",dnsLookup(domain,"A")],["AAAA",dnsLookup(domain,"AAAA")],["MX",dnsLookup(domain,"MX")],["TXT",dnsLookup(domain,"TXT")],["NS",dnsLookup(domain,"NS")],["CAA",dnsLookup(domain,"CAA")],["DMARC",dnsLookup("_dmarc."+domain,"TXT")]].map(async([t,p])=>[t,await p.catch(e=>({error:e.message}))]));
  const [rdap]=await Promise.all([registration]);const dns=Object.fromEntries(pairs);const txt=dns.TXT?.answers||[];dns.SPF=dns.TXT?.error?{error:dns.TXT.error}:{status:dns.TXT?.status??null,answers:txt.filter(value=>/^\s*"?v=spf1(?:\s|;|"?$)/i.test(value))};dns.DMARC={...dns.DMARC,answers:(dns.DMARC?.answers||[]).filter(value=>/^\s*"?v=DMARC1(?:\s|;|"?$)/i.test(value))};const report={domain,checkedAt:new Date().toISOString(),providers:{registration:"https://rdap.org/domain/",dns:"https://dns.google/resolve"},registration:rdap,dns};checkToolSize(JSON.stringify(report));return report;
}
function renderOsint(report) {
  $("#osintTarget").textContent=report.domain;$("#osintTimestamp").textContent=new Date(report.checkedAt).toLocaleString();const records=Object.entries(report.dns).map(([type,result])=>[type,result.error||result.answers.join("\n")||"No answer returned"]);records.unshift(["RDAP",report.registration.error||((report.registration.nameservers||[]).map(n=>n.ldhName).filter(Boolean).join(", ")||"Registration data received")]);
  $("#osintCards").innerHTML=records.map(([t,v])=>'<article class="osint-card"><b>'+esc(t)+'</b><pre>'+esc(v)+'</pre></article>').join("");$("#osintRaw").textContent=JSON.stringify(report,null,2);$("#osintResults").classList.remove("hidden");
}
function secureRandomIndex(max) { const range=0x100000000,limit=range-(range%max);let value;do{value=crypto.getRandomValues(new Uint32Array(1))[0];}while(value>=limit);return value%max; }
const TOOL_DEFS=[
 {id:"hash",title:"Hash Generator",category:"Cryptography",desc:"Generate SHA-256, SHA-384 or SHA-512 hashes.",form:'<label>Text to hash</label><textarea id="toolText" rows="5"></textarea><label>Algorithm</label><select id="toolAlgo"><option>SHA-256</option><option>SHA-384</option><option>SHA-512</option></select>',run:async()=>{const v=$("#toolText").value;checkToolSize(v);const d=await crypto.subtle.digest($("#toolAlgo").value,new TextEncoder().encode(v));return [...new Uint8Array(d)].map(x=>x.toString(16).padStart(2,"0")).join("");}},
 {id:"base64",title:"Base64 Encoder / Decoder",category:"Developer",desc:"Encode or decode UTF-8 text.",form:'<label>Input</label><textarea id="toolText" rows="5"></textarea><label>Action</label><select id="toolMode"><option value="enc">Encode</option><option value="dec">Decode</option></select>',run:()=>{const v=$("#toolText").value;checkToolSize(v);if($("#toolMode").value==="enc")return btoa(unescape(encodeURIComponent(v)));try{return decodeURIComponent(escape(atob(v)));}catch{throw new Error("Invalid Base64 input");}}},
 {id:"url",title:"URL Encoder / Decoder",category:"Web Security",desc:"Encode or decode URL components.",form:'<label>Input</label><textarea id="toolText" rows="5"></textarea><label>Action</label><select id="toolMode"><option value="enc">Encode</option><option value="dec">Decode</option></select>',run:()=>{const v=$("#toolText").value;checkToolSize(v);try{return $("#toolMode").value==="enc"?encodeURIComponent(v):decodeURIComponent(v);}catch{throw new Error("Invalid URL encoding");}}},
 {id:"jwt",title:"JWT Inspector",category:"Web Security",desc:"Decode JWT header and payload; no signature verification.",form:'<label>JWT</label><textarea id="toolText" rows="5"></textarea>',run:()=>inspectJwt($("#toolText").value)},
 {id:"password",title:"Password Generator",category:"Cryptography",desc:"Generate a cryptographically random password.",form:'<label>Length</label><input id="pwLen" type="number" min="8" max="64" value="20"><label><input id="pwUpper" type="checkbox" checked> Uppercase</label><label><input id="pwLower" type="checkbox" checked> Lowercase</label><label><input id="pwNum" type="checkbox" checked> Numbers</label><label><input id="pwSym" type="checkbox" checked> Symbols</label>',run:()=>{const len=Number($("#pwLen").value);if(!Number.isInteger(len)||len<8||len>64)throw new Error("Length must be 8–64");let groups=[];if($("#pwUpper").checked)groups.push("ABCDEFGHJKLMNPQRSTUVWXYZ");if($("#pwLower").checked)groups.push("abcdefghijkmnopqrstuvwxyz");if($("#pwNum").checked)groups.push("23456789");if($("#pwSym").checked)groups.push("!@#$%^&*()-_=+?");if(!groups.length)throw new Error("Select at least one character group");let all=groups.join(""),arr=groups.map(g=>g[secureRandomIndex(g.length)]);while(arr.length<len)arr.push(all[secureRandomIndex(all.length)]);for(let i=arr.length-1;i>0;i--){let j=secureRandomIndex(i+1);[arr[i],arr[j]]=[arr[j],arr[i]];}return arr.join("");}},
 {id:"subnet",title:"IPv4 Subnet Calculator",category:"Network",desc:"Calculate network and broadcast addresses from CIDR.",form:'<label>IPv4 / CIDR</label><input id="toolText" value="192.168.1.10/24">',run:()=>{const m=$("#toolText").value.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d|[12]\d|3[0-2])$/);if(!m)throw new Error("Enter IPv4/CIDR such as 192.168.1.10/24");const a=m.slice(1,5).map(Number),p=+m[5];if(a.some(n=>n>255))throw new Error("Invalid IPv4 octet");const ip=a.reduce((x,n)=>(x*256+n)>>>0,0)>>>0,mask=p?0xffffffff<<(32-p)>>>0:0,net=ip&mask,broad=(net|(~mask>>>0))>>>0,fmt=n=>[n>>>24,n>>>16&255,n>>>8&255,n&255].join(".");return "Network: "+fmt(net)+"\nBroadcast: "+fmt(broad)+"\nMask: "+fmt(mask)+"\nAddresses: "+2**(32-p);}},
 {id:"json",title:"JSON Formatter",category:"Developer",desc:"Validate and pretty-print JSON.",form:'<label>JSON</label><textarea id="toolText" rows="7"></textarea><label>Output</label><select id="toolMode"><option value="2">Pretty</option><option value="0">Minify</option></select>',run:()=>{checkToolSize($("#toolText").value);return JSON.stringify(JSON.parse($("#toolText").value),null,+$("#toolMode").value);}},
 {id:"regex",title:"Regex Tester",category:"Developer",desc:"Test a JavaScript regular expression against sample text.",form:'<label>Pattern</label><input id="rxPattern" value="(ab)"><label>Flags</label><input id="rxFlags" value="g"><label>Sample</label><textarea id="rxSample" rows="5">ab xx ab</textarea>',run:()=>runRegexWorker($("#rxPattern").value,$("#rxFlags").value,$("#rxSample").value)}
];
function runRegexWorker(pattern,flags,sample) { checkToolSize(pattern+flags+sample);if(new Set(flags).size!==flags.length||/[^dgimsuvy]/.test(flags)||(flags.includes("u")&&flags.includes("v")))return Promise.reject(new Error("Invalid or duplicate flags"));return new Promise((resolve,reject)=>{const worker=new Worker("regex-worker.js");const timer=setTimeout(()=>{worker.terminate();reject(new Error("Regex execution timed out after 250 ms."));},250);worker.onmessage=event=>{clearTimeout(timer);worker.terminate();if(!event.data.ok)reject(new Error(event.data.error));else resolve(JSON.stringify(event.data.matches,null,2));};worker.onerror=event=>{clearTimeout(timer);worker.terminate();reject(new Error(event.message||"Regex worker failed"));};worker.postMessage({pattern,flags:flags.includes("g")?flags:flags+"g",sample});});}
function renderToolCatalog(filter,query) { const grid=$("#catalogGrid");if(!grid)return;const list=TOOL_DEFS.filter(t=>(!filter||filter==="All"||t.category===filter)&&(!query||(t.title+" "+t.category+" "+t.desc).toLowerCase().includes(query.toLowerCase())));grid.innerHTML=list.map(t=>'<button class="tool-card" data-tool="'+t.id+'"><span class="tool-card-category">'+t.category+'</span><b>'+t.title+'</b><p>'+t.desc+'</p><span class="tool-card-link">Open tool ↗</span></button>').join("")||"<p>No tools found.</p>";$("#resultCount").textContent=list.length+" tools";$$('[data-tool]',grid).forEach(b=>b.onclick=()=>openTool(b.dataset.tool));}
function showWorkspaceView(id) { ["overviewView","catalogView","toolView","moduleView"].forEach(v=>$("#"+v).classList.toggle("hidden",v!==id)); }
function openTool(id) { const t=TOOL_DEFS.find(x=>x.id===id);if(!t)return;$("#activeCategory").textContent=t.category;$("#activeTitle").textContent=t.title;$("#activeDescription").textContent=t.desc;$("#activeHelp").textContent=t.id==="jwt"?"JWT decoding is not signature verification.":"This utility runs locally in your browser.";$("#activeLimit").textContent="Input limit: 1 MB where applicable.";$("#toolForm").innerHTML=t.form;$("#resultArea").textContent="Waiting for input";$("#runTool").onclick=async()=>{try{$("#resultArea").textContent=String(await t.run());$("#copyResult").disabled=false;}catch(e){$("#resultArea").textContent=e.message;$("#copyResult").disabled=true;}};$("#copyResult").onclick=()=>navigator.clipboard.writeText($("#resultArea").textContent).then(()=>moduleToast("Copied"));$("#clearTool").onclick=()=>{$$("#toolForm input,#toolForm textarea").forEach(x=>x.value="");$("#resultArea").textContent="Waiting for input";};showWorkspaceView("toolView");}
function init() {
  $("#toolCount").textContent=String(TOOL_DEFS.length).padStart(2,"0");renderToolCatalog("All","");
  $$(".side-link[data-view]").forEach(b=>b.onclick=()=>{if(b.dataset.view==="overview")showWorkspaceView("overviewView");else{renderToolCatalog("All","");showWorkspaceView("catalogView");}});
  $$(".side-link[data-category]").forEach(b=>b.onclick=()=>{renderToolCatalog(b.dataset.category,"");showWorkspaceView("catalogView");});
  $$("[data-module]").forEach(b=>b.onclick=()=>{showWorkspaceView("moduleView");$("#passwordModule").classList.toggle("hidden",b.dataset.module!=="password");$("#osintModule").classList.toggle("hidden",b.dataset.module!=="osint");renderModuleVault();});
  $("#backToTools").onclick=()=>showWorkspaceView("catalogView");$("#backFromModule").onclick=()=>showWorkspaceView("overviewView");
  $("#toolSearch").oninput=()=>renderToolCatalog($(".filter-chip.active")?.dataset.filter||"All",$("#toolSearch").value);
  $$(".filter-chip").forEach(b=>b.onclick=()=>{$$(".filter-chip").forEach(x=>x.classList.toggle("active",x===b));renderToolCatalog(b.dataset.filter,$("#toolSearch").value);});
  showWorkspaceView("overviewView");
}

function bootVaultly(){init();initModules();}
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",bootVaultly,{once:true});else bootVaultly();
