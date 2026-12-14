"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const app = fs.readFileSync("app.js","utf8") + "\n" + fs.readFileSync("modules.js","utf8");
const html = fs.readFileSync("index.html","utf8");
const workerSource = fs.readFileSync("regex-worker.js","utf8");
function extractFunction(source,name) {
  const start=source.indexOf("function "+name+"(");assert.notEqual(start,-1,name+" should exist");
  let depth=0,opened=false,quote=null,escaped=false;
  for(let i=source.indexOf("{",start);i<source.length;i++){const ch=source[i];if(quote){if(escaped)escaped=false;else if(ch.charCodeAt(0)===92)escaped=true;else if(ch===quote)quote=null;continue;}if(ch==="\""||ch==="'"||ch.charCodeAt(0)===96){quote=ch;continue;}if(ch==="{"){depth++;opened=true;}if(ch==="}"&&opened&&--depth===0)return source.slice(start,i+1);}
  throw new Error("Could not extract "+name);
}
function runFunction(name,globals={}){const fn=extractFunction(app,name);const prefix=app.includes("async "+fn)?"async ":"";return vm.runInNewContext("("+prefix+fn+")",{...globals,TextDecoder,TextEncoder,JSON,Date,Number,Array,Error,Uint8Array,atob,btoa,Math,Object});}
test("application shell contains all core modules and views",()=>{for(const id of ["overviewView","catalogView","toolView","moduleView","passwordModule","osintModule","vaultSetup","vaultDashboard","osintResults"])assert.match(html,new RegExp('id="'+id+'"'));assert.match(html,/data-module="password"/);assert.match(html,/data-module="osint"/);assert.match(html,/<script src="modules\.js"><\/script>/);});
test("vault uses AES-256-GCM, PBKDF2-HMAC-SHA-256, random salt and fresh IV",()=>{assert.match(app,/name:\s*["']AES-GCM["'],\s*length:\s*256/);assert.match(app,/name:\s*["']PBKDF2["'],\s*salt,\s*iterations/);assert.match(app,/PBKDF2_ITERATIONS\s*=\s*600000/);assert.match(app,/getRandomValues\(new Uint8Array\(12\)\)/);assert.match(app,/getRandomValues\(new Uint8Array\(16\)\)/);assert.match(app,/localStorage\.setItem\(VAULT_KEY/);});
test("JWT inspector decodes valid claims and rejects malformed segments",()=>{const decode=runFunction("base64ToUtf8",{atob:value=>Buffer.from(value,"base64").toString("binary")});const inspect=runFunction("inspectJwt",{base64ToUtf8:decode});const b64=value=>Buffer.from(JSON.stringify(value)).toString("base64url");const token=b64({alg:"none"})+"."+b64({exp:1e100,sub:"demo"})+".";assert.match(inspect(token),/SIGNATURE[\s\S]*unsigned/i);assert.throws(()=>inspect("!.e30."),/Base64URL/);assert.throws(()=>inspect("a.b"),/three dot-separated/);});
test("vault metadata validation rejects corrupt parameters without replacing stored data",()=>{const validate=runFunction("validateVaultMetadata",{decodeBase64Bytes:value=>Uint8Array.from(Buffer.from(value,"base64"))});const valid={v:1,email:"local@example.com",iter:600000,salt:Buffer.alloc(16).toString("base64"),iv:Buffer.alloc(12).toString("base64"),ct:Buffer.alloc(32).toString("base64")};assert.equal(validate(valid).salt.length,16);assert.throws(()=>validate({...valid,iv:Buffer.alloc(4).toString("base64")}),/metadata is invalid/);assert.throws(()=>validate({...valid,iter:1}),/metadata is invalid/);assert.throws(()=>validate(null),/metadata is invalid/);assert.match(app,/Do not create a replacement vault over this data/);assert.match(app,/normalizeVaultEntries\(payload\.entries\)/);assert.match(app,/Array\.isArray\(payload\)/);});
test("OSINT queries include A, AAAA, MX, TXT, NS and CAA with explicit providers and timeouts",()=>{for(const type of ["A","AAAA","MX","TXT","NS","CAA"])assert.match(app,new RegExp('dnsLookup\\(domain,"'+type+'"\\)'));assert.match(app,/AbortSignal\.timeout\(10000\)/);assert.match(app,/https:\/\/rdap\.org\/domain\//);assert.match(app,/https:\/\/dns\.google\/resolve/);assert.match(app,/Combined input exceeds the 1 MB safety limit/);});
test("domain validation accepts public domains and rejects invalid targets",()=>{const validate=runFunction("validDomain");assert.equal(validate("Example.com"),"example.com");for(const value of ["localhost","bad domain.com","-bad.example","https://example.com/path","example.com/path","127.0.0.1","host.local"])assert.throws(()=>validate(value));});
function runWorker(message){const result={};const self={postMessage(value){result.value=value;}};vm.runInNewContext(workerSource,{self,RegExp,TextEncoder});self.onmessage({data:message});return result.value;}
test("regex worker returns global matches and capture groups",()=>{const result=runWorker({pattern:"(ab)",flags:"g",sample:"ab xx ab"});assert.equal(result.ok,true);assert.equal(result.matches.length,2);assert.deepEqual(Array.from(result.matches[0].groups),["ab"]);});
test("regex worker handles zero-length matches without looping forever",()=>{const result=runWorker({pattern:"^",flags:"g",sample:"abc"});assert.equal(result.ok,true);assert.equal(result.matches.length,1);});
test("regex worker reports invalid expressions",()=>{const result=runWorker({pattern:"[",flags:"",sample:"text"});assert.equal(result.ok,false);assert.match(result.error,/regular expression|unterminated/i);});

test("OSINT performs a dedicated DMARC TXT lookup and extracts SPF/DMARC markers",async()=>{
  const calls=[];
  const fakeDns=async(domain,type)=>{
    calls.push([domain,type]);
    if(domain==="example.com"&&type==="TXT")return {status:0,answers:['"v=spf1 -all"']};
    if(domain==="_dmarc.example.com"&&type==="TXT")return {status:0,answers:['"v=DMARC1; p=reject"']};
    return {status:0,answers:[]};
  };
  const run=runFunction("runOsint",{validDomain:runFunction("validDomain"),dnsLookup:fakeDns,fetch:async()=>({ok:true,json:async()=>({nameservers:[]})}),AbortSignal:{timeout:()=>({})},checkToolSize:()=>{}});
  const report=await run("example.com");
  assert.ok(calls.some(([domain,type])=>domain==="_dmarc.example.com"&&type==="TXT"));
  assert.deepEqual(Array.from(report.dns.SPF.answers),['"v=spf1 -all"']);
  assert.deepEqual(Array.from(report.dns.DMARC.answers),['"v=DMARC1; p=reject"']);
});
test("vault entry normalization rejects duplicate IDs and malformed fields",()=>{
  const normalize=runFunction("normalizeVaultEntries");
  assert.deepEqual(JSON.parse(JSON.stringify(normalize([{id:"one",title:"GitHub",password:"secret"}]))),[{id:"one",title:"GitHub",username:"",password:"secret",notes:""}]);
  assert.throws(()=>normalize([{id:"same",title:"A"},{id:"same",title:"B"}]),/Vault contents are invalid/);
  assert.throws(()=>normalize([{id:"one",title:"A",password:42}]),/Vault contents are invalid/);
});
test("vault locks and clears form secrets when the page becomes hidden",()=>{
  assert.match(app,/visibilitychange/);
  assert.match(app,/Vault locked because the page was hidden/);
  assert.match(app,/masterPasswordConfirm/);
});
