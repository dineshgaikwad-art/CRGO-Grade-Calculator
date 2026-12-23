const {test,before}=require('node:test');
const assert=require('node:assert/strict');
const base=process.env.AUDIT_BASE_URL;
let token;
async function req(path,body,raw=false){return fetch(base+path,{method:body===undefined?'GET':'POST',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},...(body===undefined?{}:{body:raw?body:JSON.stringify(body)}),signal:AbortSignal.timeout(15000)});}
before(async()=>{assert.equal(base,'http://127.0.0.1:8091');const r=await req('/api/auth/login',{email:process.env.ADMIN_INIT_EMAIL,password:process.env.ADMIN_INIT_PASSWORD});assert.equal(r.status,200);token=(await r.json()).token;assert.ok(token);});
for(const path of ['/data/kryfs.db','/data/kryfs.db-wal','/data/.auth_secret','/.git/config','/.env.example','/api/cert/..%2Fserver.js']) test('Sensitive path denied: '+path,async()=>{assert.equal((await req(path)).status,404);});
for(const body of ['{','null','[]','"text"']) test('Malformed JSON rejected: '+body,async()=>{assert.equal((await req('/api/calculations',body,true)).status,400);});
for(const value of [-1,0,1e20,'not-a-number',null]) test('Invalid core weight: '+value,async()=>{assert.equal((await req('/api/calculations',{coreWt:value,nll:2400})).status,400);});
test('Oversized JSON rejected',async()=>{assert.equal((await req('/api/calculations',{refNo:'x'.repeat(1100000)})).status,413);});
test('Stored markup is stripped from calculation record',async()=>{const marker='AUDIT-MARKUP';const r=await req('/api/calculations',{coreWt:2000,nll:2400,refNo:marker,custName:'<b>AUDIT</b>'});assert.equal(r.status,201);const rows=(await (await req('/api/calculations')).json()).calculations;const row=rows.find(x=>x.ref_no===marker);assert.ok(row);assert.ok(!/[<>]/.test(row.cust_name));});
test('Authenticated data is not cacheable',async()=>{const r=await req('/api/calculations');assert.equal(r.status,200);assert.match(r.headers.get('cache-control'),/no-store/);});
test('AI endpoint disabled for isolated audit',async()=>{assert.equal((await req('/api/extract-diagram',{imageBase64:'AAAA',mimeType:'image/png'})).status,503);});
