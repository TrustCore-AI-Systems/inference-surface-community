const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const vm=require('node:vm');
const {execFileSync}=require('node:child_process');
const root=path.resolve(__dirname,'..');
const html=fs.readFileSync(path.join(root,'demo/index.html'),'utf8');
const code=html.match(/<script id="cue-engine">([\s\S]*?)<\/script>/)[1];
const context=vm.createContext({TextEncoder});
vm.runInContext(code,context);
const examples=['examples/architecture-draft.md','examples/architecture-after.md'];
for(const name of examples){
 const text=fs.readFileSync(path.join(root,name),'utf8');
 const result=JSON.parse(JSON.stringify(context.scanCues(text)));
 const cli=JSON.parse(execFileSync('python3',['-m','trustcore_reverse_community',name,'--architecture-cues'],{cwd:root,env:{...process.env,PYTHONPATH:path.join(root,'src')},encoding:'utf8'}));
 assert.deepEqual(result.findings,cli.findings.filter(f=>f.id.startsWith('CUE_')));
 assert.deepEqual(result.categories,cli.cue_inventory.categories);
}
assert.equal(context.scanCues('API GATEWAY Redis').categories.length,2);
assert.equal(context.scanCues('rediscovered').findings.length,0);
assert.throws(()=>context.scanCues('x'.repeat(2000001)),/2 MB/);
assert.throws(()=>context.scanCues('a\u0000b'),/NUL/);
const report=JSON.stringify(context.scanCues('approval threshold <img src=x onerror=alert(1)>'));
assert.ok(!report.includes('<img'));
assert.ok(html.includes("connect-src 'none'"));
assert.ok(!/<script[^>]+src=|<link[^>]+href=/i.test(html));
console.log('Browser engine parity, bounds, no excerpt, CSP and asset checks: PASS');
