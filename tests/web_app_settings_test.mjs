import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
const root=path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const html=fs.readFileSync(process.argv[2] || path.join(root,'web/index.html'),'utf8');
const model=html.match(/<script id="app-settings-model">([\s\S]*?)<\/script>/)?.[1];
if(!model) {console.log(JSON.stringify({canonicalSettings:false,reason:'No canonical client model; old removed endpoints still used'}));process.exit(2);}
for(const script of html.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g))new vm.Script(script[1]);
const context=vm.createContext({TextEncoder});vm.runInContext(model,context);const Model=context.DHAppSettingsDraft;
const clone=x=>JSON.parse(JSON.stringify(x));
const catalogue=[{id:'DIGEST',title:'摘要',methods:['CC_MD5','CC_SHA256'],leaves:[{id:'MD5',title:'MD5',methods:['CC_MD5']},{id:'SHA256',title:'SHA256',methods:['CC_SHA256']}]},{id:'NETWORK',title:'网络',methods:['connect'],leaves:[{id:'SOCKET',title:'Socket',methods:['connect']}]}];
const settings={schemaVersion:2,capture:{groups:{DIGEST:{enabled:true,leaves:{MD5:true,SHA256:true}},NETWORK:{enabled:true,leaves:{SOCKET:true}}}},noise:{crypto:{enabled:true,patterns:['iPhone']},sys:{enabled:false,patterns:[]}},spoof:{jb:{on:true,paths:['/fixture'],schemes:['fixture'],images:['fixture']},anti_debug:{on:true},device:{on:false,hw_machine:'',hw_model:'',os_version:'',device_name:'',idfv:'',idfa:''}},logging:{maxEntries:2000,maxFileBytes:52428800}};
let server={ok:true,revision:'r1',bundleId:'test.fixture',processGenerations:['generation-1'],processes:[{pid:123,processGeneration:'generation-1',applied:true,bindings:{CC_MD5:true}}],settings,catalogue,maxDocumentBytes:24576,status:'applied'};
const calls=[];let conflict=null,offline=false,hold=null;
const transport=async(url,opts={})=>{
 calls.push({url,opts});assert.equal(url,'/api/app-settings');
 if(hold)await hold;
 if(offline)throw new Error('network down');
 if(opts.method==='POST') {
  const body=JSON.parse(opts.body);assert.deepEqual(Object.keys(body).sort(),['processGenerations','revision','settings']);assert.equal(opts.headers['Content-Type'],'application/json');
  if(conflict)return {ok:false,status:409,json:async()=>({ok:false,error:conflict})};
  assert.equal(body.revision,server.revision);assert.deepEqual(body.processGenerations,server.processGenerations);
  server={...server,settings:body.settings,revision:'r'+(Number(server.revision.slice(1))+1),status:'pending'};
 }
 return {ok:true,status:200,json:async()=>clone(server)};
};
const editor=new Model(transport);const results={};
const cold=new Model(transport);assert.throws(()=>cold.importPreview(JSON.stringify(settings),['logging']),/设置尚未载入/);assert.equal(cold.text,'');assert.equal(calls.length,0);results.importBeforeReadyIsFriendlyAndDoesNotReadFileOrWrite=true;
await editor.load();assert.equal(editor.dirty,false);results.canonicalSettings=true;
editor.set(['capture','groups','DIGEST','enabled'],false);editor.set(['capture','groups','DIGEST','leaves','MD5'],false);
assert.equal(editor.document().capture.groups.DIGEST.leaves.SHA256,true);assert.equal(calls.length,1);results.twoLevelDraftDoesNotWrite=true;
await editor.save();assert.equal(editor.dirty,false);assert.equal(editor.base.status,'pending');assert.equal(server.settings.capture.groups.DIGEST.enabled,false);assert.equal(server.settings.capture.groups.DIGEST.leaves.MD5,false);results.exactRevisionAndProcessSet=true;
const incoming=clone(server.settings);incoming.logging.maxEntries=1234;incoming.noise.sys.patterns=['中文'];
editor.import(JSON.stringify(incoming),['logging']);assert.equal(editor.document().logging.maxEntries,1234);assert.equal(editor.document().noise.sys.patterns.length,0);assert.equal(calls.length,2);results.fullDocumentSelectiveImportPreservesOtherSections=true;
const previewBase=clone(editor.base.settings),previewDraft=clone(previewBase);previewDraft.logging.maxEntries=1235;previewDraft.noise.sys.enabled=true;
editor.edit(JSON.stringify(previewDraft,null,2));const preview=editor.importPreview(JSON.stringify(previewBase),['logging']);assert.equal(preview.overwritten.length,1);assert.equal(preview.retainedDraftCount,1);assert.equal(preview.document.noise.sys.enabled,true);assert.equal(editor.document().logging.maxEntries,1235);results.importPreviewDoesNotOverwriteLocalWork=true;
editor.edit(JSON.stringify({...previewBase,logging:{...previewBase.logging,maxEntries:1234}},null,2));
const before=editor.text;const invalid=clone(incoming);invalid.logging.maxEntries=true;
assert.throws(()=>editor.import(JSON.stringify(invalid),['logging']));assert.equal(editor.text,before);
assert.throws(()=>editor.import('{"noise":{}}',['noise']));assert.equal(editor.text,before);
editor.edit('{ invalid');assert.throws(()=>editor.document());assert.throws(()=>editor.set(['noise','sys','enabled'],true));editor.edit(before);results.invalidImportAndRawPreserveDraft=true;
for(const code of ['revision_conflict','stale_generation']) {conflict=code;await assert.rejects(editor.save());assert.equal(editor.text,before);assert.equal(editor.base.revision,'r2');assert.equal(editor.busy,false);}
conflict=null;offline=true;await assert.rejects(editor.save());assert.equal(editor.text,before);offline=false;results.conflictStaleOfflineKeepDraftAndRevision=true;
const oldBase=editor.base.revision;server={...server,revision:'r3'};await editor.inspect();assert.equal(editor.base.revision,oldBase);assert.equal(editor.text,before);results.statusReadDoesNotRebaseDraft=true;
await editor.load();assert.equal(editor.base.revision,'r3');assert.equal(editor.dirty,false);
for(const mutate of [d=>d.capture.groups.DIGEST.enabled=1,d=>d.noise.sys.patterns=['a','a'],d=>d.spoof.device.idfa='bad',d=>d.logging.maxFileBytes=1,d=>d.noise.sys.patterns=['汉'.repeat(342)],d=>d.extra=true]) {const d=clone(server.settings);mutate(d);assert.throws(()=>Model.validate(d,catalogue));}
results.strictTypesUtf8BoundsAndUnknownFields=true;
let release;hold=new Promise(r=>release=r);const pending=editor.load();editor.set(['noise','sys','enabled'],true);release();await assert.rejects(pending);hold=null;assert.equal(editor.document().noise.sys.enabled,true);results.lateReadCannotEraseDraft=true;
const preserve=editor.text;server={...server,bundleId:'other.app'};await assert.rejects(editor.inspect());assert.equal(editor.text,preserve);results.targetChangeRejected=true;
const exported=JSON.parse(editor.text);assert.deepEqual(Object.keys(exported).sort(),['capture','logging','noise','schemaVersion','spoof']);results.exportRetainsLoggingAndAllSections=true;
assert.equal(/\/api\/(settings\/(export|import)|spoof|noise\/patterns|config|capture\?)/.test(html),false);results.noLegacyRouteCallers=true;
if(process.argv[3]) {const actual=JSON.parse(fs.readFileSync(process.argv[3],'utf8'));Model.validate(actual.settings,actual.catalogue,actual.maxDocumentBytes);results.actualSeventeenGroupSnapshotValid=actual.catalogue.length===17;}
console.log(JSON.stringify(results));
