"""Six bounded same-identity cases: request, one/two responses, rotation/clear.

Old 6/95/123/20/21 assertions are untouched. These cases exercise normal seq1
and the same confirmed segment-provenance issue, not a new product surface.
"""
from pathlib import Path
builder=(Path(__file__).parent/'independent_clear_recheck_r5_supplement_test.py').read_text()
builder=builder[:builder.index('c=command("compile-independent-r5"')]
exec(compile(builder,str(Path(__file__).resolve()),'exec'))
fixture=fixture[:fixture.index('int main(')]+r'''
int main(int argc,const char *argv[]){@autoreleasepool{
 if(argc!=4)return 64;NSString *mode=@(argv[1]),*dir=@(argv[2]);
 fixtureDocuments=dir;fixtureSupport=[dir stringByAppendingPathComponent:@"Support"];fixtureBundle=@"owned.independent.r6";
 Method method=class_getInstanceMethod(NSBundle.class,@selector(bundleIdentifier));method_setImplementation(method,(IMP)fixtureBundleIdentifier);
 DHLogStore *s=DHLogStore.shared;(void)s.snapshot;calls=[NSMutableArray new];
 NSDictionary *args=[NSJSONSerialization JSONObjectWithData:[@(argv[3]) dataUsingEncoding:NSUTF8StringEncoding] options:0 error:NULL];
 NSMutableDictionary *r=[@{@"initial":payloads(s),@"initialCounter":@(s.totalCount)} mutableCopy];
 if([mode isEqual:@"produce"]){
  NSInteger responses=[args[@"responses"] integerValue];BOOL rotate=[args[@"rotate"] boolValue];
  DHLogEntry *current=event(@"owned-identity",DHCategoryNetwork,1);current.operation=@"request";current.output=[@"owned-request" dataUsingEncoding:NSUTF8StringEncoding];
  if(rotate && responses==0)[s setValue:@1 forKey:@"_journalMaxBytes"];
  [s append:current];[s flush];
  for(NSInteger i=0;i<responses;i++){
   [s setValue:(rotate && i==0)?@1:@(8*1024*1024) forKey:@"_journalMaxBytes"];
   DHLogEntry *next=response(@"owned-identity",i==0?@"first-owned-response":@"second-owned-response");
   [s replaceNetworkEntry:current with:next];[s flush];current=next;
  }
  r[@"beforeClear"]=payloads(s);r[@"filesBeforeClear"]=files(dir);r[@"clearReply"]=invoke(@{@"category":@"net"});
  r[@"afterClear"]=payloads(s);r[@"filesAfterClear"]=files(dir);
 }else if(![mode isEqual:@"inspect"])return 64;
 r[@"entries"]=payloads(s);r[@"counter"]=@(s.totalCount);r[@"journal"]=journal(s);r[@"files"]=files(dir);r[@"pipeline"]=s.pipelineStats;
 NSData *d=[NSJSONSerialization dataWithJSONObject:r options:NSJSONWritingSortedKeys error:NULL];if(!d)return 66;
 fwrite(d.bytes,1,d.length,stdout);putchar(10);return 0;
}}
'''
source=out/'r6_provenance_fixture.m';source.write_text(fixture);binary=out/'r6_provenance_fixture'
c=command('compile-r6-bounded-provenance',['xcrun','clang','-fobjc-arc','-fblocks','-Wall','-Wextra','-Wno-incompatible-pointer-types','-Wno-deprecated-declarations','-DDH_DEVICE_SESSIONS=0','-I'+str(root/'src/core'),'-I'+str(root/'src/server'),'-framework','Foundation',str(source),str(root/'src/core/dh_health.c'),'-o',str(binary)])
if c.returncode:print(c.stderr);raise SystemExit(c.returncode)
for responses in [0,1,2]:
 for rotate in [False,True]:
  label='responses-'+str(responses)+'-rotate-'+str(int(rotate));d=out/'state'/label;d.mkdir(parents=True)
  def run(suffix,mode):
   c=command(label+suffix,[str(binary),mode,str(d),json.dumps(dict(responses=responses,rotate=rotate))],dict(os.environ,DH_LOG_DIR=str(d)))
   if c.returncode:raise RuntimeError(c.stderr)
   r=json.loads(c.stdout);(out/(label+suffix+'.json')).write_text(json.dumps(r,ensure_ascii=False,indent=2));return r
  a=run('-produce','produce');b=run('-restart','inspect')
  expected=['owned-request','first-owned-response','second-owned-response'][responses]
  check(label+' latest admitted value visible before clear',len(a['beforeClear'])==1 and a['beforeClear'][0]['output']==expected and a['beforeClear'][0]['seq']==1)
  check(label+' public net clear changes only current view',a['clearReply'].get('ok') is True and a['afterClear']==[] and a['filesBeforeClear']==a['filesAfterClear'] and a['counter']==1)
  check(label+' all actual writes retain one identity',len(a['journal'])==responses+1 and all(x['s']==1 for x in a['journal']))
  check(label+' rotation is observed iff requested',('decrypt_helper.journal.1' in a['filesBeforeClear'])==rotate,'boundary-exercised')
  check(label+' fresh restart restores newest provenance without changing sequence',len(b['entries'])==1 and b['entries'][0]['seq']==1 and b['entries'][0]['output']==expected and b['counter']==1,'confirmed-response-provenance')
summary=dict(passed=sum(x['passed'] for x in checks),failed=sum(not x['passed'] for x in checks),checks=checks,platform=sys.platform,uid=os.geteuid(),scope='six bounded actual production append/replace/rotate/public-clear/restart cases; no real network/device/listener')
(out/'SUMMARY.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2));print(json.dumps({k:v for k,v in summary.items() if k!='checks'}),flush=True)
raise SystemExit(1 if summary['failed'] else 0)
