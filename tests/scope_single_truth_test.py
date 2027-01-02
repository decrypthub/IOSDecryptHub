"""Actual idh_scope read/apply functions on private Foundation plist fixtures."""
from pathlib import Path
import argparse,subprocess,sys,tempfile
parser=argparse.ArgumentParser();parser.add_argument('--root',type=Path,default=Path(__file__).resolve().parent.parent);args=parser.parse_args();root=args.root.resolve()
if sys.platform!='darwin':print('SKIP: scope runtime fixture requires macOS Foundation');raise SystemExit(77)
source=(root/'daemon/idh_device_apps.m').read_text('utf8')
assert 'IDHRefreshContainerTransport' not in source and 'idh_scope_filter' not in source
import plistlib
assert plistlib.loads((root/'Filter.plist').read_bytes()) == {'Filter': {'Bundles': ['com.apple.UIKit', 'com.apple.Foundation']}}
def function(needle):
 start=source.index(needle);brace=source.index('{',start);depth=0;quoted=False;escaped=False
 for i in range(brace,len(source)):
  c=source[i]
  if quoted:
   if escaped:escaped=False
   elif c=='\\':escaped=True
   elif c=='"':quoted=False
   continue
  if c=='"':quoted=True;continue
  if c=='{':depth+=1
  elif c=='}':
   depth-=1
   if not depth:return source[start:i+1]
 raise ValueError(needle)
fixture=r'''
#import <Foundation/Foundation.h>
#import "ROOT/src/dh_shared.h"
static NSString *currentPath,*mirrorPath;

NSString *idh_scope_preferences_path(void){return currentPath;}




READ
VALID
APPLY
static unsigned passed,failed;
static void check(BOOL ok,const char *label){printf("%s %s\n",ok?"PASS":"FAIL",label);if(ok)passed++;else failed++;}
int main(int argc,const char *argv[]){@autoreleasepool{
 if(argc!=2)return 2;NSString *base=@(argv[1]);currentPath=[base stringByAppendingPathComponent:@"current.plist"];mirrorPath=[base stringByAppendingPathComponent:@"mirror.plist"];
 NSArray *historic=@[@"org.owned.old-never-enable"];
 [historic writeToFile:mirrorPath atomically:YES];NSData *mirror=[NSData dataWithContentsOfFile:mirrorPath];
 check(idh_scope_read().count==0,"missing_current_never_imports_old_mirror");
 [@{@"enabledBundles":@"malformed",@"ownedOtherKey":@"KEEP"} writeToFile:currentPath atomically:YES];
 check(idh_scope_read().count==0,"malformed_current_never_imports_old_mirror");
 [@{@"enabledBundles":@[@"org.owned.current"],@"ownedOtherKey":@"KEEP"} writeToFile:currentPath atomically:YES];
 NSData *before=[NSData dataWithContentsOfFile:currentPath];
 check([idh_scope_read() isEqual:@[@"org.owned.current"]]&&[before isEqual:[NSData dataWithContentsOfFile:currentPath]],"read_current_has_no_file_side_effect");
 NSDictionary *bad=idh_scope_apply(@[@"com.apple.springboard"],@[]);
 check(![bad[@"ok"] boolValue]&&[before isEqual:[NSData dataWithContentsOfFile:currentPath]]&&[mirror isEqual:[NSData dataWithContentsOfFile:mirrorPath]],"invalid_change_preserves_both_exact_files");
 NSDictionary *sysOk=idh_scope_apply(@[@"com.apple.mobilesafari"],@[]);
 check([sysOk[@"ok"] boolValue]&&[sysOk[@"scope"] containsObject:@"com.apple.mobilesafari"],"normal_system_app_allowed_explicitly");
 (void)idh_scope_apply(@[],@[@"com.apple.mobilesafari"]);
 NSDictionary *good=idh_scope_apply(@[@"org.owned.add"],@[]);NSDictionary *result=[NSDictionary dictionaryWithContentsOfFile:currentPath];
 check([good[@"ok"] boolValue]&&[result[@"enabledBundles"] isEqual:@[@"org.owned.current",@"org.owned.add"]]&&[result[@"ownedOtherKey"] isEqual:@"KEEP"],"explicit_mutation_updates_only_current_scope_preserves_other_keys");
 check([mirror isEqual:[NSData dataWithContentsOfFile:mirrorPath]],"explicit_mutation_never_rewrites_old_mirror");
 check(!good[@"configMirror"],"no_dead_mirror_success_field");
 check([idh_scope_read() isEqual:result[@"enabledBundles"]],"current_scope_reply_equals_authoritative_preferences");
 printf("SUMMARY scope_single_truth pass=%u fail=%u seams=current_path,mirror_sentinel_only; no retired transport publisher\n",passed,failed);return failed?1:0;
}}
'''.replace('ROOT',str(root)).replace('READ',function('NSArray *idh_scope_read(')).replace('VALID',function('static BOOL idh_valid_bundle(')).replace('APPLY',function('NSDictionary *idh_scope_apply('))
with tempfile.TemporaryDirectory(prefix='idh-scope-truth-') as work:
 work=Path(work);program=work/'test.m';program.write_text(fixture,'utf8');binary=work/'test'
 command=['xcrun','clang','-fobjc-arc','-fblocks','-Wall','-Wextra','-Werror','-framework','Foundation',str(program),'-o',str(binary)]
 result=subprocess.run(command)
 if result.returncode:raise SystemExit(result.returncode)
 raise SystemExit(subprocess.run([str(binary),str(work)]).returncode)
