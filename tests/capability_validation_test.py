"""Execute actual operation schemas and the real get_diag through its boundary.

All 93 catalogued schemas are checked. Other runtime handlers are deliberately
not executed; the only real handler here is get_diag with controlled diagnostics.
"""
from pathlib import Path
from capability_source import read_capability_source
import argparse
import subprocess
import sys
import tempfile

if sys.platform != "darwin":
    print("SKIP: capability validation fixture requires macOS Foundation")
    raise SystemExit(0)

args = argparse.ArgumentParser()
args.add_argument("--baseline-core", type=Path)
args.add_argument("--probe-only", action="store_true")
options = args.parse_args()
root = Path(__file__).resolve().parent.parent
core = (options.baseline_core.read_text(encoding="utf-8") if options.baseline_core else read_capability_source(root))

def function(text, needle):
    start = text.index(needle)
    brace = text.index("{", start)
    depth, quoted, escaped = 0, False, False
    for i in range(brace, len(text)):
        c = text[i]
        if quoted:
            if escaped: escaped = False
            elif c == "\\": escaped = True
            elif c == '"': quoted = False
            continue
        if c == '"': quoted = True; continue
        if c == "{": depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0: return text[start:i + 1]
    raise AssertionError(needle)

fixture = r'''
#import <Foundation/Foundation.h>
#import "ROOT/src/core/dh_capability_dispatch.h"
#import "ROOT/src/core/dh_capability_validation.h"
#import "ROOT/src/core/dh_health.h"
#import "ROOT/daemon/idh_device_api.h"
static unsigned executions;
static BOOL throwInsideRPC;
static const char *dh_diag_dump_fixture(__unused int board){return "controlled diagnostic";}
static char *dh_diag_dump_copy_fixture(__unused int board){return strdup("controlled diagnostic");}
static const char *dh_unhooked_fixture(void){return "";}
__attribute__((unused)) static const void *_dh_keep_diag_ref = (const void *)&dh_diag_dump_fixture;
#define dh_diag_dump dh_diag_dump_fixture
#define dh_diag_dump_copy dh_diag_dump_copy_fixture
#define dh_health_hook_unhooked dh_unhooked_fixture
@interface DHLogStore : NSObject
+ (instancetype)shared;
- (NSDictionary *)pipelineStats;
@end
@implementation DHLogStore
+ (instancetype)shared{static DHLogStore *s;static dispatch_once_t once;dispatch_once(&once,^{s=[self new];});return s;}
- (NSDictionary *)pipelineStats{return @{@"controlled":@YES};}
@end
static NSDictionary *tool_ok(NSDictionary *data){return IDHCapabilitySuccess(data);}
DIAGNOSTIC
static NSDictionary *dispatch_tool_guarded(NSString *name,NSDictionary *arguments){
 executions++;
 if(throwInsideRPC)[NSException raise:@"OWN_RPC_INTERNAL" format:@"controlled failure"];
 if([name isEqual:@"get_diag"])return tool_get_diag(arguments);
 return IDHCapabilitySuccess(@{@"notExecuted":@YES});
}
METADATA
@implementation DHCapabilityDispatcher
OPERATIONS
EXECUTE
@end
#define CHECK(v) do{if(!(v)){fprintf(stderr,"FAIL line%d: %s\n",__LINE__,#v);return 1;}}while(0)
static id validValue(NSDictionary *schema){
 if([schema[@"enum"] count])return schema[@"enum"][0];
 if([schema[@"oneOf"] count])return validValue(schema[@"oneOf"][0]);
 NSString *type=schema[@"type"];
 if([type isEqual:@"object"] || schema[@"properties"]){
  NSMutableDictionary *out=[NSMutableDictionary new];
  for(NSString *key in schema[@"required"])out[key]=validValue(schema[@"properties"][key]?:@{});
  for(NSString *group in @[@"anyOf",@"oneOf"])
   if([schema[group] count])for(NSString *key in schema[group][0][@"required"])out[key]=validValue(schema[@"properties"][key]?:@{});
  return out;
 }
 if([type isEqual:@"array"]){NSMutableArray *out=[NSMutableArray new];for(NSUInteger i=0;i<[schema[@"minItems"] unsignedIntegerValue];i++)[out addObject:validValue(schema[@"items"]?:@{})];return out;}
 if([type isEqual:@"boolean"])return @YES;
 if([type isEqual:@"number"] || [type isEqual:@"integer"])return schema[@"minimum"]?:@0;
 if([type isEqual:@"string"]){
  if(schema[@"pattern"])return @"0x1000";
  NSUInteger count=MAX(1,[schema[@"minLength"] unsignedIntegerValue]);if(schema[@"maxLength"])count=MIN(count,[schema[@"maxLength"] unsignedIntegerValue]);
  return [@"x" stringByPaddingToLength:count withString:@"x" startingAtIndex:0];
 }
 return @0;
}
int main(void){@autoreleasepool{
 if(PROBE_ONLY){NSDictionary *r=[DHCapabilityDispatcher execute:@"get_diag" arguments:@{@"board":NSNull.null}];NSData *json=[NSJSONSerialization dataWithJSONObject:r options:0 error:NULL];fwrite(json.bytes,1,json.length,stdout);putchar(10);return [r[@"error"][@"code"] isEqual:@"invalid_arguments"]?0:1;}
 NSMutableArray *definitions=[[DHCapabilityDispatcher operations] mutableCopy];[definitions addObjectsFromArray:IDHDeviceOperations()];CHECK(definitions.count==101);
 unsigned invalidCases=0;
 for(NSDictionary *definition in definitions){
  NSDictionary *schema=definition[@"inputSchema"];NSDictionary *valid=validValue(schema);
  if(IDHCapabilityArgumentError(valid,schema)){fprintf(stderr,"VALID FIXTURE FAIL: %s\n",[definition[@"name"] UTF8String]);return 1;}
  NSMutableDictionary *unknown=[valid mutableCopy];unknown[@"__unknown"]=@1;CHECK(IDHCapabilityArgumentError(unknown,schema));invalidCases++;
  for(NSString *key in schema[@"properties"]){
   NSDictionary *field=schema[@"properties"][key];NSMutableDictionary *bad=[valid mutableCopy];
   bad[key]=NSNull.null;CHECK(IDHCapabilityArgumentError(bad,schema));invalidCases++;
   NSString *type=field[@"type"];id wrong=[type isEqual:@"boolean"]||[type isEqual:@"integer"]||[type isEqual:@"number"]?@YES:[type isEqual:@"array"]?@{}:@[];
   if([type isEqual:@"boolean"])wrong=@1;
   bad[key]=wrong;CHECK(IDHCapabilityArgumentError(bad,schema));invalidCases++;
   for(NSString *bound in @[@"minimum",@"maximum"]){if(!field[bound])continue;bad[key]=@([field[bound] doubleValue]+([bound isEqual:@"minimum"]?-1:1));CHECK(IDHCapabilityArgumentError(bad,schema));invalidCases++;}
   if([type isEqual:@"integer"]){bad[key]=@0.5;CHECK(IDHCapabilityArgumentError(bad,schema));invalidCases++;}
   if(field[@"enum"]){bad[key]=@"__not_a_declared_enum";CHECK(IDHCapabilityArgumentError(bad,schema));invalidCases++;}
   if(field[@"maxItems"]){NSMutableArray *over=[NSMutableArray new];for(NSUInteger i=0;i<=[field[@"maxItems"] unsignedIntegerValue];i++)[over addObject:validValue(field[@"items"]?:@{})];bad[key]=over;CHECK(IDHCapabilityArgumentError(bad,schema));invalidCases++;}
  }
 }
 for(id value in @[NSNull.null,@1,@YES,@[],@{},@"nonsense"]){unsigned before=executions;NSDictionary *r=[DHCapabilityDispatcher execute:@"get_diag" arguments:@{@"board":value}];CHECK([r[@"error"][@"code"] isEqual:@"invalid_arguments"] && executions==before);}
 NSDictionary *all=[DHCapabilityDispatcher execute:@"get_diag" arguments:@{}];CHECK([all[@"ok"] boolValue] && [all[@"data"][@"board"] isEqual:@"all"]);
 for(NSString *board in @[@"all",@"general",@"crypto",@"file",@"sys",@"dump"]){NSDictionary *r=[DHCapabilityDispatcher execute:@"get_diag" arguments:@{@"board":board}];CHECK([r[@"ok"] boolValue] && [r[@"data"][@"diag"] isEqual:@"controlled diagnostic"]);}
 throwInsideRPC=YES;NSDictionary *raised=[DHCapabilityDispatcher execute:@"get_stats" arguments:@{}];CHECK([raised[@"error"][@"code"] isEqual:@"operation_exception"]);throwInsideRPC=NO;
 printf("PASS93 production schemas: %u invalid type/null/unknown/enum/bound cases; real get_diag protected; normal boards preserved; explicit RPC exception structured\n",invalidCases);
}return 0;}
'''
fixture = fixture.replace("ROOT", str(root)).replace("DIAGNOSTIC", function(core, "static NSDictionary *tool_get_diag("))
fixture = fixture.replace("METADATA", function(core, "NSArray<NSDictionary *> *DHCapabilityOperationDefinitions(void)"))
fixture = fixture.replace("OPERATIONS", function(core, "+ (NSArray<NSDictionary *> *)operations"))
fixture = fixture.replace("EXECUTE", function(core, "+ (NSDictionary *)execute:"))
fixture = fixture.replace("PROBE_ONLY", "1" if options.probe_only else "0")
with tempfile.TemporaryDirectory(prefix="idh-capability-validation-") as temp:
    temp = Path(temp)
    (temp / "fixture.m").write_text(fixture)
    subprocess.run(["xcrun", "clang", "-fobjc-arc", "-fblocks", "-Wall", "-Wextra", "-Werror", "-framework", "Foundation", "-framework", "CoreFoundation", str(temp / "fixture.m"), str(root / "daemon/idh_device_api.m"), "-o", str(temp / "test")], check=True)
    result = subprocess.run([str(temp / "test")], timeout=20)
    raise SystemExit(result.returncode)
