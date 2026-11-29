"""Execute actual catalogue/validator and handler; only symbol resolver is a seam."""
from pathlib import Path
import argparse,subprocess,sys,tempfile
parser=argparse.ArgumentParser()
parser.add_argument('--root',type=Path,default=Path(__file__).resolve().parent.parent)
args=parser.parse_args();root=args.root.resolve()
if sys.platform!='darwin':
    print('SKIP: actual symbol catalogue/handler needs macOS Foundation')
    raise SystemExit(77)
source=(root/'src/core/capabilities/dh_capability_symbols.m').read_text('utf8')
start=source.index('static NSDictionary *tool_resolve_symbol(')
end=source.index('\nstatic NSDictionary *tool_symbolicate(',start)
handler=source[start:end]
fixture=r'''
#import <Foundation/Foundation.h>
#import "ROOT/src/core/dh_capability_validation.h"
extern NSArray *DHCapabilityOperationDefinitions(void);
static unsigned calls,passed,failed;
static int analysis_resolve_symbol(const char *name,uint64_t *address,char *image,size_t capacity){(void)name;calls++;*address=0x1234;strlcpy(image,"owned-resolver-seam",capacity);return 0;}
static NSDictionary *tool_ok(NSDictionary *data){return @{@"ok":@YES,@"data":data};}
static NSDictionary *tool_err(NSString *message){return @{@"ok":@NO,@"error":message};}
HANDLER
static void check(BOOL ok,const char *name){printf("%s %s\n",ok?"PASS":"FAIL",name);if(ok)passed++;else failed++;}
int main(void){@autoreleasepool{
 NSDictionary *schema;
 for(NSDictionary *definition in DHCapabilityOperationDefinitions())if([definition[@"name"] isEqual:@"resolve_symbol"])schema=IDHCapabilityStrictSchema(definition[@"inputSchema"]);
 check(schema && [schema[@"required"] isEqual:@[@"symbol"]] && !schema[@"properties"][@"name"],"catalog_requires_only_symbol_no_name_alias");
 check(IDHCapabilityArgumentError(@{@"name":@"CCCrypt"},schema)!=nil,"old_name_only_rejected_before_dispatch");
 check(IDHCapabilityArgumentError(@{@"symbol":@"CCCrypt",@"name":@"CCCrypt"},schema)!=nil,"old_name_alongside_symbol_is_unknown_argument");
 check(IDHCapabilityArgumentError(@{@"symbol":@"CCCrypt"},schema)==nil,"current_symbol_contract_accepted");
 calls=0;NSDictionary *old=tool_resolve_symbol(@{@"name":@"CCCrypt"});check(![old[@"ok"] boolValue]&&calls==0,"handler_does_not_resolve_old_name");
 NSDictionary *current=tool_resolve_symbol(@{@"symbol":@"CCCrypt"});check([current[@"ok"] boolValue]&&calls==1&&[current[@"data"][@"symbol"] isEqual:@"CCCrypt"],"handler_resolves_current_symbol");
 printf("SUMMARY resolve_symbol pass=%u fail=%u resolver_seam=owned_constant\n",passed,failed);return failed?1:0;
}}
'''.replace('ROOT',str(root)).replace('HANDLER',handler)
with tempfile.TemporaryDirectory(prefix='idh-symbol-contract-') as work:
    work=Path(work);program=work/'test.m';program.write_text(fixture,'utf8');binary=work/'probe'
    command=['xcrun','clang','-fobjc-arc','-fblocks','-Wall','-Wextra','-Werror','-Wno-nullability-completeness','-framework','Foundation','-framework','CoreFoundation',str(program),str(root/'src/core/capabilities/dh_capability_catalog.m'),'-o',str(binary)]
    compiled=subprocess.run(command)
    if compiled.returncode:raise SystemExit(compiled.returncode)
    raise SystemExit(subprocess.run([str(binary)]).returncode)
