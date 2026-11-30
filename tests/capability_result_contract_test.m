#import <Foundation/Foundation.h>
#import "../src/session/idh_capability_result.h"
#define CHECK(v) do { if(!(v)){fprintf(stderr,"FAIL line%d: %s\n",__LINE__,#v);return 1;} } while(0)
int main(void){@autoreleasepool{
 NSDictionary *data=@{@"fixture":@"literal \\ \" text",@"error":@"domain data field"};
 NSDictionary *result=IDHCapabilitySuccess(data);CHECK(IDHCapabilityResultIsValid(result));CHECK([result[@"data"] isEqual:data]);CHECK([result[@"ok"] boolValue]);
 CHECK(!result[@"content"] && !result[@"structuredContent"] && !result[@"isError"]);
 NSDictionary *error=IDHCapabilityError(@"controlled",@{@"message":@"exact",@"offset":@7});CHECK(IDHCapabilityResultIsValid(error));CHECK(![error[@"ok"] boolValue]);CHECK([error[@"error"][@"code"] isEqual:@"controlled"]);CHECK([error[@"error"][@"message"] isEqual:@"exact"]);
 NSMutableDictionary *numeric=[result mutableCopy];numeric[@"ok"]=@1;CHECK(!IDHCapabilityResultIsValid(numeric));numeric[@"ok"]=@0;CHECK(!IDHCapabilityResultIsValid(numeric));
 CHECK(!IDHCapabilityResultIsValid(@{@"content":@[],@"structuredContent":data,@"isError":@NO}));
 CHECK(!IDHCapabilityResultIsValid(@{@"ok":@YES,@"data":@[],@"extra":@1}));
 CHECK(!IDHCapabilityResultIsValid(@{@"ok":@NO,@"error":@{@"code":@"bad"}}));
 NSDictionary *invalid=IDHCapabilitySuccess(@{@"unsupported":[NSSet setWithObject:@1]});CHECK(IDHCapabilityResultIsValid(invalid));CHECK([invalid[@"error"][@"code"] isEqual:@"serialization_failed"]);
 NSData *encoded=[NSJSONSerialization dataWithJSONObject:result options:0 error:NULL];CHECK([[NSJSONSerialization JSONObjectWithData:encoded options:0 error:NULL] isEqual:result]);
 puts("PASS domain result: no MCP/UI dependency; exact payload, strict bool/error/JSON, malformed/old shape rejected");
}return 0;}
