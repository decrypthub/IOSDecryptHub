#import <Foundation/Foundation.h>
#import "../src/session/idh_mcp_result.h"

#define CHECK(value) do { if (!(value)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #value); return 1; } } while (0)

int main(void) {
    @autoreleasepool {
        NSDictionary *payload = @{ @"fixture": @"literal \\ \" text", @"error": @"a data field" };
        NSDictionary *success = IDHMCPToolResult(payload, NO);
        CHECK(IDHMCPToolResultIsValid(success));
        CHECK(![success[@"isError"] boolValue]);
        CHECK(CFGetTypeID((__bridge CFTypeRef)success[@"isError"]) == CFBooleanGetTypeID());
        NSData *encoded = [success[@"content"][0][@"text"] dataUsingEncoding:NSUTF8StringEncoding];
        CHECK([[NSJSONSerialization JSONObjectWithData:encoded options:0 error:NULL] isEqual:payload]);
        NSDictionary *failure = IDHMCPToolError(@"fixture_failure", @{ @"reason": @"exact" });
        CHECK(IDHMCPToolResultIsValid(failure));
        CHECK([failure[@"isError"] boolValue]);
        CHECK([failure[@"structuredContent"][@"error"] isEqual:@"fixture_failure"]);
        NSMutableDictionary *numeric = [success mutableCopy]; numeric[@"isError"] = @0;
        CHECK(!IDHMCPToolResultIsValid(numeric));
        numeric[@"isError"] = @1; CHECK(!IDHMCPToolResultIsValid(numeric));
        CHECK(!IDHMCPToolResultIsValid(@{ @"content": @[], @"isError": @YES }));
        CHECK(!IDHMCPToolResultIsValid(@{ @"content": @[], @"isError": @YES, @"structuredContent": success }));
        NSDictionary *badJSON = IDHMCPToolResult(@{ @"unsupported": [NSSet setWithObject:@1] }, NO);
        CHECK(IDHMCPToolResultIsValid(badJSON));
        CHECK([badJSON[@"isError"] boolValue]);
        CHECK([badJSON[@"structuredContent"][@"error"] isEqual:@"serialization_failed"]);
        puts("PASS single canonical MCP result, real boolean flags, structured errors, exact JSON, no legacy shapes");
    }
    return 0;
}
