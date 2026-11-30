#include "session_client_host_fixture.inc.m"
static void transport(void){
 const int faults[]={MACH_FAIL,WRITE_FAIL,READ_FAIL,PARSE_FAIL,GOOD,GOOD,GOOD,READ_TIMEOUT,GOOD,SOCKET_FAIL,CONNECT_FAIL,PEER_FAIL,PEER_UID};
 const char *stages[]={"mach_open","write","read","parse","reply","reply","reply","read","budget","socket","connect","peer","peer"};
 const int errors[]={EPERM,EIO,ECONNRESET,EPROTO,0,0,0,ETIMEDOUT,EINVAL,EMFILE,EPERM,EACCES,EACCES};
 for(unsigned i=0;i<13;i++){
  reset();fault=faults[i];if(i>=9)bundleID=@"com.iosdecrypthub.manager";
  reply(i==5?@{@"ok":@NO,@"scopeEnabled":@YES}:i==6?@{@"ok":NSNull.null,@"scopeEnabled":@"invalid"}:@{@"ok":@YES,@"scopeEnabled":@NO},fault==PARSE_FAIL);
  NSDictionary *v=IDHSessionRequestWithTimeout(@{@"action":@"loader_bootstrap"},i==8?0:20);
  check((v!=nil)==(i>=4&&i<=6)&&[IDHSessionRequestFailureInfo()[@"errno"] intValue]==errors[i],"real_client_terminal_result_and_errno");
  check(!metadataCalls,"retired_metadata_selector_never_executed");
 }
 reset();reply(@{@"ok":@YES,@"scopeEnabled":@YES},NO);
 check(IDHSessionRequestWithTimeout(@{@"action":@"loader_bootstrap"},20)!=nil,"cap13_does_not_stop_actual_request");drain(13);
 for(unsigned i=0;i<13;i++){
  Record r=records[i];const char *endpoint=i==8?"unselected":i>=9?"global":"mach";
  check(!strcmp(r.stage,stages[i])&&r.error==errors[i]&&r.timeout==(i==7),"typed_terminal_stage_errno_timeout");
  check(!strcmp(r.endpoint,endpoint)&&!strcmp(r.selection,i==8?"not_checked":i>=9?"global":"mach"),"Mach_and_Manager_diagnostic_labels_not_old_container");
  if(i<4||i>6)check(r.ok==-1&&r.scope==-1,"absent_reply_unknown_not_fake_policy_success");
 }
 check(records[4].ok==1&&records[4].scope==0&&records[5].ok==0&&records[5].scope==1&&records[6].ok==-1&&records[6].scope==-1,"policy_fields_require_numeric_booleans");
}
static void silence(void){reset();for(unsigned i=0;i<500;i++)(void)IDHSessionRequestWithTimeout(@{@"action":@"agent_sync"},0);check(!atomic_load(&recordCount),"Agent_high_frequency_traffic_is_silent");for(unsigned i=0;i<25;i++){errno=E2BIG;(void)IDHSessionRequestWithTimeout(@{@"action":@"loader_bootstrap"},0);check(errno==E2BIG,"diagnostic_preserves_callers_errno");}drain(13);for(unsigned i=0;i<13;i++)check(records[i].attempt==i+1&&!strcmp(records[i].stage,"budget")&&!strcmp(records[i].endpoint,"unselected"),"maximum13_budget_records_no_actual_path_or_payload");}
int main(int argc,char **argv){@autoreleasepool{if(argc!=2)return 64;puts("HOST_ONLY real current client TU; declared Mach-open/Unix/log seams");if(!strcmp(argv[1],"transport"))transport();else if(!strcmp(argv[1],"silence"))silence();else return 64;printf("SUMMARY %s pass=%u fail=%u records=%u\n",argv[1],passed,failures,atomic_load(&recordCount));return failures?1:0;}}
