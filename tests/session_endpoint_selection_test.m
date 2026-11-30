#include "session_client_host_fixture.inc.m"
int main(void){@autoreleasepool{
 puts("HOST_ONLY real client TU; declared bundle/Mach-open/Unix syscall seams; no kernel/sandbox claim");
 reset();reply(@{@"ok":@YES},NO);
 check(IDHSessionRequestWithTimeout(@{@"action":@"agent_presence"},20)!=nil,"ordinary_App_real_client_Mach_branch");
 check(machCalls==1&&machBudget==20&&!unixCalls&&!peerCalls&&!metadataCalls,"ordinary_App_never_pathname_or_Unix_peer");
 reset();fault=MACH_FAIL;reply(@{@"ok":@YES},NO);
 check(IDHSessionRequestWithTimeout(@{@"action":@"agent_presence"},20)==nil,"Mach_open_failure_is_not_success");
 check(machCalls==1&&!unixCalls&&!metadataCalls&&[IDHSessionRequestFailureInfo()[@"stage"] isEqual:@"mach_open"],"Mach_denial_never_falls_back_to_old_path");
 reset();bundleID=@"com.iosdecrypthub.manager";reply(@{@"ok":@YES},NO);
 check(IDHSessionRequestWithTimeout(@{@"action":@"device_request"},20)!=nil,"Manager_current_Unix_path_executes");
 check(!machCalls&&unixCalls==1&&connectCalls==1&&peerCalls==1&&!metadataCalls,"Manager_checks_Unix_root_peer_without_metadata");
 reset();bundleID=@"com.iosdecrypthub.manager";fault=PEER_UID;
 check(IDHSessionRequestWithTimeout(@{@"action":@"device_request"},20)==nil&&[IDHSessionRequestFailureInfo()[@"errno"] intValue]==EACCES,"Manager_nonroot_Unix_peer_rejected");
 reset();bundleID=@"com.iosdecrypthub.manager";fault=SETUP_FAIL;
 check(IDHSessionRequestWithTimeout(@{@"action":@"device_request"},20)==nil,"Manager_socket_setup_failure_rejected");
 reset();reply(@{@"ok":@YES},NO);
 check(IDHSessionRequestWithTimeout(@{@"action":@"device_request"},IDH_SESSION_DEVICE_REQUEST_TIMEOUT_MS)!=nil&&machBudget==2000,"long_device_RPC_keeps_bounded_2s_Mach_open");
 check(IDHSessionRequestWithTimeout(@{@"action":@"agent_presence"},2001)==nil&&[IDHSessionRequestFailureInfo()[@"stage"] isEqual:@"budget"],"ordinary_RPC_budget_gate_retained");
 printf("SUMMARY endpoint_selection pass=%u fail=%u host_seams=bundle,MachOpen,UnixSyscalls\n",passed,failures);return failures?1:0;
}}
