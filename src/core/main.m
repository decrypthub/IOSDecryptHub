// main.m - IOSDecryptHub (Decrypt Helper)
// 越狱 Agent 入口：安装采集能力，登记设备会话并启动受身份围栏保护的资源适配。
// 无进程内分析 UI；调用方通过 idhjd 领域接口访问能力。

#import <Foundation/Foundation.h>
#if __has_include(<UIKit/UIKit.h>)
#import <UIKit/UIKit.h>
#endif
#import "log_store.h"
#import "http_server.h"
#import "dh_health.h"
#import "dh_capture.h"
#import "dh_noise.h"
#import "dh_spoof.h"
#import "hook_webkit.h"
#import "dh_event.h"
#import "dh_session_agent.h"

extern void dh_install_digest_hooks(void);
extern void dh_install_hmac_hooks(void);
extern void dh_install_symmetric_hooks(void);
extern void dh_install_asymmetric_hooks(void);
extern void dh_install_kdf_hooks(void);
extern void dh_install_evp_hooks(void);
extern void dh_install_file_hooks(void);
extern void dh_install_system_hooks(void);
extern void dh_install_keychain_hooks(void);
extern void dh_install_env_hooks(void);
extern void dh_install_spoof_objc_hooks(void);
extern void dh_install_dyld_hooks(void);
extern void dh_install_network_hooks(void);
extern void dh_install_webkit_hooks(void);

static void dh_install_all_hooks(void) {
    dh_install_digest_hooks();
    dh_install_hmac_hooks();
    dh_install_symmetric_hooks();
    dh_install_asymmetric_hooks();
    dh_install_kdf_hooks();
    dh_install_evp_hooks();
    dh_install_file_hooks();
    dh_install_system_hooks();
    dh_install_keychain_hooks();
    dh_install_env_hooks();
    dh_install_spoof_objc_hooks();
    dh_install_dyld_hooks();
    dh_install_network_hooks();
    dh_install_webkit_hooks();
}

__attribute__((constructor))
static void dh_bootstrap(void) {
    // 预热 Foundation 的 locale / NSDateFormatter / backtrace, 避免 hook 安装后首次时间格式化
    // 在 hooked_open 内部触发 open/dlopen 递归(与 dh_in_hook 标志双保险).
    (void)DHTimestampNow();
    (void)DHCallStackFiltered();
    (void)DHProcessGeneration();
    (void)DHMonotonicNS();
    // 诊断落盘目录 + 捕获配置, 都在装 hook 前就绪(持久化的开关/诊断从一开始生效)。
    NSString *docsDir = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    dh_diag_set_dir(docsDir.fileSystemRepresentation);
    dh_diag_append(DH_DIAG_GENERAL, "INFO", "IOSDecryptHub 启动, 开始安装 hook");
    dh_capture_init();
    dh_noise_init();
    dh_spoof_init();
    dh_webkit_probe_reset();
    dh_session_agent_prepare();
    // 安装 hook —— 尽早完成, 否则早期发生的加解密会漏抓.
    dh_install_all_hooks();
    dh_diag_append(DH_DIAG_GENERAL, "INFO", "Hook初始化流程结束；原入口就绪状态见实时回执，不代表所有路径已覆盖");
    NSLog(@"[IOSDecryptHub] Hook初始化流程结束；原入口可用性见实时回执");

    // 本地 HTTP 服务放到后台起: constructor 处在宿主 launch 的看门狗预算里
    // (实测 B站 launch 阶段被 0x8badf00d 杀掉), 起 socket/线程不该抢这段时间。
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        // 设备服务固定使用 8088；进程内文件、符号和 Dump 工具继续在后续端口提供服务。
        (void)dh_session_agent_start();
        dh_http_start();
    });

#if __has_include(<UIKit/UIKit.h>)
    // 进入后台/退出前把批量缓冲刷盘, 避免 App 被挂起/终止时丢掉最后一批低价值事件。
    [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidEnterBackgroundNotification
                                                       object:nil queue:nil usingBlock:^(NSNotification *_) {
        [[DHLogStore shared] flush];
    }];
    [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationWillTerminateNotification
                                                       object:nil queue:nil usingBlock:^(NSNotification *_) {
        [[DHLogStore shared] flush];
    }];
#endif

    NSLog(@"[IOSDecryptHub] 日志文件: %@", [[DHLogStore shared] logFilePath]);
}
