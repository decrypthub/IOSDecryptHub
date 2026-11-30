// dh_capture.h — 捕获配置中心 (纯 C, 零依赖)
//
// 统一持有「捕获哪些子类型」与「每类暂停」开关, 进程内状态不写偏好文件，idhjd唯一持久化，
// 重启/重新注入后由idhjd下发当前完整策略。各 hook 在记录前查 dh_capture_sub_enabled() 决定是否记录(源头早退,
// 省掉构造 entry / 算调用栈的开销)。线程安全: 读用 atomic, 存盘用互斥。

#ifndef DH_CAPTURE_H
#define DH_CAPTURE_H

#ifdef __cplusplus
extern "C" {
#endif

// 捕获子类型 —— 扁平索引, 顺序固定(持久化文件按此顺序写 0/1, 不可随意调整)。
typedef enum {
    DH_CAP_DIGEST = 0,     // 摘要族 (MD*/SHA*)
    DH_CAP_HMAC,           // HMAC-*
    DH_CAP_SYMMETRIC,      // AES/DES/3DES/RC4/...
    DH_CAP_ASYMMETRIC,     // RSA/EC sign/verify/enc/dec
    DH_CAP_KDF,            // PBKDF2
    DH_CAP_FILE_OPEN,
    DH_CAP_FILE_WRITE,
    DH_CAP_FILE_READ,      // read/pread —— 命中已跟踪 fd 时 dump 读出内容
    DH_CAP_FILE_MMAP,      // mmap —— 映射已跟踪 fd 时记路径/长度/offset
    DH_CAP_FILE_UNLINK,
    DH_CAP_FILE_RENAME,
    DH_CAP_SYS_DLOPEN,
    DH_CAP_SYS_DLSYM,      // dlsym 动态符号解析(含重定向到 hook wrapper)
    DH_CAP_EVP,            // OpenSSL EVP 对称加解密 (Init/Update/Final/ctrl)
    DH_CAP_KEYCHAIN,       // SecItem* Keychain 查询/增改删 (token/密码存取)
    DH_CAP_ENV_PROBE,      // 环境探测观测 (sysctl/uname/getenv/ptrace/csops/stat/access)
    DH_CAP_NETWORK,        // 网络: NSURLSession 请求 + SSL_write/read 明文
    DH_CAP_SUB_COUNT
} dh_cap_sub;

#define DH_CAP_CAT_COUNT 9   // = DHCategoryOther + 1 (含 Network / Keychain)
#define DH_CAPTURE_SUB_NAMES { "DIGEST", "HMAC", "SYMMETRIC", "ASYMMETRIC", "KDF", \
    "FILE_OPEN", "FILE_WRITE", "FILE_READ", "FILE_MMAP", "FILE_UNLINK", "FILE_RENAME", \
    "SYS_DLOPEN", "SYS_DLSYM", "EVP", "KEYCHAIN", "ENV_PROBE", "NETWORK" }
#define DH_CAPTURE_DIGEST_NAMES { "MD2", "MD4", "MD5", "SHA1", "SHA224", "SHA256", "SHA384", "SHA512" }

// Digest leaf indexes and epochs are independent of operation leaf indexes.
typedef enum {
    DH_DIGEST_MD2 = 0, DH_DIGEST_MD4, DH_DIGEST_MD5, DH_DIGEST_SHA1,
    DH_DIGEST_SHA224, DH_DIGEST_SHA256, DH_DIGEST_SHA384, DH_DIGEST_SHA512,
    DH_DIGEST_COUNT
} dh_cap_digest;

const char *dh_capture_digest_name(dh_cap_digest digest);
int dh_capture_digest_configured(dh_cap_digest digest);
int dh_capture_digest_enabled(dh_cap_digest digest);
unsigned long long dh_capture_digest_epoch(dh_cap_digest digest);
void dh_capture_set_digest(dh_cap_digest digest, int on);

// One shared leaf table drives runtime indexes, parent mapping and UI/MCP method catalogue.
#define DH_CAPTURE_OPERATION_LIST(X) \
    X(HMAC_ONESHOT, HMAC, "一次性 HMAC", "CCHmac") \
    X(HMAC_STREAM, HMAC, "流式 HMAC", "CCHmacInit|CCHmacUpdate|CCHmacFinal") \
    X(SYMMETRIC_ONESHOT, SYMMETRIC, "一次性加解密", "CCCrypt") \
    X(SYMMETRIC_STREAM, SYMMETRIC, "流式加解密", "CCCryptorCreate|CCCryptorCreateWithMode|CCCryptorUpdate|CCCryptorFinal|CCCryptorReset|CCCryptorRelease") \
    X(ASYMMETRIC_SIGN, ASYMMETRIC, "签名", "SecKeyCreateSignature|SecKeyRawSign") \
    X(ASYMMETRIC_VERIFY, ASYMMETRIC, "验签", "SecKeyVerifySignature|SecKeyRawVerify") \
    X(ASYMMETRIC_ENCRYPT, ASYMMETRIC, "加密", "SecKeyCreateEncryptedData|SecKeyEncrypt") \
    X(ASYMMETRIC_DECRYPT, ASYMMETRIC, "解密", "SecKeyCreateDecryptedData|SecKeyDecrypt") \
    X(KDF_PBKDF, KDF, "PBKDF2", "CCKeyDerivationPBKDF") \
    X(FILE_OPEN, FILE_OPEN, "打开", "open") \
    X(FILE_WRITE, FILE_WRITE, "写入", "write") \
    X(FILE_READ, FILE_READ, "顺序读取", "read") \
    X(FILE_PREAD, FILE_READ, "偏移读取", "pread") \
    X(FILE_MMAP, FILE_MMAP, "内存映射", "mmap") \
    X(FILE_UNLINK, FILE_UNLINK, "删除", "unlink") \
    X(FILE_RENAME, FILE_RENAME, "重命名", "rename") \
    X(SYS_DLOPEN, SYS_DLOPEN, "动态加载", "dlopen") \
    X(SYS_DLSYM, SYS_DLSYM, "符号解析", "dlsym") \
    X(EVP_ENCRYPT, EVP, "加密流", "EVP_EncryptInit_ex|EVP_EncryptInit_ex2|EVP_CipherInit_ex|EVP_CipherInit_ex2|EVP_EncryptUpdate|EVP_CipherUpdate|EVP_EncryptFinal_ex|EVP_CipherFinal_ex|EVP_CIPHER_CTX_ctrl") \
    X(EVP_DECRYPT, EVP, "解密流", "EVP_DecryptInit_ex|EVP_DecryptInit_ex2|EVP_CipherInit_ex|EVP_CipherInit_ex2|EVP_DecryptUpdate|EVP_CipherUpdate|EVP_DecryptFinal_ex|EVP_CipherFinal_ex|EVP_CIPHER_CTX_ctrl") \
    X(KEYCHAIN_QUERY, KEYCHAIN, "查询", "SecItemCopyMatching") \
    X(KEYCHAIN_ADD, KEYCHAIN, "新增", "SecItemAdd") \
    X(KEYCHAIN_UPDATE, KEYCHAIN, "更新", "SecItemUpdate") \
    X(KEYCHAIN_DELETE, KEYCHAIN, "删除", "SecItemDelete") \
    X(ENV_PATH, ENV_PROBE, "文件探测", "stat|lstat|access|faccessat|fstatat") \
    X(ENV_PROCESS, ENV_PROBE, "进程与调试探测", "ptrace|csops|sysctl") \
    X(ENV_SYSTEM, ENV_PROBE, "系统设备信息", "sysctlbyname|uname|-[UIDevice systemVersion]|-[UIDevice name]|-[UIDevice identifierForVendor]|-[ASIdentifierManager advertisingIdentifier]|-[NSProcessInfo operatingSystemVersion]") \
    X(ENV_VARIABLE, ENV_PROBE, "环境变量", "getenv") \
    X(ENV_IMAGE, ENV_PROBE, "镜像探测", "_dyld_get_image_name|dladdr") \
    X(ENV_SCHEME, ENV_PROBE, "URL Scheme 探测", "-[UIApplication canOpenURL:]") \
    X(NETWORK_SOCKET, NETWORK, "连接信息", "socket|connect|accept") \
    X(NETWORK_DNS, NETWORK, "域名解析", "getaddrinfo") \
    X(NETWORK_SEND, NETWORK, "Socket 发送", "send|sendto|sendmsg|write") \
    X(NETWORK_RECEIVE, NETWORK, "Socket 接收", "recv|recvfrom|recvmsg|read") \
    X(NETWORK_TLS_SEND, NETWORK, "TLS 发送", "SSL_write|SSL_write_ex|SSLWrite") \
    X(NETWORK_TLS_RECEIVE, NETWORK, "TLS 接收", "SSL_read|SSL_read_ex|SSLRead") \
    X(NETWORK_HTTP, NETWORK, "HTTP 请求与响应", "-[NSURLSession dataTaskWithRequest:completionHandler:]|-[NSURLSession dataTaskWithURL:completionHandler:]|-[NSURLSession uploadTaskWithRequest:fromData:completionHandler:]|-[NSURLSession dataTaskWithRequest:]|-[NSURLSession uploadTaskWithRequest:fromData:]|-[NSURLSession downloadTaskWithRequest:completionHandler:]|-[NSURLSession downloadTaskWithURL:completionHandler:]|-[NSURLSession downloadTaskWithResumeData:completionHandler:]|-[NSURLSession uploadTaskWithRequest:fromFile:completionHandler:]|-[NSURLSession uploadTaskWithRequest:fromFile:]|-[NSURLSessionTask resume]|-[NSMutableURLRequest setHTTPBody:]|+[NSURLConnection sendAsynchronousRequest:queue:completionHandler:]|+[NSURLConnection sendSynchronousRequest:returningResponse:error:]|CFReadStreamRead|-[NSMutableURLRequest setHTTPBodyStream:]|-[NSURLSession uploadTaskWithStreamedRequest:]|CFReadStreamOpen|CFReadStreamClose|-[NSInputStream open]|-[NSInputStream read:maxLength:]|-[NSInputStream close]|-[NSURLSessionTask cancel]") \
    X(NETWORK_WEBSOCKET, NETWORK, "WebSocket 消息", "-[NSURLSessionWebSocketTask sendMessage:completionHandler:]|-[NSURLSessionWebSocketTask receiveMessageWithCompletionHandler:]|-[NSURLSessionWebSocketTask sendPingWithPongReceiveHandler:]") \
    X(NETWORK_FRAMEWORK, NETWORK, "Network.framework 收发", "nw_connection_send|nw_connection_receive") \
    X(NETWORK_WEBKIT, NETWORK, "WebKit 请求与脚本", "-[WKWebView loadRequest:]|-[WKWebView loadHTMLString:baseURL:]|-[WKWebView evaluateJavaScript:completionHandler:]")

typedef enum {
#define DH_OPERATION_ENUM(ID, GROUP, TITLE, METHODS) DH_OP_##ID,
    DH_CAPTURE_OPERATION_LIST(DH_OPERATION_ENUM)
#undef DH_OPERATION_ENUM
    DH_OPERATION_COUNT
} dh_cap_operation;
typedef enum {
    DH_SKIP_DISABLED = 0, DH_SKIP_POLICY_CHANGED, DH_SKIP_BUDGET, DH_SKIP_UNTRACKED, DH_SKIP_ERROR, DH_SKIP_COUNT
} dh_cap_skip_reason;
#define DH_CAPTURE_SKIP_NAMES { "disabled", "policy_changed", "budget", "untracked", "observer_error" }
const char *dh_capture_operation_name(dh_cap_operation operation);
dh_cap_sub dh_capture_operation_parent(dh_cap_operation operation);
int dh_capture_operation_configured(dh_cap_operation operation);
int dh_capture_operation_enabled(dh_cap_operation operation);
unsigned long long dh_capture_operation_epoch(dh_cap_operation operation);
void dh_capture_set_operation(dh_cap_operation operation, int on);
void dh_capture_note_skipped(dh_cap_operation operation, dh_cap_skip_reason reason);
unsigned long long dh_capture_skipped_count(dh_cap_operation operation, dh_cap_skip_reason reason);
int dh_capture_apply_policy_v2(const int groups[DH_CAP_SUB_COUNT], const int digests[DH_DIGEST_COUNT], const int operations[DH_OPERATION_COUNT]);
void dh_capture_copy_policy_v2(int groups[DH_CAP_SUB_COUNT], int digests[DH_DIGEST_COUNT], int operations[DH_OPERATION_COUNT]);

// Complete validated snapshots are applied under one lock, outside App hit threads.
// Return value reports validated runtime application, never daemon persistence.

// 安装Hook前初始化进程内状态；不读取旧文件，持久化由idhjd唯一持有。
void dh_capture_init(void);
// Session builds stay closed until a validated daemon document is actually applied.
void dh_capture_set_ready(int ready);
int dh_capture_ready(void);

// 子类型是否启用捕获(默认全开)。高频路径调用, atomic 无锁。越界返回 1(放行)。
int  dh_capture_sub_enabled(dh_cap_sub sub);
void dh_capture_set_sub(dh_cap_sub sub, int on);   // 设置并立即存盘
const char *dh_capture_sub_name(dh_cap_sub sub);   // 给 /api/capture 的开关名(越界返回 "")

// 每类暂停(cat = DHCategory 值, 0..7)。
int  dh_capture_cat_paused(int cat);
void dh_capture_set_cat_paused(int cat, int paused);  // 设置并立即存盘

#ifdef __cplusplus
}
#endif

#endif // DH_CAPTURE_H
