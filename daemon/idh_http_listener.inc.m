// Included by idhjd.m; no domain requests, credentials or persistence in this controller.
// Only HTTP is rebound. Local Unix/Mach listeners and the Agent/state/store lifetime stay intact.
@interface IDHHTTPListener : NSObject
- (instancetype)initWithPort:(uint16_t)port handler:(void (^)(int))handler;
- (NSDictionary *)setRemote:(BOOL)remote;
- (NSDictionary *)retry;
@end

@implementation IDHHTTPListener {
    uint16_t _port;
    void (^_handler)(int);
    dispatch_queue_t _control, _accept;
    dispatch_source_t _source;
    dispatch_semaphore_t _cancelled, _workers;
    NSMutableDictionary<NSNumber *, NSNumber *> *_clients;
    uint64_t _epoch;
    BOOL _live, _remote, _desired;
    NSString *_status;
}
- (instancetype)initWithPort:(uint16_t)port handler:(void (^)(int))handler {
    if (!(self = [super init])) return nil;
    _port = port; _handler = [handler copy];
    _control = dispatch_queue_create("com.iosdecrypthub.http.control", DISPATCH_QUEUE_SERIAL);
    _accept = dispatch_queue_create("com.iosdecrypthub.http.accept", DISPATCH_QUEUE_SERIAL);
    _workers = dispatch_semaphore_create(8);
    _clients = [NSMutableDictionary new]; _status = @"starting";
    return self;
}
- (NSDictionary *)snapshot {
    return @{@"ok": @YES, @"remoteListen": @(_live && _remote), @"apiStatus": _status};
}
- (BOOL)closeListenerDisconnectRemote:(BOOL)disconnect {
    // A worker alone closes its client FD. Shutdown under the same lock as retirement
    // prevents a recycled descriptor from being closed/shutdown by a concurrent toggle.
    @synchronized (_clients) {
        _live = NO; _remote = NO; ++_epoch;
        if (disconnect) for (NSNumber *client in _clients)
            if ([_clients[client] boolValue]) shutdown(client.intValue, SHUT_RDWR);
    }
    if (_source) {
        _cancelled = dispatch_semaphore_create(0);
        dispatch_semaphore_t done = _cancelled;
        int fd = (int)dispatch_source_get_handle(_source);
        dispatch_source_set_cancel_handler(_source, ^{ close(fd); dispatch_semaphore_signal(done); });
        dispatch_source_cancel(_source); _source = nil;
    }
    if (_cancelled) {
        // The accept queue never waits for the state/control queue or a business request.
        if (dispatch_semaphore_wait(_cancelled, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC)))
            return NO;
        _cancelled = nil;
    }
    return YES;
}
- (int)openListenerRemote:(BOOL)remote {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return errno;
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_port = htons(_port),
        .sin_addr.s_addr = htonl(remote ? INADDR_ANY : INADDR_LOOPBACK)};
    if (bind(fd, (void *)&address, sizeof(address)) || listen(fd, 8) || fcntl(fd, F_SETFL, O_NONBLOCK)) {
        int error = errno; close(fd); return error;
    }
    dispatch_source_t source = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, fd, 0, _accept);
    if (!source) { close(fd); return ENOMEM; }
    __block uint64_t epoch;
    @synchronized (_clients) { _live = YES; _remote = remote; epoch = ++_epoch; }
    dispatch_source_set_event_handler(source, ^{
        struct sockaddr_in peer = {0}; socklen_t length = sizeof(peer);
        int client = accept(fd, (void *)&peer, &length);
        if (client < 0) return;
        BOOL isRemote = (ntohl(peer.sin_addr.s_addr) >> 24) != 127;
        @synchronized (self->_clients) {
            if (!self->_live || self->_epoch != epoch || (!self->_remote && isRemote) ||
                dispatch_semaphore_wait(self->_workers, DISPATCH_TIME_NOW)) { close(client); return; }
            self->_clients[@(client)] = @(isRemote);
        }
        fcntl(client, F_SETFL, 0); IDHSessionConfigureSocket(client);
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            @autoreleasepool { self->_handler(client); }
            @synchronized (self->_clients) {
                [self->_clients removeObjectForKey:@(client)]; close(client);
            }
            dispatch_semaphore_signal(self->_workers);
        });
    });
    _source = source; _status = @"listening"; dispatch_resume(source);
    return 0;
}
- (NSDictionary *)changeRemote:(BOOL)remote {
    _desired = remote;
    if (_source && _live && _remote == remote) return [self snapshot];
    int error = 0;
    if (![self closeListenerDisconnectRemote:!remote]) error = ETIMEDOUT;
    else error = [self openListenerRemote:remote];
    if (!error) return [self snapshot];
    // Failed ON never arms an automatic LAN retry. Keep/retry loopback only.
    _desired = NO;
    if (!_cancelled && remote) [self openListenerRemote:NO];
    if (!_source) _status = error == EADDRINUSE ? @"port_busy" : @"listen_failed";
    NSMutableDictionary *result = [[self snapshot] mutableCopy];
    result[@"ok"] = @NO; result[@"error"] = error == EADDRINUSE ? @"port_busy" : @"listen_failed";
    result[@"errno"] = @(error); return result;
}
- (NSDictionary *)setRemote:(BOOL)remote {
    __block NSDictionary *result;
    dispatch_sync(_control, ^{ result = [self changeRemote:remote]; });
    return result;
}
- (NSDictionary *)retry {
    __block NSDictionary *result;
    dispatch_sync(_control, ^{ result = self->_source ? [self snapshot] : [self changeRemote:self->_desired]; });
    return result;
}
@end
