// Connection surface; all control goes to the local device service.
// 专注一件事：电脑连接（USB 直连 / 局域网开关 + 自动浮现的可复制连接地址）。
#import "DHStatusViewController.h"
#import "DHDesignSystem.h"
#import "../src/session/idh_session_ipc.h"
#import <QuartzCore/QuartzCore.h>
#include <ifaddrs.h>
#include <arpa/inet.h>
#include <net/if.h>

static NSArray<NSString *> *deviceLANAddresses(void) {
    struct ifaddrs *head = NULL;
    NSMutableSet *addresses = [NSMutableSet set];
    if (getifaddrs(&head) == 0) {
        for (struct ifaddrs *p = head; p; p = p->ifa_next) {
            if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET || !(p->ifa_flags & IFF_UP) || (p->ifa_flags & IFF_LOOPBACK)) continue;
            NSString *name = [NSString stringWithUTF8String:p->ifa_name];
            if (![name hasPrefix:@"en"] && ![name hasPrefix:@"bridge"]) continue;
            char buffer[INET_ADDRSTRLEN];
            if (inet_ntop(AF_INET, &((struct sockaddr_in *)p->ifa_addr)->sin_addr, buffer, sizeof(buffer))) {
                [addresses addObject:[NSString stringWithFormat:@"%s:%d", buffer, IDH_SESSION_PORT]];
            }
        }
        freeifaddrs(head);
    }
    return [[addresses allObjects] sortedArrayUsingSelector:@selector(compare:)];
}

@implementation DHStatusViewController {
    UIScrollView *_scrollView;
    UIRefreshControl *_refreshControl;
    UIStackView *_rootStack;

    DHIconBadgeView *_heroIcon;
    UILabel *_heroTitle;
    UILabel *_heroSub;
    DHStatusPillView *_servicePill;
    UISwitch *_lanSwitch;
    DHBentoCardControl *_addressSlot;
    UILabel *_addressLabel;

    DHInlineNoticeView *_errorBanner;

    NSDictionary *_status;
    NSArray<NSString *> *_addresses;
    NSString *_error;
    dispatch_queue_t _requests;
    NSTimer *_timer;
    BOOL _loading;
    BOOL _working;
    BOOL _loaded;
}

- (instancetype)init {
    if ((self = [super initWithNibName:nil bundle:nil])) {
        self.title = @"连接";
        _addresses = @[];
        _requests = dispatch_queue_create("com.iosdecrypthub.manager.connection", DISPATCH_QUEUE_SERIAL);
    }
    return self;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = DHColorCanvas();

    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
        initWithImage:[UIImage systemImageNamed:@"arrow.clockwise"]
                style:UIBarButtonItemStylePlain
               target:self
               action:@selector(manualRefresh)];
    self.navigationItem.rightBarButtonItem.accessibilityLabel = @"刷新连接状态";

    [self buildCanvas];
    [self renderAll];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self refresh];
    __weak typeof(self) weakSelf = self;
    _timer = [NSTimer scheduledTimerWithTimeInterval:3 repeats:YES block:^(__unused NSTimer *t) {
        [weakSelf refresh];
    }];
}

- (void)viewDidDisappear:(BOOL)animated {
    [super viewDidDisappear:animated];
    [_timer invalidate];
    _timer = nil;
}

#pragma mark - 极简连接主卡

- (void)buildCanvas {
    _scrollView = [[UIScrollView alloc] init];
    _scrollView.translatesAutoresizingMaskIntoConstraints = NO;
    _scrollView.alwaysBounceVertical = YES;
    _scrollView.showsVerticalScrollIndicator = NO;
    [self.view addSubview:_scrollView];

    _refreshControl = [[UIRefreshControl alloc] init];
    _refreshControl.tintColor = DHColorInkSoft();
    [_refreshControl addTarget:self action:@selector(manualRefresh) forControlEvents:UIControlEventValueChanged];
    _scrollView.refreshControl = _refreshControl;

    _rootStack = [[UIStackView alloc] init];
    _rootStack.axis = UILayoutConstraintAxisVertical;
    _rootStack.spacing = 16;
    _rootStack.translatesAutoresizingMaskIntoConstraints = NO;
    [_scrollView addSubview:_rootStack];

    [NSLayoutConstraint activateConstraints:@[
        [_scrollView.topAnchor constraintEqualToAnchor:self.view.topAnchor],
        [_scrollView.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
        [_scrollView.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [_scrollView.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],

        [_rootStack.topAnchor constraintEqualToAnchor:_scrollView.contentLayoutGuide.topAnchor constant:10],
        [_rootStack.bottomAnchor constraintEqualToAnchor:_scrollView.contentLayoutGuide.bottomAnchor constant:-28],
        [_rootStack.leadingAnchor constraintEqualToAnchor:_scrollView.frameLayoutGuide.leadingAnchor constant:16],
        [_rootStack.trailingAnchor constraintEqualToAnchor:_scrollView.frameLayoutGuide.trailingAnchor constant:-16],
    ]];

    [_rootStack addArrangedSubview:[self buildConnectionMainCard]];

    _errorBanner = [[DHInlineNoticeView alloc] init];
    _errorBanner.hidden = YES;
    [_rootStack addArrangedSubview:_errorBanner];
}

- (UIView *)buildConnectionMainCard {
    DHPaperCardView *card = [[DHPaperCardView alloc] init];
    card.cornerRadius = 22;

    _heroIcon = [[DHIconBadgeView alloc] initWithSymbol:@"cable.connector" tone:DHStatusTonePositive size:44];

    _heroTitle = [[UILabel alloc] init];
    _heroTitle.font = DHFontCardTitle();
    _heroTitle.textColor = DHColorInk();
    _heroTitle.adjustsFontForContentSizeCategory = YES;

    _heroSub = [[UILabel alloc] init];
    _heroSub.font = DHFontMonoCaption();
    _heroSub.textColor = DHColorInkSoft();
    _heroSub.adjustsFontForContentSizeCategory = YES;

    UIStackView *tStack = [[UIStackView alloc] initWithArrangedSubviews:@[_heroTitle, _heroSub]];
    tStack.axis = UILayoutConstraintAxisVertical;
    tStack.spacing = 2;

    _servicePill = [[DHStatusPillView alloc] init];

    UIStackView *top = [[UIStackView alloc] initWithArrangedSubviews:@[_heroIcon, tStack, _servicePill]];
    top.axis = UILayoutConstraintAxisHorizontal;
    top.alignment = UIStackViewAlignmentCenter;
    top.spacing = 12;

    UIView *divider = [[UIView alloc] init];
    divider.backgroundColor = DHColorRule();
    [divider.heightAnchor constraintEqualToConstant:DHHairlineWidth()].active = YES;

    UIImageView *wifiIcon = [[UIImageView alloc] initWithImage:[UIImage systemImageNamed:@"wifi"]];
    wifiIcon.tintColor = DHColorAqua();
    wifiIcon.preferredSymbolConfiguration = [UIImageSymbolConfiguration configurationWithPointSize:16 weight:UIImageSymbolWeightMedium];
    [wifiIcon setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];

    UILabel *lanLabel = [[UILabel alloc] init];
    lanLabel.text = @"允许局域网连接";
    lanLabel.font = DHFontBodyMedium();
    lanLabel.textColor = DHColorInk();
    lanLabel.adjustsFontForContentSizeCategory = YES;

    _lanSwitch = [[UISwitch alloc] init];
    _lanSwitch.onTintColor = DHColorAqua();
    _lanSwitch.accessibilityLabel = @"允许局域网连接";
    [_lanSwitch addTarget:self action:@selector(toggleRemote:) forControlEvents:UIControlEventValueChanged];

    UIStackView *lanRow = [[UIStackView alloc] initWithArrangedSubviews:@[wifiIcon, lanLabel, _lanSwitch]];
    lanRow.axis = UILayoutConstraintAxisHorizontal;
    lanRow.alignment = UIStackViewAlignmentCenter;
    lanRow.spacing = 10;

    _addressSlot = [[DHBentoCardControl alloc] init];
    _addressSlot.cornerRadius = 14;
    _addressSlot.backgroundColor = DHColorWash();
    [_addressSlot addTarget:self action:@selector(copyAddress) forControlEvents:UIControlEventTouchUpInside];

    _addressLabel = [[UILabel alloc] init];
    _addressLabel.font = DHFontMonoBody();
    _addressLabel.textColor = DHColorInk();
    _addressLabel.numberOfLines = 0;
    _addressLabel.adjustsFontForContentSizeCategory = YES;

    DHStatusPillView *copyChip = [[DHStatusPillView alloc] init];
    [copyChip configureWithText:@"复制" symbol:@"doc.on.doc" tone:DHStatusToneInfo];

    UIStackView *addrRow = [[UIStackView alloc] initWithArrangedSubviews:@[_addressLabel, copyChip]];
    addrRow.axis = UILayoutConstraintAxisHorizontal;
    addrRow.alignment = UIStackViewAlignmentCenter;
    addrRow.spacing = 10;
    addrRow.userInteractionEnabled = NO;
    addrRow.translatesAutoresizingMaskIntoConstraints = NO;
    [_addressSlot addSubview:addrRow];

    [NSLayoutConstraint activateConstraints:@[
        [addrRow.topAnchor constraintEqualToAnchor:_addressSlot.topAnchor constant:12],
        [addrRow.bottomAnchor constraintEqualToAnchor:_addressSlot.bottomAnchor constant:-12],
        [addrRow.leadingAnchor constraintEqualToAnchor:_addressSlot.leadingAnchor constant:14],
        [addrRow.trailingAnchor constraintEqualToAnchor:_addressSlot.trailingAnchor constant:-12],
    ]];

    UIStackView *v = [[UIStackView alloc] initWithArrangedSubviews:@[top, divider, lanRow, _addressSlot]];
    v.axis = UILayoutConstraintAxisVertical;
    v.spacing = 16;
    v.translatesAutoresizingMaskIntoConstraints = NO;
    [card addSubview:v];

    [NSLayoutConstraint activateConstraints:@[
        [v.topAnchor constraintEqualToAnchor:card.topAnchor constant:18],
        [v.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-18],
        [v.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [v.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
    ]];
    return card;
}

#pragma mark - 渲染与控制

- (void)renderAll {
    NSString *apiStatus = [_status[@"apiStatus"] isKindOfClass:NSString.class] ? _status[@"apiStatus"] : nil;
    NSString *pillText = @"同步中";
    DHStatusTone tone = DHStatusToneNeutral;
    if (_error.length) {
        pillText = @"未确认";
        tone = DHStatusToneWarning;
    } else if (_loaded) {
        if ([apiStatus isEqual:@"listening"]) { pillText = @"可连接"; tone = DHStatusTonePositive; }
        else if ([apiStatus isEqual:@"starting"]) { pillText = @"启动中"; tone = DHStatusToneWarning; }
        else if ([apiStatus isEqual:@"port_busy"]) { pillText = @"端口占用"; tone = DHStatusToneDanger; }
        else { pillText = @"异常"; tone = DHStatusToneDanger; }
    }
    [_servicePill configureWithText:pillText tone:tone showDot:YES];

    BOOL canWrite = (_status && !_error && !_working);
    BOOL remoteOn = [_status[@"remoteListen"] boolValue];
    _lanSwitch.on = remoteOn;
    _lanSwitch.enabled = canWrite;

    [_heroIcon updateSymbol:(remoteOn ? @"wifi" : @"cable.connector")
                       tone:(remoteOn ? DHStatusToneAqua : DHStatusTonePositive)];
    _heroTitle.text = remoteOn ? @"USB + 局域网" : @"USB 直连";
    _heroSub.text = [NSString stringWithFormat:@"idhjd · :%d", IDH_SESSION_PORT];

    BOOL addrAvailable = _status && !_error && remoteOn && [apiStatus isEqual:@"listening"] && _addresses.count > 0;
    _addressSlot.hidden = !addrAvailable;
    if (addrAvailable) {
        _addressLabel.text = [_addresses componentsJoinedByString:@"\n"];
    }

    if (_error.length) {
        _errorBanner.hidden = NO;
        [_errorBanner configureWithMessage:_error tone:DHStatusToneWarning actionTitle:@"重试" target:self action:@selector(manualRefresh)];
    } else {
        _errorBanner.hidden = YES;
    }
}

- (void)manualRefresh {
    DHHapticLight();
    [self refresh];
}

- (void)refresh {
    if (_loading || _working) return;
    _loading = YES;
    dispatch_async(_requests, ^{
        NSDictionary *status = IDHSessionRequest(@{@"action": @"registrations"});
        NSArray *addresses = deviceLANAddresses();
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_loading = NO;
            self->_loaded = YES;
            [self->_refreshControl endRefreshing];
            if ([status[@"ok"] boolValue] && [status[@"apiStatus"] isKindOfClass:NSString.class]) {
                self->_status = status;
                self->_addresses = addresses;
                self->_error = nil;
            } else {
                self->_error = @"无法读取设备服务状态；上次结果仅供参考";
            }
            [self renderAll];
        });
    });
}

- (void)perform:(NSDictionary *)message {
    if (_working) return;
    _working = YES;
    [self renderAll];
    dispatch_async(_requests, ^{
        NSDictionary *reply = IDHSessionRequest(message);
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_working = NO;
            if (![reply[@"ok"] boolValue]) {
                DHHapticWarning();
                NSString *code = [reply[@"error"] isKindOfClass:NSString.class] ? reply[@"error"] : @"device_unavailable";
                UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"设置结果未确认"
                                                                               message:code
                                                                        preferredStyle:UIAlertControllerStyleAlert];
                [alert addAction:[UIAlertAction actionWithTitle:@"好" style:UIAlertActionStyleCancel handler:nil]];
                [self presentViewController:alert animated:YES completion:nil];
            } else {
                DHHapticSuccess();
            }
            [self refresh];
        });
    });
}

- (void)copyAddress {
    if (_error || ![_status[@"remoteListen"] boolValue] || ![_status[@"apiStatus"] isEqual:@"listening"] || !_addresses.count) return;
    UIPasteboard.generalPasteboard.string = [_addresses componentsJoinedByString:@"\n"];
    DHHapticSuccess();
    DHShowToast(self, @"设备连接地址已复制", DHStatusTonePositive);
}

- (void)toggleRemote:(UISwitch *)sender {
    if (!sender.on) {
        DHHapticLight();
        [self perform:@{@"action": @"set_remote_listen", @"enabled": @NO}];
        return;
    }
    sender.on = NO;
    DHHapticWarning();
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"允许局域网客户端访问？"
                                                                   message:@"这会开放本设备服务给同网段客户端，不包含额外账户认证。仅在可信网络开启。"
                                                            preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"取消" style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:@"允许" style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *action) {
        [self perform:@{@"action": @"set_remote_listen", @"enabled": @YES}];
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

@end
