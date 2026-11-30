// Owned physical fixture. No plugin autoload: scope OFF is a genuine no-Agent baseline.
#import <UIKit/UIKit.h>
#import <WebKit/WebKit.h>

@interface IDHWKFixture : UIViewController <WKNavigationDelegate, WKScriptMessageHandler>
@property(nonatomic) UILabel *status;
@property(nonatomic) WKWebView *web;
@property(nonatomic) NSMutableArray *messages;
@property(nonatomic) NSString *failure;
@property(nonatomic) NSString *pulse;
- (void)run:(BOOL)minimal;
- (void)refresh;
@end
@implementation IDHWKFixture
- (void)viewDidLoad {
    [super viewDidLoad];self.view.backgroundColor=UIColor.systemBackgroundColor;
    self.messages=[NSMutableArray new];self.status=[UILabel new];self.status.numberOfLines=0;
    self.status.font=[UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightRegular];
    self.status.accessibilityIdentifier=@"idh.webkit.fixture.status";
    self.status.frame=CGRectMake(16,110,self.view.bounds.size.width-32,200);
    self.status.autoresizingMask=UIViewAutoresizingFlexibleWidth;[self.view addSubview:self.status];
    NSArray *titles=@[@"Run WebKit",@"Pulse existing",@"Refresh status"];
    NSArray *selectors=@[@"runNormal",@"pulseExisting",@"refresh"];
    for(NSUInteger i=0;i<titles.count;i++) {
        UIButton *button=[UIButton buttonWithType:UIButtonTypeSystem];
        [button setTitle:titles[i] forState:UIControlStateNormal];
        button.frame=CGRectMake(10+i*120,60,120,44);
        [button addTarget:self action:NSSelectorFromString(selectors[i]) forControlEvents:UIControlEventTouchUpInside];
        [self.view addSubview:button];
    }
    [self refresh];
}
- (void)refresh {
    NSDictionary *state=@{@"fixture":@"IDH-owned-WebKit",@"url":self.web.URL.absoluteString?:@"(nil)",
        @"progress":@(self.web.estimatedProgress),@"loading":self.web.loading?@YES:@NO,
        @"scripts":@(self.web.configuration.userContentController.userScripts.count),
        @"messages":@(self.messages.count),@"lastMessage":self.messages.lastObject?:@"",
        @"error":self.failure?:@"",@"pulse":self.pulse?:@""};
    NSData *data=[NSJSONSerialization dataWithJSONObject:state options:NSJSONWritingSortedKeys error:NULL];
    self.status.text=[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
}
- (void)runNormal { [self run:NO]; }
- (void)run:(BOOL)minimal {
    [self.web removeFromSuperview];self.failure=nil;self.pulse=nil;[self.messages removeAllObjects];
    WKWebViewConfiguration *config=[WKWebViewConfiguration new];
    [config.userContentController addScriptMessageHandler:self name:@"fixture"];
    self.web=[[WKWebView alloc] initWithFrame:CGRectMake(16,320,self.view.bounds.size.width-32,260) configuration:config];
    self.web.navigationDelegate=self;[self.view addSubview:self.web];
    NSString *html=@"<html><head><title>IDH_WK_READY</title></head><body>IDH_WK_READY<script>"
        "window.webkit.messageHandlers.fixture.postMessage('IDH_WK_READY');"
        "console.log('IDH_WK_READY');"
        "fetch('http://127.0.0.1:8099/echo?case=idh-owned-webkit').catch(function(){});"
        "</script></body></html>";
    [self.web loadHTMLString:html baseURL:minimal?nil:[NSURL URLWithString:@"http://127.0.0.1:8099/"]];
    [self refresh];
}
- (void)pulseExisting {
    if(!self.web){self.failure=@"No existing WebView";[self refresh];return;}
    [self.web evaluateJavaScript:@"console.log('IDH_WK_PULSE');'IDH_WK_PULSE_DONE'"
        completionHandler:^(id result,NSError *error){self.pulse=[result description]?:@"(nil)";self.failure=error.localizedDescription;[self refresh];}];
}
- (void)webView:(__unused WKWebView *)webView didFinishNavigation:(__unused WKNavigation *)navigation { [self refresh]; }
- (void)webView:(__unused WKWebView *)webView didFailProvisionalNavigation:(__unused WKNavigation *)navigation withError:(NSError *)error { self.failure=error.localizedDescription;[self refresh]; }
- (void)webView:(__unused WKWebView *)webView didFailNavigation:(__unused WKNavigation *)navigation withError:(NSError *)error { self.failure=error.localizedDescription;[self refresh]; }
- (void)userContentController:(__unused WKUserContentController *)controller didReceiveScriptMessage:(WKScriptMessage *)message { [self.messages addObject:[message.body description]?:@""];[self refresh]; }
@end

@interface IDHWKApp : UIResponder <UIApplicationDelegate>
@property(nonatomic) UIWindow *window;
@property(nonatomic) IDHWKFixture *fixture;
@end
@implementation IDHWKApp
- (BOOL)application:(__unused UIApplication *)application didFinishLaunchingWithOptions:(__unused NSDictionary *)options {
    self.window=[[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];self.fixture=[IDHWKFixture new];
    self.window.rootViewController=self.fixture;[self.window makeKeyAndVisible];return YES;
}
- (BOOL)application:(__unused UIApplication *)application openURL:(NSURL *)url options:(__unused NSDictionary *)options {
    if([url.host isEqual:@"run"])[self.fixture run:NO];
    else if([url.host isEqual:@"minimal"])[self.fixture run:YES];
    else if([url.host isEqual:@"pulse"])[self.fixture pulseExisting];
    else [self.fixture refresh];return YES;
}
@end
int main(int argc,char **argv){@autoreleasepool{return UIApplicationMain(argc,argv,nil,NSStringFromClass(IDHWKApp.class));}}
