// Foundation-only geometry/input doubles. The runner inserts exact production methods.
// This executes binding and placement decisions, not UIKit rendering or hit-testing.
#import <Foundation/Foundation.h>
#import <math.h>
typedef NSRect CGRect;
typedef NSSize CGSize;
#define CGRectMake NSMakeRect
#define CGSizeMake NSMakeSize
#define CGRectGetWidth NSWidth
#define CGRectEqualToRect NSEqualRects
enum { UILayoutConstraintAxisHorizontal, UILayoutConstraintAxisVertical };
typedef NSInteger UILayoutConstraintAxis;
enum { UIAccessibilityTraitButton=1, UIAccessibilityTraitSelected=2, UIControlEventValueChanged=1 };
static NSString * const UIFontTextStyleSubheadline=@"subheadline";
@interface UITraitCollection : NSObject
@property(nonatomic,copy) NSString *preferredContentSizeCategory;
@end
@implementation UITraitCollection @end
static BOOL UIContentSizeCategoryIsAccessibilityCategory(NSString *category) { return [category hasPrefix:@"AX"]; }
@interface UIFont : NSObject
@property(nonatomic) CGFloat pointSize,lineHeight;
+ (instancetype)preferredFontForTextStyle:(NSString *)style compatibleWithTraitCollection:(UITraitCollection *)traits;
@end
@implementation UIFont
+ (instancetype)preferredFontForTextStyle:(__unused NSString *)style compatibleWithTraitCollection:(UITraitCollection *)traits {
    UIFont *font=[UIFont new]; font.pointSize=UIContentSizeCategoryIsAccessibilityCategory(traits.preferredContentSizeCategory)?49:15; font.lineHeight=font.pointSize+10;return font;
}
- (BOOL)isEqual:(id)object { return [object isKindOfClass:UIFont.class] && self.pointSize==[object pointSize] && self.lineHeight==[object lineHeight]; }
@end
@interface UILabel : NSObject
@property(nonatomic,strong) UIFont *font;
@property(nonatomic,copy) NSString *text;
- (CGSize)sizeThatFits:(CGSize)size;
@end
@implementation UILabel
- (CGSize)sizeThatFits:(CGSize)size {
    CGFloat width=self.text.length*self.font.pointSize;
    return CGSizeMake(MIN(width,size.width),self.font.lineHeight*MAX(1,ceil(width/size.width)));
}
@end
@interface UIColor : NSObject
+ (id)secondarySystemGroupedBackgroundColor;
+ (id)clearColor;
@end
@implementation UIColor
+ (id)secondarySystemGroupedBackgroundColor { return @"selected"; }
+ (id)clearColor { return @"clear"; }
@end
@interface UIView : NSObject
@property(nonatomic) CGRect frame;
@property(nonatomic,weak) UIView *superview;
@property(nonatomic) NSUInteger intrinsicInvalidations;
- (CGRect)bounds;
- (void)addSubview:(UIView *)view;
- (void)removeFromSuperview;
- (void)invalidateIntrinsicContentSize;
- (CGSize)sizeThatFits:(CGSize)size;
- (void)sizeToFit;
@end
@implementation UIView
- (CGRect)bounds { return CGRectMake(0,0,self.frame.size.width,self.frame.size.height); }
- (void)addSubview:(UIView *)view { view.superview=self; }
- (void)removeFromSuperview { self.superview=nil; }
- (void)invalidateIntrinsicContentSize { ++_intrinsicInvalidations; }
- (CGSize)sizeThatFits:(CGSize)size { return size; }
- (void)sizeToFit { CGSize size=[self sizeThatFits:CGSizeMake(CGFLOAT_MAX,CGFLOAT_MAX)]; self.frame=CGRectMake(0,0,size.width,size.height); }
@end
@interface UIButton : UIView
@property(nonatomic) NSInteger tag;
@property(nonatomic) BOOL selected;
@property(nonatomic) NSUInteger accessibilityTraits;
@property(nonatomic,strong) id backgroundColor;
@property(nonatomic,strong) UILabel *titleLabel;
@end
@implementation UIButton @end
@interface UIStackView : NSObject
@property(nonatomic) UILayoutConstraintAxis axis;
@property(nonatomic) CGFloat spacing;
@end
@implementation UIStackView @end
@interface RootBase : NSObject
- (void)viewDidLayoutSubviews;
- (void)traitCollectionDidChange:(UITraitCollection *)traits;
@end
@implementation RootBase
- (void)viewDidLayoutSubviews {}
- (void)traitCollectionDidChange:(__unused UITraitCollection *)traits {}
@end
@interface DHManagerAppFilterControl : UIView {
    NSArray<UIButton *> *_buttons;
    UIStackView *_stack;
}
@property(nonatomic) NSInteger selectedSegmentIndex;
@property(nonatomic,weak) id target;
@property(nonatomic) NSUInteger events;
@property(nonatomic,readonly) NSArray<UIButton *> *buttons;
- (void)updateForTraitCollection:(UITraitCollection *)traits;
- (void)selectFilter:(UIButton *)button;
@end
@implementation DHManagerAppFilterControl
@synthesize selectedSegmentIndex=_selectedSegmentIndex;
- (instancetype)init {
    if ((self=[super init])) {
        NSMutableArray *buttons=[NSMutableArray array];
        for (NSString *title in @[@"全部",@"已启用"]) {
            UIButton *button=[UIButton new];button.tag=buttons.count;button.titleLabel=[UILabel new];button.titleLabel.text=title;[buttons addObject:button];
        }
        _buttons=buttons;_stack=[UIStackView new];_stack.spacing=4;
    }return self;
}
- (NSArray<UIButton *> *)buttons { return _buttons; }
- (void)sendActionsForControlEvents:(NSUInteger)events {
    if(events==UIControlEventValueChanged) { ++_events; void (*send)(id,SEL)=(void *)[self.target methodForSelector:@selector(filterChanged)];send(self.target,@selector(filterChanged)); }
}
/* PRODUCTION_FILTER_METHODS */
@end
@interface UITableView : UIView
@property(nonatomic,strong) UIView *tableHeaderView;
@property(nonatomic) NSUInteger reloads;
- (void)reloadData;
@end
@implementation UITableView
- (void)reloadData { ++_reloads; }
@end
@interface UINavigationItem : NSObject
@property(nonatomic,strong) UIView *titleView;
@end
@implementation UINavigationItem @end
@interface Search : NSObject
@property(nonatomic,copy) NSString *text;
- (Search *)searchBar;
@end
@implementation Search
- (Search *)searchBar { return self; }
@end
typedef Search UISearchController;
@interface RootFixture : RootBase {
    NSArray *_apps,*_visible;
    NSSet *_scope;
    DHManagerAppFilterControl *_filter;
    UIView *_filterHeader;
    Search *_search;
}
@property(nonatomic,strong) UITraitCollection *traitCollection;
@property(nonatomic,strong) UINavigationItem *navigationItem;
@property(nonatomic,strong) UITableView *tableView;
@property(nonatomic,readonly) DHManagerAppFilterControl *filter;
@property(nonatomic,readonly) Search *search;
@property(nonatomic,readonly) NSArray *visible;
- (void)updateFilterLayout;
- (void)filterChanged;
- (void)updateSearchResultsForSearchController:(UISearchController *)controller;
@end
@implementation RootFixture
- (instancetype)init {
    if((self=[super init])) {
        _filter=[DHManagerAppFilterControl new];_filter.target=self;_filterHeader=[UIView new];_search=[Search new];
        self.traitCollection=[UITraitCollection new];self.traitCollection.preferredContentSizeCategory=@"Large";
        self.navigationItem=[UINavigationItem new];self.tableView=[UITableView new];self.tableView.frame=CGRectMake(0,0,375,812);
        _apps=@[@{@"bundleId":@"owned.alpha",@"name":@"Alpha",@"kind":@"user"},@{@"bundleId":@"owned.beta",@"name":@"Beta",@"kind":@"user"},@{@"bundleId":@"system.off",@"name":@"Off",@"kind":@"system"},@{@"bundleId":@"system.on",@"name":@"On",@"kind":@"system"}];
        _scope=[NSSet setWithArray:@[@"owned.beta",@"system.on"]];
    }return self;
}
- (DHManagerAppFilterControl *)filter { return _filter; }
- (Search *)search { return _search; }
- (NSArray *)visible { return _visible; }
/* PRODUCTION_ROOT_METHODS */
@end
static NSMutableDictionary *facts;
static void check(BOOL value,NSString *name) { facts[name]=@(value); }
int main(void) {
    @autoreleasepool {
        facts=[NSMutableDictionary dictionary];RootFixture *root=[RootFixture new];
        [root viewDidLayoutSubviews];[root filterChanged];
        check(root.navigationItem.titleView==root.filter && root.tableView.tableHeaderView==nil,@"normalUsesNavigation");
        check(root.filter.frame.size.height>=44,@"normalMinimum44Height");
        check(root.visible.count==3,@"allHidesUnscopedSystemApps");
        [root.filter selectFilter:root.filter.buttons[1]];
        check(root.filter.events==1 && root.visible.count==2 && root.filter.buttons[1].selected,@"enabledUsesSameStateAndOneEvent");
        [root.filter selectFilter:root.filter.buttons[1]];check(root.filter.events==1,@"reselectDoesNotDoubleFire");
        root.search.text=@" OWNED.BETA \n";[root updateSearchResultsForSearchController:root.search];
        check(root.visible.count==1 && [root.visible[0][@"bundleId"] isEqual:@"owned.beta"],@"searchStillTrimsAndMatchesBundleIgnoringCase");
        NSUInteger reloads=root.tableView.reloads;
        UITraitCollection *previous=root.traitCollection;root.traitCollection=[UITraitCollection new];root.traitCollection.preferredContentSizeCategory=@"AXMaximum";[root traitCollectionDidChange:previous];
        check(root.navigationItem.titleView==nil && root.tableView.tableHeaderView==root.filter.superview,@"accessibilityUsesScrollableHeader");
        CGFloat largeHeight=root.filter.frame.size.height;
        check(largeHeight>44 && root.filter.frame.size.width==343 && root.tableView.tableHeaderView.frame.size.height==largeHeight+16,@"largeTextHeightNotCapped");
        NSUInteger invalidations=root.filter.intrinsicInvalidations;[root viewDidLayoutSubviews];[root viewDidLayoutSubviews];
        check(root.filter.intrinsicInvalidations==invalidations,@"stableLayoutDoesNotInvalidateRecursively");
        root.tableView.frame=CGRectMake(0,0,414,896);[root viewDidLayoutSubviews];
        check(root.filter.frame.size.width==382 && root.tableView.tableHeaderView.frame.size.width==414,@"headerTracks375To414Width");
        root.tableView.frame=CGRectMake(0,0,120,812);[root viewDidLayoutSubviews];
        check(root.filter.frame.size.height>largeHeight,@"narrowHeaderWrapsInsteadOfCappingHeight");
        previous=root.traitCollection;root.traitCollection=[UITraitCollection new];root.traitCollection.preferredContentSizeCategory=@"Large";[root traitCollectionDidChange:previous];
        check(root.navigationItem.titleView==root.filter && !root.tableView.tableHeaderView && root.filter.frame.size.height==44,@"defaultTextRestoresCompactNavigation");
        check(root.filter.selectedSegmentIndex==1 && root.filter.events==1 && root.tableView.reloads==reloads && [root.search.text isEqual:@" OWNED.BETA \n"],@"reflowPreservesSelectionQueryAndDoesNotEmitFilterEvents");
        [root.filter selectFilter:root.filter.buttons[0]];check(root.filter.events==2 && root.visible.count==1,@"allReturnsWithoutResettingSearch");
        root.search.text=@"Alpha";[root updateSearchResultsForSearchController:root.search];
        check(root.visible.count==1 && [root.visible[0][@"bundleId"] isEqual:@"owned.alpha"],@"nameSearchStillWorks");
        NSData *json=[NSJSONSerialization dataWithJSONObject:@{@"methodBodyFixture":facts,@"boundary":@"Foundation geometry/input doubles; not UIKit rendering or touch acceptance"} options:NSJSONWritingSortedKeys error:NULL];
        puts([[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding].UTF8String);
        for(NSNumber *fact in facts.allValues)if(!fact.boolValue)return 1;
    }return 0;
}
