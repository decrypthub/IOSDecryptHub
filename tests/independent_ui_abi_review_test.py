"""Independent exact-method geometry/state review. Not UIKit/pixel acceptance."""
from pathlib import Path
import argparse, importlib.util, json, os, subprocess, sys

p=argparse.ArgumentParser();p.add_argument('--artifacts',required=True,type=Path);args=p.parse_args()
out=args.artifacts.resolve();out.mkdir(parents=True,exist_ok=False)
if sys.platform!='darwin' or os.geteuid()==0:
    print('NOT_RUN: authorized non-root macOS Foundation required, not PASS');raise SystemExit(77)
root=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('provided_filter_extractor',root/'tests/manager_filter_accessibility_test.py')
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
source=(root/'app/DHRootViewController.m').read_text()
control,controller=source.split('@interface DHRootViewController',1)
fixture=(root/'tests/manager_filter_layout_test.m').read_text()
fixture=fixture.replace('/* PRODUCTION_FILTER_METHODS */','\n'.join(module.method(control,n) for n in ['updateForTraitCollection:','setSelectedSegmentIndex:','selectFilter:','sizeThatFits:','intrinsicContentSize']))
fixture=fixture.replace('/* PRODUCTION_ROOT_METHODS */','\n'.join(module.method(controller,n) for n in ['updateFilterLayout','viewDidLayoutSubviews','traitCollectionDidChange:','rebuild','filterChanged','updateSearchResultsForSearchController:']))
fixture=fixture.replace('@property(nonatomic,copy) NSString *preferredContentSizeCategory;','@property(nonatomic,copy) NSString *preferredContentSizeCategory;\n@property(nonatomic) NSInteger horizontalSizeClass,verticalSizeClass;')
begin=fixture.index('@implementation UIFont');end=fixture.index('@end',begin)+len('@end')
fixture=fixture[:begin]+r'''
@implementation UIFont
+ (instancetype)preferredFontForTextStyle:(__unused NSString *)style compatibleWithTraitCollection:(UITraitCollection *)traits {
 NSDictionary *metrics=@{@"XS":@12,@"S":@13,@"M":@14,@"L":@15,@"XL":@17,@"XXL":@19,@"XXXL":@23,@"AX1":@28,@"AX2":@33,@"AX3":@40,@"AX4":@47,@"AX5":@53};
 UIFont *font=[UIFont new];font.pointSize=[metrics[traits.preferredContentSizeCategory] doubleValue]?:15;font.lineHeight=ceil(font.pointSize*1.25);return font;
}
- (BOOL)isEqual:(id)object {return [object isKindOfClass:UIFont.class] && self.pointSize==[object pointSize] && self.lineHeight==[object lineHeight];}
@end
'''+fixture[end:]
fixture=fixture.replace('@property(nonatomic) NSUInteger reloads;','@property(nonatomic) NSUInteger reloads,headerAssignments;')
fixture=fixture.replace('@implementation UITableView\n','@implementation UITableView\n@synthesize tableHeaderView=_tableHeaderView;\n- (void)setTableHeaderView:(UIView *)v {_tableHeaderView=v;++_headerAssignments;}\n')
fixture=fixture[:fixture.index('int main(void)')]+r'''
int main(void){@autoreleasepool{
 facts=[NSMutableDictionary new];RootFixture *root=[RootFixture new];[root viewDidLayoutSubviews];[root filterChanged];
 id identity=root.filter;[root.filter selectFilter:root.filter.buttons[1]];root.search.text=@" OWNED.BETA \n";[root updateSearchResultsForSearchController:root.search];
 NSUInteger reloads=root.tableView.reloads,events=root.filter.events;
 NSMutableArray *measurements=[NSMutableArray new];
 NSArray *categories=@[@"XS",@"S",@"M",@"L",@"XL",@"XXL",@"XXXL",@"AX1",@"AX2",@"AX3",@"AX4",@"AX5"];
 for(NSString *category in categories)for(NSNumber *widthNumber in @[@120,@320,@375,@414,@768,@896]){
  CGFloat width=widthNumber.doubleValue;UITraitCollection *prior=root.traitCollection,*next=[UITraitCollection new];
  next.preferredContentSizeCategory=category;next.horizontalSizeClass=width>=768?2:1;next.verticalSizeClass=width>=768?1:2;
  root.traitCollection=next;root.tableView.frame=CGRectMake(0,0,width,812);[root traitCollectionDidChange:prior];[root viewDidLayoutSubviews];
  BOOL large=UIContentSizeCategoryIsAccessibilityCategory(category);NSString *key=[NSString stringWithFormat:@"%@-%.0f",category,width];
  check(root.filter==identity && root.filter.selectedSegmentIndex==1 && root.filter.events==events && root.tableView.reloads==reloads && root.visible.count==1 && [root.visible[0][@"bundleId"] isEqual:@"owned.beta"] && [root.search.text isEqual:@" OWNED.BETA \n"],[key stringByAppendingString:@"-state"]);
  check(large?(root.navigationItem.titleView==nil && root.tableView.tableHeaderView==root.filter.superview && root.filter.frame.origin.x==16 && root.filter.frame.size.width==MAX(44,width-32) && root.filter.frame.size.height>=92 && root.tableView.tableHeaderView.frame.size.height==root.filter.frame.size.height+16):(root.navigationItem.titleView==identity && root.tableView.tableHeaderView==nil && root.filter.frame.size.height>=44),[key stringByAppendingString:@"-placement-and-geometry"]);
  check(root.filter.buttons[1].selected && !root.filter.buttons[0].selected && (root.filter.buttons[1].accessibilityTraits&UIAccessibilityTraitSelected) && !(root.filter.buttons[0].accessibilityTraits&UIAccessibilityTraitSelected),[key stringByAppendingString:@"-selected-accessibility-state"]);
  NSUInteger invalidations=root.filter.intrinsicInvalidations,assignments=root.tableView.headerAssignments;
  for(unsigned i=0;i<250;i++)[root viewDidLayoutSubviews];
  check(root.filter.intrinsicInvalidations==invalidations && root.tableView.headerAssignments==assignments && root.filter.events==events && root.tableView.reloads==reloads,[key stringByAppendingString:@"-250-stable-layout-passes"]);
  [measurements addObject:@{@"category":category,@"width":widthNumber,@"fontMetricInput":@(root.filter.buttons[0].titleLabel.font.pointSize),@"controlWidth":@(root.filter.frame.size.width),@"controlHeight":@(root.filter.frame.size.height),@"headerHeight":@(root.tableView.tableHeaderView.frame.size.height)}];
 }
 [root.filter setSelectedSegmentIndex:-1];[root.filter setSelectedSegmentIndex:2];[root.filter selectFilter:root.filter.buttons[1]];
 check(root.filter.selectedSegmentIndex==1 && root.filter.events==events,@"invalid-index-and-reselection-do-not-reset-or-emit");
 UITraitCollection *prior=root.traitCollection;root.traitCollection=[UITraitCollection new];root.traitCollection.preferredContentSizeCategory=@"L";[root traitCollectionDidChange:prior];[root viewDidLayoutSubviews];
 check(root.navigationItem.titleView==identity && root.tableView.tableHeaderView==nil && root.filter.selectedSegmentIndex==1 && [root.search.text isEqual:@" OWNED.BETA \n"],@"size-category-return-restores-same-control-and-search");
 [root.filter selectFilter:root.filter.buttons[0]];check(root.filter.events==events+1 && root.visible.count==1,@"switch-to-all-keeps-query-and-emits-one-event");
 root.search.text=@"";[root updateSearchResultsForSearchController:root.search];check(root.visible.count==3,@"clearing-search-restores-own-and-enabled-system-apps");
 NSUInteger failed=0;for(NSNumber *v in facts.allValues)failed+=!v.boolValue;
 NSData *d=[NSJSONSerialization dataWithJSONObject:@{@"facts":facts,@"measurements":measurements,@"passed":@(facts.count-failed),@"failed":@(failed),@"boundary":@"Exact production methods; modeled font metrics/UIView. Not UIKit AutoLayout, physical hit areas, pixels or VoiceOver."} options:NSJSONWritingSortedKeys error:NULL];fwrite(d.bytes,1,d.length,stdout);putchar(10);return failed?1:0;
}}
'''
(out/'manager_extended.m').write_text(fixture)
rows=[]
for label,cmd in [('compile',['xcrun','clang','-fobjc-arc','-fblocks','-Wall','-Wextra','-Werror','-framework','Foundation',str(out/'manager_extended.m'),'-o',str(out/'manager_extended')]),('run',[str(out/'manager_extended')])]:
 c=subprocess.run(cmd,capture_output=True,text=True,timeout=90)
 rows.append(dict(label=label,command=cmd,exit=c.returncode,stdout=c.stdout,stderr=c.stderr));(out/'COMMANDS.json').write_text(json.dumps(rows,ensure_ascii=False,indent=2))
 print(label+': exit='+str(c.returncode),flush=True)
 if c.returncode:print(c.stderr);raise SystemExit(c.returncode)
 if label=='run':
  r=json.loads(c.stdout);(out/'SUMMARY.json').write_text(json.dumps(r,ensure_ascii=False,indent=2));print(json.dumps({k:v for k,v in r.items() if k not in ['facts','measurements']}),flush=True)
