"""Filter binding/layout regression. Foundation doubles are NOT UIKit/pixel acceptance.

Run directly (macOS also executes the unchanged production method bodies):
    python3 -B tests/manager_filter_accessibility_test.py
Use --source to apply exactly the same checks to a baseline/restored source copy.
"""
from pathlib import Path
import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile


def method(source, selector):
    match = re.search(r"^-\s*\([^\n]+?\)" + re.escape(selector) + r"(?=[\s:{(])[^{;\n]*\{", source, re.M)
    if not match:
        raise ValueError("missing method: " + selector)
    opening = source.index("{", match.start())
    depth, end = 1, opening + 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[match.start():end]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    path = args.source or root / "app/DHRootViewController.m"
    source = path.read_text(encoding="utf-8")
    has_control = "@implementation DHManagerAppFilterControl" in source
    control, controller = source.split("@interface DHRootViewController", 1) if has_control else ("", source)
    unchanged = {
        "rebuild": "419ea40d79477c99488ed99478f4c5ab8acb2d5e3383ecc3dc5c0961e3221da4",
        "refresh": "f3d0e52cbf7223726d267da84905b23d695793611ca1c6df086742f2c64dfddf",
        "toggleScope:": "227f0a9bf2ef35e87d61943943149015d01e93cbc729b941f4fd178b991ff260",
        "updateSearchResultsForSearchController:": "435d8eb55c93161b9c989a7823b02ec6389569487c47d885828459633174969d",
    }
    facts = {
        "preferredFontFromCurrentTraits": "preferredFontForTextStyle:UIFontTextStyleSubheadline compatibleWithTraitCollection:traits" in control,
        "buttonLabelsTrackTextSizeAndWrap": "adjustsFontForContentSizeCategory=YES" in control and "numberOfLines=0" in control,
        "actualButtonsHaveMinimum44PointBounds": "[button.heightAnchor constraintGreaterThanOrEqualToConstant:44].active=YES" in control and "[button.widthAnchor constraintGreaterThanOrEqualToConstant:44].active=YES" in control,
        "largeLayoutIsVertical": "UIContentSizeCategoryIsAccessibilityCategory(traits.preferredContentSizeCategory)?UILayoutConstraintAxisVertical:UILayoutConstraintAxisHorizontal" in control,
        "labelHeightIsNotCapped": "MAX(44,ceil(title.height)+16)" in control and "CGFLOAT_MAX" in control,
        "selectedStateExposedToAccessibility": "UIAccessibilityTraitButton|(button.selected?UIAccessibilityTraitSelected:0)" in control,
        "singleValueChangedBinding": controller.count("action:@selector(filterChanged) forControlEvents:UIControlEventValueChanged") == 1,
        "sameSegmentIndexDrivesExistingFilter": "if(_filter.selectedSegmentIndex==1 && ![_scope containsObject:bundle])continue;" in controller,
        "contentSizeChangeReflows": "traitCollectionDidChange:" in controller and "previousTraitCollection.preferredContentSizeCategory" in controller,
        "tableWidthChangeReflows": "- (void)viewDidLayoutSubviews { [super viewDidLayoutSubviews]; [self updateFilterLayout]; }" in controller,
        "normalNavigationPlacementIsRestored": "self.tableView.tableHeaderView=nil" in controller and "self.navigationItem.titleView=_filter" in controller,
    }
    for selector, digest in unchanged.items():
        facts[selector.rstrip(":") + "Unchanged"] = hashlib.sha256(method(controller, selector).encode()).hexdigest() == digest
    print(json.dumps({"source": str(path.resolve()), "sourceSHA256": hashlib.sha256(path.read_bytes()).hexdigest(), "sourceContracts": facts}, sort_keys=True))
    if sys.platform == "darwin" and has_control:
        root_methods = ["updateFilterLayout", "viewDidLayoutSubviews", "traitCollectionDidChange:", "rebuild", "filterChanged", "updateSearchResultsForSearchController:"]
        filter_methods = ["updateForTraitCollection:", "setSelectedSegmentIndex:", "selectFilter:", "sizeThatFits:", "intrinsicContentSize"]
        fixture = (root / "tests/manager_filter_layout_test.m").read_text(encoding="utf-8")
        fixture = fixture.replace("/* PRODUCTION_FILTER_METHODS */", "\n".join(method(control, name) for name in filter_methods))
        fixture = fixture.replace("/* PRODUCTION_ROOT_METHODS */", "\n".join(method(controller, name) for name in root_methods))
        with tempfile.TemporaryDirectory(prefix="idh-manager-filter-runtime-") as temp:
            generated, binary = Path(temp) / "fixture.m", Path(temp) / "fixture"
            generated.write_text(fixture, encoding="utf-8")
            subprocess.run(["xcrun", "clang", "-fobjc-arc", "-fblocks", "-Wall", "-Wextra", "-Werror", "-framework", "Foundation", str(generated), "-o", str(binary)], check=True)
            subprocess.run([str(binary)], check=True)
    else:
        print("SKIP Foundation method-body fixture: " + ("macOS unavailable" if sys.platform != "darwin" else "baseline has no adaptive filter control"))
    print("BOUNDARY: source constraints/method-body doubles only; UIKit rendering, real touch regions, VoiceOver and phones NOT_RUN")
    return 0 if all(facts.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
