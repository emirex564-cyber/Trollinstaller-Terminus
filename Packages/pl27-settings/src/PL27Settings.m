#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>

static const char *kLogPath = "/var/mobile/Library/Caches/com.apple.Preferences/pl27.log";
static NSInteger const kTweaksButtonTag = 27001;

static void pl27_log(NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    FILE *f = fopen(kLogPath, "a");
    if (f) {
        fprintf(f, "%s\n", msg.UTF8String);
        fclose(f);
    }
}

static BOOL pl27_isRussian(void) {
    NSArray<NSString *> *langs = [NSLocale preferredLanguages];
    return langs.count > 0 && [langs.firstObject hasPrefix:@"ru"];
}

static NSComparisonResult pl27_sortSpecifiers(id a, id b, void *ctx) {
    (void)ctx;
    NSString *na = ((id (*)(id, SEL))objc_msgSend)(a, sel_registerName("name")) ?: @"";
    NSString *nb = ((id (*)(id, SEL))objc_msgSend)(b, sel_registerName("name")) ?: @"";
    return [na localizedCaseInsensitiveCompare:nb];
}

// Dynamic PSListController subclass: PL27TweaksController
static id pl27_tweaks_specifiers(id self, SEL _cmd) {
    (void)_cmd;
    Ivar ivar = class_getInstanceVariable(objc_getClass("PSListController"), "_specifiers");
    if (ivar) {
        id existing = object_getIvar(self, ivar);
        if (existing) return existing;
    }

    Class psSpecCls = objc_getClass("PSSpecifier");
    if (!psSpecCls) {
        pl27_log(@"[PL27] PSSpecifier class missing");
        return @[];
    }

    NSMutableArray *tweakSpecs = [NSMutableArray array];
    NSString *prefsDir = @"/var/jb/Library/PreferenceLoader/Preferences";
    NSArray<NSString *> *subpaths = [[NSFileManager defaultManager] subpathsOfDirectoryAtPath:prefsDir error:nil];

    SEL filterSel = sel_registerName("environmentPassesPreferenceLoaderFilter:");
    SEL loadEntrySel = sel_registerName("specifiersFromEntry:sourcePreferenceLoaderBundlePath:title:");
    BOOL hasFilter = [psSpecCls respondsToSelector:filterSel];
    BOOL hasLoader = [self respondsToSelector:loadEntrySel];

    pl27_log(@"[PL27] Loading tweaks from %@ (count=%lu hasFilter=%d hasLoader=%d)",
             prefsDir, (unsigned long)subpaths.count, hasFilter, hasLoader);

    for (NSString *rel in subpaths) {
        if (![[rel pathExtension] isEqualToString:@"plist"]) continue;
        NSString *fullPath = [prefsDir stringByAppendingPathComponent:rel];
        NSDictionary *plPlist = [NSDictionary dictionaryWithContentsOfFile:fullPath];
        if (![plPlist isKindOfClass:[NSDictionary class]]) continue;

        if (hasFilter) {
            id topFilter = plPlist[@"filter"];
            if (topFilter && !((BOOL (*)(id, SEL, id))objc_msgSend)((id)psSpecCls, filterSel, topFilter)) {
                continue;
            }
        }
        NSDictionary *entry = plPlist[@"entry"];
        if (![entry isKindOfClass:[NSDictionary class]]) continue;

        if (hasFilter) {
            id entryFilter = entry[@"filter"];
            if (entryFilter && !((BOOL (*)(id, SEL, id))objc_msgSend)((id)psSpecCls, filterSel, entryFilter)) {
                continue;
            }
        }

        if (hasLoader) {
            NSString *bundleDir = [fullPath stringByDeletingLastPathComponent];
            NSString *title = [[fullPath lastPathComponent] stringByDeletingPathExtension];
            NSArray *specs = ((id (*)(id, SEL, id, id, id))objc_msgSend)(self, loadEntrySel, entry, bundleDir, title);
            if ([specs isKindOfClass:[NSArray class]] && specs.count > 0) {
                [tweakSpecs addObjectsFromArray:specs];
                pl27_log(@"[PL27] Added %lu specifier(s) from %@", (unsigned long)specs.count, rel);
            }
        }
    }

    [tweakSpecs sortUsingFunction:pl27_sortSpecifiers context:NULL];

    NSMutableArray *result = [NSMutableArray array];
    NSString *header = pl27_isRussian() ? @"Твики" : @"Tweaks";
    id groupSpec = ((id (*)(id, SEL, id))objc_msgSend)((id)psSpecCls, sel_registerName("groupSpecifierWithName:"), header);
    if (groupSpec) {
        [result addObject:groupSpec];
    }
    [result addObjectsFromArray:tweakSpecs];

    if (ivar) {
        object_setIvar(self, ivar, result);
    }
    return result;
}

static void pl27_tweaks_dismiss(id self, SEL _cmd, id sender) {
    (void)_cmd;
    (void)sender;
    [(UIViewController *)self dismissViewControllerAnimated:YES completion:nil];
}

static Class pl27_ensureTweaksControllerClass(void) {
    static Class tweaksCls = Nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        Class psListCls = objc_getClass("PSListController");
        if (!psListCls) return;
        tweaksCls = objc_getClass("PL27TweaksController");
        if (!tweaksCls) {
            tweaksCls = objc_allocateClassPair(psListCls, "PL27TweaksController", 0);
            if (tweaksCls) {
                class_addMethod(tweaksCls, sel_registerName("specifiers"), (IMP)pl27_tweaks_specifiers, "@@:");
                class_addMethod(tweaksCls, sel_registerName("pl27_dismiss:"), (IMP)pl27_tweaks_dismiss, "v@:@");
                objc_registerClassPair(tweaksCls);
            }
        }
    });
    return tweaksCls;
}

@interface PL27ButtonProxy : NSObject
@property (nonatomic, weak) UIViewController *hostVC;
- (void)openTweaks:(id)sender;
@end

@implementation PL27ButtonProxy
- (void)openTweaks:(id)sender {
    (void)sender;
    UIViewController *host = self.hostVC;
    if (!host) return;

    Class tweaksCls = pl27_ensureTweaksControllerClass();
    if (!tweaksCls) {
        pl27_log(@"[PL27] Cannot create PL27TweaksController");
        return;
    }

    UIViewController *tweaksVC = [[tweaksCls alloc] init];
    tweaksVC.title = pl27_isRussian() ? @"Твики" : @"Tweaks";
    tweaksVC.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
        initWithBarButtonSystemItem:UIBarButtonSystemItemDone
                             target:tweaksVC
                             action:sel_registerName("pl27_dismiss:")];

    Class psRootCls = objc_getClass("PSRootController");
    UINavigationController *nav = nil;
    if (psRootCls && [psRootCls instancesRespondToSelector:@selector(initWithRootViewController:)]) {
        nav = [[psRootCls alloc] initWithRootViewController:tweaksVC];
    } else {
        nav = [[UINavigationController alloc] initWithRootViewController:tweaksVC];
    }

    SEL setRootSel = sel_registerName("setRootController:");
    SEL setParentSel = sel_registerName("setParentController:");
    if ([tweaksVC respondsToSelector:setRootSel]) {
        ((void (*)(id, SEL, id))objc_msgSend)(tweaksVC, setRootSel, nav);
    }
    if ([tweaksVC respondsToSelector:setParentSel]) {
        ((void (*)(id, SEL, id))objc_msgSend)(tweaksVC, setParentSel, nav);
    }

    nav.modalPresentationStyle = UIModalPresentationPageSheet;
    UIViewController *presenter = host.navigationController ?: host;
    while (presenter.presentedViewController) {
        presenter = presenter.presentedViewController;
    }
    pl27_log(@"[PL27] Presenting PL27TweaksController via %@ (nav=%@)",
             NSStringFromClass([presenter class]), NSStringFromClass([nav class]));
    [presenter presentViewController:nav animated:YES completion:nil];
}
@end

static char kProxyAssocKey;

static void pl27_attachButtonIfNeeded(UIViewController *vc) {
    if (!vc || !vc.navigationItem) return;
    NSArray<UIBarButtonItem *> *existing = vc.navigationItem.rightBarButtonItems;
    for (UIBarButtonItem *item in existing) {
        if (item.tag == kTweaksButtonTag) return;
    }

    PL27ButtonProxy *proxy = objc_getAssociatedObject(vc, &kProxyAssocKey);
    if (!proxy) {
        proxy = [[PL27ButtonProxy alloc] init];
        proxy.hostVC = vc;
        objc_setAssociatedObject(vc, &kProxyAssocKey, proxy, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }

    NSString *title = pl27_isRussian() ? @"Твики" : @"Tweaks";
    UIBarButtonItem *btn = [[UIBarButtonItem alloc] initWithTitle:title
                                                            style:UIBarButtonItemStylePlain
                                                           target:proxy
                                                           action:@selector(openTweaks:)];
    btn.tag = kTweaksButtonTag;

    NSMutableArray<UIBarButtonItem *> *items = existing ? [existing mutableCopy] : [NSMutableArray array];
    [items addObject:btn];
    vc.navigationItem.rightBarButtonItems = items;
    pl27_log(@"[PL27] Attached '%@' button to %@ (navTitle=%@)",
             title, NSStringFromClass([vc class]), vc.navigationItem.title ?: @"nil");
}

static IMP orig_viewDidAppear = NULL;

static void pl27_viewDidAppear(UIViewController *self, SEL _cmd, BOOL animated) {
    if (orig_viewDidAppear) {
        ((void (*)(id, SEL, BOOL))orig_viewDidAppear)(self, _cmd, animated);
    }

    NSString *clsName = NSStringFromClass([self class]);
    if ([self isKindOfClass:[UINavigationController class]] ||
        [self isKindOfClass:[UISplitViewController class]] ||
        [self isKindOfClass:[UISearchController class]] ||
        [self isKindOfClass:[UIAlertController class]] ||
        [clsName isEqualToString:@"PL27TweaksController"]) {
        return;
    }

    Class psListCls = objc_getClass("PSListController");
    BOOL isPSList = (psListCls && [self isKindOfClass:psListCls]);
    BOOL isFirstInNav = (self.navigationController && self.navigationController.viewControllers.firstObject == self);
    BOOL isNotModal = (self.presentingViewController == nil && self.navigationController.presentingViewController == nil);
    BOOL isRootSettings = (!isPSList && isFirstInNav && isNotModal && [clsName containsString:@"NavigationStackHostingController"]);
    BOOL isGeneral = [clsName isEqualToString:@"PSGGeneralController"];

    if (isRootSettings || isGeneral) {
        pl27_attachButtonIfNeeded(self);
        __weak UIViewController *weakSelf = self;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            UIViewController *strongSelf = weakSelf;
            if (!strongSelf) return;
            pl27_attachButtonIfNeeded(strongSelf);
        });
    }
}

__attribute__((constructor))
static void pl27_constructor(void) {
    @autoreleasepool {
        NSString *bid = [[NSBundle mainBundle] bundleIdentifier];
        if (![bid isEqualToString:@"com.apple.Preferences"]) return;

        // Only needed when classic PreferencesUI.framework is absent (iOS 27 SwiftUI Settings).
        if (objc_getClass("PSUIPrefsListController") != Nil) return;

        void *hPrefs = dlopen("/System/Library/PrivateFrameworks/Preferences.framework/Preferences", RTLD_NOW);
        void *hLibPrefs = dlopen("/var/jb/usr/lib/libprefs.dylib", RTLD_NOW);
        if (!hPrefs || !hLibPrefs) return;

        FILE *f = fopen(kLogPath, "w");
        if (f) {
            fprintf(f, "[PL27] Constructor loaded in %s (pid=%d)\n", bid.UTF8String, getpid());
            fclose(f);
        }
        pl27_log(@"[PL27] dlopen Preferences=%p libprefs=%p", hPrefs, hLibPrefs);

        Method m = class_getInstanceMethod([UIViewController class], @selector(viewDidAppear:));
        if (m) {
            orig_viewDidAppear = method_setImplementation(m, (IMP)pl27_viewDidAppear);
            pl27_log(@"[PL27] Hooked -[UIViewController viewDidAppear:] (orig=%p)", orig_viewDidAppear);
        }
    }
}
