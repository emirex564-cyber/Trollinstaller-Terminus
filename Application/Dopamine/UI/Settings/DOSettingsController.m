//
//  DOSettingsController.m
//  Trollinstaller Terminus
//

#import "DOSettingsController.h"
#import "DOEnvironmentManager.h"
#import "DOGlobalAppearance.h"
#import "DOThemeManager.h"
#import "DOUIManager.h"
#import <libjailbreak/util.h>

@interface DOSettingsController ()

@property UIView *statusDot;
@property UILabel *statusLabel;
@property UILabel *versionLabel;
@property UILabel *logLabel;
@property UIButton *reinstallButton;
@property UIButton *removeButton;
@property UIActivityIndicatorView *spinner;
@property BOOL busy;

@end

@implementation DOSettingsController

- (void)viewDidLoad
{
    [super viewDidLoad];

    self.view.backgroundColor = [UIColor colorWithRed:0.045 green:0.105 blue:0.095 alpha:1.0];
    self.view.layer.cornerRadius = 26;
    self.view.layer.cornerCurve = kCACornerCurveContinuous;
    self.view.layer.masksToBounds = YES;

    UIStackView *stack = [[UIStackView alloc] init];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 14;
    stack.alignment = UIStackViewAlignmentFill;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:stack];

    [NSLayoutConstraint activateConstraints:@[
        [stack.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor constant:26],
        [stack.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:22],
        [stack.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-22],
    ]];

    UILabel *title = [[UILabel alloc] init];
    title.text = DOLocalizedString(@"Store_Settings_Title");
    title.textColor = [UIColor whiteColor];
    title.font = [UIFont systemFontOfSize:23 weight:UIFontWeightHeavy];
    [stack addArrangedSubview:title];

    UILabel *subtitle = [[UILabel alloc] init];
    subtitle.text = @"TrollStore Lite";
    subtitle.textColor = [UIColor colorWithWhite:1 alpha:0.50];
    subtitle.font = [UIFont systemFontOfSize:13 weight:UIFontWeightMedium];
    [stack addArrangedSubview:subtitle];

    UIView *card = [[UIView alloc] init];
    card.backgroundColor = [DOThemeManager menuColorWithAlpha:1.0];
    card.layer.cornerRadius = 16;
    card.layer.cornerCurve = kCACornerCurveContinuous;
    card.translatesAutoresizingMaskIntoConstraints = NO;

    self.statusDot = [[UIView alloc] init];
    self.statusDot.layer.cornerRadius = 5;
    self.statusDot.translatesAutoresizingMaskIntoConstraints = NO;
    [card addSubview:self.statusDot];

    self.statusLabel = [[UILabel alloc] init];
    self.statusLabel.textColor = [UIColor whiteColor];
    self.statusLabel.font = [UIFont systemFontOfSize:17 weight:UIFontWeightSemibold];
    self.statusLabel.translatesAutoresizingMaskIntoConstraints = NO;
    [card addSubview:self.statusLabel];

    self.versionLabel = [[UILabel alloc] init];
    self.versionLabel.textColor = [UIColor colorWithWhite:1 alpha:0.55];
    self.versionLabel.font = [UIFont systemFontOfSize:12 weight:UIFontWeightMedium];
    self.versionLabel.translatesAutoresizingMaskIntoConstraints = NO;
    [card addSubview:self.versionLabel];

    self.spinner = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
    self.spinner.color = [UIColor whiteColor];
    self.spinner.hidesWhenStopped = YES;
    self.spinner.translatesAutoresizingMaskIntoConstraints = NO;
    [card addSubview:self.spinner];

    [NSLayoutConstraint activateConstraints:@[
        [card.heightAnchor constraintEqualToConstant:82],
        [self.statusDot.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:18],
        [self.statusDot.centerYAnchor constraintEqualToAnchor:card.centerYAnchor],
        [self.statusDot.widthAnchor constraintEqualToConstant:10],
        [self.statusDot.heightAnchor constraintEqualToConstant:10],
        [self.statusLabel.leadingAnchor constraintEqualToAnchor:self.statusDot.trailingAnchor constant:10],
        [self.statusLabel.centerYAnchor constraintEqualToAnchor:card.centerYAnchor constant:-10],
        [self.versionLabel.leadingAnchor constraintEqualToAnchor:self.statusLabel.leadingAnchor],
        [self.versionLabel.topAnchor constraintEqualToAnchor:self.statusLabel.bottomAnchor constant:2],
        [self.spinner.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-18],
        [self.spinner.centerYAnchor constraintEqualToAnchor:card.centerYAnchor],
    ]];
    [stack addArrangedSubview:card];

    UIButtonConfiguration *reinstallCfg = [UIButtonConfiguration plainButtonConfiguration];
    reinstallCfg.imagePadding = 8;
    reinstallCfg.baseForegroundColor = [UIColor whiteColor];
    reinstallCfg.background.backgroundColor = [UIColor colorWithRed:0.09 green:0.62 blue:0.42 alpha:1.0];
    reinstallCfg.background.cornerRadius = 16;
    reinstallCfg.preferredSymbolConfigurationForImage = [UIImageSymbolConfiguration configurationWithPointSize:16 weight:UIImageSymbolWeightSemibold];
    self.reinstallButton = [UIButton buttonWithConfiguration:reinstallCfg primaryAction:[UIAction actionWithTitle:DOLocalizedString(@"Store_Reinstall") image:[UIImage systemImageNamed:@"shippingbox.and.arrow.backward"] identifier:@"reinstall" handler:^(__kindof UIAction * _Nonnull action) {
        [self reinstallPressed];
    }]];
    self.reinstallButton.translatesAutoresizingMaskIntoConstraints = NO;
    [self.reinstallButton.heightAnchor constraintEqualToConstant:56].active = YES;
    [stack addArrangedSubview:self.reinstallButton];

    UIButtonConfiguration *removeCfg = [UIButtonConfiguration plainButtonConfiguration];
    removeCfg.imagePadding = 8;
    removeCfg.baseForegroundColor = [UIColor colorWithRed:1.0 green:0.42 blue:0.42 alpha:1.0];
    removeCfg.background.backgroundColor = [UIColor colorWithWhite:1 alpha:0.07];
    removeCfg.background.cornerRadius = 16;
    removeCfg.preferredSymbolConfigurationForImage = [UIImageSymbolConfiguration configurationWithPointSize:16 weight:UIImageSymbolWeightSemibold];
    self.removeButton = [UIButton buttonWithConfiguration:removeCfg primaryAction:[UIAction actionWithTitle:DOLocalizedString(@"Store_Remove") image:[UIImage systemImageNamed:@"trash"] identifier:@"remove" handler:^(__kindof UIAction * _Nonnull action) {
        [self removePressed];
    }]];
    self.removeButton.translatesAutoresizingMaskIntoConstraints = NO;
    [self.removeButton.heightAnchor constraintEqualToConstant:56].active = YES;
    [stack addArrangedSubview:self.removeButton];

    self.logLabel = [[UILabel alloc] init];
    self.logLabel.textColor = [UIColor colorWithWhite:1 alpha:0.55];
    self.logLabel.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
    self.logLabel.numberOfLines = 0;
    self.logLabel.text = @"";
    [stack addArrangedSubview:self.logLabel];
}

- (void)viewWillAppear:(BOOL)animated
{
    [super viewWillAppear:animated];
    [self reloadStatus];
}

- (BOOL)isInstalled
{
    return [[NSFileManager defaultManager] fileExistsAtPath:JBROOT_PATH(@"/Applications/TrollStoreLite.app/TrollStoreLite")];
}

- (void)reloadStatus
{
    BOOL installed = [self isInstalled];
    UIColor *green = [UIColor colorWithRed:0.22 green:0.92 blue:0.55 alpha:1.0];
    self.statusDot.backgroundColor = installed ? green : [UIColor colorWithWhite:1 alpha:0.30];
    self.statusDot.layer.shadowColor = green.CGColor;
    self.statusDot.layer.shadowOpacity = installed ? 0.9 : 0.0;
    self.statusDot.layer.shadowRadius = 4;
    self.statusDot.layer.shadowOffset = CGSizeZero;
    self.statusLabel.text = DOLocalizedString(installed ? @"Store_Status_Installed" : @"Store_Status_Not_Installed");

    NSString *version = nil;
    if (installed) {
        NSDictionary *plist = [NSDictionary dictionaryWithContentsOfFile:JBROOT_PATH(@"/Applications/TrollStoreLite.app/Info.plist")];
        if ([plist isKindOfClass:[NSDictionary class]]) version = plist[@"CFBundleShortVersionString"];
    }
    self.versionLabel.text = installed
        ? [NSString stringWithFormat:@"TrollStore Lite %@", version ?: @"2.1.1"]
        : DOLocalizedString(@"Store_Not_Installed_Hint");
}

- (void)setBusy:(BOOL)busy
{
    _busy = busy;
    self.reinstallButton.enabled = !busy;
    self.removeButton.enabled = !busy;
    if (busy) [self.spinner startAnimating];
    else [self.spinner stopAnimating];
}

- (void)runActionTitle:(NSString *)title block:(NSError * (^)(void))block
{
    if (self.busy) return;
    [self setBusy:YES];
    self.logLabel.text = title;
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        NSError *error = block();
        dispatch_async(dispatch_get_main_queue(), ^{
            [self setBusy:NO];
            [self reloadStatus];
            if (error) {
                self.logLabel.text = [NSString stringWithFormat:@"%@\n%@", DOLocalizedString(@"Store_Failed"), error.localizedDescription];
            }
            else {
                self.logLabel.text = [NSString stringWithFormat:@"%@ %@", title, DOLocalizedString(@"Store_Done")];
            }
        });
    });
}

- (void)reinstallPressed
{
    [self runActionTitle:DOLocalizedString(@"Store_Reinstalling") block:^NSError *{
        return [[DOEnvironmentManager sharedManager] reinstallTrollStoreLite];
    }];
}

- (void)removePressed
{
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:DOLocalizedString(@"Alert_Remove_Store_Title") message:DOLocalizedString(@"Alert_Remove_Store_Body") preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:DOLocalizedString(@"Button_Continue") style:UIAlertActionStyleDestructive handler:^(UIAlertAction * _Nonnull action) {
        [self runActionTitle:DOLocalizedString(@"Store_Removing") block:^NSError *{
            return [[DOEnvironmentManager sharedManager] removeTrollStoreLite];
        }];
    }]];
    [alert addAction:[UIAlertAction actionWithTitle:DOLocalizedString(@"Button_Cancel") style:UIAlertActionStyleCancel handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

@end
