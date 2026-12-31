//
//  DOMainViewController.m
//  Dopamine
//
//  Created by tomt000 on 08/01/2024.
//

#import "DOMainViewController.h"
#import "DOUIManager.h"
#import "DOEnvironmentManager.h"
#import "DOJailbreaker.h"
#import "DOGlobalAppearance.h"
#import "DOThemeManager.h"
#import "DOActionMenuButton.h"
#import "DOUpdateViewController.h"
#import "DOLogCrashViewController.h"
#import <pthread.h>
#import <sys/sysctl.h>
#import <libjailbreak/libjailbreak.h>

@interface DOMainViewController ()

@property DOJailbreakButton *jailbreakBtn;
@property NSArray<NSLayoutConstraint *> *jailbreakButtonConstraints;
@property DOActionMenuButton *updateButton;
@property UIView *storeStatusDot;
@property UILabel *storeStatusLabel;
@property(nonatomic) BOOL hideStatusBar;
@property(nonatomic) BOOL hideHomeIndicator;

@end

@implementation DOMainViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    [self setupStack];
}

-(void)setupStack
{
    UIStackView *stackView = [[UIStackView alloc] init];
    [stackView setAxis:UILayoutConstraintAxisVertical];
    [stackView setAlignment:UIStackViewAlignmentFill];
    [stackView setDistribution:UIStackViewDistributionEqualSpacing];
    [stackView setSpacing:12];
    [stackView setTranslatesAutoresizingMaskIntoConstraints:NO];

    [self.view addSubview:stackView];

    int statusBarHeight = fmax(15, [[UIApplication sharedApplication] keyWindow].safeAreaInsets.top - 20);

    [NSLayoutConstraint activateConstraints:@[
        [stackView.centerYAnchor constraintEqualToAnchor:self.view.centerYAnchor constant:statusBarHeight],
        [stackView.heightAnchor constraintEqualToAnchor:self.view.heightAnchor multiplier:[DOGlobalAppearance isHomeButtonDevice] ? 0.84 : 0.78]
    ]];

    if ([[UIDevice currentDevice] userInterfaceIdiom] == UIUserInterfaceIdiomPad)
    {
        NSLayoutConstraint *relativeWidthConstraint = [stackView.widthAnchor constraintEqualToAnchor:self.view.widthAnchor multiplier:0.8];
        relativeWidthConstraint.priority = UILayoutPriorityDefaultHigh;
        NSLayoutConstraint *maxWidthConstraint = [stackView.widthAnchor constraintLessThanOrEqualToConstant:UI_IPAD_MAX_WIDTH];
        maxWidthConstraint.priority = UILayoutPriorityRequired;

        [NSLayoutConstraint activateConstraints:@[
            relativeWidthConstraint,
            maxWidthConstraint,
            [stackView.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor]
        ]];
    }
    else
    {
        [NSLayoutConstraint activateConstraints:@[
            [stackView.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:UI_PADDING],
            [stackView.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-UI_PADDING],
        ]];
    }

    // ---------- Header: icon + wordmark + device pill ----------
    UIView *headerView = [[UIView alloc] init];
    headerView.translatesAutoresizingMaskIntoConstraints = NO;

    UIImage *iconImage = [UIImage imageWithContentsOfFile:[[NSBundle mainBundle] pathForResource:@"AppIcon60x60@2x" ofType:@"png"]];
    if (!iconImage) iconImage = [UIImage imageWithContentsOfFile:[[NSBundle mainBundle] pathForResource:@"Icon-60@3x" ofType:@"png"]];
    UIImageView *iconView = [[UIImageView alloc] initWithImage:iconImage];
    iconView.contentMode = UIViewContentModeScaleAspectFill;
    iconView.layer.cornerRadius = 13;
    iconView.layer.cornerCurve = kCACornerCurveContinuous;
    iconView.layer.masksToBounds = YES;
    iconView.layer.borderWidth = 1;
    iconView.layer.borderColor = [UIColor colorWithWhite:1 alpha:0.20].CGColor;
    iconView.translatesAutoresizingMaskIntoConstraints = NO;
    [headerView addSubview:iconView];

    UILabel *titleLabel = [[UILabel alloc] init];
    titleLabel.text = @"Trollinstaller Terminus";
    titleLabel.textColor = [UIColor whiteColor];
    titleLabel.font = [UIFont systemFontOfSize:24 weight:UIFontWeightHeavy];
    titleLabel.adjustsFontSizeToFitWidth = YES;
    titleLabel.minimumScaleFactor = 0.7;
    titleLabel.translatesAutoresizingMaskIntoConstraints = NO;
    [headerView addSubview:titleLabel];

    UILabel *subtitleLabel = [[UILabel alloc] init];
    subtitleLabel.text = DOLocalizedString(@"Store_Subtitle");
    subtitleLabel.textColor = [UIColor colorWithWhite:1 alpha:0.60];
    subtitleLabel.font = [UIFont systemFontOfSize:13 weight:UIFontWeightMedium];
    subtitleLabel.translatesAutoresizingMaskIntoConstraints = NO;
    [headerView addSubview:subtitleLabel];

    NSString *supportError = [[DOEnvironmentManager sharedManager] supportError];
    NSString *supportText = supportError ?: [[DOEnvironmentManager sharedManager] versionSupportString];
    UILabel *pillLabel = [[UILabel alloc] init];
    pillLabel.text = [NSString stringWithFormat:@"  %@  ", supportText ?: @"iPhone 11 · iOS 27.2.1"];
    pillLabel.textColor = [UIColor colorWithRed:0.56 green:1.0 blue:0.80 alpha:1.0];
    pillLabel.font = [UIFont systemFontOfSize:11 weight:UIFontWeightSemibold];
    pillLabel.backgroundColor = [UIColor colorWithRed:0.08 green:0.48 blue:0.34 alpha:0.45];
    pillLabel.layer.cornerRadius = 9;
    pillLabel.layer.cornerCurve = kCACornerCurveContinuous;
    pillLabel.layer.masksToBounds = YES;
    pillLabel.numberOfLines = 1;
    pillLabel.adjustsFontSizeToFitWidth = YES;
    pillLabel.minimumScaleFactor = 0.7;
    pillLabel.translatesAutoresizingMaskIntoConstraints = NO;
    [headerView addSubview:pillLabel];

    [NSLayoutConstraint activateConstraints:@[
        [iconView.leadingAnchor constraintEqualToAnchor:headerView.leadingAnchor constant:2],
        [iconView.centerYAnchor constraintEqualToAnchor:headerView.centerYAnchor],
        [iconView.widthAnchor constraintEqualToConstant:52],
        [iconView.heightAnchor constraintEqualToConstant:52],
        [titleLabel.leadingAnchor constraintEqualToAnchor:iconView.trailingAnchor constant:12],
        [titleLabel.trailingAnchor constraintLessThanOrEqualToAnchor:headerView.trailingAnchor],
        [titleLabel.topAnchor constraintEqualToAnchor:headerView.topAnchor constant:3],
        [subtitleLabel.leadingAnchor constraintEqualToAnchor:titleLabel.leadingAnchor],
        [subtitleLabel.topAnchor constraintEqualToAnchor:titleLabel.bottomAnchor constant:0],
        [pillLabel.leadingAnchor constraintEqualToAnchor:titleLabel.leadingAnchor],
        [pillLabel.topAnchor constraintEqualToAnchor:subtitleLabel.bottomAnchor constant:5],
        [pillLabel.bottomAnchor constraintEqualToAnchor:headerView.bottomAnchor constant:-1],
    ]];
    [stackView addArrangedSubview:headerView];
    [headerView.heightAnchor constraintEqualToConstant:70].active = YES;

    // ---------- Status card ----------
    UIView *statusCard = [[UIView alloc] init];
    statusCard.backgroundColor = [DOThemeManager menuColorWithAlpha:1.0];
    statusCard.layer.cornerRadius = 16;
    statusCard.layer.cornerCurve = kCACornerCurveContinuous;
    statusCard.translatesAutoresizingMaskIntoConstraints = NO;

    self.storeStatusDot = [[UIView alloc] init];
    self.storeStatusDot.layer.cornerRadius = 5;
    self.storeStatusDot.translatesAutoresizingMaskIntoConstraints = NO;
    [statusCard addSubview:self.storeStatusDot];

    UILabel *storeName = [[UILabel alloc] init];
    storeName.text = @"TrollStore Lite";
    storeName.textColor = [UIColor whiteColor];
    storeName.font = [UIFont systemFontOfSize:16 weight:UIFontWeightSemibold];
    storeName.translatesAutoresizingMaskIntoConstraints = NO;
    [statusCard addSubview:storeName];

    self.storeStatusLabel = [[UILabel alloc] init];
    self.storeStatusLabel.textColor = [UIColor colorWithWhite:1 alpha:0.60];
    self.storeStatusLabel.font = [UIFont systemFontOfSize:12 weight:UIFontWeightMedium];
    self.storeStatusLabel.translatesAutoresizingMaskIntoConstraints = NO;
    [statusCard addSubview:self.storeStatusLabel];

    UIImageView *chevron = [[UIImageView alloc] initWithImage:[UIImage systemImageNamed:@"chevron.right" withConfiguration:[UIImageSymbolConfiguration configurationWithPointSize:13 weight:UIImageSymbolWeightSemibold]]];
    chevron.tintColor = [UIColor colorWithWhite:1 alpha:0.35];
    chevron.translatesAutoresizingMaskIntoConstraints = NO;
    [statusCard addSubview:chevron];

    [NSLayoutConstraint activateConstraints:@[
        [self.storeStatusDot.leadingAnchor constraintEqualToAnchor:statusCard.leadingAnchor constant:18],
        [self.storeStatusDot.centerYAnchor constraintEqualToAnchor:statusCard.centerYAnchor],
        [self.storeStatusDot.widthAnchor constraintEqualToConstant:10],
        [self.storeStatusDot.heightAnchor constraintEqualToConstant:10],
        [storeName.leadingAnchor constraintEqualToAnchor:self.storeStatusDot.trailingAnchor constant:10],
        [storeName.centerYAnchor constraintEqualToAnchor:statusCard.centerYAnchor constant:-9],
        [self.storeStatusLabel.leadingAnchor constraintEqualToAnchor:storeName.leadingAnchor],
        [self.storeStatusLabel.topAnchor constraintEqualToAnchor:storeName.bottomAnchor constant:1],
        [chevron.trailingAnchor constraintEqualToAnchor:statusCard.trailingAnchor constant:-18],
        [chevron.centerYAnchor constraintEqualToAnchor:statusCard.centerYAnchor],
    ]];
    [statusCard.heightAnchor constraintEqualToConstant:72].active = YES;

    UITapGestureRecognizer *statusTap = [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(openStoreSettings)];
    [statusCard addGestureRecognizer:statusTap];
    [stackView addArrangedSubview:statusCard];

    // ---------- Action grid (2 x 2) ----------
    UIStackView *grid = [[UIStackView alloc] init];
    grid.axis = UILayoutConstraintAxisVertical;
    grid.spacing = 12;
    grid.distribution = UIStackViewDistributionFillEqually;
    grid.translatesAutoresizingMaskIntoConstraints = NO;

    BOOL environmentReady = [[DOEnvironmentManager sharedManager] isJailbroken] || [[DOEnvironmentManager sharedManager] isBootstrapped];

    UIButton *storeTile = [self tileWithTitle:DOLocalizedString(@"Menu_TrollStore_Title") symbol:@"shippingbox.fill" identifier:@"store" handler:^(__kindof UIAction * _Nonnull action) {
        [self openStoreSettings];
    }];
    UIButton *refreshTile = [self tileWithTitle:DOLocalizedString(@"Menu_Refresh_Icons_Title") symbol:@"arrow.triangle.2.circlepath" identifier:@"refresh" handler:^(__kindof UIAction * _Nonnull action) {
        [[DOEnvironmentManager sharedManager] refreshJailbreakApps];
    }];
    UIButton *respringTile = [self tileWithTitle:DOLocalizedString(@"Menu_Respring_Title") symbol:@"arrow.clockwise" identifier:@"respring" handler:^(__kindof UIAction * _Nonnull action) {
        [self fadeToBlack:^{
            [[DOEnvironmentManager sharedManager] respring];
        }];
    }];
    UIButton *rebootTile = [self tileWithTitle:DOLocalizedString(@"Menu_Reboot_Title") symbol:@"power" identifier:@"reboot" handler:^(__kindof UIAction * _Nonnull action) {
        [self fadeToBlack:^{
            [[DOEnvironmentManager sharedManager] rebootUserspace];
        }];
    }];
    refreshTile.enabled = environmentReady;
    respringTile.enabled = environmentReady;
    rebootTile.enabled = environmentReady;
    if (!environmentReady) {
        refreshTile.alpha = respringTile.alpha = rebootTile.alpha = 0.4;
    }

    UIStackView *row1 = [[UIStackView alloc] initWithArrangedSubviews:@[storeTile, refreshTile]];
    row1.axis = UILayoutConstraintAxisHorizontal; row1.spacing = 12; row1.distribution = UIStackViewDistributionFillEqually;
    UIStackView *row2 = [[UIStackView alloc] initWithArrangedSubviews:@[respringTile, rebootTile]];
    row2.axis = UILayoutConstraintAxisHorizontal; row2.spacing = 12; row2.distribution = UIStackViewDistributionFillEqually;
    [grid addArrangedSubview:row1];
    [grid addArrangedSubview:row2];
    [stackView addArrangedSubview:grid];
    [grid.heightAnchor constraintEqualToConstant:122].active = YES;

    // Placeholder for the primary action button
    UIView *buttonPlaceHolder = [[UIView alloc] init];
    [buttonPlaceHolder setTranslatesAutoresizingMaskIntoConstraints:NO];
    [stackView addArrangedSubview:buttonPlaceHolder];
    [NSLayoutConstraint activateConstraints:@[
        [buttonPlaceHolder.heightAnchor constraintEqualToConstant:62]
    ]];

    // Install button
    BOOL isJailbroken = [[DOEnvironmentManager sharedManager] isJailbroken] || [[DOEnvironmentManager sharedManager] isJailbrokenWithOtherJailbreak];
    BOOL isSupported = [[DOEnvironmentManager sharedManager] isSupported];

    NSString *jailbreakButtonTitle = [self jailbreakButtonTitle];

    UIImage *jailbreakButtonImage;
    if (isSupported)
        jailbreakButtonImage = [UIImage systemImageNamed:@"lock.open" withConfiguration:[DOGlobalAppearance smallIconImageConfiguration]];
    else
        jailbreakButtonImage = [UIImage systemImageNamed:@"lock.slash" withConfiguration:[DOGlobalAppearance smallIconImageConfiguration]];

    self.jailbreakBtn = [[DOJailbreakButton alloc] initWithAction: [UIAction actionWithTitle:jailbreakButtonTitle image:jailbreakButtonImage identifier:@"jailbreak" handler:^(__kindof UIAction * _Nonnull action) {
        if (self.jailbreakBtn.didExpand) return;
        [grid setUserInteractionEnabled:NO];
        [statusCard setUserInteractionEnabled:NO];
        [self.jailbreakBtn expandButton: self.jailbreakButtonConstraints];

        self.updateButton.userInteractionEnabled = NO;
        [UIView animateWithDuration:0.75 delay:0 usingSpringWithDamping:0.9 initialSpringVelocity:2.0  options: UIViewAnimationOptionCurveEaseInOut animations:^{
            [headerView setTransform:CGAffineTransformMakeTranslation(0, -25)];
            self.updateButton.alpha = 0;
        } completion:nil];

        [self startJailbreak];

    }]];
    self.jailbreakBtn.enabled = !isJailbroken && isSupported;

    [self.view addSubview:self.jailbreakBtn];

    [NSLayoutConstraint activateConstraints:(self.jailbreakButtonConstraints = @[
        [self.jailbreakBtn.leadingAnchor constraintEqualToAnchor:stackView.leadingAnchor],
        [self.jailbreakBtn.trailingAnchor constraintEqualToAnchor:stackView.trailingAnchor],
        [self.jailbreakBtn.heightAnchor constraintEqualToAnchor:buttonPlaceHolder.heightAnchor],
        [self.jailbreakBtn.centerYAnchor constraintEqualToAnchor:buttonPlaceHolder.centerYAnchor]
    ])];

    [self refreshStoreStatus];

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 0.1 * NSEC_PER_SEC), dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_LOW, 0), ^{
        if ([[DOUIManager sharedInstance] environmentUpdateAvailable])
        {
            dispatch_async(dispatch_get_main_queue(), ^{
                [self setupUpdateAvailable:YES];
            });
        }
        else if ([[DOUIManager sharedInstance] isUpdateAvailable])
        {
            dispatch_async(dispatch_get_main_queue(), ^{
                [self setupUpdateAvailable:NO];
            });
        }
    });
}

- (UIButton *)tileWithTitle:(NSString *)title symbol:(NSString *)symbol identifier:(NSString *)identifier handler:(void (^)(UIAction *action))handler
{
    UIButtonConfiguration *cfg = [UIButtonConfiguration plainButtonConfiguration];
    cfg.imagePadding = 7;
    cfg.imagePlacement = NSDirectionalRectEdgeLeading;
    cfg.baseForegroundColor = [UIColor whiteColor];
    cfg.titleLineBreakMode = NSLineBreakByTruncatingTail;
    cfg.preferredSymbolConfigurationForImage = [UIImageSymbolConfiguration configurationWithPointSize:15 weight:UIImageSymbolWeightSemibold];
    cfg.background.backgroundColor = [UIColor colorWithWhite:1 alpha:0.09];
    cfg.background.cornerRadius = 14;

    UIAction *action = [UIAction actionWithTitle:title image:[UIImage systemImageNamed:symbol] identifier:identifier handler:handler];
    UIButton *button = [UIButton buttonWithConfiguration:cfg primaryAction:action];
    button.titleLabel.font = [UIFont systemFontOfSize:13 weight:UIFontWeightSemibold];
    button.translatesAutoresizingMaskIntoConstraints = NO;
    return button;
}

- (void)openStoreSettings
{
    [self.navigationController pushViewController:[[DOSettingsController alloc] init] animated:YES];
}

- (BOOL)isTrollStoreLiteInstalled
{
    return [[NSFileManager defaultManager] fileExistsAtPath:JBROOT_PATH(@"/Applications/TrollStoreLite.app/TrollStoreLite")];
}

- (void)refreshStoreStatus
{
    BOOL installed = [self isTrollStoreLiteInstalled];
    self.storeStatusDot.backgroundColor = installed ? [UIColor colorWithRed:0.22 green:0.92 blue:0.55 alpha:1.0] : [UIColor colorWithWhite:1 alpha:0.30];
    self.storeStatusDot.layer.shadowColor = [UIColor colorWithRed:0.22 green:0.92 blue:0.55 alpha:1.0].CGColor;
    self.storeStatusDot.layer.shadowOpacity = installed ? 0.9 : 0.0;
    self.storeStatusDot.layer.shadowRadius = 4;
    self.storeStatusDot.layer.shadowOffset = CGSizeZero;
    self.storeStatusLabel.text = DOLocalizedString(installed ? @"Store_Status_Installed" : @"Store_Status_Not_Installed");
}

- (NSString *)jailbreakButtonTitle
{
    BOOL isJailbroken = [[DOEnvironmentManager sharedManager] isJailbroken];
    BOOL isSupported = [[DOEnvironmentManager sharedManager] isSupported];
    BOOL removeJailbreakEnabled = [[DOPreferenceManager sharedManager] boolPreferenceValueForKey:@"removeJailbreakEnabled" fallback:NO];

    NSString *jailbreakButtonTitle = DOLocalizedString(@"Button_Jailbreak_Title");
    if (!isSupported)
        jailbreakButtonTitle = DOLocalizedString(@"Unsupported");
    else if (isJailbroken)
        jailbreakButtonTitle = DOLocalizedString(@"Status_Title_Jailbroken");
    else if (removeJailbreakEnabled)
        jailbreakButtonTitle = DOLocalizedString(@"Button_Remove_Jailbreak");
    
    return jailbreakButtonTitle;
}

- (void)viewWillAppear:(BOOL)animated
{
    [super viewWillAppear:animated];
    [self.jailbreakBtn.button setTitle:[self jailbreakButtonTitle] forState:UIControlStateNormal];
    [self refreshStoreStatus];
}

- (void)startJailbreak
{
    DOJailbreaker *jailbreaker = [[DOJailbreaker alloc] init];

    [[DOUIManager sharedInstance] startLogCapture];
    
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0), ^{
        if ([jailbreaker contiguousMappingWorkaroundNeeded]) {
            
            cpu_subtype_t cpuFamily = 0;
            size_t cpuFamilySize = sizeof(cpuFamily);
            sysctlbyname("hw.cpufamily", &cpuFamily, &cpuFamilySize, NULL, 0);
            NSString *workaroundMessage = DOLocalizedString(@"Respring_Required_Message");
            if (cpuFamily == CPUFAMILY_ARM_TYPHOON) {
                workaroundMessage = [workaroundMessage stringByAppendingString:[NSString stringWithFormat:@"\n\n%@", DOLocalizedString(@"Respring_Required_Notice_A8")]];
            }

            UIAlertController *contiguousMappingWorkaroundAlertController = [UIAlertController alertControllerWithTitle:DOLocalizedString(@"Respring_Required") message:workaroundMessage preferredStyle:UIAlertControllerStyleAlert];
            
            UIAlertAction *cancelAction = [UIAlertAction actionWithTitle:DOLocalizedString(@"Respring_Cancel") style:UIAlertActionStyleCancel handler:^(UIAlertAction * _Nonnull action) {
                exit(0);
            }];
            
            UIAlertAction *workaroundAction = [UIAlertAction actionWithTitle:DOLocalizedString(@"Apply_Workaround") style:UIAlertActionStyleDefault handler:^(UIAlertAction * _Nonnull action) {
                [jailbreaker applyContiguousMappingWorkaround];
            }];
            
            [contiguousMappingWorkaroundAlertController addAction:cancelAction];
            [contiguousMappingWorkaroundAlertController addAction:workaroundAction];
            contiguousMappingWorkaroundAlertController.preferredAction = workaroundAction;

            dispatch_async(dispatch_get_main_queue(), ^{
                [self presentViewController:contiguousMappingWorkaroundAlertController animated:YES completion:nil];
            });
            return;
        }

        //We need to get the preconfig mutex to start the jailbreak (self.jailbreakBtn.canStartJailbreak)
        [self.jailbreakBtn lockMutex];
        dispatch_async(dispatch_get_main_queue(), ^{
            self.hideHomeIndicator = YES;
        });

        NSError *error;
        BOOL didRemove = NO;
        BOOL showLogs = YES;
        [jailbreaker runWithError:&error didRemoveJailbreak:&didRemove showLogs:&showLogs];
        dispatch_async(dispatch_get_main_queue(), ^{
            if (error && showLogs) {
                [[DOUIManager sharedInstance] sendLog:[NSString stringWithFormat:@"Install failed with error: %@", error] debug:NO];
                [self.navigationController pushViewController:[[DOLogCrashViewController alloc] initWithTitle:[error localizedDescription]] animated:YES];
            }
            else if (error && !showLogs) {
                // Used when there is an error that is explainable in such detail that additional logs are not needed
                UIAlertController *alertController = [UIAlertController alertControllerWithTitle:DOLocalizedString(@"Log_Error") message:[error localizedDescription] preferredStyle:UIAlertControllerStyleAlert];
                UIAlertAction *rebootAction = [UIAlertAction actionWithTitle:DOLocalizedString(@"Button_Reboot") style:UIAlertActionStyleDefault handler:^(UIAlertAction * _Nonnull action) {
                    exec_cmd_trusted(JBROOT_PATH("/sbin/reboot"), NULL);
                }];
                [alertController addAction:rebootAction];
                [self presentViewController:alertController animated:YES completion:nil];
            }
            else if (didRemove) {
                UIAlertController *alertController = [UIAlertController alertControllerWithTitle:DOLocalizedString(@"Removed_Jailbreak_Alert_Title") message:DOLocalizedString(@"Removed_Jailbreak_Alert_Message") preferredStyle:UIAlertControllerStyleAlert];
                UIAlertAction *rebootAction = [UIAlertAction actionWithTitle:DOLocalizedString(@"Button_Close") style:UIAlertActionStyleDefault handler:^(UIAlertAction * _Nonnull action) {
                    exit(0);
                }];
                [alertController addAction:rebootAction];
                [self presentViewController:alertController animated:YES completion:nil];
            }
            else {
                // No errors
                [[DOUIManager sharedInstance] completeJailbreak];
                [self fadeToBlack: ^{
                    [jailbreaker finalize];
                }];
            }
        });
        [self.jailbreakBtn unlockMutex];
    });
}

-(void)setupUpdateAvailable:(BOOL)environmentUpdate
{
    if (self.jailbreakBtn.didExpand)
        return;

    NSString *title = environmentUpdate ? DOLocalizedString(@"Button_Update_Environment") : DOLocalizedString(@"Button_Update_Available");
    
    NSString *releaseFrom = [[DOUIManager sharedInstance] getLaunchedReleaseTag];
    NSString *releaseTo = [[DOUIManager sharedInstance] getLatestReleaseTag];

    if (environmentUpdate)
    {
        releaseFrom = [[DOEnvironmentManager sharedManager] jailbrokenVersion];
        releaseTo = [[DOUIManager sharedInstance] getLaunchedReleaseTag];
    }

    self.updateButton = [DOActionMenuButton buttonWithAction:[UIAction actionWithTitle:title image:[UIImage systemImageNamed:@"arrow.down.circle" withConfiguration:[DOGlobalAppearance smallIconImageConfiguration]] identifier:@"update-available" handler:^(__kindof UIAction * _Nonnull action) {
        [self.navigationController pushViewController:[[DOUpdateViewController alloc] initFromTag:releaseFrom toTag:releaseTo] animated:YES];
    }] chevron:NO];

    self.updateButton.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:self.updateButton];

    [NSLayoutConstraint activateConstraints:@[
        [self.updateButton.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        [self.updateButton.heightAnchor constraintEqualToConstant:30],
        [self.updateButton.bottomAnchor constraintEqualToAnchor:self.jailbreakBtn.topAnchor constant:[DOGlobalAppearance isHomeButtonDevice] ? -10 : -20]
    ]];

    [self.updateButton setTransform:CGAffineTransformMakeTranslation(0, 25)];
    [self.updateButton setAlpha:0];
    [UIView animateWithDuration:0.5 delay:0 usingSpringWithDamping:0.9 initialSpringVelocity:2.0  options: UIViewAnimationOptionCurveEaseInOut animations:^{
        [self.updateButton setTransform:CGAffineTransformIdentity];
        [self.updateButton setAlpha:1];
    } completion:nil];
}

-(void)simulateJailbreak
{
    // Let's simulate a "jailbreak" using grand central dispatch

    DOUIManager *uiManager = [DOUIManager sharedInstance];

    static BOOL didFinish = NO; //not thread safe lol
    

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
        [uiManager completeJailbreak];
        [uiManager sendLog:@"Rebooting Userspace" debug: NO];
        didFinish = YES;
        [self fadeToBlack: ^{

        }];
    });

    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        [NSThread sleepForTimeInterval:0.2];
        [uiManager sendLog:@"Launching kexploitd" debug: NO];
        [NSThread sleepForTimeInterval:0.5];
        [uiManager sendLog:@"Launching oobPCI" debug: NO];
        [NSThread sleepForTimeInterval:0.15];
        [uiManager sendLog:@"Gaining r/w" debug: NO];
        [NSThread sleepForTimeInterval:0.8];
        [uiManager sendLog:@"Patchfinding" debug: NO];
        NSArray *types = @[@"AMFI", @"PAC", @"KTRR", @"KPP", @"PPL", @"KPF", @"APRR", @"AMCC", @"PAN", @"PXN", @"ASLR", @"OPA"]; //Ever heard of the legendary opa bypass
        while (true)
        {
            [NSThread sleepForTimeInterval:0.6 * rand() / RAND_MAX];
            if (didFinish) break;
            NSString *type = types[arc4random_uniform((uint32_t)types.count)];
            [uiManager sendLog:[NSString stringWithFormat:@"Bypassing %@", type] debug: NO];
        }
    });
}

- (void)fadeToBlack:(void (^)(void))completion
{
    static bool didFade = false;
    if (didFade)
        return;
    didFade = true;
    UIView *mainView = self.parentViewController.view;
    float deviceCornerRadius = [[[UIScreen mainScreen] valueForKey:@"_displayCornerRadius"] floatValue];

    mainView.layer.cornerRadius = deviceCornerRadius;
    mainView.layer.cornerCurve = kCACornerCurveContinuous;
    mainView.layer.masksToBounds = YES;
    
    self.hideStatusBar = YES;

    [UIView animateWithDuration:0.5 delay:0 usingSpringWithDamping:0.9 initialSpringVelocity:2.0 options: UIViewAnimationOptionCurveEaseInOut animations:^{
        mainView.transform = CGAffineTransformMakeScale(0.9, 0.9);
        mainView.alpha = 0.0;
    } completion:^(BOOL success) {
        completion();
    }];
}

#pragma mark - Action Menu Delegate

- (BOOL)actionMenuShowsChevronForAction:(UIAction *)action
{
    if ([action.identifier isEqualToString:@"settings"]) return YES;
    return NO;
}

- (BOOL)actionMenuActionIsEnabled:(UIAction *)action
{
    if ([action.identifier isEqualToString:@"respring"] || [action.identifier isEqualToString:@"reboot-userspace"]) {
        return [[DOEnvironmentManager sharedManager] isJailbroken];
    }
    return YES;
}

#pragma mark - Status Bar

- (UIStatusBarStyle)preferredStatusBarStyle
{
    return UIStatusBarStyleLightContent;
}

- (BOOL)prefersStatusBarHidden
{
    return self.hideStatusBar;
}

- (BOOL)prefersHomeIndicatorAutoHidden
{
    return self.hideHomeIndicator;
}

- (void)setHideStatusBar:(BOOL)hideStatusBar
{
    _hideStatusBar = hideStatusBar;
    [self setNeedsStatusBarAppearanceUpdate];
}

- (void)setHideHomeIndicator:(BOOL)hideHomeIndicator
{
    _hideHomeIndicator = hideHomeIndicator;
    [self setNeedsUpdateOfHomeIndicatorAutoHidden];
}

@end
