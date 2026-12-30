//
//  EnvironmentManager.m
//  Dopamine
//
//  Created by Lars Fröder on 10.01.24.
//

#import "DOEnvironmentManager.h"
#import "UIImage+JPEG2000.h"

#import <sys/sysctl.h>
#import <sys/mount.h>
#import <sys/utsname.h>
#import <sys/stat.h>
#import <unistd.h>
#import <string.h>
#import <stdio.h>
#import <time.h>
#import <mach-o/dyld.h>
#import <libgrabkernel2/libgrabkernel2.h>
#import <libjailbreak/info.h>
#import <libjailbreak/codesign.h>
#import <libjailbreak/util.h>
#import <libjailbreak/display.h>
#import <libjailbreak/machine_info.h>
#import <libjailbreak/carboncopy.h>

#import <IOKit/IOKitLib.h>
#import "DOUIManager.h"
#import "DOExploitManager.h"
#import "DOPreferenceManager.h"
#import "NSData+Hex.h"
#import <LocalAuthentication/LocalAuthentication.h>

int reboot3(uint64_t flags, ...);
CFPropertyListRef MGCopyAnswer(CFStringRef);
extern char **environ;


static NSString *ZMAPTTrim(NSString *s)
{
    return [s stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
}

static BOOL ZMAPTValidURI(NSString *token)
{
    if (!token.length) return NO;
    if ([token rangeOfCharacterFromSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]].location != NSNotFound) return NO;
    NSRange schemeSep = [token rangeOfString:@"://"];
    if (schemeSep.location != NSNotFound) {
        if (schemeSep.location == 0) return NO;
        NSString *scheme = [[token substringToIndex:schemeSep.location] lowercaseString];
        static NSSet *schemes;
        static dispatch_once_t once;
        dispatch_once(&once, ^{
            schemes = [NSSet setWithObjects:@"http", @"https", @"ftp", @"ftps", @"ssh", @"tor+http", @"tor+https", nil];
        });
        if (![schemes containsObject:scheme]) return NO;
        NSString *rest = [token substringFromIndex:schemeSep.location + 3];
        if (!rest.length) return NO;
        // Reject a URI whose host part begins with a slash or is otherwise malformed
        if ([rest hasPrefix:@"/"] || [rest hasPrefix:@"."]) return NO;
        return YES;
    }
    NSString *lower = [token lowercaseString];
    if ([lower hasPrefix:@"file:/"]) {
        NSString *path = [token substringFromIndex:5];
        return path.length > 0 && [path hasPrefix:@"/"];
    }
    if ([lower hasPrefix:@"copy:"] || [lower hasPrefix:@"cdrom:"]) return YES;
    return NO;
}

static NSString *ZMAPTSanitizeSources(NSString *input, NSMutableString *report, int *keptOut, int *droppedOut)
{
    NSString *normalized = input ?: @"";
    NSString *bomStr = [NSString stringWithFormat:@"%C", (unichar)0xFEFF];
    if ([normalized hasPrefix:bomStr]) normalized = [normalized substringFromIndex:1];
    normalized = [normalized stringByReplacingOccurrencesOfString:@"\r\n" withString:@"\n"];
    normalized = [normalized stringByReplacingOccurrencesOfString:@"\r" withString:@"\n"];

    NSArray *rawLines = [normalized componentsSeparatedByString:@"\n"];
    NSMutableArray<NSMutableArray<NSString *> *> *blocks = [NSMutableArray array];
    NSMutableArray<NSString *> *cur = [NSMutableArray array];
    for (NSString *line in rawLines) {
        if (ZMAPTTrim(line).length == 0) {
            if (cur.count) { [blocks addObject:[cur mutableCopy]]; [cur removeAllObjects]; }
        } else {
            [cur addObject:line];
        }
    }
    if (cur.count) [blocks addObject:[cur mutableCopy]];

    NSMutableArray<NSString *> *outBlocks = [NSMutableArray array];
    int kept = 0, dropped = 0;

    for (NSArray<NSString *> *block in blocks) {
        NSMutableArray<NSString *> *comments = [NSMutableArray array];
        NSMutableArray<NSString *> *content = [NSMutableArray array];
        for (NSString *line in block) {
            NSString *t = ZMAPTTrim(line);
            if ([t hasPrefix:@"#"]) [comments addObject:t];
            else [content addObject:line];
        }
        if (!content.count) continue;

        BOOL allLegacy = YES;
        for (NSString *line in content) {
            NSString *t = ZMAPTTrim(line);
            if (!([t hasPrefix:@"deb "] || [t hasPrefix:@"deb-src "])) { allLegacy = NO; break; }
        }
        if (allLegacy) {
            for (NSString *line in content) {
                NSString *t = ZMAPTTrim(line);
                NSMutableArray<NSString *> *toks = [NSMutableArray array];
                for (NSString *part in [t componentsSeparatedByCharactersInSet:[NSCharacterSet whitespaceCharacterSet]]) {
                    if (part.length) [toks addObject:part];
                }
                if (toks.count < 4) { dropped++; [report appendFormat:@"  dropped legacy entry (too few fields): %@\n", t]; continue; }
                NSString *type = toks[0];
                NSUInteger idx = 1;
                if (idx < toks.count && [toks[idx] hasPrefix:@"["]) {
                    while (idx < toks.count) {
                        BOOL end = [toks[idx] hasSuffix:@"]"];
                        idx++;
                        if (end) break;
                    }
                }
                if (idx + 2 > toks.count) { dropped++; [report appendFormat:@"  dropped legacy entry (missing URI/suite): %@\n", t]; continue; }
                NSString *uri = toks[idx++];
                NSString *suite = toks[idx++];
                NSArray *comps = [toks subarrayWithRange:NSMakeRange(idx, toks.count - idx)];
                if (!ZMAPTValidURI(uri)) {
                    dropped++;
                    [report appendFormat:@"  dropped legacy entry (invalid URI %@): %@\n", uri, t];
                    [outBlocks addObject:[NSString stringWithFormat:@"# ZENMINE INVALID legacy entry: %@", t]];
                    continue;
                }
                NSMutableString *stanza = [NSMutableString string];
                [stanza appendFormat:@"Types: %@\nURIs: %@\nSuites: %@\nComponents: %@",
                    type, uri, suite, [comps componentsJoinedByString:@" "]];
                [outBlocks addObject:stanza];
                kept++;
                [report appendFormat:@"  converted legacy entry to deb822: %@\n", t];
            }
            continue;
        }

        NSMutableDictionary<NSString *, NSString *> *fields = [NSMutableDictionary dictionary];
        NSMutableArray<NSString *> *order = [NSMutableArray array];
        BOOL malformed = NO;
        NSString *malformedReason = nil;
        for (NSString *line in content) {
            if ([line hasPrefix:@" "] || [line hasPrefix:@"\t"]) {
                malformed = YES; malformedReason = @"continuation line unsupported"; break;
            }
            NSRange colon = [line rangeOfString:@":"];
            if (colon.location == NSNotFound) { malformed = YES; malformedReason = @"line without colon"; break; }
            NSString *field = ZMAPTTrim([line substringToIndex:colon.location]);
            NSString *value = ZMAPTTrim([line substringFromIndex:colon.location + 1]);
            if (!field.length) { malformed = YES; malformedReason = @"empty field name"; break; }
            NSCharacterSet *bad = [[NSCharacterSet alphanumericCharacterSet] invertedSet];
            NSRange badRange = [field rangeOfCharacterFromSet:bad];
            if (badRange.location != NSNotFound && ![field containsString:@"-"]) {
                malformed = YES; malformedReason = @"invalid field name"; break;
            }
            NSString *lower = [field lowercaseString];
            if (fields[lower]) {
                [report appendFormat:@"  duplicate field %@ in entry, keeping last value\n", field];
            } else {
                [order addObject:lower];
            }
            fields[lower] = value;
        }
        if (malformed) {
            dropped++;
            [report appendFormat:@"  dropped entry (%@): %@\n", malformedReason, [content componentsJoinedByString:@" | "]];
            [outBlocks addObject:[NSString stringWithFormat:@"# ZENMINE INVALID entry (%@): %@", malformedReason, [content componentsJoinedByString:@" | "]]];
            continue;
        }

        NSString *types = fields[@"types"];
        NSString *uris = fields[@"uris"];
        NSString *suites = fields[@"suites"];
        NSString *components = fields[@"components"] ?: @"";
        if (!types.length) { dropped++; malformedReason = @"missing Types"; }
        if (!uris.length) { dropped++; malformedReason = @"missing URIs"; }
        if (!suites.length) { dropped++; malformedReason = @"missing Suites"; }

        NSMutableArray<NSString *> *typeTokens = [NSMutableArray array];
        if (types.length) {
            for (NSString *tok in [types componentsSeparatedByCharactersInSet:[NSCharacterSet whitespaceCharacterSet]]) {
                if ([tok isEqualToString:@"deb"] || [tok isEqualToString:@"deb-src"]) [typeTokens addObject:tok];
            }
            if (!typeTokens.count) { dropped++; malformedReason = @"no valid Types token"; }
        }
        NSMutableArray<NSString *> *uriTokens = [NSMutableArray array];
        if (uris.length) {
            for (NSString *tok in [uris componentsSeparatedByCharactersInSet:[NSCharacterSet whitespaceCharacterSet]]) {
                if (!tok.length) continue;
                if (ZMAPTValidURI(tok)) [uriTokens addObject:tok];
                else [report appendFormat:@"  removed invalid URI token from entry: %@\n", tok];
            }
            if (!uriTokens.count) { dropped++; malformedReason = @"no valid URIs token"; }
        }
        if (malformedReason) {
            [report appendFormat:@"  dropped entry (%@): %@\n", malformedReason, [content componentsJoinedByString:@" | "]];
            [outBlocks addObject:[NSString stringWithFormat:@"# ZENMINE INVALID entry (%@): %@", malformedReason, [content componentsJoinedByString:@" | "]]];
            continue;
        }

        NSMutableString *stanza = [NSMutableString string];
        for (NSString *c in comments) [stanza appendFormat:@"%@\n", c];
        [stanza appendFormat:@"Types: %@\n", [typeTokens componentsJoinedByString:@" "]];
        [stanza appendFormat:@"URIs: %@\n", [uriTokens componentsJoinedByString:@" "]];
        [stanza appendFormat:@"Suites: %@\n", suites];
        [stanza appendFormat:@"Components: %@", components];
        for (NSString *key in order) {
            if ([key isEqualToString:@"types"] || [key isEqualToString:@"uris"] || [key isEqualToString:@"suites"] || [key isEqualToString:@"components"]) continue;
            NSString *val = fields[key];
            if (val.length) [stanza appendFormat:@"\n%@: %@", key.capitalizedString, val];
        }
        [outBlocks addObject:stanza];
        kept++;
    }

    if (keptOut) *keptOut = kept;
    if (droppedOut) *droppedOut = dropped;
    NSString *out = [outBlocks componentsJoinedByString:@"\n\n"];
    if (out.length) out = [out stringByAppendingString:@"\n"];
    return out;
}

static NSString *ZMAPTEscapeForLog(NSString *s)
{
    if (!s) return @"";
    NSMutableString *out = [NSMutableString stringWithCapacity:s.length + 16];
    for (NSUInteger i = 0; i < s.length; i++) {
        unichar c = [s characterAtIndex:i];
        if (c == '\r') [out appendString:@"\\r"];
        else if (c == '\t') [out appendString:@"\\t"];
        else if (c == 0) [out appendString:@"\\0"];
        else if (c < 0x20) [out appendFormat:@"\\x%02x", c];
        else [out appendFormat:@"%C", c];
    }
    return out;
}

static void ZMAPTLogFileInfo(NSString *path, NSMutableString *log)
{
    NSData *data = [NSData dataWithContentsOfFile:path];
    if (!data) { [log appendFormat:@"FILE %@: unreadable\n", path]; return; }
    NSUInteger len = data.length;
    uint64_t crlf = 0, cr = 0, lf = 0, nul = 0;
    const uint8_t *bytes = data.bytes;
    for (NSUInteger i = 0; i < len; i++) {
        if (bytes[i] == 0) nul++;
        if (bytes[i] == '\n') {
            lf++;
            if (i > 0 && bytes[i-1] == '\r') crlf++;
        } else if (bytes[i] == '\r') {
            if (i + 1 >= len || bytes[i+1] != '\n') cr++;
        }
    }
    BOOL bom = (len >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF);
    NSString *utf8 = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    NSMutableString *hex = [NSMutableString string];
    for (NSUInteger i = 0; i < MIN(len, (NSUInteger)64); i++) [hex appendFormat:@"%02x", bytes[i]];
    [log appendFormat:@"FILE %@: size=%lu utf8=%s bom=%s crlf=%llu cr=%llu lf=%llu nul=%llu head_hex=%@\n",
        path, (unsigned long)len, utf8 ? "yes" : "no", bom ? "yes" : "no",
        (unsigned long long)crlf, (unsigned long long)cr, (unsigned long long)lf, (unsigned long long)nul, hex];
    NSString *text = utf8 ?: [[NSString alloc] initWithData:data encoding:NSISOLatin1StringEncoding] ?: @"";
    NSString *bomStr = [NSString stringWithFormat:@"%C", (unichar)0xFEFF];
    if ([text hasPrefix:bomStr]) text = [text substringFromIndex:1];
    NSArray *lines = [text componentsSeparatedByString:@"\n"];
    [log appendString:@"  ---- raw content (escaped) ----\n"];
    for (NSUInteger i = 0; i < lines.count; i++) {
        NSString *line = lines[i];
        NSString *shown = ZMAPTEscapeForLog(line);
        if (shown.length > 600) shown = [[shown substringToIndex:600] stringByAppendingString:@"...[truncated]"];
        [log appendFormat:@"  %3lu: %@\n", (unsigned long)(i+1), shown];
    }
    [log appendString:@"  --------------------------------\n"];
}


@interface DOEnvironmentManager ()
- (void)zenmineRepairAPT;
- (void)zenmineSetupRemoteAccess;
@end

@implementation DOEnvironmentManager

+ (instancetype)sharedManager
{
    static DOEnvironmentManager *shared;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        shared = [[DOEnvironmentManager alloc] init];
    });
    return shared;
}

- (instancetype)init
{
    self = [super init];
    if (self) {
        _bootstrapNeedsMigration = NO;
        _bootstrapper = [[DOBootstrapper alloc] init];
        if ([self isJailbroken]) {
            gSystemInfo.jailbreakInfo.rootPath = strdup(jbclient_get_jbroot() ?: "");
        }
        else if ([self isInstalledThroughTrollStore]) {
            [self locateJailbreakRoot];
        }
    }
    return self;
}

- (NSString *)nightlyHash
{
#ifdef NIGHTLY
    return [NSString stringWithUTF8String:COMMIT_HASH];
#else
    return nil;
#endif
}

- (NSString *)appVersion
{
    return [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleShortVersionString"];
}

- (NSString *)appVersionDisplayString
{
    NSString *nightlyHash = [self nightlyHash];
    if (nightlyHash) {
        return [NSString stringWithFormat:@"%@~%@", self.appVersion, [nightlyHash substringToIndex:6]];
    }
    else {
        return [self appVersion];
    }
}

- (NSString *)privatePrebootPath
{
    return @"/private/preboot";
}

- (NSString *)activePrebootPath
{
    NSString *bootManifestString = [NSString stringWithUTF8String:boot_manifest_hash()];
    return [[self privatePrebootPath] stringByAppendingPathComponent:bootManifestString];
}

- (void)locateJailbreakRoot
{
    if (!gSystemInfo.jailbreakInfo.rootPath) {
        NSString *activePrebootPath = [self activePrebootPath];
        
        NSString *randomizedJailbreakPath;
        
        // First attempt at finding jailbreak root, look for Dopamine 2.x path
        for (NSString *subItem in [[NSFileManager defaultManager] contentsOfDirectoryAtPath:activePrebootPath error:nil]) {
            if (subItem.length == 15 && [subItem hasPrefix:@"dopamine-"]) {
                randomizedJailbreakPath = [activePrebootPath stringByAppendingPathComponent:subItem];
                break;
            }
        }
        
        if (!randomizedJailbreakPath) {
            // Second attempt at finding jailbreak root, look for Dopamine 1.x path, but as other jailbreaks use it too, make sure it is Dopamine
            // Some other jailbreaks also commit the sin of creating .installed_dopamine, for these we try to filter them out by checking for their installed_ file
            // If we find this and are sure it's from Dopamine 1.x, rename it so all Dopamine 2.x users will have the same path
            for (NSString *subItem in [[NSFileManager defaultManager] contentsOfDirectoryAtPath:activePrebootPath error:nil]) {
                if (subItem.length == 9 && [subItem hasPrefix:@"jb-"]) {
                    NSString *candidateLegacyPath = [activePrebootPath stringByAppendingPathComponent:subItem];
                    
                    BOOL installedDopamine = [[NSFileManager defaultManager] fileExistsAtPath:[candidateLegacyPath stringByAppendingPathComponent:@"procursus/.installed_dopamine"]];
                    
                    if (installedDopamine) {
                        // Hopefully all other jailbreaks that use jb-<UUID>?
                        // These checks exist because of dumb users (and jailbreak developers) creating .installed_dopamine on jailbreaks that are NOT dopamine...
                        BOOL installedNekoJB = [[NSFileManager defaultManager] fileExistsAtPath:[candidateLegacyPath stringByAppendingPathComponent:@"procursus/.installed_nekojb"]];
                        BOOL installedDefinitelyNotAGoodName = [[NSFileManager defaultManager] fileExistsAtPath:[candidateLegacyPath stringByAppendingPathComponent:@"procursus/.xia0o0o0o_jb_installed"]];
                        BOOL installedPalera1n = [[NSFileManager defaultManager] fileExistsAtPath:[candidateLegacyPath stringByAppendingPathComponent:@"procursus/.palecursus_strapped"]];
                        if (installedNekoJB || installedPalera1n || installedDefinitelyNotAGoodName) {
                            continue;
                        }
                        
                        randomizedJailbreakPath = candidateLegacyPath;
                        _bootstrapNeedsMigration = YES;
                        break;
                    }
                }
            }
        }
        
        if (randomizedJailbreakPath) {
            NSString *jailbreakRootPath = [randomizedJailbreakPath stringByAppendingPathComponent:@"procursus"];
            if ([[NSFileManager defaultManager] fileExistsAtPath:jailbreakRootPath]) {
                // This attribute serves as the primary source of what the root path is
                // Anything else in the jailbreak will get it from here
                gSystemInfo.jailbreakInfo.rootPath = strdup(jailbreakRootPath.fileSystemRepresentation);
            }
        }
    }
}

- (NSError *)ensureJailbreakRootExists
{
    NSError *error = nil;

    [self locateJailbreakRoot];

    // DOPACLEAN logic to move a corrupted dopamine directory to a different path to at least make jailbreaking work again
    // if (gSystemInfo.jailbreakInfo.rootPath) {
    //     NSString *randomizedJailbreakPath = [NSString stringWithUTF8String:gSystemInfo.jailbreakInfo.rootPath].stringByDeletingLastPathComponent;
    //     NSString *characterSet = @"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    //     NSUInteger stringLen = 6;
    //     NSMutableString *randomString = [NSMutableString stringWithCapacity:stringLen];
    //     for (NSUInteger i = 0; i < stringLen; i++) {
    //         NSUInteger randomIndex = arc4random_uniform((uint32_t)[characterSet length]);
    //         unichar randomCharacter = [characterSet characterAtIndex:randomIndex];
    //         [randomString appendFormat:@"%C", randomCharacter];
    //     }
        
    //     NSString *activePrebootPath = [self activePrebootPath];
    //     NSString *orphanedName = [NSString stringWithFormat:@"orphaned-%@", randomString];
    //     NSString *orphanedPath = [activePrebootPath stringByAppendingPathComponent:orphanedName];
    //     [[NSFileManager defaultManager] moveItemAtPath:randomizedJailbreakPath toPath:orphanedPath error:nil];
    // }

    // return [NSError errorWithDomain:@"Cleaned" code:1 userInfo:nil];

    if (!gSystemInfo.jailbreakInfo.rootPath || _bootstrapNeedsMigration) {
        [_bootstrapper ensurePrivatePrebootIsWritable];

        NSString *activePrebootPath = [self activePrebootPath];

        NSString *characterSet = @"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        NSUInteger stringLen = 6;
        NSMutableString *randomString = [NSMutableString stringWithCapacity:stringLen];
        for (NSUInteger i = 0; i < stringLen; i++) {
            NSUInteger randomIndex = arc4random_uniform((uint32_t)[characterSet length]);
            unichar randomCharacter = [characterSet characterAtIndex:randomIndex];
            [randomString appendFormat:@"%C", randomCharacter];
        }
        
        NSString *randomJailbreakFolderName = [NSString stringWithFormat:@"dopamine-%@", randomString];
        NSString *randomizedJailbreakPath = [activePrebootPath stringByAppendingPathComponent:randomJailbreakFolderName];
        NSString *jailbreakRootPath = [randomizedJailbreakPath stringByAppendingPathComponent:@"procursus"];
        
        if (_bootstrapNeedsMigration) {
            NSString *oldRandomizedJailbreakPath = [[NSString stringWithUTF8String:gSystemInfo.jailbreakInfo.rootPath] stringByDeletingLastPathComponent];
            [[NSFileManager defaultManager] moveItemAtPath:oldRandomizedJailbreakPath toPath:randomizedJailbreakPath error:&error];
        }
        else {
            if (![[NSFileManager defaultManager] fileExistsAtPath:jailbreakRootPath]) {
                [[NSFileManager defaultManager] createDirectoryAtPath:jailbreakRootPath withIntermediateDirectories:YES attributes:nil error:&error];
            }
        }
        
        if (!error) {
            gSystemInfo.jailbreakInfo.rootPath = strdup(jailbreakRootPath.UTF8String);
        }
    }
    
    return error;
}

- (BOOL)isArm64e
{
    cpu_subtype_t cpusubtype = 0;
    size_t len = sizeof(cpusubtype);
    if (sysctlbyname("hw.cpusubtype", &cpusubtype, &len, NULL, 0) == -1) return NO;
    return (cpusubtype & ~CPU_SUBTYPE_MASK) == CPU_SUBTYPE_ARM64E;
}

- (BOOL)isSPTM
{
    if (@available(iOS 17.0, *)) {
        io_registry_entry_t memory_map = IORegistryEntryFromPath(kIOMainPortDefault, "IODeviceTree:/chosen/memory-map");
        if (memory_map == IO_OBJECT_NULL)   return NO;

        CFArrayRef keys = (CFArrayRef)IORegistryEntryCreateCFProperty(memory_map, CFSTR(kIORegistryEntryPropertyKeysKey), kCFAllocatorDefault, 0);
        IOObjectRelease(memory_map);
        if (!keys)  return NO;

        CFRange range = CFRangeMake(0, CFArrayGetCount(keys));

        bool isSPTM = CFArrayContainsValue(keys, range, CFSTR("SPTM")) && CFArrayContainsValue(keys, range, CFSTR("TXM"));
        CFRelease(keys);

        return isSPTM;
    }
    return false;
}

- (NSString *)versionSupportString
{
    cpu_subtype_t cpuFamily = 0;
    size_t cpuFamilySize = sizeof(cpuFamily);
    sysctlbyname("hw.cpufamily", &cpuFamily, &cpuFamilySize, NULL, 0);
    
    if ([self isArm64e]) {
        if (cpuFamily == CPUFAMILY_ARM_VORTEX_TEMPEST || cpuFamily == CPUFAMILY_ARM_LIGHTNING_THUNDER) {
            return @"iOS 15.0 - 18.7.1, 26.0 - 26.0.1, 27.0 - 27.2.1 (A12/A13, PPL)";
        }
        else if (![self isSPTM]) {
            return @"iOS 15.0 - 17.3.1 (PPL)";
        }
        else {
            return @"iOS 17.0 - 17.3.1 (SPTM)";
        }
    }
    else {
        return @"iOS 15.0 - 18.7.1 (arm64)";
    }
}

- (BOOL)isInstalledThroughTrollStore
{
    static BOOL trollstoreInstallation = NO;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSString* trollStoreMarkerPath = [[[NSBundle mainBundle].bundlePath stringByDeletingLastPathComponent] stringByAppendingPathComponent:@"_TrollStore"];
        trollstoreInstallation = [[NSFileManager defaultManager] fileExistsAtPath:trollStoreMarkerPath];
    });
    return trollstoreInstallation;
}

- (void)updateJailbreakState
{
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        char *jbVersionC = NULL;
        _isJailbroken = jbclient_dopamine_is_jailbroken(&jbVersionC);
        if (jbVersionC) {
            _jailbrokenVersion = [NSString stringWithUTF8String:jbVersionC];
            free(jbVersionC);
        }
    });
}

- (BOOL)isJailbroken
{
    [self updateJailbreakState];
    return _isJailbroken;
}

- (void)setJailbroken:(BOOL)jailbroken withVersion:(NSString *)version
{
    _isJailbroken = jailbroken;
    if (_isJailbroken) _jailbrokenVersion = version;
}

- (BOOL)isJailbrokenWithOtherJailbreak
{
    if (![self isJailbroken]) {
        uint32_t csFlags = 0;
        csops(getpid(), CS_OPS_STATUS, &csFlags, sizeof(csFlags));
        
        // Palera1n
        if (csFlags & CS_PLATFORM_BINARY) return YES;
        
        // Older Dopamine build
        if (!access("/usr/lib/systemhook.dylib", F_OK)) return YES;
    }
    return NO;
}

- (NSString *)jailbrokenVersion
{
    [self updateJailbreakState];
    if (!_isJailbroken) return nil;
    return _jailbrokenVersion;
}

- (NSString *)systemVersion
{
    return (__bridge NSString *)MGCopyAnswer((__bridge CFStringRef)@"ProductVersion");
}

- (BOOL)isBootstrapped
{
    return (BOOL)jbinfo(rootPath);
}

- (void)runUnsandboxed:(void (^)(void))unsandboxBlock
{
    if ([self isInstalledThroughTrollStore]) {
        unsandboxBlock();
    }
    else if ([self isJailbroken]) {
        uint64_t labelBackup = 0;
        jbclient_root_set_mac_label(1, -1, &labelBackup);
        unsandboxBlock();
        jbclient_root_set_mac_label(1, labelBackup, NULL);
    }
    else {
        // Hope that we are already unsandboxed
        unsandboxBlock();
    }
}

- (void)runAsRoot:(void (^)(void))rootBlock
{
    uint32_t orgUser = geteuid();
    uint32_t orgGroup = getegid();
    
    if (orgUser == 0 && orgGroup == 0) {
        rootBlock();
        return;
    }

    if (self.isJailbroken) {
        if (jbclient_dopamine_get_root() == 0) {
            rootBlock();
            jbclient_dopamine_drop_root();
        }
    }
}

- (int)spawnJbctlAsRootWithArgs:(NSArray *)args
{
    bool needsLegacySolution = false;
    if (self.jailbrokenVersion) {
        needsLegacySolution = (strcmp(self.jailbrokenVersion.UTF8String, "3.0.5") < 0);
    }

    char **argBuf = malloc((args.count + 4) * sizeof(char *));
    argBuf[0] = strdup(JBROOT_PATH("/basebin/jbctl"));
    int i = 1;
    for (NSString *arg in args) {
        argBuf[i++] = strdup(arg.UTF8String);
    }

    if (!needsLegacySolution) {
        argBuf[i++] = strdup("--waitfor");
        argBuf[i++] = strdup("3");
    }
    argBuf[i++] = NULL;
    
    posix_spawn_file_actions_t act = NULL;
	posix_spawn_file_actions_init(&act);
    posix_spawnattr_t attr = NULL;
    posix_spawnattr_init(&attr);
     
    int waitPipe[2];
    
    if (!needsLegacySolution) {
        pipe(waitPipe);
        posix_spawn_file_actions_adddup2(&act, waitPipe[0], 3);
    }
    else {
        posix_spawnattr_setflags(&attr, POSIX_SPAWN_START_SUSPENDED);
    }

    __block int pid = 0;
    __block int r = -1;

    [self runAsRoot:^{
        [self runUnsandboxed:^{
            r = posix_spawn(&pid, argBuf[0], &act, &attr, (char *const *)argBuf, (char *const *)environ);
            if (needsLegacySolution) {
                // Legacy solution is a gamble, which is why it was removed and superseeded by --waitfor
                // But if jailbroken with <3.0.5, jbctl doesn't support --waitfor yet
                kill(pid, SIGCONT);
            }
        }];
        // We *NEED* to leave this block on iOS 17+ to avoid a panic, --waitfor ensures this always happens
    }];

    posix_spawnattr_destroy(&attr);
    posix_spawn_file_actions_destroy(&act);
    for (int y = 0; y < i; y++) {
        free(argBuf[y]);
    }
    free(argBuf);

    if (!needsLegacySolution) {
        if (r == 0) {
            // We left the root/unsandbox block, now resume jbctl by writing to pipe
            char w = 'w';
            write(waitPipe[1], &w, sizeof(w));
        }

        close(waitPipe[0]);
        close(waitPipe[1]);
    }

    return cmd_wait_for_exit(pid);
}

- (int)runTrollStoreAction:(NSString *)action
{
    if (![self isInstalledThroughTrollStore]) return -1;
    
    uint32_t selfPathSize = PATH_MAX;
    char selfPath[selfPathSize];
    _NSGetExecutablePath(selfPath, &selfPathSize);
    return exec_cmd_root(selfPath, "trollstore", action.UTF8String, NULL);
}

- (void)respring
{
    [self spawnJbctlAsRootWithArgs:@[@"respring"]];
}

- (void)rebootUserspace
{
    [self spawnJbctlAsRootWithArgs:@[@"reboot_userspace"]];
}

- (void)rebuildIconCache
{
    [self spawnJbctlAsRootWithArgs:@[@"rebuild_icon_cache"]];
}

- (void)refreshJailbreakApps
{
    [self runAsRoot:^{
        [self runUnsandboxed:^{
            exec_cmd(JBROOT_PATH("/usr/bin/uicache"), "-a", NULL);
        }];
    }];
}

- (void)unregisterJailbreakApps
{
    [self runAsRoot:^{
        [self runUnsandboxed:^{
            NSArray *jailbreakApps = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:JBROOT_PATH(@"/Applications") error:nil];
            if (jailbreakApps.count) {
                for (NSString *jailbreakApp in jailbreakApps) {
                    NSString *jailbreakAppPath = [JBROOT_PATH(@"/Applications") stringByAppendingPathComponent:jailbreakApp];
                    exec_cmd(JBROOT_PATH("/usr/bin/uicache"), "-u", jailbreakAppPath.fileSystemRepresentation, NULL);
                }
            }
        }];
    }];
}

- (void)reboot
{
    [self runAsRoot:^{
        [self runUnsandboxed:^{
            reboot3(0x8000000000000000, 0);
        }];
    }];
}


- (void)changeMobilePassword:(NSString *)newPassword
{
    [self runAsRoot:^{
        [self runUnsandboxed:^{
            NSString *dashCommand = [NSString stringWithFormat:@"printf \"%%s\\n\" \"%@\" | %@ usermod 501 -h 0", newPassword, JBROOT_PATH(@"/usr/sbin/pw")];
            exec_cmd(JBROOT_PATH("/usr/bin/dash"), "-c", dashCommand.UTF8String, NULL);
        }];
    }];
}

- (NSError*)updateEnvironment
{
    NSString *newBasebinTarPath = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"basebin.tar"];
    int result = jbclient_platform_stage_jailbreak_update(newBasebinTarPath.fileSystemRepresentation);
    if (result == 0) {
        [self rebootUserspace];
        return nil;
    }
    return [NSError errorWithDomain:@"Dopamine" code:result userInfo:nil];
}

- (void)updateJailbreakFromTIPA:(NSString *)tipaPath
{
    [self spawnJbctlAsRootWithArgs:@[@"update", @"tipa", tipaPath]];
}

- (BOOL)isTweakInjectionEnabled
{
    return ![[NSFileManager defaultManager] fileExistsAtPath:JBROOT_PATH(@"/basebin/.safe_mode")];
}

- (void)setTweakInjectionEnabled:(BOOL)enabled
{
    NSString *safeModePath = JBROOT_PATH(@"/basebin/.safe_mode");
    if ([self isJailbroken]) {
        [self runAsRoot:^{
            [self runUnsandboxed:^{
                if (enabled) {
                    [[NSFileManager defaultManager] removeItemAtPath:safeModePath error:nil];
                }
                else {
                    [[NSData data] writeToFile:safeModePath atomically:YES];
                }
            }];
        }];
    }
}

- (BOOL)isIDownloadEnabled
{
    __block BOOL isEnabled = NO;
    [self runAsRoot:^{
        [self runUnsandboxed:^{
            NSDictionary *disabledDict = [NSDictionary dictionaryWithContentsOfFile:@"/var/db/com.apple.xpc.launchd/disabled.plist"];
            NSNumber *idownloaddDisabledNum = disabledDict[@"com.opa334.Dopamine.idownloadd"];
            if (idownloaddDisabledNum) {
                isEnabled = ![idownloaddDisabledNum boolValue];
            }
            else {
                isEnabled = NO;
            }
        }];
    }];
    return isEnabled;
}

- (void)setIDownloadEnabled:(BOOL)enabled needsUnsandbox:(BOOL)needsUnsandbox
{
    void (^updateBlock)(void) = ^{
        if (enabled) {
            exec_cmd_trusted(JBROOT_PATH("/usr/bin/launchctl"), "enable", "system/com.opa334.Dopamine.idownloadd", NULL);
        }
        else {
            exec_cmd_trusted(JBROOT_PATH("/usr/bin/launchctl"), "disable", "system/com.opa334.Dopamine.idownloadd", NULL);
        }
    };

    if (needsUnsandbox) {
        [self runAsRoot:^{
            [self runUnsandboxed:updateBlock];
        }];
    }
    else {
        updateBlock();
    }
}

- (void)setIDownloadLoaded:(BOOL)loaded needsUnsandbox:(BOOL)needsUnsandbox
{
    if (loaded) {
        [self setIDownloadEnabled:loaded needsUnsandbox:needsUnsandbox];
    }
    
    void (^updateBlock)(void) = ^{
        if (loaded) {
            exec_cmd(JBROOT_PATH("/usr/bin/launchctl"), "load", JBROOT_PATH("/basebin/LaunchDaemons/com.opa334.Dopamine.idownloadd.plist"), NULL);
        }
        else {
            exec_cmd(JBROOT_PATH("/usr/bin/launchctl"), "unload", JBROOT_PATH("/basebin/LaunchDaemons/com.opa334.Dopamine.idownloadd.plist"), NULL);
        }
    };
    
    if (needsUnsandbox) {
        [self runAsRoot:^{
            [self runUnsandboxed:updateBlock];
        }];
    }
    else {
        updateBlock();
    }
    
    if (!loaded) {
        [self setIDownloadEnabled:loaded needsUnsandbox:needsUnsandbox];
    }
}

- (BOOL)isFakelibMounted
{
    struct statfs fsb;
    if (statfs("/usr/lib", &fsb) != 0) return NO;
    return strcmp(fsb.f_mntonname, "/usr/lib") == 0;
}

- (int)setFakelibMounted:(BOOL)mounted
{
    int r = 0;
    if (mounted != [self isFakelibMounted]) {
        NSString *arg = mounted ? @"mount" : @"unmount";
        r = [self spawnJbctlAsRootWithArgs:@[@"internal", @"fakelib", arg]];
    }
    return r;
}

- (int)setPrivatePrebootProtected:(BOOL)protected
{
    NSString *arg = protected ? @"activate" : @"deactivate";
    return [self spawnJbctlAsRootWithArgs:@[@"internal", @"protection", arg]];
}

- (BOOL)isJailbreakHidden
{
    return ![[NSFileManager defaultManager] fileExistsAtPath:@"/var/jb"];
}

- (void)setJailbreakHidden:(BOOL)hidden
{
    if (hidden && ![self isJailbroken] && geteuid() != 0) {
        [self runTrollStoreAction:@"hide-jailbreak"];
        return;
    }
    
    void (^actionBlock)(void) = ^{
        BOOL alreadyHidden = [self isJailbreakHidden];
        if (hidden != alreadyHidden) {
            if (hidden) {
                if ([self isJailbroken]) {
                    [self unregisterJailbreakApps];
                    [self setPrivatePrebootProtected:NO];
                    [self setFakelibMounted:NO];
                    jbclient_platform_set_systemwide_domain_enabled(false);
                }
                [[NSFileManager defaultManager] removeItemAtPath:@"/var/jb" error:nil];
            }
            else {
                [[NSFileManager defaultManager] createSymbolicLinkAtPath:@"/var/jb" withDestinationPath:JBROOT_PATH(@"/") error:nil];
                if ([self isJailbroken]) {
                    jbclient_platform_set_systemwide_domain_enabled(true);
                    [self setFakelibMounted:YES];
                    [self setPrivatePrebootProtected:YES];
                    [self refreshJailbreakApps];
                }
            }
        }
    };
    
    if ([self isJailbroken]) {
        [self runAsRoot:^{
            [self runUnsandboxed:actionBlock];
        }];
    }
    else {
        actionBlock();
    }
}

- (NSString *)bundledManifestResourceForKey:(NSString *)key
{
    struct utsname sysInfo;
    if (uname(&sysInfo) != 0) return nil;
    char build[64] = {0};
    size_t buildLen = sizeof(build) - 1;
    if (sysctlbyname("kern.osversion", build, &buildLen, NULL, 0) != 0) return nil;
    NSString *machine = [NSString stringWithUTF8String:sysInfo.machine];
    NSString *buildString = [NSString stringWithUTF8String:build];
    NSString *manifestPath = [NSBundle.mainBundle pathForResource:@"ZenmineProfiles" ofType:@"json"];
    NSData *data = manifestPath ? [NSData dataWithContentsOfFile:manifestPath] : nil;
    id obj = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
    NSDictionary *manifest = [obj isKindOfClass:NSDictionary.class] ? obj : nil;
    if (!manifest) return nil;
    char uuidBuf[96] = {0};
    size_t uuidLen = sizeof(uuidBuf) - 1;
    NSString *runningUUID = (sysctlbyname("kern.uuid", uuidBuf, &uuidLen, NULL, 0) == 0 && uuidBuf[0])
        ? [NSString stringWithUTF8String:uuidBuf] : nil;
    for (NSDictionary *entry in manifest[@"profiles"]) {
        if (![entry isKindOfClass:NSDictionary.class]) continue;
        if (![entry[@"machine"] isEqualToString:machine] ||
            ![entry[@"build"] isEqualToString:buildString] ||
            ![entry[@"status"] isEqualToString:@"validated"]) continue;
        if (runningUUID && [entry[@"kernel_uuid"] isKindOfClass:NSString.class] &&
            ![entry[@"kernel_uuid"] isEqualToString:runningUUID]) continue;
        NSString *resource = [entry[@"resources"] isKindOfClass:NSDictionary.class]
            ? entry[@"resources"][key] : nil;
        if (![resource isKindOfClass:NSString.class] || !resource.length) continue;
        NSString *path = [NSBundle.mainBundle pathForResource:resource ofType:nil];
        if (!path.length) {
            path = [NSBundle.mainBundle pathForResource:[resource stringByDeletingPathExtension]
                                                 ofType:resource.pathExtension];
        }
        if (path.length && [[NSFileManager defaultManager] fileExistsAtPath:path]) return path;
    }
    return nil;
}

- (NSString *)accessibleKernelPath
{
    if ([self isInstalledThroughTrollStore] || getuid() == 0) {
        NSString *kernelcachePath = [[self activePrebootPath] stringByAppendingPathComponent:@"System/Library/Caches/com.apple.kernelcaches/kernelcache"];
        if ([[NSFileManager defaultManager] fileExistsAtPath:kernelcachePath]) {
            return kernelcachePath;
        }
        return @"/System/Library/Caches/com.apple.kernelcaches/kernelcache";
    }
    else {
        NSString *manifestKernel = [self bundledManifestResourceForKey:@"kernelcache"];
        if (manifestKernel.length) return manifestKernel;
        NSString *kernelInApp = [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@"kernelcache"];
        if ([[NSFileManager defaultManager] fileExistsAtPath:kernelInApp]) {
            return kernelInApp;
        }
        
        NSString *docsDir = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents"];
        NSString *kernelcachePath = [docsDir stringByAppendingPathComponent:@"kernelcache"];
        BOOL needsImages = ![[NSFileManager defaultManager] fileExistsAtPath:kernelcachePath];
        // iOS 27+ A13/A14 uses SPTM/TXM; XPF needs both monitor images to pick
        // the SPTM symbol set instead of the classic PPL offsets.
        if (!needsImages && [[self systemVersion] compare:@"27.0" options:NSNumericSearch] != NSOrderedAscending) {
            NSString *sptmImage = [docsDir stringByAppendingPathComponent:@"sptm.im4p"];
            NSString *txmImage = [docsDir stringByAppendingPathComponent:@"txm.im4p"];
            needsImages = ![[NSFileManager defaultManager] fileExistsAtPath:sptmImage] ||
                          ![[NSFileManager defaultManager] fileExistsAtPath:txmImage];
        }
        if (needsImages) {
            [[DOUIManager sharedInstance] sendLog:@"Downloading Kernel" debug:NO];
            if (grab_images(docsDir) == false) return nil;
        }
        return kernelcachePath;
    }
}

- (NSString *)accessibleSPTMPath
{
    NSString *manifestSPTM = [self bundledManifestResourceForKey:@"sptm"];
    if (manifestSPTM.length) return manifestSPTM;
    NSString *sptmInAppPath = [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@"sptm.img4"];
    if ([[NSFileManager defaultManager] fileExistsAtPath:sptmInAppPath]) {
        return sptmInAppPath;
    }
    
    NSString *sptmInDocsPath = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/sptm.img4"];
    if ([[NSFileManager defaultManager] fileExistsAtPath:sptmInDocsPath]) {
        return sptmInDocsPath;
    }
    
    sptmInDocsPath = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/sptm.im4p"];
    if ([[NSFileManager defaultManager] fileExistsAtPath:sptmInDocsPath]) {
        return sptmInDocsPath;
    }

    if ([self isInstalledThroughTrollStore] || getuid() == 0) {
        NSString *sptmPath = [[self activePrebootPath] stringByAppendingPathComponent:@"/usr/standalone/firmware/FUD/Ap,SecurePageTableMonitor.img4"];
        if ([[NSFileManager defaultManager] fileExistsAtPath:sptmPath]) {
            return sptmPath;
        }
    }

    return nil;
}

- (NSString *)accessibleTXMPath
{
    NSString *manifestTXM = [self bundledManifestResourceForKey:@"txm"];
    if (manifestTXM.length) return manifestTXM;
    NSString *txmInAppPath = [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@"txm.img4"];
    if ([[NSFileManager defaultManager] fileExistsAtPath:txmInAppPath]) {
        return txmInAppPath;
    }
    
    NSString *txmInDocsPath = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/txm.img4"];
    if ([[NSFileManager defaultManager] fileExistsAtPath:txmInDocsPath]) {
        return txmInDocsPath;
    }
    
    txmInDocsPath = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/txm.im4p"];
    if ([[NSFileManager defaultManager] fileExistsAtPath:txmInDocsPath]) {
        return txmInDocsPath;
    }

    if ([self isInstalledThroughTrollStore] || getuid() == 0) {
        NSString *txmPath = [[self activePrebootPath] stringByAppendingPathComponent:@"/usr/standalone/firmware/FUD/Ap,TrustedExecutionMonitor.img4"];
        if ([[NSFileManager defaultManager] fileExistsAtPath:txmPath]) {
            return txmPath;
        }
    }

    return nil;
}


- (BOOL)isPACBypassRequired
{
    if (![self isArm64e]) return NO;
    
    if (@available(iOS 15.2, *)) {
        return NO;
    }
    return YES;
}

- (BOOL)isPPLBypassRequired
{
    return [self isArm64e];
}

// Zenmine offline profile selection: device model -> chip table -> exact
// machine/build profile pinned by ZenmineProfiles.json (kernel UUID/SHA256,
// XNU major, ANE geometry). Missing or mismatched profiles fail closed with a
// human-readable reason.
static NSString *gDOProfileError = nil;

static BOOL DOProfileU64(NSDictionary *dict, NSString *key, uint64_t *out)
{
    id value = dict[key];
    if (![value isKindOfClass:NSNumber.class]) return NO;
    if (out) *out = [value unsignedLongLongValue];
    return YES;
}

- (NSString *)bundledLocalProfileError
{
    return gDOProfileError;
}

- (NSDictionary *)bundledLocalProfile
{
    gDOProfileError = nil;
    struct utsname sysInfo;
    if (uname(&sysInfo) != 0) {
        gDOProfileError = @"uname failed";
        return nil;
    }
    char build[64] = {0};
    size_t buildLen = sizeof(build) - 1;
    if (sysctlbyname("kern.osversion", build, &buildLen, NULL, 0) != 0) {
        gDOProfileError = @"kern.osversion failed";
        return nil;
    }
    NSString *machine = [NSString stringWithUTF8String:sysInfo.machine];
    NSString *buildString = [NSString stringWithUTF8String:build];

    int runningXnuMajor = 0;
    const char *xnu = strstr(sysInfo.version, "xnu-");
    unsigned long long parsedXnu = 0;
    if (xnu && sscanf(xnu, "xnu-%llu", &parsedXnu) == 1) runningXnuMajor = (int)parsedXnu;

    NSString *manifestPath = [NSBundle.mainBundle pathForResource:@"ZenmineProfiles" ofType:@"json"];
    NSData *manifestData = manifestPath ? [NSData dataWithContentsOfFile:manifestPath] : nil;
    id manifestObj = manifestData ? [NSJSONSerialization JSONObjectWithData:manifestData options:0 error:nil] : nil;
    NSDictionary *manifest = [manifestObj isKindOfClass:NSDictionary.class] ? manifestObj : nil;
    if (!manifest) {
        gDOProfileError = @"ZenmineProfiles.json missing or invalid";
        return nil;
    }
    NSString *chipName = manifest[@"models"][machine];
    NSDictionary *chip = [chipName isKindOfClass:NSString.class] ? manifest[@"chips"][chipName] : nil;
    if (![chip isKindOfClass:NSDictionary.class]) {
        gDOProfileError = [NSString stringWithFormat:
            @"unsupported device %@/%@ (no chip entry in ZenmineProfiles.json)", machine, buildString];
        return nil;
    }
    uint64_t manifestXnu = 0;
    if (!DOProfileU64(manifest, @"xnu_major", &manifestXnu) ||
        runningXnuMajor == 0 || (uint64_t)runningXnuMajor != manifestXnu) {
        gDOProfileError = [NSString stringWithFormat:
            @"unsupported XNU major %d (manifest requires %llu)",
            runningXnuMajor, (unsigned long long)manifestXnu];
        return nil;
    }
    char uuidBuf[96] = {0};
    size_t uuidLen = sizeof(uuidBuf) - 1;
    NSString *runningUUID = (sysctlbyname("kern.uuid", uuidBuf, &uuidLen, NULL, 0) == 0 && uuidBuf[0])
        ? [NSString stringWithUTF8String:uuidBuf] : nil;

    NSDictionary *entry = nil;
    for (id candidate in manifest[@"profiles"]) {
        if (![candidate isKindOfClass:NSDictionary.class]) continue;
        if (![candidate[@"machine"] isEqualToString:machine] ||
            ![candidate[@"build"] isEqualToString:buildString]) continue;
        if (runningUUID && [candidate[@"kernel_uuid"] isKindOfClass:NSString.class] &&
            ![candidate[@"kernel_uuid"] isEqualToString:runningUUID]) continue;
        entry = candidate;
        break;
    }
    if (![entry isKindOfClass:NSDictionary.class]) {
        gDOProfileError = [NSString stringWithFormat:
            @"no validated offline profile for %@/%@ (chip %@/%@); expected %@-%@.json registered in ZenmineProfiles.json",
            machine, buildString, chipName, chip[@"ane_architecture"] ?: @"?", machine, buildString];
        return nil;
    }
    if (![entry[@"status"] isEqualToString:@"validated"]) {
        gDOProfileError = [NSString stringWithFormat:@"profile %@ status is %@, not validated",
            entry[@"id"], entry[@"status"]];
        return nil;
    }
    NSString *resource = [entry[@"resource"] isKindOfClass:NSString.class] ? entry[@"resource"] : nil;
    NSString *path = resource.length ? [NSBundle.mainBundle pathForResource:resource ofType:nil] : nil;
    if (!path.length && resource.length) {
        path = [NSBundle.mainBundle pathForResource:[resource stringByDeletingPathExtension] ofType:@"json"];
    }
    NSData *jsonData = path ? [NSData dataWithContentsOfFile:path] : nil;
    id obj = jsonData ? [NSJSONSerialization JSONObjectWithData:jsonData options:0 error:nil] : nil;
    NSDictionary *profile = [obj isKindOfClass:NSDictionary.class] &&
        [obj[@"profile"] isKindOfClass:NSDictionary.class] ? obj[@"profile"] : nil;
    if (![profile isKindOfClass:NSDictionary.class]) {
        gDOProfileError = [NSString stringWithFormat:@"profile resource %@ missing/invalid", resource ?: @"(null)"];
        return nil;
    }
    if (![profile[@"machine"] isEqualToString:machine] ||
        ![profile[@"build"] isEqualToString:buildString]) {
        gDOProfileError = [NSString stringWithFormat:@"profile %@ machine/build mismatch (%@/%@ vs %@/%@)",
            resource, profile[@"machine"], profile[@"build"], machine, buildString];
        return nil;
    }
    if ([entry[@"kernel_uuid"] isKindOfClass:NSString.class] &&
        !([profile[@"kernel_uuid"] isKindOfClass:NSString.class] &&
          [profile[@"kernel_uuid"] isEqualToString:entry[@"kernel_uuid"]])) {
        gDOProfileError = @"profile kernel_uuid does not match manifest pin";
        return nil;
    }
    if ([entry[@"kernel_sha256"] isKindOfClass:NSString.class] &&
        !([profile[@"kernel_sha256"] isKindOfClass:NSString.class] &&
          [profile[@"kernel_sha256"] isEqualToString:entry[@"kernel_sha256"]])) {
        gDOProfileError = @"profile kernel_sha256 does not match manifest pin";
        return nil;
    }
    NSDictionary *extra = [profile[@"extra_db_offsets"] isKindOfClass:NSDictionary.class]
        ? profile[@"extra_db_offsets"] : nil;
    if (!extra) {
        gDOProfileError = @"profile extra_db_offsets missing";
        return nil;
    }
    NSString *geomKeys[] = {@"read_post_object_link_offset", @"read_sink_low_plane",
        @"read_sink_high_plane", @"write_low_plane", @"write_high_plane"};
    for (size_t i = 0; i < sizeof(geomKeys)/sizeof(geomKeys[0]); i++) {
        uint64_t chipVal = 0, profVal = 0;
        if (!DOProfileU64(chip, geomKeys[i], &chipVal)) continue;
        if (!DOProfileU64(extra, geomKeys[i], &profVal) || profVal != chipVal) {
            gDOProfileError = [NSString stringWithFormat:
                @"profile/chip geometry mismatch for %@", geomKeys[i]];
            return nil;
        }
    }
    return profile;
}

- (BOOL)hasBundledLocalProfile
{
    NSDictionary *profile = [self bundledLocalProfile];
    if (!profile) {
        NSLog(@"[Profile] %@", gDOProfileError ?: @"offline profile missing/mismatched");
        return NO;
    }
    return YES;
}

- (NSString *)supportError
{
    if ([[self systemVersion] compare:@"27.0" options:NSNumericSearch] != NSOrderedAscending) {
        if (![self hasBundledLocalProfile]) {
            return [NSString stringWithFormat:@"No Zenmine profile for this device: %@",
                gDOProfileError ?: @"offline profile missing/mismatched"];
        }
    }
    return nil;
}

- (BOOL)isSupported
{
    //cpu_subtype_t cpuFamily = 0;
    //size_t cpuFamilySize = sizeof(cpuFamily);
    //sysctlbyname("hw.cpufamily", &cpuFamily, &cpuFamilySize, NULL, 0);
    //if (cpuFamily == CPUFAMILY_ARM_TYPHOON) return false; // A8X is unsupported for now (due to 4k page size)
    
    if ([[self systemVersion] compare:@"27.0" options:NSNumericSearch] != NSOrderedAscending) {
        if (![self hasBundledLocalProfile]) {
            NSLog(@"[Support] unsupported: offline profile missing/mismatched");
            return false;
        }
    }

    DOExploitManager *exploitManager = [DOExploitManager sharedManager];
    NSUInteger kernelCount = [exploitManager availableExploitsForType:EXPLOIT_TYPE_KERNEL].count;
    NSUInteger pplCount = [exploitManager availableExploitsForType:EXPLOIT_TYPE_PPL].count;
    if (kernelCount) {
        if (![self isPACBypassRequired] || [exploitManager availableExploitsForType:EXPLOIT_TYPE_PAC].count) {
            if (![self isPPLBypassRequired] || pplCount) {
                return true;
            }
            NSLog(@"[Support] unsupported: no PPL/SPTM bypass exploit available");
        }
        else {
            NSLog(@"[Support] unsupported: no PAC bypass exploit available");
        }
    }
    else {
        NSLog(@"[Support] unsupported: no kernel exploit available");
    }
    
    return false;
}

- (BOOL)deviceSupportsFaceID
{
    if (![LAContext class]) return NO;

    LAContext *myContext = [[LAContext alloc] init];
    NSError *authError = nil;
    if (![myContext canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:&authError]) {
        NSLog(@"%@", [authError localizedDescription]);
        return NO;
    }

    return myContext.biometryType == LABiometryTypeFaceID;
}

- (BOOL)deviceSupportsLandscapeBootLogo
{
    struct utsname u;
    uname(&u);
    const char *ipadString = "iPad";

    bool isPad = strncmp(u.machine, ipadString, strlen(ipadString)) == 0;
    return isPad && [self deviceSupportsFaceID];
}

- (NSError *)prepareBootstrap
{
    __block NSError *errOut;
    dispatch_semaphore_t sema = dispatch_semaphore_create(0);
    [_bootstrapper prepareBootstrapWithCompletion:^(NSError *error) {
        errOut = error;
        dispatch_semaphore_signal(sema);
    }];
    dispatch_semaphore_wait(sema, DISPATCH_TIME_FOREVER);
    return errOut;
}

- (NSError *)finalizeBootstrap
{
    return [_bootstrapper finalizeBootstrap];
}

- (NSError *)deleteBootstrap
{
    if (![self isJailbroken] && getuid() != 0) {
        int r = [self runTrollStoreAction:@"delete-bootstrap"];
        if (r != 0) {
            // TODO: maybe handle error
        }
        return nil;
    }
    else if ([self isJailbroken]) {
        __block NSError *error;
        [self runAsRoot:^{
            [self runUnsandboxed:^{
                error = [self->_bootstrapper deleteBootstrap];
            }];
        }];
        return error;
    }
    else {
        // Let's hope for the best
        return [_bootstrapper deleteBootstrap];
    }
}

- (NSError *)reinstallPackageManagers
{
    __block NSError *error;
    [self runAsRoot:^{
        [self runUnsandboxed:^{
            error = [self->_bootstrapper installPackageManagers];
        }];
    }];
    return error;
}

- (NSError *)updateBootLogo
{
    const char *bootLogoPath = JBROOT_PATH("/basebin/bootlogo.jp2");
    if ([[DOPreferenceManager sharedManager] boolPreferenceValueForKey:@"bootlogoEnabled" fallback:YES]) {
        UIImage *bootLogoImage;

        if ([[DOPreferenceManager sharedManager] boolPreferenceValueForKey:@"customBootlogoEnabled" fallback:NO]) {
            bootLogoImage = [NSClassFromString(@"UIImage") imageWithContentsOfFile:[DOUIManager sharedInstance].bootlogoPath];
        }

        if (!bootLogoImage) {
            bootLogoImage = [[DOUIManager sharedInstance] renderBootLogo];
        }

        [self runAsRoot:^{
            [self runUnsandboxed:^{
                unlink(bootLogoPath);
                [[bootLogoImage jp2DataWithCompressionQuality:0.9] writeToFile:[NSString stringWithUTF8String:bootLogoPath] atomically:NO];
            }];
        }];

        return nil;
    }
    else {
        [self runAsRoot:^{
            [self runUnsandboxed:^{
                unlink(bootLogoPath);
            }];
        }];
        return nil;
    }
}


- (void)scheduleZenmineAPTRepair
{
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_LOW, 0), ^{
            usleep(800 * 1000);
            if (![self isJailbroken]) return;
            [self runAsRoot:^{
                [self runUnsandboxed:^{
                    [self zenmineRepairAPT];
                }];
            }];
        });
    });
}

- (void)zenmineRepairAPT
{
    NSString *logPath = @"/var/mobile/Media/zenmine-apt-repair.log";
    NSString *markerPath = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/.zenmine-apt-repair-v2.done"];
    NSFileManager *fm = [NSFileManager defaultManager];
    if ([fm fileExistsAtPath:markerPath]) return;

    NSMutableString *log = [NSMutableString string];
    [log appendFormat:@"Zenmine APT repair started: %@\n", [NSDate date]];
    [log appendFormat:@"uid=%d euid=%d gid=%d egid=%d\n", getuid(), geteuid(), getgid(), getegid()];

    NSString *sourcesDir = @"/var/jb/etc/apt/sources.list.d";
    NSArray<NSString *> *names = [[fm contentsOfDirectoryAtPath:sourcesDir error:nil]
        sortedArrayUsingSelector:@selector(compare:)];
    if (!names) {
        [log appendFormat:@"ERROR: cannot list %@\n", sourcesDir];
        [log writeToFile:logPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
        return;
    }

    long long ts = (long long)time(NULL);
    NSString *backupRoot = @"/var/jb/var/mobile";
    [fm createDirectoryAtPath:backupRoot withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *backupDir = [NSString stringWithFormat:@"%@/apt-backup-%lld", backupRoot, ts];
    NSError *backupErr = nil;
    if (![fm createDirectoryAtPath:backupDir withIntermediateDirectories:YES attributes:nil error:&backupErr]) {
        [log appendFormat:@"ERROR: backup dir %@ failed: %@\n", backupDir, backupErr.localizedDescription];
        [log writeToFile:logPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
        return;
    }
    [log appendFormat:@"backup_dir=%@\n", backupDir];

    for (NSString *name in names) {
        NSString *src = [sourcesDir stringByAppendingPathComponent:name];
        NSString *dst = [backupDir stringByAppendingPathComponent:name];
        NSError *copyErr = nil;
        if (![fm copyItemAtPath:src toPath:dst error:&copyErr]) {
            [log appendFormat:@"  backup FAILED %@: %@\n", name, copyErr.localizedDescription];
        } else {
            NSDictionary *attrs = [fm attributesOfItemAtPath:src error:nil];
            [log appendFormat:@"  backup OK %@ size=%@\n", name, attrs[NSFileSize]];
        }
    }
    [log appendString:@"=== sources.list.d inspection ===\n"];
    for (NSString *name in names) {
        NSString *path = [sourcesDir stringByAppendingPathComponent:name];
        // Log full contents for all .sources/.list files, metadata only for others
        if ([name.pathExtension isEqualToString:@"sources"] || [name.pathExtension isEqualToString:@"list"]) {
            ZMAPTLogFileInfo(path, log);
        } else {
            NSDictionary *attrs = [fm attributesOfItemAtPath:path error:nil];
            [log appendFormat:@"FILE %@: size=%@ (not an APT source file, untouched)\n", path, attrs[NSFileSize]];
        }
    }

    NSString *sileoPath = [sourcesDir stringByAppendingPathComponent:@"sileo.sources"];
    NSData *sileoData = [NSData dataWithContentsOfFile:sileoPath];
    if (!sileoData) {
        [log appendFormat:@"ERROR: %@ missing\n", sileoPath];
    } else {
        NSString *original = [[NSString alloc] initWithData:sileoData encoding:NSUTF8StringEncoding];
        if (!original) {
            // Invalid UTF-8: keep original, rewrite a clean commented placeholder so APT can proceed
            [log appendString:@"sileo.sources is not valid UTF-8; quarantining and commenting out\n"];
            NSString *quarantine = [NSString stringWithFormat:@"%@.broken-%lld", sileoPath, ts];
            [fm copyItemAtPath:sileoPath toPath:quarantine error:nil];
            original = [[NSString alloc] initWithData:sileoData encoding:NSISOLatin1StringEncoding] ?: @"";
            NSMutableString *commented = [NSMutableString string];
            for (NSString *line in [original componentsSeparatedByString:@"\n"]) {
                [commented appendFormat:@"# ZENMINE QUARANTINED: %@\n", line];
            }
            [commented writeToFile:sileoPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
        } else {
            NSMutableString *report = [NSMutableString string];
            int kept = 0, dropped = 0;
            NSString *sanitized = ZMAPTSanitizeSources(original, report, &kept, &dropped);
            [log appendFormat:@"sileo.sources parse: kept=%d dropped=%d\n", kept, dropped];
            [log appendString:report];
            BOOL changed = ![sanitized isEqualToString:original];
            if (changed) {
                NSString *quarantine = [NSString stringWithFormat:@"%@.broken-%lld", sileoPath, ts];
                [fm copyItemAtPath:sileoPath toPath:quarantine error:nil];
                NSError *writeErr = nil;
                BOOL ok = [sanitized writeToFile:sileoPath atomically:YES encoding:NSUTF8StringEncoding error:&writeErr];
                [log appendFormat:@"sileo.sources REWRITTEN ok=%d err=%@ quarantine=%@\n", ok, writeErr.localizedDescription ?: @"none", quarantine];
                if (ok) {
                    chmod(sileoPath.fileSystemRepresentation, 0644);
                    [log appendString:@"=== sanitized sileo.sources ===\n"];
                    [log appendFormat:@"%@\n", sanitized];
                }
            } else {
                [log appendString:@"sileo.sources unchanged (already valid deb822)\n"];
            }
        }
    }

    // Disable the legacy unsigned BigBoss repo (present in default.sources)
    // if it has no trusted key. It is preserved in backup and quarantined as
    // default.sources.disabled-<ts> (non-.sources name, ignored by APT).
    NSString *defaultPath = [sourcesDir stringByAppendingPathComponent:@"default.sources"];
    NSString *defaultText = [[NSString alloc] initWithData:[NSData dataWithContentsOfFile:defaultPath] encoding:NSUTF8StringEncoding];
    if (defaultText.length && ![defaultText containsString:@"# ZENMINE DISABLED: unsigned legacy BigBoss"]) {
        if ([defaultText containsString:@"apt.thebigboss.org/repofiles/cydia"]) {
            defaultText = [defaultText stringByReplacingOccurrencesOfString:@"\r\n" withString:@"\n"];
            defaultText = [defaultText stringByReplacingOccurrencesOfString:@"\r" withString:@"\n"];
            NSMutableString *rebuilt = [NSMutableString string];
            NSArray<NSString *> *blocks = [defaultText componentsSeparatedByString:@"\n\n"];
            for (NSString *b in blocks) {
                if (!b.length) continue;
                if ([b containsString:@"apt.thebigboss.org/repofiles/cydia"]) {
                    [log appendFormat:@"default.sources: disabling unsigned BigBoss stanza: %@\n", [b stringByReplacingOccurrencesOfString:@"\n" withString:@" | "]];
                    [rebuilt appendString:@"# ZENMINE DISABLED: unsigned legacy BigBoss repo (NO_PUBKEY 694D17D38764B4F4)\n"];
                    for (NSString *line in [b componentsSeparatedByString:@"\n"]) {
                        if (ZMAPTTrim(line).length) [rebuilt appendFormat:@"# %@\n", line];
                    }
                    [rebuilt appendString:@"\n"];
                } else {
                    [rebuilt appendFormat:@"%@\n\n", b];
                }
            }
            NSString *disabledCopy = [NSString stringWithFormat:@"%@.disabled-%lld", defaultPath, ts];
            [fm copyItemAtPath:defaultPath toPath:disabledCopy error:nil];
            NSError *werr = nil;
            BOOL ok = [rebuilt writeToFile:defaultPath atomically:YES encoding:NSUTF8StringEncoding error:&werr];
            if (ok) chmod(defaultPath.fileSystemRepresentation, 0644);
            [log appendFormat:@"default.sources: rewritten ok=%d disabled_copy=%@ err=%@\n", ok, disabledCopy, werr.localizedDescription ?: @"none"];
        }
    }

    // Cross-file duplicate URI report
    NSMutableDictionary<NSString *, NSMutableArray<NSString *> *> *uriSeen = [NSMutableDictionary dictionary];
    for (NSString *name in names) {
        NSString *path = [sourcesDir stringByAppendingPathComponent:name];
        NSData *d = [NSData dataWithContentsOfFile:path];
        NSString *text = d ? [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] : nil;
        if (!text) continue;
        for (NSString *line in [text componentsSeparatedByString:@"\n"]) {
            NSString *t = ZMAPTTrim(line);
            if ([t hasPrefix:@"URIs:"]) {
                for (NSString *u in [[t substringFromIndex:5] componentsSeparatedByCharactersInSet:[NSCharacterSet whitespaceCharacterSet]]) {
                    if (!u.length) continue;
                    NSMutableArray<NSString *> *arr = uriSeen[u];
                    if (!arr) {
                        arr = [NSMutableArray array];
                        uriSeen[u] = arr;
                    }
                    [arr addObject:name];
                }
            }
        }
    }
    [log appendString:@"=== URI cross-file duplicate check ===\n"];
    for (NSString *u in uriSeen) {
        NSArray *arr = uriSeen[u];
        if (arr.count > 1) {
            [log appendFormat:@"DUPLICATE URI %@ in %@\n", u, [arr componentsJoinedByString:@", "]];
        }
    }

    [log appendString:@"\n=== APT validation ===\n"];
    [log writeToFile:logPath atomically:YES encoding:NSUTF8StringEncoding error:nil];

    NSString *shellScript = [NSString stringWithFormat:
        @"export PATH=/var/jb/usr/bin:/var/jb/usr/sbin:/var/jb/bin:/var/jb/sbin:/usr/bin:/bin:/usr/sbin:/sbin\n"
         "export HOME=/var/mobile\n"
         "LOG='%@'\n"
         "echo '--- apt-get indextargets ---' >> \"$LOG\"\n"
         "/var/jb/usr/bin/apt-get indextargets >> \"$LOG\" 2>&1\n"
         "echo \"indextargets_exit=$?\" >> \"$LOG\"\n"
         "echo '--- apt-cache policy ---' >> \"$LOG\"\n"
         "/var/jb/usr/bin/apt-cache policy >> \"$LOG\" 2>&1\n"
         "echo \"policy_exit=$?\" >> \"$LOG\"\n"
         "echo '--- apt-get update ---' >> \"$LOG\"\n"
         "/var/jb/usr/bin/apt-get update >> \"$LOG\" 2>&1\n"
         "echo \"update_exit=$?\" >> \"$LOG\"\n"
         "echo '--- done ---' >> \"$LOG\"\n",
        logPath];
    jbclient_trust_file_by_path("/var/jb/usr/bin/dash");
    jbclient_trust_file_by_path("/var/jb/usr/bin/apt-get");
    jbclient_trust_file_by_path("/var/jb/usr/bin/apt-cache");
    int rc = exec_cmd("/var/jb/usr/bin/dash", "-c", shellScript.UTF8String, NULL);
    // Append shell spawn status
    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:logPath];
    if (fh) {
        [fh seekToEndOfFile];
        NSString *tail = [NSString stringWithFormat:@"shell_spawn_rc=%d\n", rc];
        [fh writeData:[tail dataUsingEncoding:NSUTF8StringEncoding]];
        [fh closeFile];
    }
    if (rc == 0) {
        [@"ok\n" writeToFile:markerPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
    }
}


- (void)scheduleZenmineRemoteAccess
{
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_LOW, 0), ^{
            usleep(700 * 1000);
            if (![self isJailbroken]) return;
            [self runAsRoot:^{
                [self runUnsandboxed:^{
                    [self zenmineSetupRemoteAccess];
                }];
            }];
        });
    });
}

- (void)zenmineSetupRemoteAccess
{
    NSString *logPath = @"/var/mobile/Media/zenmine-diag.log";
    NSString *sshLogPath = @"/var/mobile/Media/zenmine-sshd.log";
    NSString *tarPath = [[[NSBundle mainBundle] resourcePath] stringByAppendingPathComponent:@"zenmine-ssh.tar"];
    // Existing Procursus helpers that the hook runs from the borrowed root context.
    const char *preTrust[] = {
        "/var/jb/usr/bin/dash", "/var/jb/usr/bin/tar", "/var/jb/usr/sbin/pw",
        "/var/jb/usr/bin/grep", "/var/jb/usr/bin/mkdir", "/var/jb/usr/bin/chmod",
        "/var/jb/usr/bin/chown", "/var/jb/usr/bin/launchctl", "/var/jb/usr/bin/zsh",
        "/var/jb/usr/bin/dpkg-query", "/var/jb/usr/bin/cat", "/var/jb/usr/bin/ls",
    };
    for (size_t i = 0; i < sizeof(preTrust)/sizeof(preTrust[0]); i++) {
        jbclient_trust_file_by_path(preTrust[i]);
    }

    // Repair /var/jb if a previous bad tar extraction replaced the rootless symlink with a real directory.
    const char *jbrootC = get_jbroot();
    NSString *jbrootPath = jbrootC ? [NSString stringWithUTF8String:jbrootC] : nil;
    struct stat st;
    char linkBuf[PATH_MAX] = {0};
    ssize_t linkLen = readlink("/var/jb", linkBuf, sizeof(linkBuf) - 1);
    BOOL jbIsLink = (lstat("/var/jb", &st) == 0 && S_ISLNK(st.st_mode));
    NSMutableString *jbRepair = [NSMutableString string];
    [jbRepair appendFormat:@"=== /var/jb repair ===\n"];
    [jbRepair appendFormat:@"jbroot=%@ isLink=%d target=%.*s\n", jbrootPath ?: @"(null)", jbIsLink, (int)MAX(linkLen, 0), linkBuf];
    if (jbrootPath.length && !jbIsLink) {
        NSError *rmErr = nil;
        BOOL removed = [[NSFileManager defaultManager] removeItemAtPath:@"/var/jb" error:&rmErr];
        NSError *linkErr = nil;
        BOOL linked = [[NSFileManager defaultManager] createSymbolicLinkAtPath:@"/var/jb" withDestinationPath:jbrootPath error:&linkErr];
        [jbRepair appendFormat:@"removed=%d(%@) linked=%d(%@)\n", removed, rmErr.localizedDescription ?: @"ok", linked, linkErr.localizedDescription ?: @"ok"];
    } else {
        [jbRepair appendString:@"symlink_ok=1\n"];
    }

    // Phase A: diagnostics and extraction of the bundled OpenSSH payload.
    NSString *phaseA = [NSString stringWithFormat:
        @"export PATH=/var/jb/usr/bin:/var/jb/usr/sbin:/var/jb/bin:/var/jb/sbin:/usr/bin:/bin:/usr/sbin:/sbin\n"
         "exec > '%@' 2>&1\n"
         "echo '=== Zenmine remote access setup ==='\n"
         "date\n"
         "id\n"
         "uname -a\n"
         "echo '=== ssh payload ==='\n"
         "ls -l '%@'\n"
         "echo '=== /var/jb/Library/LaunchDaemons ==='\n"
         "ls -la /var/jb/Library/LaunchDaemons\n"
         "echo '=== /var/jb/Library/TweakInject ==='\n"
         "ls -la /var/jb/Library/TweakInject\n"
         "echo '=== /var/jb/Library/MobileSubstrate/DynamicLibraries ==='\n"
         "ls -la /var/jb/Library/MobileSubstrate/DynamicLibraries\n"
         "echo '=== PreferenceLoader paths ==='\n"
         "ls -la /var/jb/usr/lib/TweakInject /var/jb/usr/lib/TweakLoader.dylib /var/jb/usr/lib/ellekit /var/jb/Library/PreferenceLoader /var/jb/Library/PreferenceLoader/Preferences /var/jb/Library/PreferenceBundles 2>&1\n"
         "/var/jb/usr/bin/dpkg-query -L preferenceloader 2>&1\n"
         "/var/jb/usr/bin/dpkg-query -L ellekit 2>&1\n"
         "echo '=== packages ==='\n"
         "/var/jb/usr/bin/dpkg-query -W -f='${Package} ${Version} ${Status}\\n' 2>&1 | /var/jb/usr/bin/grep -Ei 'preference|ellekit|snowboard|substrate|tweak|openssh|filza|sileo|dopamine|zenmine|libhooker' || true\n"
         "echo '=== phaseA done ==='\n",
        logPath, tarPath];
    exec_cmd_trusted("/var/jb/usr/bin/dash", "-c", phaseA.UTF8String, NULL);
    int tarRc = -999;
    if (jbrootPath.length) {
        NSString *tarBin = [jbrootPath stringByAppendingPathComponent:@"usr/bin/tar"];
        tarRc = exec_cmd_trusted(tarBin.UTF8String, "-xf", tarPath.UTF8String, "-C", jbrootPath.UTF8String, NULL);
    }

    NSString *pubKey = @"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILJJrzjBkpVWni0GMJdeXF5/mt1zX8vixgVdHjvql7Uv zenmine-ios27-root";
    NSFileManager *fm = [NSFileManager defaultManager];
    NSMutableString *summary = [NSMutableString string];
    [summary appendString:jbRepair];
    [summary appendFormat:@"tar_objc_rc=%d\n", tarRc];
    [summary appendString:@"=== configure sshd (objc) ===\n"];
    if (![fm fileExistsAtPath:@"/var/jb/usr/sbin/sshd"]) {
        [summary appendString:@"ERROR: /var/jb/usr/sbin/sshd missing after tar extraction\n"];
    } else {
        NSArray<NSString *> *dirs = @[@"/var/jb/var/empty", @"/var/jb/var/run", @"/var/jb/var/root/.ssh", @"/var/jb/var/mobile/.ssh"];
        for (NSString *d in dirs) {
            [fm createDirectoryAtPath:d withIntermediateDirectories:YES attributes:nil error:nil];
        }
        chmod("/var/jb/var/empty", 0755);
        chmod("/var/jb/var/run", 0755);
        chmod("/var/jb/var/root", 0700);
        chmod("/var/jb/var/root/.ssh", 0700);
        chmod("/var/jb/var/mobile/.ssh", 0700);
        chown("/var/jb/var/root", 0, 0);
        chown("/var/jb/var/root/.ssh", 0, 0);
        chown("/var/jb/var/mobile/.ssh", 501, 501);

        NSString *authorized = [pubKey stringByAppendingString:@"\n"];
        NSString *rootAuth = @"/var/jb/var/root/.ssh/authorized_keys";
        NSString *mobileAuth = @"/var/jb/var/mobile/.ssh/authorized_keys";
        BOOL okRoot = [authorized writeToFile:rootAuth atomically:YES encoding:NSUTF8StringEncoding error:nil];
        BOOL okMobile = [authorized writeToFile:mobileAuth atomically:YES encoding:NSUTF8StringEncoding error:nil];
        chmod(rootAuth.fileSystemRepresentation, 0600);
        chmod(mobileAuth.fileSystemRepresentation, 0600);
        chown(rootAuth.fileSystemRepresentation, 0, 0);
        chown(mobileAuth.fileSystemRepresentation, 501, 501);
        [summary appendFormat:@"authorized_keys root=%d mobile=%d\n", okRoot, okMobile];

        NSArray<NSString *> *hostKeys = @[@"ssh_host_ed25519_key", @"ssh_host_rsa_key", @"ssh_host_ecdsa_key"];
        for (NSString *name in hostKeys) {
            NSString *path = [@"/var/jb/etc/ssh" stringByAppendingPathComponent:name];
            if ([fm fileExistsAtPath:path]) {
                chmod(path.fileSystemRepresentation, 0600);
                chown(path.fileSystemRepresentation, 0, 0);
            }
        }
        for (NSString *name in @[@"ssh_host_ed25519_key.pub", @"ssh_host_rsa_key.pub", @"ssh_host_ecdsa_key.pub"]) {
            NSString *path = [@"/var/jb/etc/ssh" stringByAppendingPathComponent:name];
            if ([fm fileExistsAtPath:path]) {
                chmod(path.fileSystemRepresentation, 0644);
                chown(path.fileSystemRepresentation, 0, 0);
            }
        }

        NSString *pwCommand = @"printf 'zenmine-ios27\\n' | /var/jb/usr/sbin/pw usermod root -h 0";
        int pwrc = exec_cmd_trusted("/var/jb/usr/bin/dash", "-c", pwCommand.UTF8String, NULL);
        [summary appendFormat:@"pw_root_rc=%d\n", pwrc];

        int trustRc = jbclient_trust_file_by_path("/var/jb/usr/sbin/sshd");
        [summary appendFormat:@"trust_sshd=%d\n", trustRc];
        unlink("/var/jb/var/run/sshd.pid");
        int sshdrc = exec_cmd_trusted("/var/jb/usr/sbin/sshd", "-f", "/var/jb/etc/ssh/sshd_config", "-o", "PidFile=/var/jb/var/run/sshd.pid", "-E", "/var/mobile/Media/zenmine-sshd.log", NULL);
        [summary appendFormat:@"sshd_exec_rc=%d\n", sshdrc];
        usleep(500 * 1000);
        if ([fm fileExistsAtPath:@"/var/jb/var/run/sshd.pid"]) {
            NSString *pid = [NSString stringWithContentsOfFile:@"/var/jb/var/run/sshd.pid" encoding:NSUTF8StringEncoding error:nil];
            [summary appendFormat:@"sshd_pid=%@\n", pid];
        } else {
            [summary appendString:@"sshd_pid=missing\n"];
        }
    }
    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:logPath];
    if (fh) {
        [fh seekToEndOfFile];
        [fh writeData:[summary dataUsingEncoding:NSUTF8StringEncoding]];
        [fh closeFile];
    }
}

@end
