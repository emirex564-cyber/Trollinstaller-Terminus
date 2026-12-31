//
//  Bootstrapper.m
//  Dopamine
//
//  Created by Lars Fröder on 09.01.24.
//

#import "DOBootstrapper.h"
#import "DOBootstrapper+zstd.h"
#import "DOEnvironmentManager.h"
#import "DOUIManager.h"
#import <libjailbreak/info.h>
#import <libjailbreak/util.h>
#import <libjailbreak/jbclient_xpc.h>
#import <libjailbreak/signatures.h>
#import <libjailbreak/trustcache.h>
#import <CommonCrypto/CommonDigest.h>
#import <sys/mount.h>
#import <sys/mman.h>
#import <dlfcn.h>
#import <sys/stat.h>
#import <errno.h>
#import <fcntl.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <unistd.h>
#import <pwd.h>
#import "NSString+Version.h"

#define LIBKRW_DOPAMINE_BUNDLED_VERSION @"2.0.3"
#define LIBROOT_DOPAMINE_BUNDLED_VERSION @"1.0.1"
#define BASEBIN_LINK_BUNDLED_VERSION @"1.0.0"
#define LAUNCHCTL_BUNDLED_VERSION @"1:1.2.0"
#define PL27_SETTINGS_BUNDLED_VERSION @"1.0.0"

static NSDictionary *zenmineBundledPackages(void)
{
    static NSDictionary *bundledPackages = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        bundledPackages = @{
            @"libkrw0-dopamine" : LIBKRW_DOPAMINE_BUNDLED_VERSION,
            @"libroot-dopamine" : LIBROOT_DOPAMINE_BUNDLED_VERSION,
            @"dopamine-basebin-link" : BASEBIN_LINK_BUNDLED_VERSION,
            @"launchctl" : LAUNCHCTL_BUNDLED_VERSION,
            @"com.zenmine.pl27settings" : PL27_SETTINGS_BUNDLED_VERSION,
        };
    });
    return bundledPackages;
}

static uid_t zm_lookup_apt_uid(void)
{
    struct passwd *pw = getpwnam("_apt");
    return pw ? pw->pw_uid : (uid_t)1001;
}

static BOOL zm_repair_dir_tree(NSString *dirPath,
                               uid_t uid,
                               gid_t gid,
                               mode_t dirMode,
                               mode_t fileMode,
                               BOOL createIfMissing,
                               BOOL recursive,
                               BOOL required,
                               int depth,
                               NSError **errorOut)
{
    if (!dirPath.length || depth > 8) return YES;

    NSFileManager *fm = [NSFileManager defaultManager];
    const char *cpath = dirPath.fileSystemRepresentation;
    struct stat st;
    if (lstat(cpath, &st) != 0) {
        if (!createIfMissing) return YES;
        NSError *mkErr = nil;
        if (![fm createDirectoryAtPath:dirPath withIntermediateDirectories:YES attributes:nil error:&mkErr]) {
            if (required && errorOut) *errorOut = mkErr;
            return !required;
        }
        if (lstat(cpath, &st) != 0) return !required;
    }

    if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
        return YES;
    }

    if (chown(cpath, uid, gid) != 0 && required) {
        if (errorOut) {
            *errorOut = [NSError errorWithDomain:NSPOSIXErrorDomain code:errno
                                        userInfo:@{NSLocalizedDescriptionKey:
                                            [NSString stringWithFormat:@"chown failed for %@: %s", dirPath, strerror(errno)]}];
        }
        return NO;
    }
    if (chmod(cpath, dirMode) != 0 && required) {
        if (errorOut) {
            *errorOut = [NSError errorWithDomain:NSPOSIXErrorDomain code:errno
                                        userInfo:@{NSLocalizedDescriptionKey:
                                            [NSString stringWithFormat:@"chmod failed for %@: %s", dirPath, strerror(errno)]}];
        }
        return NO;
    }

    NSError *listErr = nil;
    NSArray<NSString *> *entries = [fm contentsOfDirectoryAtPath:dirPath error:&listErr];
    if (!entries) {
        if (required && errorOut) *errorOut = listErr;
        return !required;
    }

    for (NSString *name in entries) {
        NSString *childPath = [dirPath stringByAppendingPathComponent:name];
        const char *childCPath = childPath.fileSystemRepresentation;
        struct stat childSt;
        if (lstat(childCPath, &childSt) != 0) continue;
        if (S_ISLNK(childSt.st_mode)) continue;

        if (S_ISREG(childSt.st_mode)) {
            mode_t targetMode = [name isEqualToString:@"lock"] ? (mode_t)0664 : fileMode;
            if (chown(childCPath, uid, gid) != 0 && required) {
                if (errorOut) {
                    *errorOut = [NSError errorWithDomain:NSPOSIXErrorDomain code:errno
                                                userInfo:@{NSLocalizedDescriptionKey:
                                                    [NSString stringWithFormat:@"chown failed for %@: %s", childPath, strerror(errno)]}];
                }
                return NO;
            }
            if (chmod(childCPath, targetMode) != 0 && required) {
                if (errorOut) {
                    *errorOut = [NSError errorWithDomain:NSPOSIXErrorDomain code:errno
                                                userInfo:@{NSLocalizedDescriptionKey:
                                                    [NSString stringWithFormat:@"chmod failed for %@: %s", childPath, strerror(errno)]}];
                }
                return NO;
            }
        } else if (S_ISDIR(childSt.st_mode) && recursive) {
            if (!zm_repair_dir_tree(childPath, uid, gid, dirMode, fileMode, NO, YES, required, depth + 1, errorOut)) {
                return NO;
            }
        }
    }
    return YES;
}

static int set_sileo_file_permissions(const char *path, mode_t mode)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    struct stat st;
    int result = fstat(fd, &st);
    if (result == 0 && !S_ISREG(st.st_mode)) {
        errno = EINVAL;
        result = -1;
    }
    if (result == 0) result = fchown(fd, 0, 0);
    // chown clears setuid, so mode must be applied after ownership.
    if (result == 0) result = fchmod(fd, mode);
    if (result == 0) result = fstat(fd, &st);
    if (result == 0 && (st.st_uid != 0 || st.st_gid != 0 || (st.st_mode & 07777) != mode)) {
        errno = EPERM;
        result = -1;
    }
    int savedErrno = errno;
    close(fd);
    errno = savedErrno;
    return result;
}

typedef NS_ENUM(NSInteger, SileoBinaryState) {
    SileoBinaryUnknown,
    SileoBinaryStock,
    SileoBinaryPatched,
};

static SileoBinaryState sileo_binary_state(const char *path)
{
    // Accept the exact package binary and the ad hoc CodeDirectory form iOS
    // creates when launching it. The patched executable has the same two forms.
    static const unsigned char stock[][CC_SHA256_DIGEST_LENGTH] = {
        // Binary in the bundled Debian package.
        {0x90, 0xfe, 0x89, 0x71, 0xb8, 0xe9, 0xb6, 0xf0,
         0xac, 0xef, 0xc2, 0x68, 0x24, 0xea, 0x50, 0xc5,
         0x69, 0x99, 0x5d, 0x67, 0x98, 0x1e, 0x6a, 0x1b,
         0xc0, 0x68, 0xc5, 0x15, 0x64, 0x15, 0x35, 0x52},
        // The same executable after the installed CodeDirectory was marked ad hoc.
        {0x5f, 0xab, 0x8f, 0xdc, 0x8a, 0x59, 0xfa, 0x6d,
         0x4d, 0x21, 0xf4, 0xe9, 0x4b, 0x4c, 0xad, 0x20,
         0xb6, 0x75, 0xa5, 0x21, 0xda, 0x49, 0x40, 0xef,
         0x65, 0x44, 0xd5, 0x65, 0xb5, 0x49, 0x34, 0x16},
    };
    static const unsigned char patched[][CC_SHA256_DIGEST_LENGTH] = {
        // Bundled, signed replacement.
        {0x0c, 0x0f, 0xe0, 0x4c, 0x9c, 0xdd, 0x07, 0xfc,
         0xc8, 0x9b, 0xec, 0xa5, 0x42, 0x01, 0x21, 0xf9,
         0x25, 0x73, 0x94, 0x1b, 0xb0, 0xe6, 0x70, 0xd7,
         0x51, 0x25, 0xa3, 0x40, 0x00, 0x8d, 0xff, 0x87},
        // The replacement after the installed CodeDirectory is marked ad hoc.
        {0xef, 0xcd, 0xac, 0x2f, 0xe2, 0x62, 0x46, 0x05,
         0xbc, 0xe1, 0xd2, 0xc0, 0xe7, 0x81, 0xf2, 0x30,
         0x95, 0x03, 0x3b, 0x4c, 0x63, 0xfe, 0x65, 0xc7,
         0x3e, 0x2f, 0xe7, 0x40, 0x7e, 0xf2, 0xd0, 0x75},
    };
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return SileoBinaryUnknown;
    struct stat st;
    BOOL valid = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
                 (st.st_size == 4539872 || st.st_size == 4517744);
    void *bytes = valid ? mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0) : MAP_FAILED;
    close(fd);
    if (bytes == MAP_FAILED) return SileoBinaryUnknown;
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(bytes, (CC_LONG)st.st_size, digest);
    munmap(bytes, (size_t)st.st_size);
    for (size_t i = 0; i < sizeof stock / sizeof stock[0]; i++) {
        if (memcmp(digest, stock[i], sizeof stock[i]) == 0) return SileoBinaryStock;
    }
    for (size_t i = 0; i < sizeof patched / sizeof patched[0]; i++) {
        if (memcmp(digest, patched[i], sizeof patched[i]) == 0) return SileoBinaryPatched;
    }
    return SileoBinaryUnknown;
}

struct hfs_mount_args {
    char    *fspec;
    uid_t    hfs_uid;        /* uid that owns hfs files (standard HFS only) */
    gid_t    hfs_gid;        /* gid that owns hfs files (standard HFS only) */
    mode_t    hfs_mask;        /* mask to be applied for hfs perms  (standard HFS only) */
    uint32_t hfs_encoding;        /* encoding for this volume (standard HFS only) */
    struct    timezone hfs_timezone;    /* user time zone info (standard HFS only) */
    int        flags;            /* mounting flags, see below */
    int     journal_tbuffer_size;   /* size in bytes of the journal transaction buffer */
    int        journal_flags;          /* flags to pass to journal_open/create */
    int        journal_disable;        /* don't use journaling (potentially dangerous) */
};

NSString *const bootstrapErrorDomain = @"BootstrapErrorDomain";

extern char **environ;

// Spawn a tool, mark it trusted (same as exec_cmd_trusted) and wait at most
// timeoutSeconds for it to exit, killing it on timeout. Returns the raw wait
// status (0 = success), the spawn error, or -2 on timeout.
static int DOTimedTool(NSString *toolPath, NSArray<NSString *> *args, double timeoutSeconds)
{
    jbclient_trust_file_by_path(toolPath.fileSystemRepresentation);
    const char *argv[args.count + 2];
    argv[0] = toolPath.fileSystemRepresentation;
    for (NSUInteger i = 0; i < args.count; i++) argv[i + 1] = args[i].UTF8String;
    argv[args.count + 1] = NULL;

    pid_t pid = 0;
    int spawnError = posix_spawn(&pid, argv[0], NULL, NULL, (char *const *)argv, environ);
    if (spawnError != 0) return spawnError;

    double waited = 0.0;
    int status = 0;
    while (waited < timeoutSeconds) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) return status;
        if (w == -1) return -1;
        usleep(50000);
        waited += 0.05;
    }
    printf("[Trollinstaller Terminus] %s timed out after %.0fs, killing pid %d\n",
           toolPath.UTF8String, timeoutSeconds, pid);
    kill(pid, SIGKILL);
    return -2;
}

@implementation DOBootstrapper

- (instancetype)init
{
    self = [super init];
    if (self) {
        /*NSURLSessionConfiguration *config = [NSURLSessionConfiguration backgroundSessionConfigurationWithIdentifier:@"com.opa334.bootstrapper.background-session"];
        _urlSession = [NSURLSession sessionWithConfiguration:config delegate:self delegateQueue:nil];*/
    }
    return self;
}

- (NSError *)extractTar:(NSString *)tarPath toPath:(NSString *)destinationPath
{
    int r = libarchive_unarchive(tarPath.fileSystemRepresentation, destinationPath.fileSystemRepresentation);
    if (r != 0) {
        return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedExtracting userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"libarchive returned %d", r]}];
    }
    return nil;
}

- (BOOL)deleteSymlinkAtPath:(NSString *)path error:(NSError **)error
{
    NSDictionary<NSFileAttributeKey, id> *attributes = [[NSFileManager defaultManager] attributesOfItemAtPath:path error:error];
    if (!attributes) return YES;
    if (attributes[NSFileType] == NSFileTypeSymbolicLink) {
        return [[NSFileManager defaultManager] removeItemAtPath:path error:error];
    }
    return NO;
}

- (BOOL)fileOrSymlinkExistsAtPath:(NSString *)path
{
    if ([[NSFileManager defaultManager] fileExistsAtPath:path]) return YES;
    
    NSDictionary<NSFileAttributeKey, id> *attributes = [[NSFileManager defaultManager] attributesOfItemAtPath:path error:nil];
    if (attributes) {
        if (attributes[NSFileType] == NSFileTypeSymbolicLink) {
            return YES;
        }
    }
    
    return NO;
}

- (NSError *)createSymlinkAtPath:(NSString *)path toPath:(NSString *)destinationPath createIntermediateDirectories:(BOOL)createIntermediate
{
    NSError *error;
    NSString *parentPath = [path stringByDeletingLastPathComponent];
    if (![[NSFileManager defaultManager] fileExistsAtPath:parentPath]) {
        if (!createIntermediate) return [NSError errorWithDomain:bootstrapErrorDomain code:-1 userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed create %@->%@ symlink: Parent dir does not exists", path, destinationPath]}];
        if (![[NSFileManager defaultManager] createDirectoryAtPath:parentPath withIntermediateDirectories:YES attributes:nil error:&error]) return error;
    }
    
    [[NSFileManager defaultManager] createSymbolicLinkAtPath:path withDestinationPath:destinationPath error:&error];
    return error;
}

- (BOOL)isPrivatePrebootMountedWritable
{
    struct statfs ppStfs;
    statfs([[DOEnvironmentManager sharedManager] privatePrebootPath].fileSystemRepresentation, &ppStfs);
    return !(ppStfs.f_flags & MNT_RDONLY);
}

- (int)remountPrivatePrebootWritable:(BOOL)writable
{
    const char *ppPath = [[DOEnvironmentManager sharedManager] privatePrebootPath].fileSystemRepresentation;

    struct statfs ppStfs;
    int r = statfs(ppPath, &ppStfs);
    if (r != 0) return r;
    
    uint32_t flags = MNT_UPDATE;
    if (!writable) {
        flags |= MNT_RDONLY;
    }
    struct hfs_mount_args mntargs =
    {
        .fspec = ppStfs.f_mntfromname,
        .hfs_mask = 0,
    };
    return mount("apfs", ppPath, flags, &mntargs);
}

- (NSError *)ensurePrivatePrebootIsWritable
{
    if (![self isPrivatePrebootMountedWritable]) {
        int r = [self remountPrivatePrebootWritable:YES];
        if (r != 0) {
            return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedRemount userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Remounting /private/preboot as writable failed with error: %s", strerror(errno)]}];
        }
    }
    return nil;
}

- (void)fixupPathPermissions
{
    // Ensure the following paths are owned by root:wheel and have permissions of 755:
    // /private
    // /private/preboot
    // /private/preboot/UUID
    // /private/preboot/UUID/dopamine-<UUID>
    // /private/preboot/UUID/dopamine-<UUID>/procursus

    NSString *tmpPath = JBROOT_PATH(@"/");
    while (![tmpPath isEqualToString:@"/"]) {
        struct stat s;
        stat(tmpPath.fileSystemRepresentation, &s);
        if (s.st_uid != 0 || s.st_gid != 0) {
            chown(tmpPath.fileSystemRepresentation, 0, 0);
        }
        if ((s.st_mode & S_IRWXU) != 0755) {
            chmod(tmpPath.fileSystemRepresentation, 0755);
        }
        tmpPath = [tmpPath stringByDeletingLastPathComponent];
    }
}

- (void)patchBasebinDaemonPlist:(NSString *)plistPath
{
    NSMutableDictionary *plistDict = [NSMutableDictionary dictionaryWithContentsOfFile:plistPath];
    if (plistDict) {
        bool madeChanges = NO;
        NSMutableArray *programArguments = ((NSArray *)plistDict[@"ProgramArguments"]).mutableCopy;
        for (NSString *argument in [programArguments reverseObjectEnumerator]) {
            if ([argument containsString:@"@JBROOT@"]) {
                programArguments[[programArguments indexOfObject:argument]] = [argument stringByReplacingOccurrencesOfString:@"@JBROOT@" withString:JBROOT_PATH(@"/")];
                madeChanges = YES;
            }
        }
        if (madeChanges) {
            plistDict[@"ProgramArguments"] = programArguments.copy;
            [plistDict writeToFile:plistPath atomically:NO];
        }
    }
}

- (void)patchBasebinDaemonPlists
{
    NSURL *basebinDaemonsURL = [NSURL fileURLWithPath:JBROOT_PATH(@"/basebin/LaunchDaemons")];
    for (NSURL *basebinDaemonURL in [[NSFileManager defaultManager] contentsOfDirectoryAtURL:basebinDaemonsURL includingPropertiesForKeys:nil options:0 error:nil]) {
        [self patchBasebinDaemonPlist:basebinDaemonURL.path];
    }
}

- (NSString *)bootstrapVersion
{
    uint64_t cfver = (((uint64_t)kCFCoreFoundationVersionNumber / 100) * 100);
    if (cfver >= 2000) {
        return @"1900";
    }
    return [NSString stringWithFormat:@"%llu", cfver];
}

- (NSURL *)bootstrapURL
{
    return [NSURL URLWithString:[NSString stringWithFormat:@"https://apt.procurs.us/bootstraps/%@/bootstrap-ssh-iphoneos-arm64.tar.zst", [self bootstrapVersion]]];
}

/*- (void)downloadBootstrapWithCompletion:(void (^)(NSString *path, NSError *error))completion
{
    NSURL *bootstrapURL = [self bootstrapURL];
    if (!bootstrapURL) {
        completion(nil, [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedToGetURL userInfo:@{NSLocalizedDescriptionKey : @"Failed to obtain bootstrap URL"}]);
        return;
    }
    
    _downloadCompletionBlock = ^(NSURL * _Nullable location, NSError * _Nullable error) {
        NSError *ourError;
        if (error) {
            ourError = [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedToDownload userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed to download bootstrap: %@", error.localizedDescription]}];
        }
        completion(location.path, ourError);
    };
    
    _bootstrapDownloadTask = [_urlSession downloadTaskWithURL:bootstrapURL];
    [_bootstrapDownloadTask resume];
}*/

- (void)extractBootstrap:(NSString *)path withCompletion:(void (^)(NSError *))completion
{
    NSString *bootstrapTar = [@"/var/tmp" stringByAppendingPathComponent:@"bootstrap.tar"];
    NSError *decompressionError = [self decompressZstd:path toTar:bootstrapTar];
    if (decompressionError) {
        completion(decompressionError);
        return;
    }
    
    decompressionError = [self extractTar:bootstrapTar toPath:@"/"];
    if (decompressionError) {
        completion(decompressionError);
        return;
    }
    
    [[NSData data] writeToFile:JBROOT_PATH(@"/.installed_dopamine") atomically:YES];
    completion(nil);
}

- (NSError *)updateVarJbSymlink
{
    // Remove /var/jb as it might be wrong
    NSError *error;
    if (![self deleteSymlinkAtPath:@"/var/jb" error:&error]) {
        if ([[NSFileManager defaultManager] fileExistsAtPath:@"/var/jb"]) {
            if (![[NSFileManager defaultManager] removeItemAtPath:@"/var/jb" error:&error]) {
                return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedReplacing userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Removing /var/jb directory failed with error: %@", error]}];
            }
        }
        else {
            return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedReplacing userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Removing /var/jb symlink failed with error: %@", error]}];
        }
    }

    return [self createSymlinkAtPath:@"/var/jb" toPath:JBROOT_PATH(@"/") createIntermediateDirectories:YES];;
}

- (void)prepareBootstrapWithCompletion:(void (^)(NSError *))completion
{
    [[DOUIManager sharedInstance] sendLog:@"Updating BaseBin" debug:NO];

    // Ensure /private/preboot is mounted writable (Not writable by default on iOS <=15)
    NSError *error = [self ensurePrivatePrebootIsWritable];
    if (error) {
        completion(error);
        return;
    }
    
    [self fixupPathPermissions];
    
    // Clean up xinaA15 v1 leftovers if desired
    if (![[NSFileManager defaultManager] fileExistsAtPath:@"/var/.keep_symlinks"]) {
        NSArray *xinaLeftoverSymlinks = @[
            @"/var/alternatives",
            @"/var/ap",
            @"/var/apt",
            @"/var/bin",
            @"/var/bzip2",
            @"/var/cache",
            @"/var/dpkg",
            @"/var/etc",
            @"/var/gzip",
            @"/var/lib",
            @"/var/Lib",
            @"/var/libexec",
            @"/var/Library",
            @"/var/LIY",
            @"/var/Liy",
            @"/var/local",
            @"/var/newuser",
            @"/var/profile",
            @"/var/sbin",
            @"/var/suid_profile",
            @"/var/sh",
            @"/var/sy",
            @"/var/share",
            @"/var/ssh",
            @"/var/sudo_logsrvd.conf",
            @"/var/suid_profile",
            @"/var/sy",
            @"/var/usr",
            @"/var/zlogin",
            @"/var/zlogout",
            @"/var/zprofile",
            @"/var/zshenv",
            @"/var/zshrc",
            @"/var/log/dpkg",
            @"/var/log/apt",
        ];
        NSArray *xinaLeftoverFiles = @[
            @"/var/lib",
            @"/var/master.passwd"
        ];
        
        for (NSString *xinaLeftoverSymlink in xinaLeftoverSymlinks) {
            [self deleteSymlinkAtPath:xinaLeftoverSymlink error:nil];
        }
        
        for (NSString *xinaLeftoverFile in xinaLeftoverFiles) {
            if ([[NSFileManager defaultManager] fileExistsAtPath:xinaLeftoverFile]) {
                [[NSFileManager defaultManager] removeItemAtPath:xinaLeftoverFile error:nil];
            }
        }
    }
    
    NSString *basebinPath = JBROOT_PATH(@"/basebin");
    NSString *installedPath = JBROOT_PATH(@"/.installed_dopamine");
    error = [self updateVarJbSymlink];
    if (error) {
        completion(error);
        return;
    }
    
    if ([[NSFileManager defaultManager] fileExistsAtPath:basebinPath]) {
        if (![[NSFileManager defaultManager] removeItemAtPath:basebinPath error:&error]) {
            BOOL recovered = NO;

            NSString *corruptedFilePath = JBROOT_PATH(@"/basebin/gen/dyld.old");
            if ([[NSFileManager defaultManager] fileExistsAtPath:corruptedFilePath]) {
                if (![[NSFileManager defaultManager] removeItemAtPath:corruptedFilePath error:nil]) {
                    // Try to recover from file system corruption
                    // In Dopamine 3.0 - 3.0.6 there was an OOB kwritebuf in jbupdate that could cause a panic
                    // This would sometimes leave /var/jb/basebin/gen/dyld.old behind in a corrupted state
                    // We cannot delete this file unfortunately, but we can move it

                    NSString *activePrebootPath = [[DOEnvironmentManager sharedManager] activePrebootPath];

                    NSString *characterSet = @"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
                    NSUInteger stringLen = 6;
                    NSMutableString *randomString = [NSMutableString stringWithCapacity:stringLen];
                    for (NSUInteger i = 0; i < stringLen; i++) {
                        NSUInteger randomIndex = arc4random_uniform((uint32_t)[characterSet length]);
                        unichar randomCharacter = [characterSet characterAtIndex:randomIndex];
                        [randomString appendFormat:@"%C", randomCharacter];
                    }

                    NSString *orphanedName = [NSString stringWithFormat:@"orphaned-%@", randomString];
                    NSString *orphanedPath = [activePrebootPath stringByAppendingPathComponent:orphanedName];
                    [[NSFileManager defaultManager] moveItemAtPath:corruptedFilePath toPath:orphanedPath error:nil];

                    if ([[NSFileManager defaultManager] removeItemAtPath:basebinPath error:&error]) {
                        // If now that the file is moved, we can remove the basebin dir, consider the issue solved
                        recovered = YES;
                        error = nil;
                    }
                }
            }

            if (!recovered) {
                completion([NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedExtracting userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed deleting existing basebin file with error: %@", error.localizedDescription]}]);
                return;
            }
        }
    }
    error = [self extractTar:[[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"basebin.tar"] toPath:JBROOT_PATH(@"/")];
    if (error) {
        completion(error);
        return;
    }
    [self patchBasebinDaemonPlists];
    
    void (^bootstrapFinishedCompletion)(NSError *) = ^(NSError *error){
        if (error) {
            completion(error);
            return;
        }
        
        NSString *sourcesPath = JBROOT_PATH(@"/etc/apt/sources.list.d/default.sources");
        if (![[NSFileManager defaultManager] fileExistsAtPath:sourcesPath]) {
            NSString *defaultSources = @"Types: deb\n"
                @"URIs: https://repo.chariz.com/\n"
                @"Suites: ./\n"
                @"Components:\n"
                @"\n"
                @"Types: deb\n"
                @"URIs: https://havoc.app/\n"
                @"Suites: ./\n"
                @"Components:\n"
                @"\n"
                @"Types: deb\n"
                @"URIs: https://ellekit.space/\n"
                @"Suites: ./\n"
                @"Components:\n";
            NSError *sourcesError = nil;
            if (![defaultSources writeToFile:sourcesPath atomically:YES
                                      encoding:NSUTF8StringEncoding error:&sourcesError]) {
                completion([NSError errorWithDomain:bootstrapErrorDomain
                                               code:BootstrapErrorCodeFailedFinalising
                                           userInfo:@{NSLocalizedDescriptionKey:
                                               [NSString stringWithFormat:@"Failed writing APT sources: %@", sourcesError.localizedDescription]}]);
                return;
            }
        }
        
        NSString *mobilePreferencesPath = JBROOT_PATH(@"/var/mobile/Library/Preferences");
        if (![[NSFileManager defaultManager] fileExistsAtPath:mobilePreferencesPath]) {
            NSDictionary<NSFileAttributeKey, id> *attributes = @{
                NSFilePosixPermissions : @0755,
                NSFileOwnerAccountID : @501,
                NSFileGroupOwnerAccountID : @501,
            };
            [[NSFileManager defaultManager] createDirectoryAtPath:mobilePreferencesPath withIntermediateDirectories:YES attributes:attributes error:nil];
        }
        
        JBFixMobilePermissions();

        completion(nil);
    };
    
    
    BOOL needsBootstrap = ![[NSFileManager defaultManager] fileExistsAtPath:installedPath];
    if (needsBootstrap) {
        // First, wipe any existing content that's not basebin
        for (NSURL *subItemURL in [[NSFileManager defaultManager] contentsOfDirectoryAtURL:[NSURL fileURLWithPath:JBROOT_PATH(@"/")] includingPropertiesForKeys:nil options:0 error:nil]) {
            if (![subItemURL.lastPathComponent isEqualToString:@"basebin"]) {
                [[NSFileManager defaultManager] removeItemAtURL:subItemURL error:nil];
            }
        }
        
        /*void (^bootstrapDownloadCompletion)(NSString *, NSError *) = ^(NSString *path, NSError *error) {
            if (error) {
                completion(error);
                return;
            }
            [self extractBootstrap:path withCompletion:bootstrapFinishedCompletion];
        };*/
        
        [[DOUIManager sharedInstance] sendLog:@"Extracting Bootstrap" debug:NO];

        NSString *bootstrapZstdPath = [NSString stringWithFormat:@"%@/bootstrap_%@.tar.zst", [NSBundle mainBundle].bundlePath, [self bootstrapVersion]];
        [self extractBootstrap:bootstrapZstdPath withCompletion:bootstrapFinishedCompletion];

        /*NSString *documentsCandidate = @"/var/mobile/Documents/bootstrap.tar.zstd";
        NSString *bundleCandidate = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"bootstrap.tar.zstd"];
        // Check if the user provided a bootstrap
        if ([[NSFileManager defaultManager] fileExistsAtPath:documentsCandidate]) {
            bootstrapDownloadCompletion(documentsCandidate, nil);
        }
        else if ([[NSFileManager defaultManager] fileExistsAtPath:bundleCandidate]) {
            bootstrapDownloadCompletion(bundleCandidate, nil);
        }
        else {
            [[DOUIManager sharedInstance] sendLog:@"Downloading Bootstrap" debug:NO];
            [self downloadBootstrapWithCompletion:bootstrapDownloadCompletion];
        }*/
    }
    else {
        bootstrapFinishedCompletion(nil);
    }
}

- (int)installPackage:(NSString *)packagePath
{
    if (getuid() == 0) {
        return exec_cmd_trusted(JBROOT_PATH("/usr/bin/dpkg"), "-i", packagePath.fileSystemRepresentation, NULL);
    }
    else {
        // idk why but waitpid sometimes fails and this returns -1, so we just ignore the return value
        exec_cmd(JBROOT_PATH("/basebin/jbctl"), "internal", "install_pkg", packagePath.fileSystemRepresentation, NULL);
        return 0;
    }
}

- (int)uninstallPackageWithIdentifier:(NSString *)identifier
{
    return exec_cmd_trusted(JBROOT_PATH("/usr/bin/dpkg"), "-r", identifier.UTF8String, NULL);
}

- (NSString *)installedVersionForPackageWithIdentifier:(NSString *)identifier
{
    NSString *dpkgStatus = [NSString stringWithContentsOfFile:JBROOT_PATH(@"/var/lib/dpkg/status") encoding:NSUTF8StringEncoding error:nil];
    NSString *packageStartLine = [NSString stringWithFormat:@"Package: %@", identifier];
    
    NSArray *packageInfos = [dpkgStatus componentsSeparatedByString:@"\n\n"];
    for (NSString *packageInfo in packageInfos) {
        if ([packageInfo hasPrefix:packageStartLine]) {
            __block NSString *version = nil;
            [packageInfo enumerateLinesUsingBlock:^(NSString * _Nonnull line, BOOL * _Nonnull stop) {
                if ([line hasPrefix:@"Version: "]) {
                    version = [line substringFromIndex:9];
                }
            }];
            return version;
        }
    }
    return nil;
}

- (NSError *)installPackageManagers
{
    NSArray *enabledPackageManagers = [[DOUIManager sharedInstance] enabledPackageManagers];
    for (NSDictionary *packageManagerDict in enabledPackageManagers) {
        NSString *path = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:packageManagerDict[@"Package"]];
        NSString *name = packageManagerDict[@"Display Name"];
        int r = [self installPackage:path];
        if (r != 0) {
            return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed to install %@: %d\n", name, r]}];
        }
    }
    return nil;
}

- (BOOL)shouldInstallPackage:(NSString *)identifier
{
    NSString *bundledVersion = zenmineBundledPackages()[identifier];
    if (!bundledVersion) return NO;
    
    NSString *installedVersion = [self installedVersionForPackageWithIdentifier:identifier];
    if (!installedVersion) return YES;
    
    return [installedVersion numericalVersionRepresentation] < [bundledVersion numericalVersionRepresentation];
}

- (NSError *)repairSileoRootHelper
{
    // The replacement is built for this exact helper layout. Leave later
    // Sileo versions to their own package scripts.
    if (![[self installedVersionForPackageWithIdentifier:@"org.coolstar.sileo"] isEqualToString:@"2.5.1"]) return nil;
    NSString *helperPath = JBROOT_PATH(@"/Applications/Sileo.app/giveMeRoot");
    NSFileManager *fileManager = [NSFileManager defaultManager];
    if (![fileManager fileExistsAtPath:helperPath]) return nil;

    // Sileo 2.5.1 checks /Applications/Sileo.app/Sileo in giveMeRoot. On a
    // rootless install that path is on the sealed system volume, so its
    // parent-process check cannot begin. The bundled helper changes only
    // that path; its parent validation and entitlements are preserved.
    NSString *fixedPath = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"giveMeRoot-sileo-fixed.bin"];
    NSError *error = nil;
    if (![fileManager contentsEqualAtPath:helperPath andPath:fixedPath]) {
        NSString *stagingPath = [helperPath stringByAppendingFormat:@".dopamine-%d", getpid()];
        [fileManager removeItemAtPath:stagingPath error:nil];
        if (![fileManager copyItemAtPath:fixedPath toPath:stagingPath error:&error]) {
            [fileManager removeItemAtPath:stagingPath error:nil];
            return error;
        }
        if (set_sileo_file_permissions(stagingPath.fileSystemRepresentation, 04755) != 0) {
            int savedErrno = errno;
            [fileManager removeItemAtPath:stagingPath error:nil];
            return [NSError errorWithDomain:NSPOSIXErrorDomain code:savedErrno
                                   userInfo:@{NSLocalizedDescriptionKey: @"Failed preparing Sileo root helper permissions"}];
        }
        if (rename(stagingPath.fileSystemRepresentation, helperPath.fileSystemRepresentation) != 0) {
            int savedErrno = errno;
            [fileManager removeItemAtPath:stagingPath error:nil];
            return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising
                                   userInfo:@{NSLocalizedDescriptionKey:
                                       [NSString stringWithFormat:@"Failed replacing Sileo root helper: %s", strerror(savedErrno)]}];
        }
    }
    if (set_sileo_file_permissions(helperPath.fileSystemRepresentation, 04755) != 0) {
        return [NSError errorWithDomain:NSPOSIXErrorDomain code:errno
                               userInfo:@{NSLocalizedDescriptionKey: @"Failed setting Sileo root helper permissions"}];
    }

    cdhash_t *cdhashes = NULL;
    uint32_t count = 0;
    file_collect_untrusted_cdhashes_by_path(helperPath.fileSystemRepresentation, &cdhashes, &count);
    if (count > 1 || (count == 1 && !cdhashes)) {
        free(cdhashes);
        return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising
                               userInfo:@{NSLocalizedDescriptionKey: @"Invalid Sileo root helper signature"}];
    }
    int trustResult = count == 1 ? jb_trustcache_add_cdhashes(cdhashes, 1) : 0;
    free(cdhashes);
    if (trustResult != 0) {
        return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising
                               userInfo:@{NSLocalizedDescriptionKey:
                                   [NSString stringWithFormat:@"Failed trusting Sileo root helper: %d", trustResult]}];
    }
    return nil;
}

- (NSError *)repairSileoExecutable
{
    if (![[self installedVersionForPackageWithIdentifier:@"org.coolstar.sileo"] isEqualToString:@"2.5.1"]) return nil;
    NSString *sileoPath = JBROOT_PATH(@"/Applications/Sileo.app/Sileo");
    NSFileManager *fileManager = [NSFileManager defaultManager];
    if (![fileManager fileExistsAtPath:sileoPath]) return nil;

    // Sileo 2.5.1 uses a root persona on iOS 13+, but this build's persona
    // spawn fails with EPERM on iOS 27. These two instruction changes select
    // Sileo's existing giveMeRoot path for APT and other root commands.
    NSString *fixedPath = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"sileo-persona-fixed.bin"];
    NSError *error = nil;
    SileoBinaryState state = sileo_binary_state(sileoPath.fileSystemRepresentation);
    if (state == SileoBinaryUnknown) {
        [[DOUIManager sharedInstance] sendLog:@"Skipping unsupported Sileo executable" debug:YES];
        return nil;
    }
    if (state == SileoBinaryStock) {
        if (sileo_binary_state(fixedPath.fileSystemRepresentation) != SileoBinaryPatched) {
            return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising
                                   userInfo:@{NSLocalizedDescriptionKey: @"Invalid bundled Sileo executable"}];
        }
        NSString *stagingPath = [sileoPath stringByAppendingFormat:@".dopamine-%d", getpid()];
        [fileManager removeItemAtPath:stagingPath error:nil];
        if (![fileManager copyItemAtPath:fixedPath toPath:stagingPath error:&error]) {
            [fileManager removeItemAtPath:stagingPath error:nil];
            return error;
        }
        if (set_sileo_file_permissions(stagingPath.fileSystemRepresentation, 0755) != 0) {
            int savedErrno = errno;
            [fileManager removeItemAtPath:stagingPath error:nil];
            return [NSError errorWithDomain:NSPOSIXErrorDomain code:savedErrno
                                   userInfo:@{NSLocalizedDescriptionKey: @"Failed preparing Sileo executable permissions"}];
        }
        if (rename(stagingPath.fileSystemRepresentation, sileoPath.fileSystemRepresentation) != 0) {
            int savedErrno = errno;
            [fileManager removeItemAtPath:stagingPath error:nil];
            return [NSError errorWithDomain:NSPOSIXErrorDomain code:savedErrno
                                   userInfo:@{NSLocalizedDescriptionKey: @"Failed replacing Sileo executable"}];
        }
    }
    if (set_sileo_file_permissions(sileoPath.fileSystemRepresentation, 0755) != 0) {
        return [NSError errorWithDomain:NSPOSIXErrorDomain code:errno
                               userInfo:@{NSLocalizedDescriptionKey: @"Failed setting Sileo executable permissions"}];
    }

    cdhash_t *cdhashes = NULL;
    uint32_t count = 0;
    file_collect_untrusted_cdhashes_by_path(sileoPath.fileSystemRepresentation, &cdhashes, &count);
    if (count > 1 || (count == 1 && !cdhashes)) {
        free(cdhashes);
        return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising
                               userInfo:@{NSLocalizedDescriptionKey: @"Invalid Sileo executable signature"}];
    }
    int trustResult = count == 1 ? jb_trustcache_add_cdhashes(cdhashes, 1) : 0;
    free(cdhashes);
    if (trustResult != 0) {
        return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising
                               userInfo:@{NSLocalizedDescriptionKey: @"Failed trusting Sileo executable"}];
    }
    return nil;
}

- (NSError *)repairTrollStoreLite
{
    // TrollStore Lite ships as a rootless .deb (var/jb/Applications/TrollStoreLite.app).
    // On iOS 27 SPTM only lets its ad-hoc signed binaries run after their cdhashes
    // are in the jailbreak trust cache, so add them the same way Sileo does.
    NSString *appPath = JBROOT_PATH(@"/Applications/TrollStoreLite.app");
    NSFileManager *fileManager = [NSFileManager defaultManager];
    if (![fileManager fileExistsAtPath:appPath]) return nil;

    NSArray<NSString *> *executables = @[
        [appPath stringByAppendingPathComponent:@"TrollStoreLite"],
        [appPath stringByAppendingPathComponent:@"trollstorehelper"],
    ];
    for (NSString *executablePath in executables) {
        if (![fileManager fileExistsAtPath:executablePath]) continue;
        chown(executablePath.fileSystemRepresentation, 0, 0);
        if (set_sileo_file_permissions(executablePath.fileSystemRepresentation, 0755) != 0) {
            return [NSError errorWithDomain:NSPOSIXErrorDomain code:errno
                                   userInfo:@{NSLocalizedDescriptionKey: @"Failed setting TrollStore Lite permissions"}];
        }

        cdhash_t *cdhashes = NULL;
        uint32_t count = 0;
        file_collect_untrusted_cdhashes_by_path(executablePath.fileSystemRepresentation, &cdhashes, &count);
        if (count > 0 && cdhashes) {
            int trustResult = jb_trustcache_add_cdhashes(cdhashes, count);
            free(cdhashes);
            if (trustResult != 0) {
                return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising
                                       userInfo:@{NSLocalizedDescriptionKey:
                                           [NSString stringWithFormat:@"Failed trusting TrollStore Lite: %d", trustResult]}];
            }
        } else {
            free(cdhashes);
        }
    }
    return nil;
}

- (int)runUicacheForTrollStoreLite
{
    NSString *appPath = JBROOT_PATH(@"/Applications/TrollStoreLite.app");
    if (![[NSFileManager defaultManager] fileExistsAtPath:appPath]) return -1;
    int r = -1;
    for (int attempt = 0; attempt < 3; attempt++) {
        r = DOTimedTool(JBROOT_PATH(@"/usr/bin/uicache"), @[@"-p", appPath], 8.0);
        if (r == 0) break;
        usleep(400 * 1000);
    }
    if (r != 0) {
        r = DOTimedTool(JBROOT_PATH(@"/usr/bin/uicache"), @[@"-a"], 15.0);
    }
    return r;
}

- (void)registerTrollStoreLite
{
    if (![[NSFileManager defaultManager] fileExistsAtPath:JBROOT_PATH(@"/Applications/TrollStoreLite.app")]) return;
    [[DOUIManager sharedInstance] sendLog:@"Registering TrollStore Lite" debug:NO];
    exec_cmd_trusted(JBROOT_PATH("/usr/bin/killall"), "-9", "lsd", NULL);
    usleep(1500 * 1000);
    int r = [self runUicacheForTrollStoreLite];
    if (r != 0) {
        [[DOUIManager sharedInstance] sendLog:[NSString stringWithFormat:@"Warning: uicache returned %d", r] debug:NO];
    } else {
        [[DOUIManager sharedInstance] sendLog:@"TrollStore Lite Registered" debug:NO];
    }
}

- (NSError *)reinstallTrollStoreLite
{
    NSString *debPath = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"trollstorelite.deb"];
    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm fileExistsAtPath:debPath]) {
        return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising
                               userInfo:@{NSLocalizedDescriptionKey: @"TrollStore Lite package is missing from the app bundle"}];
    }
    [[DOUIManager sharedInstance] sendLog:@"Reinstalling TrollStore Lite" debug:NO];
    int r = [self installPackage:debPath];
    if (r != 0 && ![fm fileExistsAtPath:JBROOT_PATH(@"/Applications/TrollStoreLite.app/TrollStoreLite")]) {
        return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising
                               userInfo:@{NSLocalizedDescriptionKey: [NSString stringWithFormat:@"dpkg returned %d", r]}];
    }
    NSError *error = [self repairTrollStoreLite];
    if (error) return error;
    [self registerTrollStoreLite];
    return nil;
}

- (NSError *)removeTrollStoreLite
{
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *appPath = JBROOT_PATH(@"/Applications/TrollStoreLite.app");
    [[DOUIManager sharedInstance] sendLog:@"Removing TrollStore Lite" debug:NO];
    if ([fm fileExistsAtPath:appPath]) {
        NSError *removeError = nil;
        if (![fm removeItemAtPath:appPath error:&removeError]) return removeError;
    }
    NSArray<NSString *> *containers = [fm contentsOfDirectoryAtPath:@"/var/containers/Bundle/Application" error:nil];
    for (NSString *container in containers) {
        if (![container hasPrefix:@"TrollStoreLite-"]) continue;
        [fm removeItemAtPath:[@"/var/containers/Bundle/Application" stringByAppendingPathComponent:container] error:nil];
    }
    [self uninstallPackageWithIdentifier:@"com.opa334.trollstorelite"];
    exec_cmd_trusted(JBROOT_PATH("/usr/bin/killall"), "-9", "lsd", NULL);
    usleep(700 * 1000);
    exec_cmd_trusted(JBROOT_PATH("/usr/bin/uicache"), "-a", NULL);
    return nil;
}

- (NSError *)repairSileoAndAPTPermissions
{
    uid_t aptUid = zm_lookup_apt_uid();
    NSError *err = nil;

    // Ensure rootless mobile Library parents are traversable by mobile (501:501).
    NSArray<NSString *> *mobileParents = @[
        JBROOT_PATH(@"/var/mobile"),
        JBROOT_PATH(@"/var/mobile/Library"),
        JBROOT_PATH(@"/var/mobile/Library/Caches"),
    ];
    for (NSString *dir in mobileParents) {
        zm_repair_dir_tree(dir, 501, 501, 0755, 0644, YES, NO, NO, 0, nil);
    }

    // Sileo working directories & caches inside rootless jbroot.
    NSArray<NSString *> *sileoRootlessDirs = @[
        JBROOT_PATH(@"/var/mobile/Library/Sileo"),
        JBROOT_PATH(@"/var/mobile/Library/Sileo/Downloads"),
        JBROOT_PATH(@"/var/mobile/Library/Caches/Sileo"),
        JBROOT_PATH(@"/var/mobile/Library/Caches/Sileo/Database"),
        JBROOT_PATH(@"/var/mobile/Library/Caches/Sileo/Downloads"),
        JBROOT_PATH(@"/var/mobile/Library/Caches/Sileo/Networking"),
    ];
    for (NSString *dir in sileoRootlessDirs) {
        if (!zm_repair_dir_tree(dir, 501, 501, 0755, 0644, YES, YES, YES, 0, &err)) {
            return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising
                                   userInfo:@{NSLocalizedDescriptionKey:
                                       [NSString stringWithFormat:@"Failed preparing Sileo directory %@: %@", dir, err.localizedDescription ?: @"unknown"]}];
        }
    }

    // System /var/mobile Sileo caches (best-effort; do not abort bootstrap if container differs).
    NSArray<NSString *> *sileoSystemCaches = @[
        @"/var/mobile/Library/Caches/Sileo",
        @"/var/mobile/Library/Caches/Sileo/Downloads",
        @"/var/mobile/Library/Caches/org.coolstar.SileoStore",
    ];
    for (NSString *dir in sileoSystemCaches) {
        zm_repair_dir_tree(dir, 501, 501, 0755, 0644, YES, YES, NO, 0, nil);
    }

    // Sileo package lists mirror (required for Sileo running as mobile).
    NSString *sileoListsPath = JBROOT_PATH(@"/var/lib/apt/sileolists");
    if (!zm_repair_dir_tree(sileoListsPath, 501, 501, 0755, 0644, YES, YES, YES, 0, &err) ||
        !zm_repair_dir_tree([sileoListsPath stringByAppendingPathComponent:@"partial"], 501, 501, 0755, 0644, YES, YES, YES, 0, &err)) {
        return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising
                               userInfo:@{NSLocalizedDescriptionKey:
                                   [NSString stringWithFormat:@"Failed preparing Sileo package lists: %@", err.localizedDescription ?: @"unknown"]}];
    }

    // APT lists and cache: regular files readable/writable by mobile, while partial/auxfiles
    // stay owned by _apt:mobile (0775) so both apt-get sandbox and Sileo work cleanly.
    zm_repair_dir_tree(JBROOT_PATH(@"/var/lib/apt/lists"), 501, 501, 0755, 0644, YES, NO, NO, 0, nil);
    zm_repair_dir_tree(JBROOT_PATH(@"/var/lib/apt/lists/partial"), aptUid, 501, 0775, 0664, YES, YES, NO, 0, nil);
    zm_repair_dir_tree(JBROOT_PATH(@"/var/lib/apt/lists/auxfiles"), aptUid, 501, 0775, 0664, YES, YES, NO, 0, nil);
    zm_repair_dir_tree(JBROOT_PATH(@"/var/cache/apt"), 501, 501, 0755, 0644, YES, NO, NO, 0, nil);
    zm_repair_dir_tree(JBROOT_PATH(@"/var/cache/apt/archives"), 501, 501, 0755, 0644, YES, NO, NO, 0, nil);
    zm_repair_dir_tree(JBROOT_PATH(@"/var/cache/apt/archives/partial"), aptUid, 501, 0775, 0664, YES, YES, NO, 0, nil);

    return nil;
}

- (NSError *)installPL27SettingsIfNeededUseJBClient:(BOOL)useJBClient
{
    if ([[[DOEnvironmentManager sharedManager] systemVersion] compare:@"27.0" options:NSNumericSearch] == NSOrderedAscending) {
        return nil;
    }

    NSString *pl27PkgPath = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"pl27-settings.deb"];
    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm fileExistsAtPath:pl27PkgPath]) {
        return nil;
    }

    NSString *dylibPath = JBROOT_PATH(@"/usr/lib/TweakInject/PL27Settings.dylib");
    NSString *plistPath = JBROOT_PATH(@"/usr/lib/TweakInject/PL27Settings.plist");

    if ([self shouldInstallPackage:@"com.zenmine.pl27settings"] || ![fm fileExistsAtPath:dylibPath]) {
        if (useJBClient) {
            jbclient_trust_file_by_path(JBROOT_PATH("/usr/bin/dpkg"));
        }
        int r = [self installPackage:pl27PkgPath];
        if (r != 0) {
            return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising
                                   userInfo:@{NSLocalizedDescriptionKey:
                                       [NSString stringWithFormat:@"Failed to install PL27Settings: %d", r]}];
        }
    }

    if ([fm fileExistsAtPath:dylibPath]) {
        chown(dylibPath.fileSystemRepresentation, 0, 0);
        chmod(dylibPath.fileSystemRepresentation, 0755);
        if ([fm fileExistsAtPath:plistPath]) {
            chown(plistPath.fileSystemRepresentation, 0, 0);
            chmod(plistPath.fileSystemRepresentation, 0644);
        }

        if (useJBClient) {
            jbclient_trust_file_by_path(dylibPath.fileSystemRepresentation);
        } else {
            cdhash_t *cdhashes = NULL;
            uint32_t count = 0;
            file_collect_untrusted_cdhashes_by_path(dylibPath.fileSystemRepresentation, &cdhashes, &count);
            if (cdhashes && count > 0) {
                int trustResult = jb_trustcache_add_cdhashes(cdhashes, count);
                free(cdhashes);
                if (trustResult != 0) {
                    return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising
                                           userInfo:@{NSLocalizedDescriptionKey:
                                               [NSString stringWithFormat:@"Failed trusting PL27Settings: %d", trustResult]}];
                }
            } else {
                free(cdhashes);
            }
        }
    }

    return nil;
}

- (NSError *)finalizeBootstrap
{
    [[DOUIManager sharedInstance] sendLog:@"Reloading Icon Services" debug:NO];
    // lsd was started before the environment came up and does not carry the
    // rootless hooks (including the embedded-registration gate) yet. Restart it
    // so package scripts and uicache can register TrollStore Lite in this run.
    exec_cmd_trusted(JBROOT_PATH("/usr/bin/killall"), "-9", "lsd", NULL);
    usleep(1000 * 1000);

    // Initial setup on first jailbreak
    if ([[NSFileManager defaultManager] fileExistsAtPath:JBROOT_PATH(@"/prep_bootstrap.sh")]) {
        [[DOUIManager sharedInstance] sendLog:@"Finalizing Bootstrap" debug:NO];
        int r = exec_cmd_trusted(JBROOT_PATH("/bin/sh"), JBROOT_PATH("/prep_bootstrap.sh"), NULL);
        if (r != 0) {
            return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"prep_bootstrap.sh returned %d\n", r]}];
        }
        
        NSError *error = [self installPackageManagers];
        if (error) return error;
    }

    // TrollStore Lite: always make sure the bundled store is installed, even when
    // a package manager selection saved by an older build does not list it.
    NSString *trollStoreLiteDeb = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"trollstorelite.deb"];
    NSString *trollStoreLiteBinary = JBROOT_PATH(@"/Applications/TrollStoreLite.app/TrollStoreLite");
    NSFileManager *finalizeFM = [NSFileManager defaultManager];
    if (![finalizeFM fileExistsAtPath:trollStoreLiteBinary] && [finalizeFM fileExistsAtPath:trollStoreLiteDeb]) {
        [[DOUIManager sharedInstance] sendLog:@"Installing TrollStore Lite" debug:NO];
        int r = [self installPackage:trollStoreLiteDeb];
        if (r != 0 && ![finalizeFM fileExistsAtPath:trollStoreLiteBinary]) {
            return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising
                                   userInfo:@{NSLocalizedDescriptionKey:
                                       [NSString stringWithFormat:@"Failed to install TrollStore Lite: %d\n", r]}];
        }
        if (r != 0) {
            [[DOUIManager sharedInstance] sendLog:[NSString stringWithFormat:@"Package script warning (%d), registering TrollStore Lite directly", r] debug:YES];
        }
    }
    [[DOUIManager sharedInstance] sendLog:@"Checking TrollStore Lite" debug:NO];
    NSError *trollStoreError = [self repairTrollStoreLite];
    if (trollStoreError) return trollStoreError;
    [self registerTrollStoreLite];

    NSError *helperError = [self repairSileoRootHelper];
    if (helperError) return helperError;
    NSError *sileoError = [self repairSileoExecutable];
    if (sileoError) return sileoError;

    // The ElleKit source needs this key before Sileo can refresh it. Bundle
    // the keyring so a fresh bootstrap does not depend on network access.
    if (![self installedVersionForPackageWithIdentifier:@"dhinakg-keyring"]) {
        NSString *keyringPath = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"dhinakg-keyring.deb"];
        int r = [self installPackage:keyringPath];
        if (r != 0) {
            return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising
                                   userInfo:@{NSLocalizedDescriptionKey:
                                       [NSString stringWithFormat:@"Failed to install ElleKit keyring: %d", r]}];
        }
    }

    // Ensure Sileo caches/Downloads and APT lists/sileolists have valid mobile/_apt ownership.
    NSError *permError = [self repairSileoAndAPTPermissions];
    if (permError) return permError;
    
    BOOL shouldInstallLibroot = [self shouldInstallPackage:@"libroot-dopamine"];
    BOOL shouldInstallLibkrw = [self shouldInstallPackage:@"libkrw0-dopamine"];
    BOOL shouldInstallBasebinLink = [self shouldInstallPackage:@"dopamine-basebin-link"];
    BOOL shouldInstallLaunchctl = NO;
    if (__builtin_available(iOS 19.0, *)) {
        shouldInstallLaunchctl = [self shouldInstallPackage:@"launchctl"];
    }
    
    if (shouldInstallLibroot || shouldInstallLibkrw || shouldInstallBasebinLink || shouldInstallLaunchctl) {
        [[DOUIManager sharedInstance] sendLog:@"Updating Bundled Packages" debug:NO];

        if (shouldInstallLaunchctl) {
            NSString *launchctlPath = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"launchctl_1_1.2.0_iphoneos-arm64.deb"];
            int r = [self installPackage:launchctlPath];
            if (r != 0) return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed to install launchctl: %d\n", r]}];
        }

        if (shouldInstallLibroot) {
            NSString *librootPath = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"libroot.deb"];
            int r = [self installPackage:librootPath];
            if (r != 0) return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed to install libroot: %d\n", r]}];
        }
        
        if (shouldInstallLibkrw) {
            NSString *libkrwPath = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"libkrw-dopamine.deb"];
            int r = [self installPackage:libkrwPath];
            if (r != 0) return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed to install the libkrw plugin: %d\n", r]}];
        }
        
        if (shouldInstallBasebinLink) {
            // Clean symlinks from earlier Dopamine versions
            if ([self fileOrSymlinkExistsAtPath:JBROOT_PATH(@"/usr/bin/opainject")]) {
                [[NSFileManager defaultManager] removeItemAtPath:JBROOT_PATH(@"/usr/bin/opainject") error:nil];
            }
            if ([self fileOrSymlinkExistsAtPath:JBROOT_PATH(@"/usr/bin/jbctl")]) {
                [[NSFileManager defaultManager] removeItemAtPath:JBROOT_PATH(@"/usr/bin/jbctl") error:nil];
            }
            if ([self fileOrSymlinkExistsAtPath:JBROOT_PATH(@"/usr/lib/libjailbreak.dylib")]) {
                [[NSFileManager defaultManager] removeItemAtPath:JBROOT_PATH(@"/usr/lib/libjailbreak.dylib") error:nil];
            }
            if ([self fileOrSymlinkExistsAtPath:JBROOT_PATH(@"/usr/bin/libjailbreak.dylib")]) {
                // Yes this exists >.< was a typo
                [[NSFileManager defaultManager] removeItemAtPath:JBROOT_PATH(@"/usr/bin/libjailbreak.dylib") error:nil];
            }
            
            NSString *basebinLinkPath = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"basebin-link.deb"];
            int r = [self installPackage:basebinLinkPath];
            if (r != 0) return [NSError errorWithDomain:bootstrapErrorDomain code:BootstrapErrorCodeFailedFinalising userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed to install basebin link: %d\n", r]}];
        }
    }

    NSError *pl27Error = [self installPL27SettingsIfNeededUseJBClient:NO];
    if (pl27Error) return pl27Error;

    return nil;
}

- (NSError *)deleteBootstrap
{
    NSError *error = [self ensurePrivatePrebootIsWritable];
    if (error) return error;
    NSString *path = [[NSString stringWithUTF8String:gSystemInfo.jailbreakInfo.rootPath] stringByDeletingLastPathComponent];
    [[NSFileManager defaultManager] removeItemAtPath:path error:&error];
    if (error) return error;
    [[NSFileManager defaultManager] removeItemAtPath:@"/var/jb" error:nil];
    return error;
}

- (void)URLSession:(NSURLSession *)session downloadTask:(NSURLSessionDownloadTask *)downloadTask didWriteData:(int64_t)bytesWritten totalBytesWritten:(int64_t)totalBytesWritten totalBytesExpectedToWrite:(int64_t)totalBytesExpectedToWrite
{
    if (downloadTask == _bootstrapDownloadTask) {
        NSString *sizeString = [NSByteCountFormatter stringFromByteCount:totalBytesWritten countStyle:NSByteCountFormatterCountStyleFile];
        NSString *writtenBytesString = [NSByteCountFormatter stringFromByteCount:totalBytesExpectedToWrite countStyle:NSByteCountFormatterCountStyleFile];
        
        [[DOUIManager sharedInstance] sendLog:[NSString stringWithFormat:@"Downloading Bootstrap (%@/%@)", sizeString, writtenBytesString] debug:NO update:YES];
    }
}

- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didCompleteWithError:(NSError *)error
{
    _downloadCompletionBlock(nil, error);
}

- (void)URLSession:(nonnull NSURLSession *)session downloadTask:(nonnull NSURLSessionDownloadTask *)downloadTask didFinishDownloadingToURL:(nonnull NSURL *)location
{
    _downloadCompletionBlock(location, nil);
}

@end
