//
//  Jailbreaker.m
//  Dopamine
//
//  Created by Lars Fröder on 10.01.24.
//

#import "DOJailbreaker.h"
#import "DOEnvironmentManager.h"
#import "DOExploitManager.h"
#import "DOUIManager.h"
#import "DOPreferenceManager.h"
#import <sys/stat.h>
#import <fcntl.h>
#import <errno.h>
#import <compression.h>
#import <xpf/xpf.h>
#import <dlfcn.h>
#import <libjailbreak/codesign.h>
#import <libjailbreak/primitives.h>
#import <libjailbreak/primitives_IOSurface.h>
#import <libjailbreak/physrw_pte.h>
#import <libjailbreak/physrw.h>
#import <libjailbreak/translation.h>
#import <libjailbreak/kernel.h>
#import <libjailbreak/info.h>
#import <libjailbreak/util.h>
#import <libjailbreak/trustcache.h>
#import <libjailbreak/trustcache_fs.h>
#import <libjailbreak/jbserver_boomerang.h>
#import <libjailbreak/signatures.h>
#import <libjailbreak/jbclient_xpc.h>
#import <libjailbreak/jbclient_mach.h>
#import <libjailbreak/kcall_arm64.h>
#import <libjailbreak/basebin_gen.h>
#import <libjailbreak/carboncopy.h>
#import <CoreServices/LSApplicationProxy.h>
#import <sys/utsname.h>
#import <sys/sysctl.h>
#import "spawn.h"
#import "clock_alarm.h"
#import <IOSurface/IOSurfaceRef.h>
int posix_spawnattr_set_registered_ports_np(posix_spawnattr_t * __restrict attr, mach_port_t portarray[], uint32_t count);

#define kCFPreferencesNoContainer CFSTR("kCFPreferencesNoContainer")
void _CFPreferencesSetValueWithContainer(CFStringRef key, CFPropertyListRef value, CFStringRef applicationID, CFStringRef userName, CFStringRef hostName, CFStringRef containerPath);
Boolean _CFPreferencesSynchronizeWithContainer(CFStringRef applicationID, CFStringRef userName, CFStringRef hostName, CFStringRef containerPath);
CFArrayRef _CFPreferencesCopyKeyListWithContainer(CFStringRef applicationID, CFStringRef userName, CFStringRef hostName, CFStringRef containerPath);
CFDictionaryRef _CFPreferencesCopyMultipleWithContainer(CFArrayRef keysToFetch, CFStringRef applicationID, CFStringRef userName, CFStringRef hostName, CFStringRef containerPath);

//char *_dirhelper(int a, char *dst, size_t size);

NSString *const JBErrorDomain = @"JBErrorDomain";
typedef NS_ENUM(NSInteger, JBErrorCode) {
    JBErrorCodeFailedToFindKernel            = -1,
    JBErrorCodeFailedKernelPatchfinding      = -2,
    JBErrorCodeFailedLoadingExploit          = -3,
    JBErrorCodeFailedExploitation            = -4,
    JBErrorCodeFailedBuildingPhysRW          = -5,
    JBErrorCodeFailedCleanup                 = -6,
    JBErrorCodeFailedGetRoot                 = -7,
    JBErrorCodeFailedUnsandbox               = -8,
    JBErrorCodeFailedPlatformize             = -9,
    JBErrorCodeFailedBasebinTrustcache       = -10,
    JBErrorCodeFailedLaunchdInjection        = -11,
    JBErrorCodeFailedInitProtection          = -12,
    JBErrorCodeFailedInitFakeLib             = -13,
    JBErrorCodeFailedDuplicateApps           = -14,
    JBErrorCodeStepTimeout                   = -15,
};

// Credential hash bookkeeping.
//
// On xnu-13432 (iOS 27) every ucred sits in kauth_cred_table, an SMR hash
// keyed by the credential's content. kauth_cred_free recomputes that hash and
// panics with "Unable to find item ... @smr.c" if the entry is not in the
// bucket it names. The hash is Jenkins one-at-a-time over:
//   ucred + 0x18, 0x60 bytes   cr_posix (uid, ruid, svuid, groups, rgid,
//                              svgid, gmuid, cr_flags at ucred + 0x74)
//   ucred + 0x80, 0x10 bytes   cr_audit
//   label + 0x08, 0x18 bytes   the three MAC policy slots, only when
//                              cr_flags bit 1 (CRF_MAC_ENFORCE) is set
// elevatePrivileges edits six posix fields and label slot 1 in place, so the
// credential must hold its original bytes again before its last reference
// drops. The snapshot below records them and the restore proves the hash is
// back to its first value.
#define LAB_CRED_POSIX_OFFSET 0x18
#define LAB_CRED_POSIX_SIZE   0x60
#define LAB_CRED_FLAGS_OFFSET 0x74
#define LAB_CRED_LABEL_OFFSET 0x78
#define LAB_CRED_AUDIT_OFFSET 0x80
#define LAB_CRED_AUDIT_SIZE   0x10
#define LAB_LABEL_SLOTS_OFFSET 0x08
#define LAB_LABEL_SLOTS_SIZE   0x18

typedef struct {
    BOOL valid;
    uint64_t ucred;
    uint64_t label;
    uint8_t posix[LAB_CRED_POSIX_SIZE];
    uint8_t audit[LAB_CRED_AUDIT_SIZE];
    uint8_t slots[LAB_LABEL_SLOTS_SIZE];
    uint32_t hash;
} LabCredSnapshot;

static LabCredSnapshot gLabCredSnapshot;
extern char **environ;

static uint32_t LabJenkinsUpdate(const uint8_t *bytes, size_t size, uint32_t hash)
{
    for (size_t i = 0; i < size; i++) {
        hash += bytes[i];
        hash += hash << 10;
        hash ^= hash >> 6;
    }
    return hash;
}

static BOOL LabCredLayoutKnown(void)
{
    return koffsetof(ucred, uid) == LAB_CRED_POSIX_OFFSET &&
        koffsetof(ucred, label) == LAB_CRED_LABEL_OFFSET;
}

static BOOL LabCredCapture(uint64_t ucred, LabCredSnapshot *out)
{
    memset(out, 0, sizeof(*out));
    if (!ucred || !LabCredLayoutKnown()) return NO;
    out->ucred = ucred;
    out->label = kread_ptr(ucred + LAB_CRED_LABEL_OFFSET);
    if (kreadbuf(ucred + LAB_CRED_POSIX_OFFSET, out->posix, sizeof(out->posix)) != 0 ||
        kreadbuf(ucred + LAB_CRED_AUDIT_OFFSET, out->audit, sizeof(out->audit)) != 0) return NO;
    if (out->label &&
        kreadbuf(out->label + LAB_LABEL_SLOTS_OFFSET, out->slots, sizeof(out->slots)) != 0) return NO;
    uint32_t hash = LabJenkinsUpdate(out->posix, sizeof(out->posix), 0);
    hash = LabJenkinsUpdate(out->audit, sizeof(out->audit), hash);
    uint8_t flags = out->posix[LAB_CRED_FLAGS_OFFSET - LAB_CRED_POSIX_OFFSET];
    if ((flags & 2) && out->label) {
        hash = LabJenkinsUpdate(out->slots, sizeof(out->slots), hash);
    }
    out->hash = hash;
    out->valid = YES;
    return YES;
}

@implementation DOJailbreaker

static NSDictionary *DOLoadBundledLocalProfile(void)
{
    return [[DOEnvironmentManager sharedManager] bundledLocalProfile];
}

- (NSError *)gatherSystemInformation
{
    NSString *kernelPath = [[DOEnvironmentManager sharedManager] accessibleKernelPath];
    if (!kernelPath) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedToFindKernel userInfo:@{NSLocalizedDescriptionKey:@"Failed to find kernelcache. Ensure your device is properly connected to the internet. If it still does not work, try installing Trollinstaller Terminus via TrollStore instead."}];
    NSLog(@"Kernel at %@", kernelPath);

    NSDictionary *localProfile = DOLoadBundledLocalProfile();
    if (localProfile) {
        NSDictionary *completeness = localProfile[@"completeness"];
        NSLog(@"[Profile] Using offline profile %@-%@ (schema %@, kernel_uuid %@, completeness %@/%@)",
              localProfile[@"machine"], localProfile[@"build"], localProfile[@"schema"],
              localProfile[@"kernel_uuid"], completeness[@"covered"], completeness[@"total"]);
    }
    else {
        NSLog(@"[Profile] %@", [[DOEnvironmentManager sharedManager] bundledLocalProfileError] ?: @"offline profile missing/mismatched");
    }

    BOOL isSPTMDevice = [[DOEnvironmentManager sharedManager] isSPTM];
    NSLog(@"[Protection] IODeviceTree memory-map reports %@", isSPTMDevice ? @"SPTM/TXM" : @"classic PPL");
    NSString *sptmPath = [[DOEnvironmentManager sharedManager] accessibleSPTMPath];
    if (sptmPath) {
        NSLog(@"SPTM at %@", sptmPath);
    }
    NSString *txmPath = [[DOEnvironmentManager sharedManager] accessibleTXMPath];
    if (txmPath) {
        NSLog(@"TXM at %@", txmPath);
    }
    if (isSPTMDevice && (!sptmPath || !txmPath)) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedKernelPatchfinding userInfo:@{NSLocalizedDescriptionKey:@"SPTM/TXM is active on this device but sptm.img4/txm.img4 (or sptm.im4p/txm.im4p) images are missing; XPF cannot derive SPTM offsets without them."}];
    }
    
    [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Patchfinding") debug:NO];
    
    int r = xpf_start_with_kernel_path(kernelPath.fileSystemRepresentation, sptmPath ? sptmPath.fileSystemRepresentation : NULL, txmPath ? txmPath.fileSystemRepresentation : NULL);
    if (r == 0) {
        char *sets[] = {
            "translation",
            "trustcache",
            "sandbox",
            "physmap",
            "struct",
            "physrw",
            "IOSurface",
            NULL,
            NULL,
            NULL,
            NULL,
            NULL,
        };

        uint32_t idx = 0;
        while(sets[++idx]);

        if (xpf_set_is_supported("devmode")) {
            sets[idx++] = "devmode"; 
        }
        if (xpf_set_is_supported("badRecovery")) {
            sets[idx++] = "badRecovery"; 
        }
        if (xpf_set_is_supported("arm64kcall")) {
            sets[idx++] = "arm64kcall"; 
        }
        if (xpf_set_is_supported("perfkrw")) {
            sets[idx++] = "perfkrw";
        }

        _systemInfoXdict = xpf_construct_offset_dictionary((const char **)sets);
        if (_systemInfoXdict) {
            xpc_dictionary_set_uint64(_systemInfoXdict, "kernelConstant.staticBase", gXPF.kernelBase);
            if (gXPF.sptm) {
                xpc_dictionary_set_uint64(_systemInfoXdict, "kernelConstant.staticSptmBase", gXPF.sptmBase);
            }
            if (gXPF.txm) {
                xpc_dictionary_set_uint64(_systemInfoXdict, "kernelConstant.staticTxmBase", gXPF.txmBase);
            }
            printf("System Info:\n");
            xpc_dictionary_apply(_systemInfoXdict, ^bool(const char *key, xpc_object_t value) {
                if (xpc_get_type(value) == XPC_TYPE_UINT64) {
                    printf("0x%016llx <- %s\n", xpc_uint64_get_value(value), key);
                }
                return true;
            });
        }
        if (!_systemInfoXdict) {
            return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedKernelPatchfinding userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"XPF failed with error: (%s)", xpf_get_error()]}];
        }
        xpf_stop();
    }
    else {
        NSError *error = [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedKernelPatchfinding userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"XPF start failed with error: (%s)", xpf_get_error()]}];
        xpf_stop();
        return error;
    }
    
    jbinfo_initialize_dynamic_offsets(_systemInfoXdict);
    jbinfo_initialize_hardcoded_offsets();

    // Stash app identifier into jailbreakInfo
    // This will later allow launchdhook to figure out which process is the dopamine app
    if ([NSBundle mainBundle].bundleIdentifier) {
        gSystemInfo.jailbreakInfo.appIdentifier = strdup([NSBundle mainBundle].bundleIdentifier.UTF8String);
    }

    _systemInfoXdict = jbinfo_get_serialized();
    
    if (_systemInfoXdict) {
        printf("System Info libjailbreak:\n");
        xpc_dictionary_apply(_systemInfoXdict, ^bool(const char *key, xpc_object_t value) {
            if (xpc_get_type(value) == XPC_TYPE_UINT64) {
                if (xpc_uint64_get_value(value)) {
                    printf("0x%016llx <- %s\n", xpc_uint64_get_value(value), key);
                }
            }
            return true;
        });
    }
    
    return nil;
}

- (NSError *)doExploitation
{
    DOExploit *kernelExploit = [DOExploitManager sharedManager].selectedKernelExploit;
    DOExploit *pacBypass     = [DOExploitManager sharedManager].selectedPACBypass;
    DOExploit *pplBypass     = [DOExploitManager sharedManager].selectedPPLBypass;

    if (!kernelExploit) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedExploitation userInfo:@{NSLocalizedDescriptionKey:@"Kernel exploit is required but we did not find any"}];
    }
    if (!pacBypass && [DOEnvironmentManager sharedManager].isPACBypassRequired) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedExploitation userInfo:@{NSLocalizedDescriptionKey:@"PAC bypass is required but we did not find any"}];
    }
    if (!pplBypass && [DOEnvironmentManager sharedManager].isPPLBypassRequired) {
        if ([DOEnvironmentManager sharedManager].isSPTM) {
            return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedExploitation userInfo:@{NSLocalizedDescriptionKey:@"SPTM bypass is required but we did not find any"}];
        }
        else {
            return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedExploitation userInfo:@{NSLocalizedDescriptionKey:@"PPL bypass is required but we did not find any"}];
        }
    }
    
    [[DOUIManager sharedInstance] sendLog:[NSString stringWithFormat:DOLocalizedString(@"Exploiting Kernel (%@)"), kernelExploit.name] debug:NO];
    if ([kernelExploit load] != 0) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedLoadingExploit userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"Failed to load kernel exploit: %s", dlerror()]}];
    if ([kernelExploit run] != 0) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedExploitation userInfo:@{NSLocalizedDescriptionKey:@"Failed to exploit kernel"}];
    
    jbinfo_initialize_boot_constants();
    libjailbreak_translation_init();
    libjailbreak_IOSurface_primitives_init();
    
    if (pacBypass) {
        [[DOUIManager sharedInstance] sendLog:[NSString stringWithFormat:DOLocalizedString(@"Bypassing PAC (%@)"), pacBypass.name] debug:NO];
        if ([pacBypass load] != 0) {[kernelExploit cleanup]; return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedLoadingExploit userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"Failed to load PAC bypass: %s", dlerror()]}];};
        if ([pacBypass run] != 0) {[kernelExploit cleanup]; return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedExploitation userInfo:@{NSLocalizedDescriptionKey:@"Failed to bypass PAC"}];}
        // At this point we presume the PAC bypass has given us stable kcall primitives
        gSystemInfo.jailbreakInfo.usesPACBypass = true;
    }

    if ([[DOEnvironmentManager sharedManager] isPPLBypassRequired]) {
        if ([DOEnvironmentManager sharedManager].isSPTM) {
            [[DOUIManager sharedInstance] sendLog:[NSString stringWithFormat:DOLocalizedString(@"Bypassing SPTM (%@)"), pplBypass.name] debug:NO];
        }
        else {
            [[DOUIManager sharedInstance] sendLog:[NSString stringWithFormat:DOLocalizedString(@"Bypassing PPL (%@)"), pplBypass.name] debug:NO];
        }

        if ([pplBypass load] != 0) {[pacBypass cleanup]; [kernelExploit cleanup]; return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedLoadingExploit userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"Failed to load PPL bypass: %s", dlerror()]}];};
        if ([pplBypass run] != 0) {
            // The physical mappings made so far point their IOMemoryDescriptor
            // range lists at buffers inside this app. If they stay that way,
            // the kernel frees one of those buffers as a 16-byte kalloc element
            // when the app exits and panics (zalloc.c:1146, or a data abort on
            // the same path). Put the real range lists back while the kernel
            // exploit can still write.
            IOSurface_map_cleanup();
            [pacBypass cleanup]; [kernelExploit cleanup];
            return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedExploitation userInfo:@{NSLocalizedDescriptionKey:[DOEnvironmentManager sharedManager].isSPTM ? @"The SPTM bypass did not land this time. Reboot the phone and try again." : @"Failed to bypass PPL"}];
        }
        // At this point we presume the PPL bypass gave us unrestricted phys write primitives
    }
    
    if (![DOEnvironmentManager sharedManager].isArm64e) {
        arm64_kcall_init();
    }

    return nil;
}

- (NSError *)buildPhysRWPrimitive
{
    int r = -1;
    if (device_supports_physrw_pte()) {
        r = libjailbreak_physrw_pte_init(false, 0);
    }
    else {
        r = libjailbreak_physrw_init(false);
    }
    if (r != 0) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedBuildingPhysRW userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"Failed to build phys r/w primitive: %d", r]}];
    }
    return nil;
}

- (NSError *)cleanUpExploits
{
    int r = [[DOExploitManager sharedManager] cleanUpExploits];
    if (r != 0) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedCleanup userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"Failed to cleanup exploits: %d", r]}];
    IOSurface_map_cleanup();
    return nil;
}

- (NSError *)elevatePrivileges
{
    uint64_t proc = proc_self();
    uint64_t ucred = proc_ucred(proc);

    // Record the hashed bytes before the first in-place edit.
    if (!gLabCredSnapshot.valid) {
        if (LabCredCapture(ucred, &gLabCredSnapshot)) {
            uint64_t slot1 = 0;
            memcpy(&slot1, gLabCredSnapshot.slots + 8, sizeof(slot1));
            printf("CRED_SNAPSHOT ucred=%#llx label=%#llx flags=%#x mac_enforce=%d slot1=%#llx hash=%#x\n",
                   gLabCredSnapshot.ucred, gLabCredSnapshot.label,
                   gLabCredSnapshot.posix[LAB_CRED_FLAGS_OFFSET - LAB_CRED_POSIX_OFFSET],
                   (gLabCredSnapshot.posix[LAB_CRED_FLAGS_OFFSET - LAB_CRED_POSIX_OFFSET] & 2) != 0,
                   slot1, gLabCredSnapshot.hash);
        }
        else {
            printf("CRED_SNAPSHOT unavailable ucred=%#llx layout_known=%d\n", ucred, LabCredLayoutKnown());
        }
    }

    // Get uid 0
    kwrite32(proc + koffsetof(proc, svuid), 0);
    kwrite32(ucred + koffsetof(ucred, svuid), 0);
    kwrite32(ucred + koffsetof(ucred, ruid), 0);
    kwrite32(ucred + koffsetof(ucred, uid), 0);
    
    // Get gid 0
    kwrite32(proc + koffsetof(proc, svgid), 0);
    kwrite32(ucred + koffsetof(ucred, rgid), 0);
    kwrite32(ucred + koffsetof(ucred, svgid), 0);
    kwrite32(ucred + koffsetof(ucred, groups), 0);
    
    // Add P_SUGID
    uint32_t flag = kread32(proc + koffsetof(proc, flag));
    if ((flag & P_SUGID) != 0) {
        flag &= P_SUGID;
        kwrite32(proc + koffsetof(proc, flag), flag);
    }
    
    if (getuid() != 0) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedGetRoot userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"Failed to get root, uid still %d", getuid()]}];
    if (getgid() != 0) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedGetRoot userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"Failed to get root, gid still %d", getgid()]}];
    
    // Unsandbox
    uint64_t label = kread_ptr(ucred + koffsetof(ucred, label));
    mac_label_set(label, 1, -1);
    NSError *error = nil;
    [[NSFileManager defaultManager] contentsOfDirectoryAtPath:@"/var" error:&error];
    if (error) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedUnsandbox userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"Failed to unsandbox, /var does not seem accessible (%s)", error.description.UTF8String]}];
    setenv("HOME", "/var/root", true);
    setenv("CFFIXED_USER_HOME", "/var/root", true);
    setenv("TMPDIR", "/var/tmp", true);
    
    // FUCKING dirhelper caches the temporary path
    // So we have to do userland patchfinding to find the fucking string and overwrite it
    /*char **pain = NULL;
    uint32_t *dirhelperData = (uint32_t *)_dirhelper;
    for (int i = 0; i < 100; i++) {
        arm64_register destinationReg;
        uint64_t imm = 0;
        if (arm64_dec_ldr_imm(dirhelperData[i], &destinationReg, NULL, &imm, NULL, NULL) == 0) {
            if (ARM64_REG_GET_NUM(destinationReg) == 1) {
                uint32_t *adrpAddr = &dirhelperData[i - 1];
                uint64_t adrpTarget = 0;
                uint32_t adrpInst = *adrpAddr;
                if (arm64_dec_adr_p(adrpInst, (uint64_t)adrpAddr, &adrpTarget, NULL, NULL) == 0) {
                    pain = (char **)(uint64_t)(adrpTarget + imm);
                    break;
                }
            }
        }
    }
    *pain = strdup("/var/tmp");*/
    
    // Get CS_PLATFORM_BINARY
    proc_csflags_set(proc, CS_PLATFORM_BINARY);
    uint32_t csflags;
    csops(getpid(), CS_OPS_STATUS, &csflags, sizeof(csflags));
    if (!(csflags & CS_PLATFORM_BINARY)) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedPlatformize userInfo:@{NSLocalizedDescriptionKey:@"Failed to get CS_PLATFORM_BINARY"}];
    
    return nil;
}

- (NSError *)showNonDefaultSystemApps
{
    _CFPreferencesSetValueWithContainer(CFSTR("SBShowNonDefaultSystemApps"), kCFBooleanTrue, CFSTR("com.apple.springboard"), CFSTR("mobile"), kCFPreferencesAnyHost, kCFPreferencesNoContainer);
    _CFPreferencesSynchronizeWithContainer(CFSTR("com.apple.springboard"), CFSTR("mobile"), kCFPreferencesAnyHost, kCFPreferencesNoContainer);
    return nil;
}

- (NSError *)ensureDevModeEnabled
{
    if (@available(iOS 16.0, *)) {
        uint64_t developer_mode_storage = 0;
        if (ksymbol(developer_mode_enabled)) {
            developer_mode_storage = kread64(ksymbol(developer_mode_enabled));
        }
        else if (ksymbol_txm(txm_developer_mode_storage)) {
            developer_mode_storage = ksymbol_txm(txm_developer_mode_storage);
        }

        if (developer_mode_storage) {
            kwrite8(developer_mode_storage, 1);
        }
    }
    return nil;
}

- (NSError *)loadBasebinTrustcache
{
    trustcache_file_v1 *basebinTcFile = NULL;
    if (trustcache_file_build_from_path(JBROOT_PATH("/basebin/basebin.tc"), &basebinTcFile) == 0) {
        int r = trustcache_file_upload_with_uuid(basebinTcFile, BASEBIN_TRUSTCACHE_UUID);
        free(basebinTcFile);
        if (r != 0) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedBasebinTrustcache userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed to upload BaseBin trustcache: %d", r]}];
        return nil;
    }
    return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedBasebinTrustcache userInfo:@{NSLocalizedDescriptionKey : @"Failed to load BaseBin trustcache"}];
}

struct boomerang_info {
    mach_port_t serverPort;
    dispatch_semaphore_t boomerangDone;
};

void *boomerang_server(struct boomerang_info *info)
{
    while (true) {
        xpc_object_t xdict = nil;
        if (!xpc_pipe_receive(info->serverPort, &xdict)) {
            if (jbserver_received_boomerang_xpc_message(&gBoomerangServer, xdict) == JBS_BOOMERANG_DONE) {
                dispatch_semaphore_signal(info->boomerangDone);
                break;
            }
        }
    }
    return NULL;
}

static BOOL DOJWaitForPid(pid_t pid, double timeoutSeconds, int *statusOut)
{
    double waited = 0.0;
    const double step = 0.05;
    while (waited < timeoutSeconds) {
        int status = 0;
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid) {
            if (statusOut) *statusOut = status;
            return YES;
        }
        if (r == -1 && errno != EINTR) {
            if (statusOut) *statusOut = 0;
            return YES;
        }
        usleep((useconds_t)(step * 1000000.0));
        waited += step;
    }
    return NO;
}

static NSString *DOJReadFileTail(NSString *path, NSUInteger maxLen)
{
    NSData *data = [NSData dataWithContentsOfFile:path];
    if (data.length == 0) return @"(no output)";
    NSString *s = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    if (!s) s = [[NSString alloc] initWithData:data encoding:NSISOLatin1StringEncoding];
    if (!s) return @"(unreadable output)";
    if (s.length > maxLen) s = [@"...\n" stringByAppendingString:[s substringFromIndex:s.length - maxLen]];
    return s;
}

- (NSError *)dojInjectionError:(NSString *)message log:(NSString *)log
{
    NSString *text = message;
    if (log.length) text = [text stringByAppendingFormat:@"\n\n%@", log];
    printf("[Trollinstaller Terminus] launchd injection: %s\n", text.UTF8String);
    [[DOUIManager sharedInstance] sendLog:text debug:YES];
    return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedLaunchdInjection userInfo:@{NSLocalizedDescriptionKey : text}];
}

- (NSError *)injectLaunchdHook
{
    [[DOUIManager sharedInstance] sendLog:@"Injecting Launchd Hook" debug:NO];

    // Host a boomerang server that will be used by launchdhook to get the jailbreak primitives from this app
    mach_port_t serverPort = MACH_PORT_NULL;
    mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &serverPort);
    mach_port_insert_right(mach_task_self(), serverPort, serverPort, MACH_MSG_TYPE_MAKE_SEND);

    struct boomerang_info info;
    info.serverPort = serverPort;
    info.boomerangDone = dispatch_semaphore_create(0);

    pthread_t boomerangThread;
    pthread_create(&boomerangThread, NULL, (void *(*)(void *))boomerang_server, &info);
    pthread_detach(boomerangThread);

    NSString *opLogPath = @"/var/tmp/zenmine-opainject.log";
    NSString *lastLog = nil;
    NSError *lastError = nil;

    for (int attempt = 0; attempt < 2; attempt++) {
        if (attempt > 0) {
            printf("[Trollinstaller Terminus] retrying launchd hook injection (attempt %d)\n", attempt + 1);
            [[DOUIManager sharedInstance] sendLog:@"Retrying Launchd Hook Injection" debug:NO];
        }

        // Stash port to server in launchd's initPorts[2]
        // Since we don't have the neccessary entitlements, we need to do it over jbctl
        posix_spawnattr_t attr;
        posix_spawnattr_init(&attr);
        posix_spawnattr_set_registered_ports_np(&attr, (mach_port_t[]){MACH_PORT_NULL, MACH_PORT_NULL, serverPort}, 3);
        pid_t jbctlPid = 0;
        const char *jbctlPath = JBROOT_PATH("/basebin/jbctl");
        int spawnError = posix_spawn(&jbctlPid, jbctlPath, NULL, &attr, (char *const *)(const char *[]){ jbctlPath, "internal", "launchd_stash_port", NULL }, NULL);
        posix_spawnattr_destroy(&attr);
        if (spawnError != 0) {
            lastError = [self dojInjectionError:[NSString stringWithFormat:@"Spawning jbctl failed with error code %d", spawnError] log:nil];
            continue;
        }
        int jbStatus = 0;
        if (!DOJWaitForPid(jbctlPid, 8.0, &jbStatus)) {
            kill(jbctlPid, SIGKILL);
            lastError = [self dojInjectionError:@"jbctl launchd_stash_port timed out after 8 seconds" log:nil];
            continue;
        }
        int jbExit = WIFEXITED(jbStatus) ? WEXITSTATUS(jbStatus) : (WIFSIGNALED(jbStatus) ? -1000 - WTERMSIG(jbStatus) : jbStatus);
        if (jbExit != 0) {
            lastError = [self dojInjectionError:[NSString stringWithFormat:@"jbctl launchd_stash_port failed (status %d)", jbExit] log:nil];
            continue;
        }

        // Inject launchdhook.dylib into launchd via opainject, capturing its output
        [[NSFileManager defaultManager] removeItemAtPath:opLogPath error:nil];
        int logFd = open(opLogPath.fileSystemRepresentation, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        posix_spawn_file_actions_t actions;
        posix_spawn_file_actions_init(&actions);
        if (logFd >= 0) {
            posix_spawn_file_actions_adddup2(&actions, logFd, STDOUT_FILENO);
            posix_spawn_file_actions_adddup2(&actions, logFd, STDERR_FILENO);
        }
        pid_t opPid = 0;
        const char *opPath = JBROOT_PATH("/basebin/opainject");
        const char *launchdHookPath = JBROOT_PATH("/basebin/launchdhook.dylib");
        char *const opArgv[] = { (char *)opPath, "1", (char *)launchdHookPath, NULL };
        int opSpawn = posix_spawn(&opPid, opPath, &actions, NULL, opArgv, environ);
        posix_spawn_file_actions_destroy(&actions);
        if (logFd >= 0) close(logFd);
        if (opSpawn != 0) {
            lastError = [self dojInjectionError:[NSString stringWithFormat:@"Spawning opainject failed with error code %d", opSpawn] log:nil];
            continue;
        }
        int opStatus = 0;
        BOOL opFinished = DOJWaitForPid(opPid, 30.0, &opStatus);
        lastLog = DOJReadFileTail(opLogPath, 1200);
        if (!opFinished) {
            kill(opPid, SIGKILL);
            lastError = [self dojInjectionError:@"opainject timed out after 30 seconds" log:lastLog];
            continue;
        }
        int opExit = WIFEXITED(opStatus) ? WEXITSTATUS(opStatus) : (WIFSIGNALED(opStatus) ? -1000 - WTERMSIG(opStatus) : opStatus);
        if (opExit != 0) {
            lastError = [self dojInjectionError:[NSString stringWithFormat:@"opainject failed with error code %d", opExit] log:lastLog];
            continue;
        }

        // Wait for everything to finish (bounded so a silent injection failure cannot hang the app forever)
        [[DOUIManager sharedInstance] sendLog:@"Waiting For Launchd Hook" debug:NO];
        long waitResult = dispatch_semaphore_wait(info.boomerangDone, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(20.0 * NSEC_PER_SEC)));
        if (waitResult == 0) {
            mach_port_deallocate(mach_task_self(), serverPort);
            return nil;
        }
        // Timeout: the hook may still be active even though the handshake was missed.
        // Probe the jbserver (it lives inside launchd once the hook is loaded) before failing.
        char *probeVersion = NULL;
        if (jbclient_dopamine_is_jailbroken(&probeVersion)) {
            if (probeVersion) free(probeVersion);
            printf("[Trollinstaller Terminus] launchdhook handshake timed out but jbserver is responding; continuing\n");
            [[DOUIManager sharedInstance] sendLog:@"Launchd Hook active (handshake timeout tolerated)" debug:YES];
            mach_port_deallocate(mach_task_self(), serverPort);
            return nil;
        }
        if (probeVersion) free(probeVersion);
        lastError = [self dojInjectionError:@"launchdhook did not report back within 20 seconds" log:lastLog];
    }

    mach_port_deallocate(mach_task_self(), serverPort);
    return lastError ?: [self dojInjectionError:@"launchd hook injection failed" log:lastLog];
}

extern int apply_dyld_patch(NSString *dyldPath, const char *newUUIDPrefix);
extern int merge_dyldhook(NSString *originalDyldPath, NSString *dyldhookMergeDylibPath, NSString *outPath);

#define DOJ_STEP_TIMED_OUT (-777001)

// Runs one blocking install step on a worker thread and stops waiting after
// timeout seconds, rewriting the active log line with the elapsed time so the
// screen never sits on a single line without saying anything.
static int DOJRunStep(NSString *name, double timeout, int (^block)(void))
{
    [[DOUIManager sharedInstance] sendLog:name debug:NO];

    __block int result = 0;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0), ^{
        result = block();
        dispatch_semaphore_signal(sem);
    });

    const int64_t timeoutMs = (int64_t)(timeout * 1000.0);
    int64_t waitedMs = 0;
    while (waitedMs < timeoutMs) {
        const int64_t sliceMs = 250;
        if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, sliceMs * NSEC_PER_MSEC)) == 0) {
            printf("[Trollinstaller Terminus] step '%s' done in %.2fs (result %d)\n",
                   name.UTF8String, waitedMs / 1000.0, result);
            return result;
        }
        waitedMs += sliceMs;
        if (waitedMs % 2000 == 0) {
            [[DOUIManager sharedInstance] sendLog:[NSString stringWithFormat:@"%@ (%llds)", name, waitedMs / 1000]
                                            debug:NO update:YES];
        }
    }

    printf("[Trollinstaller Terminus] step '%s' TIMED OUT after %.0fs\n", name.UTF8String, timeout);
    [[DOUIManager sharedInstance] sendLog:[NSString stringWithFormat:@"%@ TIMED OUT after %.0fs", name, timeout]
                                    debug:NO update:YES];
    return DOJ_STEP_TIMED_OUT;
}

static NSError *DOJStepTimeoutError(NSString *name, double timeout, NSInteger code)
{
    return [NSError errorWithDomain:JBErrorDomain code:code userInfo:@{NSLocalizedDescriptionKey :
        [NSString stringWithFormat:@"Stuck at '%@' for %.0f seconds - stopped waiting", name, timeout]}];
}

- (NSError *)applyProtection
{
    int r = [[DOEnvironmentManager sharedManager] setPrivatePrebootProtected:YES];
    if (r != 0) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedInitProtection userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed initializing protection with error: %d", r]}];
    }
    return nil;
}

- (NSError *)createFakeLib
{
    NSString *basebinPath = JBROOT_PATH(@"/basebin");
    NSString *genPath = [basebinPath stringByAppendingPathComponent:@"gen"];
    NSString *fakelibPath = [basebinPath stringByAppendingPathComponent:@".fakelib"];
    NSString *versionPath = [basebinPath stringByAppendingPathComponent:@".version"];

    NSString *dopamineVersion = [NSString stringWithContentsOfFile:versionPath encoding:NSUTF8StringEncoding error:nil];
    if (!dopamineVersion) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedInitFakeLib userInfo:@{NSLocalizedDescriptionKey : @"Creating fakelib failed: basebin version is missing"}];
    }
    NSString *dyldhookMergeDylibName = dyldhook_dylib_for_platform();
    if (!dyldhookMergeDylibName) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedInitFakeLib userInfo:@{NSLocalizedDescriptionKey : @"Creating fakelib failed: no dyldhook for this platform"}];
    }

    NSString *dyldPath = @"/usr/lib/dyld";
    NSString *dyldhookMergeDylibPath = [basebinPath stringByAppendingPathComponent:dyldhookMergeDylibName];
    NSString *fakelibDyldPath = [fakelibPath stringByAppendingPathComponent:@"dyld"];
    NSString *fakelibSystemHookPath = [fakelibPath stringByAppendingPathComponent:@"systemhook.dylib"];
    NSString *targetDyldPath = [basebinPath stringByAppendingPathComponent:@"gen/dyld"];
    NSString *targetSystemhookPath = [basebinPath stringByAppendingPathComponent:@"systemhook.dylib"];
    NSString *dyldOrigPath = [genPath stringByAppendingPathComponent:@"dyld.orig"];
    NSString *dyldInflightPath = [genPath stringByAppendingPathComponent:@"dyld.inflight"];
    NSString *dyldPatchedPath = [genPath stringByAppendingPathComponent:@"dyld"];

    NSFileManager *fm = [NSFileManager defaultManager];

    // 1. Copy /usr/lib into .fakelib and point dyld/systemhook at the patched ones
    int r = DOJRunStep(@"Copying System Libraries", 120.0, ^int{
        [fm createDirectoryAtPath:genPath withIntermediateDirectories:YES attributes:nil error:nil];
        [fm removeItemAtPath:fakelibPath error:nil];
        [fm createDirectoryAtPath:fakelibPath withIntermediateDirectories:YES attributes:nil error:nil];
        carbonCopy(@"/usr/lib", fakelibPath);
        [fm removeItemAtPath:fakelibDyldPath error:nil];
        [fm createSymbolicLinkAtPath:fakelibDyldPath withDestinationPath:targetDyldPath error:nil];
        [fm createSymbolicLinkAtPath:fakelibSystemHookPath withDestinationPath:targetSystemhookPath error:nil];
        carbonCopy(dyldPath, dyldOrigPath);
        carbonCopy(dyldOrigPath, dyldInflightPath);
        return 0;
    });
    if (r == DOJ_STEP_TIMED_OUT) return DOJStepTimeoutError(@"Copying System Libraries", 120.0, JBErrorCodeFailedInitFakeLib);

    // 2. Patch dyld
    r = DOJRunStep(@"Patching Dyld", 30.0, ^int{
        NSString *dyldUUIDPrefix = [@"DOPA" stringByAppendingString:dopamineVersion];
        return apply_dyld_patch(dyldInflightPath, dyldUUIDPrefix.UTF8String);
    });
    if (r == DOJ_STEP_TIMED_OUT) return DOJStepTimeoutError(@"Patching Dyld", 30.0, JBErrorCodeFailedInitFakeLib);
    if (r != 0) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedInitFakeLib userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Creating fakelib failed with error: %d", r]}];
    }

    // 3. Merge dyldhook into the patched dyld (spawns MachOMerger)
    r = DOJRunStep(@"Merging DyldHook", 45.0, ^int{
        return merge_dyldhook(dyldInflightPath, dyldhookMergeDylibPath, dyldInflightPath);
    });
    if (r == DOJ_STEP_TIMED_OUT) return DOJStepTimeoutError(@"Merging DyldHook", 45.0, JBErrorCodeFailedInitFakeLib);
    if (r != 0) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedInitFakeLib userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Creating fakelib failed with error: %d", r]}];
    }

    // 4. Re-sign the merged dyld
    r = DOJRunStep(@"Signing Dyld", 60.0, ^int{
        return resign_file(dyldInflightPath, @"com.apple.dyld", YES);
    });
    if (r == DOJ_STEP_TIMED_OUT) return DOJStepTimeoutError(@"Signing Dyld", 60.0, JBErrorCodeFailedInitFakeLib);
    if (r != 0) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedInitFakeLib userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Creating fakelib failed with error: %d", r]}];
    }
    [fm moveItemAtPath:dyldInflightPath toPath:dyldPatchedPath error:nil];

    // 5. Trust the new dyld
    __block int tcDetail = 0;
    r = DOJRunStep(@"Uploading Dyld TrustCache", 20.0, ^int{
        cdhash_t *cdhashes = NULL;
        uint32_t cdhashesCount = 0;
        file_collect_untrusted_cdhashes_by_path(JBROOT_PATH("/basebin/.fakelib/dyld"), &cdhashes, &cdhashesCount);
        if (cdhashesCount != 1) {
            tcDetail = (int)cdhashesCount;
            free(cdhashes);
            return 1;
        }
        trustcache_file_v1 *dyldTCFile = NULL;
        int br = trustcache_file_build_from_cdhashes(cdhashes, cdhashesCount, &dyldTCFile);
        free(cdhashes);
        if (br != 0) return 2;
        int ur = trustcache_file_upload_with_uuid(dyldTCFile, DYLD_TRUSTCACHE_UUID);
        free(dyldTCFile);
        if (ur != 0) {
            tcDetail = ur;
            return 3;
        }
        return 0;
    });
    if (r == DOJ_STEP_TIMED_OUT) return DOJStepTimeoutError(@"Uploading Dyld TrustCache", 20.0, JBErrorCodeFailedInitFakeLib);
    if (r == 1) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedInitFakeLib userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Got unexpected number of cdhashes for dyld???: %d", tcDetail]}];
    if (r == 2) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedInitFakeLib userInfo:@{NSLocalizedDescriptionKey : @"Failed to build dyld trustcache"}];
    if (r == 3) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedInitFakeLib userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed to upload dyld trustcache: %d", tcDetail]}];

    // 6. Mount .fakelib over /usr/lib (spawns jbctl internal fakelib mount)
    r = DOJRunStep(@"Mounting FakeLib", 30.0, ^int{
        return [[DOEnvironmentManager sharedManager] setFakelibMounted:YES];
    });
    if (r == DOJ_STEP_TIMED_OUT) return DOJStepTimeoutError(@"Mounting FakeLib", 30.0, JBErrorCodeFailedInitFakeLib);
    if (r != 0) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedInitFakeLib userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Mounting fakelib failed with error: %d", r]}];
    }

    // Now that fakelib is up, we want to make systemhook inject into any binary we spawn
    setenv("DYLD_INSERT_LIBRARIES", "/usr/lib/systemhook.dylib", 1);
    return nil;
}

- (NSError *)ensureNoDuplicateApps
{
    NSMutableSet *dopamineInstalledAppIds = [NSMutableSet new];
    NSMutableSet *userInstalledAppIds = [NSMutableSet new];
    
    NSString *dopamineAppsPath = JBROOT_PATH(@"/Applications");
    NSString *userAppsPath = @"/var/containers/Bundle/Application";
    
    for (NSString *dopamineAppName in [[NSFileManager defaultManager] contentsOfDirectoryAtPath:dopamineAppsPath error:nil]) {
        NSString *infoPlistPath = [[dopamineAppsPath stringByAppendingPathComponent:dopamineAppName] stringByAppendingPathComponent:@"Info.plist"];
        NSDictionary *infoDictionary = [NSDictionary dictionaryWithContentsOfFile:infoPlistPath];
        NSString *appId = infoDictionary[@"CFBundleIdentifier"];
        if (appId) {
            if (![dopamineInstalledAppIds containsObject:appId]) {
                [dopamineInstalledAppIds addObject:appId];
            }
            else {
                return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedDuplicateApps userInfo:@{ NSLocalizedDescriptionKey : [NSString stringWithFormat:DOLocalizedString(@"Duplicate_Apps_Error_Dopamine_App"), appId, dopamineAppsPath]}];
            }
        }
    }
    
    for (NSString *appUUID in [[NSFileManager defaultManager] contentsOfDirectoryAtPath:userAppsPath error:nil]) {
        NSString *UUIDPath = [userAppsPath stringByAppendingPathComponent:appUUID];
        for (NSString *appCandidate in [[NSFileManager defaultManager] contentsOfDirectoryAtPath:UUIDPath error:nil]) {
            if ([appCandidate.pathExtension isEqualToString:@"app"]) {
                NSString *appPath = [UUIDPath stringByAppendingPathComponent:appCandidate];
                NSString *infoPlistPath = [appPath stringByAppendingPathComponent:@"Info.plist"];
                NSDictionary *infoDictionary = [NSDictionary dictionaryWithContentsOfFile:infoPlistPath];
                NSString *appId = infoDictionary[@"CFBundleIdentifier"];
                if (appId) {
                    [userInstalledAppIds addObject:appId];
                }
            }
        }
    }
    
    NSMutableSet *duplicateApps = dopamineInstalledAppIds.mutableCopy;
    [duplicateApps intersectSet:userInstalledAppIds];
    if (duplicateApps.count) {
        NSMutableString *duplicateAppsString = [NSMutableString new];
        [duplicateAppsString appendString:@"["];
        BOOL isFirst = YES;
        for (NSString *duplicateApp in duplicateApps) {
            if (isFirst) isFirst = NO;
            else [duplicateAppsString appendString:@", "];
            [duplicateAppsString appendString:duplicateApp];
        }
        [duplicateAppsString appendString:@"]"];
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedDuplicateApps userInfo:@{ NSLocalizedDescriptionKey : [NSString stringWithFormat:DOLocalizedString(@"Duplicate_Apps_Error_User_App"), duplicateAppsString, dopamineAppsPath]}];
    }
    
    for (NSString *dopamineAppId in dopamineInstalledAppIds) {
        LSApplicationProxy *appProxy = [LSApplicationProxy applicationProxyForIdentifier:dopamineAppId];
        if (appProxy.installed) {
            NSString *appProxyPath = [[appProxy.bundleURL.path stringByResolvingSymlinksInPath] stringByStandardizingPath];
            if (![appProxyPath hasPrefix:dopamineAppsPath]) {
                return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedDuplicateApps userInfo:@{ NSLocalizedDescriptionKey : [NSString stringWithFormat:DOLocalizedString(@"Duplicate_Apps_Error_Icon_Cache"), dopamineAppId, dopamineAppsPath, appProxy.bundleURL.path]}];
            }
        }
    }
    
    return nil;
}

- (NSError *)removeJailbreak
{
    if (@available(iOS 18.0, *)) {
        // On iOS 18+, jailbreak apps persist on the home screen even after a reboot into unjailbroken state
        // So we need to remove them from icon cache before deleting the bootstrap
        [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Rebuilding Icon Cache") debug:NO];
        [[DOEnvironmentManager sharedManager] rebuildIconCache];
    }

    NSError *err;
    [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Removing Jailbreak") debug:NO];
    err = [[DOEnvironmentManager sharedManager] deleteBootstrap];
    if (err) return err;

    return nil;
}

- (NSError *)finalizeBootstrapIfNeeded
{
    return [[DOEnvironmentManager sharedManager] finalizeBootstrap];
}

- (NSError *)cleanUpPostExploitation
{
    if (gLabCredSnapshot.valid) {
        // Put back every hashed byte this app changed, on the credential it
        // changed. Write only what differs, then prove the kernel's hash of
        // the credential equals the value it was inserted with.
        LabCredSnapshot *snap = &gLabCredSnapshot;
        uint64_t current = proc_ucred(proc_self());
        if (current != snap->ucred) {
            printf("CRED_RESTORE note: proc credential changed %#llx -> %#llx, restoring the edited one\n",
                   snap->ucred, current);
        }
        LabCredSnapshot now;
        if (!LabCredCapture(snap->ucred, &now)) {
            return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedGetRoot userInfo:@{NSLocalizedDescriptionKey:@"Failed to read the credential for restore"}];
        }
        unsigned posixWrites = 0, slotWrites = 0;
        for (size_t off = 0; off < LAB_CRED_POSIX_SIZE; off += 4) {
            if (memcmp(now.posix + off, snap->posix + off, 4) != 0) {
                uint32_t value = 0;
                memcpy(&value, snap->posix + off, sizeof(value));
                kwrite32(snap->ucred + LAB_CRED_POSIX_OFFSET + off, value);
                posixWrites++;
            }
        }
        if (snap->label && now.label == snap->label) {
            for (size_t off = 0; off < LAB_LABEL_SLOTS_SIZE; off += 8) {
                if (memcmp(now.slots + off, snap->slots + off, 8) != 0) {
                    uint64_t value = 0;
                    memcpy(&value, snap->slots + off, sizeof(value));
                    kwrite64(snap->label + LAB_LABEL_SLOTS_OFFSET + off, value);
                    slotWrites++;
                }
            }
        }
        LabCredSnapshot after;
        BOOL read = LabCredCapture(snap->ucred, &after);
        BOOL same = read && after.label == snap->label &&
            memcmp(after.posix, snap->posix, sizeof(after.posix)) == 0 &&
            memcmp(after.audit, snap->audit, sizeof(after.audit)) == 0 &&
            memcmp(after.slots, snap->slots, sizeof(after.slots)) == 0 &&
            after.hash == snap->hash;
        printf("CRED_RESTORE ucred=%#llx posix_writes=%u slot_writes=%u hash_before_restore=%#x hash_after=%#x hash_original=%#x %s\n",
               snap->ucred, posixWrites, slotWrites, now.hash, read ? after.hash : 0, snap->hash,
               same ? "MATCH" : "MISMATCH");
        if (!same) {
            return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedGetRoot userInfo:@{NSLocalizedDescriptionKey:@"Credential hash did not return to its original value"}];
        }
        return nil;
    }

    if (@available(iOS 17.0, *)) {
        uint64_t proc = proc_self();
        uint64_t ucred = proc_ucred(proc);

        // Get uid 0
        kwrite32(ucred + koffsetof(ucred, svuid), 501);
        kwrite32(ucred + koffsetof(ucred, ruid), 501);
        kwrite32(ucred + koffsetof(ucred, uid), 501);
        
        // Get gid 0
        kwrite32(ucred + koffsetof(ucred, rgid), 501);
        kwrite32(ucred + koffsetof(ucred, svgid), 501);
        kwrite32(ucred + koffsetof(ucred, groups), 501);
    }

    return nil;
}

- (void)runWithError:(NSError **)errOut didRemoveJailbreak:(BOOL*)didRemove showLogs:(BOOL *)showLogs
{
    BOOL removeJailbreakEnabled = [[DOPreferenceManager sharedManager] boolPreferenceValueForKey:@"removeJailbreakEnabled" fallback:NO];
    BOOL tweaksEnabled = [[DOPreferenceManager sharedManager] boolPreferenceValueForKey:@"tweakInjectionEnabled" fallback:NO];
    BOOL idownloadEnabled = [[DOPreferenceManager sharedManager] boolPreferenceValueForKey:@"idownloadEnabled" fallback:NO];
    BOOL appJITEnabled = [[DOPreferenceManager sharedManager] boolPreferenceValueForKey:@"appJITEnabled" fallback:YES];
    NSNumber *jetsamMultiplierOption = [[DOPreferenceManager sharedManager] preferenceValueForKey:@"jetsamMultiplier"];
    
    struct utsname systemInfo;
    uname(&systemInfo);
    NSString *startLog = [NSString stringWithFormat:@"Starting TrollStore Lite install (Model: %s, %@, Configuration: {removeJailbreak=%d, tweakInjection=%d, idownload=%d, appJIT=%d})", systemInfo.machine, NSProcessInfo.processInfo.operatingSystemVersionString, removeJailbreakEnabled, tweaksEnabled, idownloadEnabled, appJITEnabled];
    [[DOUIManager sharedInstance] sendLog:startLog debug:YES];
    
    *errOut = [self gatherSystemInformation];
    if (*errOut) return;
    *errOut = [self doExploitation];
    if (*errOut) {
        // We don't care about the return value of cleanup at this point, we just need to prevent a panic on exit
        [self cleanUpExploits];
        return;
    }
    
    gSystemInfo.jailbreakSettings.markAppsAsDebugged = appJITEnabled;
    gSystemInfo.jailbreakSettings.jetsamMultiplier = jetsamMultiplierOption ? (jetsamMultiplierOption.doubleValue / 2) : 0;
    
    [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Building Phys R/W Primitive") debug:NO];
    *errOut = [self buildPhysRWPrimitive];
    if (*errOut) {
        [self cleanUpExploits];
        return;
    }
    [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Cleaning Up Exploits") debug:NO];
    *errOut = [self cleanUpExploits];
    if (*errOut) return;
    
    // We will not be able to reset this after elevating privileges, so do it now
    if (removeJailbreakEnabled) [[DOPreferenceManager sharedManager] setPreferenceValue:@NO forKey:@"removeJailbreakEnabled"];

    [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Elevating Privileges") debug:NO];
    *errOut = [self elevatePrivileges];

    if (*errOut) return;
    *errOut = [self showNonDefaultSystemApps];
    if (*errOut) {
        [self cleanUpPostExploitation];
        return;
    }
    *errOut = [self ensureDevModeEnabled];
    if (*errOut) {
        [self cleanUpPostExploitation];
        return;
    }

    // Now that we are unsandboxed, populate the jailbreak root path
    *errOut = [[DOEnvironmentManager sharedManager] ensureJailbreakRootExists];
    if (*errOut) {
        [self cleanUpPostExploitation];
        return;
    }
    
    *errOut = [[DOEnvironmentManager sharedManager] prepareBootstrap];
    if (*errOut) {
        [self cleanUpPostExploitation];
        return;
    }
    setenv("PATH", "/sbin:/bin:/usr/sbin:/usr/bin:/var/jb/sbin:/var/jb/bin:/var/jb/usr/sbin:/var/jb/usr/bin", 1);
    setenv("TERM", "xterm-256color", 1);

    *errOut = [[DOEnvironmentManager sharedManager] updateBootLogo];
    if (*errOut) {
        [self cleanUpPostExploitation];
        return;
    }
    
    if (!tweaksEnabled) {
        printf("Creating safe mode marker file since tweaks were disabled in settings\n");
        [[NSData data] writeToFile:JBROOT_PATH(@"/basebin/.safe_mode") atomically:YES];
    }
    
    [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Loading BaseBin TrustCache") debug:NO];
    *errOut = [self loadBasebinTrustcache];
    if (*errOut) {
        [self cleanUpPostExploitation];
        return;
    }

    if (removeJailbreakEnabled) {
        *errOut = [self removeJailbreak];
        [self cleanUpPostExploitation];
        if (!*errOut) *didRemove = YES;
        return;
    }

    [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Initializing Environment") debug:NO];
    *errOut = [self injectLaunchdHook];
    if (*errOut) {
        [self cleanUpPostExploitation];
        return;
    }
    
    // After the launchd hook is initialized, we need to make the app believe the device is jailbroken
    [[DOEnvironmentManager sharedManager] setJailbroken:YES withVersion:[NSString stringWithContentsOfFile:JBROOT_PATH(@"/basebin/.version") encoding:NSUTF8StringEncoding error:nil]];
    
    // Now that we can, protect important system files by bind mounting on top of them
    // This will be always be done during the userspace reboot
    // We also do it now though in case there is a failure between the now step and the userspace reboot
    [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Initializing Protection") debug:NO];
    *errOut = [self applyProtection];
    if (*errOut) {
        [self cleanUpPostExploitation];
        return;
    }
    
    [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Applying Bind Mount") debug:NO];
    *errOut = [self createFakeLib];
    if (*errOut) {
        [self cleanUpPostExploitation];
        return;
    }
    
    // Unsandbox iconservicesagent so that app icons can work
    DOJRunStep(@"Restarting Icon Services", 15.0, ^int{
        return exec_cmd_trusted(JBROOT_PATH("/usr/bin/killall"), "-9", "iconservicesagent", NULL);
    });

    __block NSError *finalizeError = nil;
    int finResult = DOJRunStep(@"Preparing TrollStore Lite", 240.0, ^int{
        finalizeError = [self finalizeBootstrapIfNeeded];
        return finalizeError ? 1 : 0;
    });
    if (finResult == DOJ_STEP_TIMED_OUT) {
        *errOut = DOJStepTimeoutError(@"Preparing TrollStore Lite", 240.0, JBErrorCodeStepTimeout);
        [self cleanUpPostExploitation];
        return;
    }
    *errOut = finalizeError;
    if (*errOut) {
        [self cleanUpPostExploitation];
        return;
    }

    [[DOEnvironmentManager sharedManager] setIDownloadEnabled:idownloadEnabled needsUnsandbox:NO];

    __block NSError *duplicateError = nil;
    int dupResult = DOJRunStep(@"Checking For Duplicate Apps", 20.0, ^int{
        duplicateError = [self ensureNoDuplicateApps];
        return duplicateError ? 1 : 0;
    });
    if (dupResult != DOJ_STEP_TIMED_OUT) {
        *errOut = duplicateError;
        if (*errOut) {
            [self cleanUpPostExploitation];
            *showLogs = NO;
            return;
        }
    } else {
        *errOut = nil;
    }
    *errOut = [self cleanUpPostExploitation];


    //printf("Starting launch daemons...\n");
    //exec_cmd_trusted(JBROOT_PATH("/usr/bin/uicache"), "-a", NULL);
    //exec_cmd_trusted(JBROOT_PATH("/usr/bin/launchctl"), "bootstrap", "system", JBROOT_PATH("/Library/LaunchDaemons"), NULL);
    //exec_cmd_trusted(JBROOT_PATH("/usr/bin/launchctl"), "bootstrap", "system", JBROOT_PATH("/basebin/LaunchDaemons"), NULL);
    // Note: This causes the app to freeze in some instances due to launchd only having physrw_pte, we might want to only do it when neccessary
    // It's only neccessary when we don't immediately userspace reboot
    
    printf("Done!\n");
}

- (void)finalize
{
    [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Rebooting Userspace") debug:NO];
    if (!gLabCredSnapshot.valid) {
        [[DOEnvironmentManager sharedManager] rebootUserspace];
        return;
    }

    // The stock path asks the jailbreak server for root and for the sandbox
    // label, and the server decides from the caller's audit token. This
    // kernel no longer keeps that token where the server patches it
    // (proc_ro.task_tokens is 0 from 26.5 on), so the request is refused and
    // jbctl is never started. Instead: raise this process's own credential
    // again, start jbctl parked on a pipe, put every hashed credential byte
    // back, and only then let jbctl reboot userspace. jbctl gets its own
    // credential at exec, so nothing edited in place is ever freed.
    NSError *error = [self elevatePrivileges];
    if (error) {
        printf("FINALIZE elevate failed: %s\n", error.description.UTF8String);
        [self cleanUpPostExploitation];
        return;
    }

    NSArray<NSString *> *labArguments = NSProcessInfo.processInfo.arguments;
    NSUInteger labPreIndex = [labArguments indexOfObject:@"--lab-pre-reboot-exec"];
    if (labPreIndex != NSNotFound && labPreIndex + 1 < labArguments.count) {
        // Lab only: one root shell command inside the bootstrap, run while
        // this process is still elevated and before userspace restarts.
        setenv("DEBIAN_FRONTEND", "noninteractive", 1);
        int labStatus = exec_cmd_trusted(JBROOT_PATH("/bin/sh"), "-c", labArguments[labPreIndex + 1].UTF8String, NULL);
        printf("LAB_PRE_REBOOT_EXEC status=%d\n", labStatus);
        fflush(stdout);
    }

    int waitPipe[2] = { -1, -1 };
    if (pipe(waitPipe) != 0) {
        printf("FINALIZE pipe failed errno=%d\n", errno);
        [self cleanUpPostExploitation];
        return;
    }
    const char *jbctlPath = JBROOT_PATH("/basebin/jbctl");
    char *const argv[] = { (char *)jbctlPath, "reboot_userspace", "--waitfor", "3", NULL };
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, waitPipe[0], 3);
    pid_t pid = 0;
    int spawnResult = posix_spawn(&pid, jbctlPath, &actions, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&actions);
    printf("FINALIZE spawn jbctl result=%d pid=%d uid=%d\n", spawnResult, pid, getuid());

    error = [self cleanUpPostExploitation];
    if (spawnResult != 0 || error) {
        printf("FINALIZE not rebooting: spawn=%d restore=%s\n", spawnResult,
               error ? error.localizedDescription.UTF8String : "ok");
        if (spawnResult == 0) kill(pid, SIGKILL);
        close(waitPipe[0]);
        close(waitPipe[1]);
        return;
    }

    printf("FINALIZE credential restored, releasing jbctl\n");
    fflush(stdout);
    char go = 'w';
    write(waitPipe[1], &go, sizeof(go));
    close(waitPipe[0]);
    close(waitPipe[1]);
    int status = 0;
    waitpid(pid, &status, 0);
    printf("FINALIZE jbctl exited status=%#x\n", status);
}

- (IOSurfaceRef)allocatePurpleGfxMemWithSize:(size_t)size
{
    NSDictionary *surfaceProperties = @{
        @"IOSurfaceMemoryRegion" : @"PurpleGfxMem",
        @"IOSurfaceAllocSize" : @(size),
    };
    return IOSurfaceCreate((__bridge CFDictionaryRef)surfaceProperties);
}

- (BOOL)surfaceIsContiguous:(IOSurfaceRef)surface
{
    vm_address_t mem_addr = (vm_address_t)IOSurfaceGetBaseAddress(surface);
    vm_size_t mem_size = (vm_size_t)IOSurfaceGetAllocSize(surface);
    vm_region_submap_short_info_data_64_t info = {0};
    uint32_t count = VM_REGION_SUBMAP_SHORT_INFO_COUNT_64;
    natural_t depth = 9999999;
    
    kern_return_t kr = vm_region_recurse_64(mach_task_self(), &mem_addr, &mem_size, &depth, (vm_region_recurse_info_t)&info, &count);
    return (kr == 0 && info.share_mode == SM_EMPTY && info.object_id != 0);
}

- (BOOL)contiguousMappingWorks
{
    IOSurfaceRef surface = [self allocatePurpleGfxMemWithSize:0x8000];
    if (surface == NULL) return false;
    
    BOOL contiguous = [self surfaceIsContiguous:surface];
    CFRelease(surface);
    return contiguous;
}

- (BOOL)contiguousMappingWorkaroundNeeded
{
    DOExploit *kernelExploit = [DOExploitManager sharedManager].selectedKernelExploit;
    if ([kernelExploit hasRequirement:@"contiguousMapping"]) {
        return ![self contiguousMappingWorks];
    }
    return NO;
}

- (int)crashBackboardd
{
#pragma pack(push, 4)
    typedef struct {
        mach_msg_header_t header;
        mach_msg_body_t body;
        mach_msg_ool_descriptor_t archive;
        NDR_record_t ndr;
        mach_msg_type_number_t archiveLength;
    } Request;
#pragma pack(pop)
    
    kern_return_t bootstrap_look_up(mach_port_t, const char *, mach_port_t *);
    
    NSData *archive =
        [NSKeyedArchiver archivedDataWithRootObject:@[ @[] ]
                              requiringSecureCoding:YES
                                              error:nil];
    mach_port_t bootstrap = MACH_PORT_NULL;
    mach_port_t service = MACH_PORT_NULL;

    if (!archive ||
        task_get_bootstrap_port(mach_task_self(), &bootstrap) != KERN_SUCCESS ||
        bootstrap_look_up(bootstrap, "com.apple.backboard.hid.services", &service) != KERN_SUCCESS) {
        return -1;
    }

    Request request = {0};
    request.header.msgh_bits =
        MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0) | MACH_MSGH_BITS_COMPLEX;
    request.header.msgh_size = sizeof(request);
    request.header.msgh_remote_port = service;
    request.header.msgh_id = 6000032;   // kPostTouchAnnotationsMessageID
    request.body.msgh_descriptor_count = 1;
    request.archive.address = (void *)archive.bytes;
    request.archive.size = (mach_msg_size_t)archive.length;
    request.archive.copy = MACH_MSG_VIRTUAL_COPY;
    request.archive.type = MACH_MSG_OOL_DESCRIPTOR;
    request.ndr = NDR_record;
    request.archiveLength = (mach_msg_type_number_t)archive.length;

    (void)mach_msg(&request.header,
                   MACH_SEND_MSG | MACH_SEND_TIMEOUT,
                   request.header.msgh_size,
                   0,
                   MACH_PORT_NULL,
                   1000,
                   MACH_PORT_NULL);
    
    mach_port_deallocate(mach_task_self(), service);
    return 0;
}

- (int)crashBackboardd_15
{
    // CVE-2024-27801
    xpc_connection_t (*haxx_xpc_connection_create_mach_service)(const char *, dispatch_queue_t, uint64_t) = dlsym(RTLD_DEFAULT, "xpc_connection_create_mach_service");
    if (!haxx_xpc_connection_create_mach_service) {
        return -1;
    }
    xpc_connection_t client = haxx_xpc_connection_create_mach_service("com.apple.backboard.TouchDeliveryPolicyServer", NULL, 0);
    xpc_connection_set_event_handler(client, ^(xpc_object_t event) {});
    xpc_connection_resume(client);
    xpc_object_t message = xpc_dictionary_create(NULL, NULL, 0);
    uint8_t root[1024] = { 0 };
    memcpy(root, "bplist17", strlen("bplist17"));
    xpc_dictionary_set_data(message, "root",root, 1024);
    xpc_dictionary_set_uint64(message, "proxynum", 1);
    xpc_dictionary_set_uint64(message, "inv", 1);
    uint8_t uaf_xpc[1024];
    memset(uaf_xpc, 0x41, 1024);
    xpc_dictionary_set_value(message, "ool", xpc_data_create(uaf_xpc, 1024));
    xpc_connection_send_message_with_reply_sync(client, message);
    return 0;
}

- (void)applyContiguousMappingWorkaround
{
    if (@available(iOS 16.0, *)) {
        [self crashBackboardd];
    }
    else {
        [self crashBackboardd_15];
    }
    // After backboardd has crashed, we have about 200ms until the new backboardd kills our app
    // In this timeframe we need to steal it's contiguous PurpleGfxMem allocation
    IOSurfaceRef surface = NULL;
    do {
        if (surface) {
            CFRelease(surface);
            surface = NULL;
            usleep(50);
        }
        surface = [self allocatePurpleGfxMemWithSize:0x8000];
    }
    while (![self surfaceIsContiguous:surface]);
    
    printf("Got contiguous mapping surface %p\n", surface);
    
    // We keep the surface alive for another 20 seconds
    // This persists our process being killed
    // Once it is freed, the next Dopamine can regain the contiguous mapping
    mach_port_t surfacePort = IOSurfaceCreateMachPort(surface);
    kern_return_t kr = clock_alarm_preserve_port(surfacePort, 20);
    mach_port_mod_refs(mach_task_self(), surfacePort, MACH_PORT_RIGHT_SEND, -1);
    CFRelease(surface);
    
    printf("preserved port? %d\n", kr);
}

@end
