#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <libjailbreak/util.h>
#import <libroot.h>
#import <libproc.h>
#import <sys/param.h>
#import <xpc/xpc.h>
#import <bsm/libbsm.h>
extern int proc_pidpath_audittoken(audit_token_t *audittoken, void *buffer, uint32_t buffersize);
extern void xpc_connection_get_audit_token(xpc_connection_t connection, audit_token_t *token);

// On iOS 27 every embedded registration path (registerApplicationDictionary:
// and registerContainerizedApplicationWithInfoDictionaries:...) passes through
// -[_LSDModifyClient performPostInstallationRegistration:...], which first
// checks -[_LSDModifyClient clientIsEntitledForEmbeddedRegistrationOperations].
// That check inspects the proxied XPC peer, so granting an entitlement to the
// uicache process cannot satisfy it; force the predicate to YES in lsd instead.
static BOOL lsd_allow_embedded_registration(id self, SEL _cmd)
{
	return YES;
}

static BOOL gEmbeddedRegistrationHooked = NO;

static void lsd_install_embedded_registration_hook(void)
{
	if (gEmbeddedRegistrationHooked) return;
	Class client = objc_getClass("_LSDModifyClient");
	SEL selector = NSSelectorFromString(@"clientIsEntitledForEmbeddedRegistrationOperations");
	Method method = client ? class_getInstanceMethod(client, selector) : NULL;
	if (!method) return;
	method_setImplementation(method, (IMP)lsd_allow_embedded_registration);
	gEmbeddedRegistrationHooked = YES;
	NSLog(@"[rootlesshooks] lsd embedded registration gate disabled");
}

static void lsd_image_added(const struct mach_header *mh, intptr_t slide)
{
	lsd_install_embedded_registration_hook();
}

%hookf(NSURL *, _LSGetInboxURLForBundleIdentifier, NSString *bundleIdentifier)
{
	NSURL *origURL = %orig;
	if (![bundleIdentifier hasPrefix:@"com.apple"] && [origURL.path hasPrefix:@"/var/mobile/Library/Application Support/Containers/"]) {
		return [NSURL fileURLWithPath:JBROOT_PATH_NSSTRING(origURL.path)];
	}
	return origURL;
}

%hookf(int, _LSServer_RebuildApplicationDatabases)
{
	int r = %orig;

	dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
		// Ensure jailbreak apps are readded to icon cache after the system reloads it
		// A bit hacky, but works
		const char *uicachePath = JBROOT_PATH_CSTRING("/usr/bin/uicache");
		if (!access(uicachePath, F_OK)) {
			exec_cmd(uicachePath, "-a", NULL);
		}
	});

	return r;
}

// lsd asks this for every entitlement it gates a request on. uicache from the
// jailbreak root has to register apps through an entry point that needs
// com.apple.private.coreservices.can-register-install-results (see uicache.x),
// and its signature does not carry that entitlement. Grant exactly that one
// entitlement to exactly that binary.
static bool token_is_jailbreak_uicache(const audit_token_t *token)
{
	char path[4 * MAXPATHLEN];
	if (!token || proc_pidpath_audittoken((audit_token_t *)token, path, sizeof(path)) <= 0) return false;
	return strcmp(path, JBROOT_PATH_CSTRING("/usr/bin/uicache")) == 0;
}

%group UicacheEntitlement
static bool wants_install_results(CFStringRef entitlement)
{
	return entitlement && CFStringCompare(entitlement, CFSTR("com.apple.private.coreservices.can-register-install-results"), 0) == kCFCompareEqualTo;
}

%hookf(xpc_object_t, _LSCopyEntitlementValueForAuditToken, const audit_token_t *token, CFStringRef entitlement)
{
	xpc_object_t value = %orig;
	if (!value && wants_install_results(entitlement) && token_is_jailbreak_uicache(token)) {
		return xpc_bool_create(true);
	}
	return value;
}

%hookf(xpc_object_t, _LSCopyEntitlementValueForXPCConnection, xpc_connection_t connection, CFStringRef entitlement)
{
	xpc_object_t value = %orig;
	if (!value && connection && wants_install_results(entitlement)) {
		audit_token_t token;
		xpc_connection_get_audit_token(connection, &token);
		if (token_is_jailbreak_uicache(&token)) return xpc_bool_create(true);
	}
	return value;
}
%end

void lsdInit(void)
{
	lsd_install_embedded_registration_hook();
	if (!gEmbeddedRegistrationHooked) {
		_dyld_register_func_for_add_image(lsd_image_added);
	}

	MSImageRef coreServicesImage = MSGetImageByName("/System/Library/Frameworks/CoreServices.framework/CoreServices");
	if (coreServicesImage) {
		%init(_LSGetInboxURLForBundleIdentifier = MSFindSymbol(coreServicesImage, "__LSGetInboxURLForBundleIdentifier"),
		  _LSServer_RebuildApplicationDatabases = MSFindSymbol(coreServicesImage, "__LSServer_RebuildApplicationDatabases"));

		// A missing symbol must leave lsd unhooked here, never crash it
		void *copyEntitlement = MSFindSymbol(coreServicesImage, "__LSCopyEntitlementValueForAuditToken");
		void *copyEntitlementXPC = MSFindSymbol(coreServicesImage, "__LSCopyEntitlementValueForXPCConnection");
		NSLog(@"[rootlesshooks] lsd entitlement symbols token=%p xpc=%p", copyEntitlement, copyEntitlementXPC);
		if (copyEntitlement && copyEntitlementXPC) {
			%init(UicacheEntitlement, _LSCopyEntitlementValueForAuditToken = copyEntitlement,
				  _LSCopyEntitlementValueForXPCConnection = copyEntitlementXPC);
		}
	}
}