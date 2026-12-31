#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>

// iOS 27 removed -[LSApplicationWorkspace registerApplicationDictionary:]. The
// method is still there but only logs "You cannot use ... to register
// applications anymore" and fails, so uicache can no longer add jailbreak apps
// (Sileo included) to the icon cache.
//
// The entry point that still takes the same per-app dictionary is
//   -registerContainerizedApplicationWithInfoDictionaries:operationUUID:
//        requestContext:saveObserver:registrationError:
// which takes a flat array of registration dictionaries (entries nested under
// _LSBundlePlugins are flattened out as siblings) and reports failure through
// registrationError. lsd gates it behind
// -[_LSDModifyClient clientIsEntitledForEmbeddedRegistrationOperations], which
// the lsd half of this fix (lsd.x) forces to YES.

static BOOL (*orig_registerApplicationDictionary)(id, SEL, NSDictionary *);

static BOOL new_registerApplicationDictionary(id self, SEL _cmd, NSDictionary *dictionary)
{
	SEL containerized = NSSelectorFromString(@"registerContainerizedApplicationWithInfoDictionaries:operationUUID:requestContext:saveObserver:registrationError:");
	if (!dictionary || ![self respondsToSelector:containerized]) {
		return orig_registerApplicationDictionary(self, _cmd, dictionary);
	}

	NSMutableDictionary *appDictionary = [dictionary mutableCopy];
	NSMutableArray *infoDictionaries = [NSMutableArray arrayWithObject:appDictionary];
	id plugins = dictionary[@"_LSBundlePlugins"];
	if ([plugins isKindOfClass:[NSDictionary class]]) {
		[appDictionary removeObjectForKey:@"_LSBundlePlugins"];
		NSArray *pluginKeys = [[(NSDictionary *)plugins allKeys]
			sortedArrayUsingSelector:@selector(compare:)];
		for (NSString *pluginKey in pluginKeys) {
			id plugin = ((NSDictionary *)plugins)[pluginKey];
			if ([plugin isKindOfClass:[NSDictionary class]]) {
				[infoDictionaries addObject:plugin];
			}
		}
	}

	id requestContext = nil;
	Class contextClass = NSClassFromString(@"LSOperationRequestContext");
	if (contextClass) {
		id context = [[contextClass alloc] init];
		if (context) {
			@try {
				[context setValue:@501 forKey:@"targetUserID"];
				requestContext = context;
			}
			@catch (__unused NSException *exception) {
				requestContext = nil;
			}
		}
	}

	Method containerizedMethod = class_getInstanceMethod(object_getClass(self), containerized);
	char returnType[16] = {0};
	if (containerizedMethod) {
		method_getReturnType(containerizedMethod, returnType, sizeof(returnType));
	}

	NSError *error = nil;
	@try {
		if (returnType[0] == '@') {
			(void)((id (*)(id, SEL, NSArray *, NSUUID *, id, id, NSError **))objc_msgSend)(
				self, containerized, infoDictionaries, [NSUUID UUID],
				requestContext, nil, &error);
		} else {
			((void (*)(id, SEL, NSArray *, NSUUID *, id, id, NSError **))objc_msgSend)(
				self, containerized, infoDictionaries, [NSUUID UUID],
				requestContext, nil, &error);
		}
	}
	@catch (NSException *exception) {
		NSLog(@"[rootlesshooks] registration of %@ threw %@: %@", dictionary[@"Path"], exception.name, exception.reason);
		return NO;
	}
	if (error) {
		NSLog(@"[rootlesshooks] registration of %@ failed: %@", dictionary[@"Path"], error);
		return NO;
	}
	return YES;
}

void uicacheInit(void)
{
	Class workspaceClass = objc_getClass("LSApplicationWorkspace");
	SEL containerized = NSSelectorFromString(@"registerContainerizedApplicationWithInfoDictionaries:operationUUID:requestContext:saveObserver:registrationError:");
	// Only where the replacement entry point exists; older systems keep the working original
	if (!workspaceClass || !class_getInstanceMethod(workspaceClass, containerized)) return;

	Method method = class_getInstanceMethod(workspaceClass, @selector(registerApplicationDictionary:));
	if (!method) return;
	orig_registerApplicationDictionary = (BOOL (*)(id, SEL, NSDictionary *))method_setImplementation(method, (IMP)new_registerApplicationDictionary);
}
