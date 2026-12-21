// AppKit calls the service on the application's main thread. The callback
// copies the paths synchronously and schedules all file I/O on the Qt worker.
#import <AppKit/AppKit.h>

typedef int (*ReviewFiles)(int, const char *);
static ReviewFiles review;

@interface YubiUIFileServices : NSObject
@end

@implementation YubiUIFileServices
- (void)reviewFiles:(NSPasteboard *)board userData:(NSString *)mode error:(NSString **)error {
    BOOL sign = [mode isEqualToString:@"sign"];
    if (!review || ![NSThread isMainThread] || (!sign && ![mode isEqualToString:@"verify"])) {
        if (error) *error = NSLocalizedString(@"yubiUI service unavailable.", @"Finder service error");
        return;
    }
    NSArray *urls = [board readObjectsForClasses:@[[NSURL class]]
                                       options:@{NSPasteboardURLReadingFileURLsOnlyKey: @YES}];
    NSMutableArray *paths = [NSMutableArray array];
    for (NSURL *url in urls) {
        if (!url.isFileURL || !url.path.isAbsolutePath ||
            (url.host.length && ![url.host isEqualToString:@"localhost"])) {
            if (error) *error = NSLocalizedString(@"Select local files.", @"Finder service error");
            return;
        }
        [paths addObject:url.path];
    }
    if (!paths.count || paths.count != board.pasteboardItems.count) {
        if (error) *error = NSLocalizedString(@"Select local files.", @"Finder service error");
        return;
    }
    NSData *json = [NSJSONSerialization dataWithJSONObject:paths options:0 error:nil];
    NSString *payload = [[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding];
    if (!payload || !review(sign, payload.UTF8String)) {
        if (error) *error = NSLocalizedString(@"Finish the current yubiUI operation and try again.", @"Finder service error");
    }
}
@end

static YubiUIFileServices *provider;

void YubiUIRegisterServices(ReviewFiles callback) {
    review = callback;
    provider = callback ? [YubiUIFileServices new] : nil;
    NSApp.servicesProvider = provider;
}
