// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#import <Foundation/Foundation.h>

#import "CookieJarSnapshot.h"
#import <bp/BPSealedABI.h>
#import "SealSession.h"

#import <algorithm>
#import <cerrno>
#import <dispatch/dispatch.h>
#import <dlfcn.h>
#import <sys/stat.h>
#import <memory>
#import <string>
#import <time.h>
#import <vector>

@interface NSObject (BPCookieStorageInternal)
- (void)registerForPostingNotificationsWithContext:(NSHTTPCookieStorage *)context;
@end

@interface NSHTTPCookieStorage (BPCookieStorage)
@property (nonatomic, readonly) id _cookieStorage;
- (instancetype)_initWithCFHTTPCookieStorage:(CFTypeRef)storage;
@end

// Byte layouts are walked with spans and pointers checked against the format's fixed sizes.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunknown-warning-option"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage"
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage-in-container"

namespace BP::CookieJarSnapshot {

namespace {

constexpr int64_t quietNanoseconds = 2 * NSEC_PER_SEC;
constexpr int64_t latestNanoseconds = 15 * NSEC_PER_SEC;

struct Jar {
    NSHTTPCookieStorage *storage;
    std::string path;
    std::shared_ptr<const Seal::StoreSession> session;
    id observer;
    uint64_t generation { 0 };
    uint64_t firstUnwritten { 0 };
    bool waiting { false };
};

// The network process's cookie work is on its main thread; the snapshot is written there too, so a flush on the way
// out never waits on another queue.
dispatch_queue_t queue()
{
    return dispatch_get_main_queue();
}

std::vector<Jar*>& jars()
{
    static auto* list = new std::vector<Jar*>;
    return *list;
}

// Plist has no URL: a cookie's origin URL goes as its string, which NSHTTPCookie takes back.
NSDictionary *storable(NSHTTPCookie *cookie)
{
    NSMutableDictionary *properties = [cookie.properties mutableCopy];
    for (NSString *key in cookie.properties) {
        id value = properties[key];
        if ([value isKindOfClass:NSURL.class])
            properties[key] = [(NSURL *)value absoluteString];
    }
    return properties;
}

// The snapshot's plaintext: every cookie that outlives the session, as a binary plist of their properties.
NSData *encode(NSArray<NSHTTPCookie *> *cookies)
{
    NSMutableArray *list = [NSMutableArray array];
    NSDate *now = [NSDate date];
    for (NSHTTPCookie *cookie in cookies) {
        // Session cookies end with the session, as they do in an unsealed profile.
        if (cookie.isSessionOnly || (cookie.expiresDate && [cookie.expiresDate compare:now] != NSOrderedDescending))
            continue;
        [list addObject:storable(cookie)];
    }
    NSError *error = nil;
    NSData *data = [NSPropertyListSerialization dataWithPropertyList:list format:NSPropertyListBinaryFormat_v1_0 options:0 error:&error];
    if (!data)
        NSLog(@"Sealed cookie jar: the snapshot cannot be encoded: %@", error);
    return data;
}

void write(Jar& jar)
{
    jar.waiting = false;
    NSData *data = encode(jar.storage.cookies);
    if (!data)
        return;
    if (!jar.session->writeSingleFile(jar.path, Seal::FileKind::Jar, Seal::ByteSpan(static_cast<const uint8_t*>(data.bytes), data.length)))
        NSLog(@"Sealed cookie jar: the snapshot cannot be written (%d)", errno);
}

uint64_t nowNanoseconds()
{
    return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
}

void changed(Jar& jar)
{
    uint64_t now = nowNanoseconds();
    if (!jar.waiting) {
        jar.waiting = true;
        jar.firstUnwritten = now;
    }
    uint64_t generation = ++jar.generation;
    int64_t delay = std::min<int64_t>(quietNanoseconds, static_cast<int64_t>(jar.firstUnwritten + latestNanoseconds) - static_cast<int64_t>(now));
    Jar* target = &jar;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, std::max<int64_t>(delay, 0)), queue(), ^{
        if (target->waiting && (target->generation == generation || nowNanoseconds() >= target->firstUnwritten + latestNanoseconds))
            write(*target);
    });
}

} // namespace

bool attach(NSHTTPCookieStorage *storage, const std::string& path)
{
    auto session = Seal::StoreSession::forPath(path);
    if (!storage || !session)
        return false;
    if ([NSFileManager.defaultManager fileExistsAtPath:@(path.c_str())]) {
        auto plain = session->readSingleFile(path, Seal::FileKind::Jar);
        if (!plain) {
            NSLog(@"Sealed cookie jar: the snapshot is unreadable");
            return false;
        }
        NSData *data = [NSData dataWithBytes:plain->data() length:plain->size()];
        NSError *error = nil;
        NSArray *list = [NSPropertyListSerialization propertyListWithData:data options:NSPropertyListImmutable format:nil error:&error];
        if (![list isKindOfClass:NSArray.class]) {
            NSLog(@"Sealed cookie jar: the snapshot is not a cookie list: %@", error);
            return false;
        }
        for (NSDictionary *properties in list) {
            if (NSHTTPCookie *cookie = [properties isKindOfClass:NSDictionary.class] ? [NSHTTPCookie cookieWithProperties:properties] : nil)
                [storage setCookie:cookie];
        }
    }
    // A storage made over CFNetwork's own posts no change notification until its internals are told which wrapper to
    // post for (the same step WebKit's CookieStorageObserver takes).
    if (id internal = [storage valueForKey:@"_internal"]; [internal respondsToSelector:@selector(registerForPostingNotificationsWithContext:)])
        [internal performSelector:@selector(registerForPostingNotificationsWithContext:) withObject:storage];
    auto* jar = new Jar { storage, path, session, nil };
    jar->observer = [NSNotificationCenter.defaultCenter addObserverForName:NSHTTPCookieManagerCookiesChangedNotification object:nil queue:nil usingBlock:^(NSNotification *note) {
        if (![[note.object _cookieStorage] isEqual:jar->storage._cookieStorage])
            return;
        dispatch_async(queue(), ^{
            changed(*jar);
        });
    }];
    jars().push_back(jar);
    return true;
}

std::optional<Seal::Bytes> snapshotOfCookieFile(const std::string& path)
{
    // CFNetwork's own reader of the file it wrote, the cookie file of an unsealed session: SameSite and every attribute
    // as CFNetwork keeps them. Private to CFNetwork, hence looked up; WebKit declares it the same way (CFNetworkSPI.h).
    using Create = CFTypeRef (*)(CFAllocatorRef, CFURLRef, CFTypeRef);
    static auto create = reinterpret_cast<Create>(dlsym(RTLD_DEFAULT, "CFHTTPCookieStorageCreateFromFile"));
    struct stat info;
    if (!create || lstat(path.c_str(), &info) || !S_ISREG(info.st_mode))
        return std::nullopt;
    @autoreleasepool {
        NSURL *url = [NSURL fileURLWithPath:@(path.c_str())];
        CFTypeRef cookieStorage = create(kCFAllocatorDefault, (__bridge CFURLRef)url, nullptr);
        if (!cookieStorage)
            return std::nullopt;
        NSHTTPCookieStorage *storage = [[NSHTTPCookieStorage alloc] _initWithCFHTTPCookieStorage:cookieStorage];
        CFRelease(cookieStorage);
        NSData *data = storage ? encode(storage.cookies ?: @[]) : nil;
        if (!data)
            return std::nullopt;
        auto* bytes = static_cast<const uint8_t*>(data.bytes);
        return Seal::Bytes(bytes, bytes + data.length);
    }
}

// Every call makes its own wrapper of a session's storage, so the jars are matched by the storage underneath.
void flush(NSHTTPCookieStorage *storage)
{
    for (auto* jar : jars()) {
        if (jar->waiting && [jar->storage._cookieStorage isEqual:storage._cookieStorage])
            write(*jar);
    }
}

} // namespace BP::CookieJarSnapshot

const char* bp_sealed_cookie_jar_file_name(void)
{
    return BP::CookieJarSnapshot::fileName;
}

bool bp_sealed_cookie_jar_attach(void* storage, const char* path)
{
    return path && BP::CookieJarSnapshot::attach((__bridge NSHTTPCookieStorage *)storage, path);
}

void bp_sealed_cookie_jar_flush(void* storage)
{
    BP::CookieJarSnapshot::flush((__bridge NSHTTPCookieStorage *)storage);
}

#pragma clang diagnostic pop
