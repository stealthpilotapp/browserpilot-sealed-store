// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#import "WMPersonKey.h"
#import "WMProfileTicket.h"
#import "WMTicketJWS.h"
#import <CommonCrypto/CommonCrypto.h>
#import <Security/Security.h>
#include <string.h>

// CommonCrypto keeps HKDF and one-shot GCM outside its public headers; the sealed layer declares the same functions
// (the sealed layer's core/SealCrypto.cpp).
typedef struct CCKDFParameters *CCKDFParametersRef;
extern CCStatus CCKDFParametersCreateHkdf(CCKDFParametersRef *, const void *salt, size_t saltLen, const void *context, size_t contextLen);
extern void CCKDFParametersDestroy(CCKDFParametersRef);
extern CCStatus CCDeriveKey(const CCKDFParametersRef, uint32_t digest, const void *keyDerivationKey, size_t keyDerivationKeyLen, void *derivedKey,
                            size_t derivedKeyLen);
extern CCCryptorStatus CCCryptorGCMOneshotEncrypt(CCAlgorithm, const void *key, size_t keyLength, const void *iv, size_t ivLength, const void *aData,
                                                  size_t aDataLength, const void *dataIn, size_t dataInLength, void *cipherOut, void *tagOut,
                                                  size_t tagLength);
extern CCCryptorStatus CCCryptorGCMOneshotDecrypt(CCAlgorithm, const void *key, size_t keyLength, const void *iv, size_t ivLength, const void *aData,
                                                  size_t aDataLength, const void *dataIn, size_t dataInLength, void *dataOut, const void *tagIn,
                                                  size_t tagLength);

static const uint32_t WMDigestSHA256 = 10;
static const size_t WMKeyBytes = 32, WMIDBytes = 16, WMCheckBytes = 8, WMPointBytes = 65, WMTagBytes = 16, WMNonceBytes = 12;
static const uint8_t WMHalfVersion = 1, WMEnvelopeVersion = 2;

static NSString *const WMRootService = @"app.stealthpilot.browser.profile-key";
// This Mac's own agreement key: never synchronized.
static NSString *const WMDeviceService = @"app.stealthpilot.browser.profile-key.device";
static NSString *const WMDeviceAccount = @"agreement";

static void WMWipe(NSMutableData *data) {
  if (data.length) memset_s(data.mutableBytes, data.length, 0, data.length);
}

static NSData *WMSHA256(NSData *data) {
  uint8_t out[CC_SHA256_DIGEST_LENGTH];
  CC_SHA256(data.bytes, (CC_LONG)data.length, out);
  return [NSData dataWithBytes:out length:sizeof out];
}

static NSString *WMHex(NSData *data) {
  NSMutableString *out = [NSMutableString stringWithCapacity:data.length * 2];
  const uint8_t *bytes = data.bytes;
  for (NSUInteger i = 0; i < data.length; i++) [out appendFormat:@"%02x", bytes[i]];
  return out;
}

static NSData *WMBase64URL(id text, NSUInteger length) {
  if (![text isKindOfClass:NSString.class]) return nil;
  NSData *data = WMJWSBase64URLDecode(text);
  // The one canonical spelling, as every reader of the format.
  if (data.length != length || ![WMJWSBase64URLEncode(data) isEqual:text]) return nil;
  return data;
}

// A uuid's 16 bytes.
static NSData *WMUUIDBytes(id text) {
  if (![text isKindOfClass:NSString.class]) return nil;
  NSUUID *uuid = [[NSUUID alloc] initWithUUIDString:text];
  if (!uuid) return nil;
  uuid_t bytes;
  [uuid getUUIDBytes:bytes];
  return [NSData dataWithBytes:bytes length:sizeof bytes];
}

NSData *WMPersonKeyInfo(NSString *label, NSArray<NSData *> *fields) {
  NSMutableData *info = [[label dataUsingEncoding:NSASCIIStringEncoding] mutableCopy];
  [info appendBytes:"\0" length:1];
  for (NSData *field in fields) [info appendData:field];
  return info;
}

NSData *WMPersonKeyDerive(NSData *ikm, NSData *salt, NSData *info, size_t length) {
  uint8_t zeros[32] = {0};
  CCKDFParametersRef parameters = NULL;
  if (CCKDFParametersCreateHkdf(&parameters, salt ? salt.bytes : zeros, salt ? salt.length : sizeof zeros, info.bytes, info.length) != kCCSuccess)
    return nil;
  NSMutableData *out = [NSMutableData dataWithLength:length];
  CCStatus status = CCDeriveKey(parameters, WMDigestSHA256, ikm.bytes, ikm.length, out.mutableBytes, length);
  CCKDFParametersDestroy(parameters);
  return status == kCCSuccess ? out : nil;
}

static uint32_t WMBigEndian32(uint32_t value) {
  return CFSwapInt32HostToBig(value);
}

NSData *WMPersonKeyCheck(NSData *root) {
  if (root.length != WMKeyBytes) return nil;
  return WMPersonKeyDerive(root, nil, WMPersonKeyInfo(@"bp/person/check/v1", @[]), WMCheckBytes);
}

NSData *WMPersonKeyHalf(NSData *root, NSData *keyID, uint32_t generation) {
  if (root.length != WMKeyBytes || keyID.length != WMIDBytes) return nil;
  uint32_t gen = WMBigEndian32(generation);
  return WMPersonKeyDerive(root, nil, WMPersonKeyInfo(@"bp/person/half/v1", @[ keyID, [NSData dataWithBytes:&gen length:4] ]), WMKeyBytes);
}

NSData *WMPersonKeyProxySalt(NSData *root) {
  if (root.length != WMKeyBytes) return nil;
  return WMPersonKeyDerive(root, nil, WMPersonKeyInfo(@"bp/proxy-fp-salt/v1", @[]), WMKeyBytes);
}

static NSData *WMSeal(NSData *key, NSData *nonce, NSData *plain, NSData *aad) {
  NSMutableData *out = [NSMutableData dataWithLength:plain.length + WMTagBytes];
  uint8_t *bytes = out.mutableBytes;
  if (CCCryptorGCMOneshotEncrypt(kCCAlgorithmAES, key.bytes, key.length, nonce.bytes, nonce.length, aad.bytes, aad.length, plain.bytes, plain.length, bytes,
                                 bytes + plain.length, WMTagBytes) != kCCSuccess)
    return nil;
  return out;
}

static NSMutableData *WMOpen(NSData *key, NSData *nonce, NSData *sealed, NSData *aad) {
  if (sealed.length < WMTagBytes) return nil;
  size_t plainBytes = sealed.length - WMTagBytes;
  NSMutableData *out = [NSMutableData dataWithLength:plainBytes];
  const uint8_t *bytes = sealed.bytes;
  if (CCCryptorGCMOneshotDecrypt(kCCAlgorithmAES, key.bytes, key.length, nonce.bytes, nonce.length, aad.bytes, aad.length, bytes, plainBytes,
                                 out.mutableBytes, bytes + plainBytes, WMTagBytes) != kCCSuccess) {
    WMWipe(out);
    return nil;
  }
  return out;
}

static NSDictionary *WMP256Attributes(BOOL private_) {
  return @{
    (id)kSecAttrKeyType : (id)kSecAttrKeyTypeECSECPrimeRandom,
    (id)kSecAttrKeyClass : private_ ? (id)kSecAttrKeyClassPrivate : (id)kSecAttrKeyClassPublic,
    (id)kSecAttrKeySizeInBits : @256,
  };
}

static SecKeyRef WMPublicKey(NSData *point) {
  if (point.length != WMPointBytes || ((const uint8_t *)point.bytes)[0] != 4) return NULL;
  return SecKeyCreateWithData((__bridge CFDataRef)point, (__bridge CFDictionaryRef)WMP256Attributes(NO), NULL);
}

static SecKeyRef WMNewPrivateKey(void) {
  NSDictionary *attributes = @{(id)kSecAttrKeyType : (id)kSecAttrKeyTypeECSECPrimeRandom, (id)kSecAttrKeySizeInBits : @256};
  return SecKeyCreateRandomKey((__bridge CFDictionaryRef)attributes, NULL);
}

static NSData *WMPublicPoint(SecKeyRef privateKey) {
  SecKeyRef publicKey = SecKeyCopyPublicKey(privateKey);
  NSData *point = publicKey ? (__bridge_transfer NSData *)SecKeyCopyExternalRepresentation(publicKey, NULL) : nil;
  if (publicKey) CFRelease(publicKey);
  return point;
}

// The X coordinate of the shared point, as RFC 5903 and every reader of the format take it.
static NSMutableData *WMSharedX(SecKeyRef privateKey, NSData *peerPoint) {
  SecKeyRef peer = WMPublicKey(peerPoint);
  if (!peer) return nil;
  NSData *shared =
      (__bridge_transfer NSData *)SecKeyCopyKeyExchangeResult(privateKey, kSecKeyAlgorithmECDHKeyExchangeStandard, peer, (__bridge CFDictionaryRef) @{}, NULL);
  CFRelease(peer);
  return shared.length == WMKeyBytes ? [shared mutableCopy] : nil;
}

NSData *WMPersonKeySealHalf(NSData *senderPrivate, NSData *kx, NSString *ticket, NSData *profileID, NSArray<NSDictionary *> *records) {
  if (profileID.length != WMIDBytes || !ticket.length) return nil;
  NSMutableData *plain = [NSMutableData data];
  int previous = 0;
  for (NSDictionary *record in records) {
    int type = [record[@"type"] intValue];
    NSData *value = record[@"value"];
    if (type <= previous || type < 1 || type > 4 || value.length > 0xffff) {
      WMWipe(plain);
      return nil;
    }
    previous = type;
    uint8_t head[3] = {(uint8_t)type, (uint8_t)(value.length >> 8), (uint8_t)value.length};
    [plain appendBytes:head length:sizeof head];
    [plain appendData:value];
  }
  SecKeyRef sender = senderPrivate
                         ? SecKeyCreateWithData((__bridge CFDataRef)senderPrivate, (__bridge CFDictionaryRef)WMP256Attributes(YES), NULL)
                         : WMNewPrivateKey();
  if (!sender) {
    WMWipe(plain);
    return nil;
  }
  NSData *senderPoint = WMPublicPoint(sender);
  NSMutableData *shared = WMSharedX(sender, kx);
  CFRelease(sender);
  if (!shared || senderPoint.length != WMPointBytes) {
    WMWipe(plain);
    return nil;
  }
  NSData *ticketHash = WMSHA256([ticket dataUsingEncoding:NSASCIIStringEncoding]);
  NSMutableData *key = [WMPersonKeyDerive(shared, ticketHash, WMPersonKeyInfo(@"bp/ph/v1", @[ profileID ]), WMKeyBytes) mutableCopy];
  WMWipe(shared);
  NSData *sealed = key ? WMSeal(key, [NSMutableData dataWithLength:WMNonceBytes], plain, ticketHash) : nil;
  WMWipe(key);
  WMWipe(plain);
  if (!sealed) return nil;
  NSMutableData *out = [NSMutableData dataWithBytes:&WMHalfVersion length:1];
  [out appendData:senderPoint];
  [out appendData:sealed];
  return out;
}

static const char WMCrockford[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

NSString *WMPersonKeySpareText(NSData *root) {
  if (root.length != WMKeyBytes) return nil;
  NSMutableData *bytes = [root mutableCopy];
  [bytes appendData:[WMSHA256(root) subdataWithRange:NSMakeRange(0, 3)]];
  // 35 bytes, 280 bits: exactly 56 symbols of five bits.
  NSMutableString *out = [NSMutableString string];
  const uint8_t *in = bytes.bytes;
  uint32_t buffer = 0;
  int bits = 0, written = 0;
  for (NSUInteger i = 0; i < bytes.length; i++) {
    buffer = (buffer << 8) | in[i];
    bits += 8;
    while (bits >= 5) {
      if (written && written % 4 == 0) [out appendString:@"-"];
      [out appendFormat:@"%c", WMCrockford[(buffer >> (bits - 5)) & 31]];
      bits -= 5;
      written++;
    }
  }
  WMWipe(bytes);
  return out;
}

NSData *WMPersonKeySpareRoot(NSString *text) {
  if (![text isKindOfClass:NSString.class]) return nil;
  NSMutableData *bytes = [NSMutableData data];
  uint32_t buffer = 0;
  int bits = 0, symbols = 0;
  for (NSUInteger i = 0; i < text.length; i++) {
    unichar c = [text characterAtIndex:i];
    if (c == '-' || c == ' ' || c == '\n' || c == '\t') continue;
    if (c >= 'a' && c <= 'z') c -= 32;
    if (c == 'O') c = '0';
    if (c == 'I' || c == 'L') c = '1';
    const char *at = c < 128 ? strchr(WMCrockford, (char)c) : NULL;
    if (!at || !*at) {
      WMWipe(bytes);
      return nil;
    }
    buffer = (buffer << 5) | (uint32_t)(at - WMCrockford);
    bits += 5;
    symbols++;
    if (bits >= 8) {
      uint8_t byte = (uint8_t)(buffer >> (bits - 8));
      [bytes appendBytes:&byte length:1];
      bits -= 8;
    }
  }
  if (symbols != 56 || bytes.length != WMKeyBytes + 3) {
    WMWipe(bytes);
    return nil;
  }
  NSData *root = [bytes subdataWithRange:NSMakeRange(0, WMKeyBytes)];
  BOOL sound = [[WMSHA256(root) subdataWithRange:NSMakeRange(0, 3)] isEqual:[bytes subdataWithRange:NSMakeRange(WMKeyBytes, 3)]];
  WMWipe(bytes);
  return sound ? root : nil;
}

static const size_t WMPairNonceBytes = 32;

NSData *WMPersonKeyPairCommit(NSData *pubNew, NSData *nonceNew) {
  if (pubNew.length != WMPointBytes || nonceNew.length != WMPairNonceBytes) return nil;
  return WMSHA256(WMPersonKeyInfo(@"bp/pair-commit/v1", @[ pubNew, nonceNew ]));
}

NSString *WMPersonKeyPairCode(NSData *pubNew, NSData *pubGiver, NSData *nonceNew, NSData *nonceGiver) {
  if (pubNew.length != WMPointBytes || pubGiver.length != WMPointBytes || nonceNew.length != WMPairNonceBytes || nonceGiver.length != WMPairNonceBytes) return nil;
  const uint8_t *hash = WMSHA256(WMPersonKeyInfo(@"bp/pair-code/v1", @[ pubNew, pubGiver, nonceNew, nonceGiver ])).bytes;
  uint32_t value = ((uint32_t)hash[0] << 24) | ((uint32_t)hash[1] << 16) | ((uint32_t)hash[2] << 8) | hash[3];
  return [NSString stringWithFormat:@"%06u", value % 1000000];
}

static NSData *WMRandom(size_t length) {
  NSMutableData *out = [NSMutableData dataWithLength:length];
  return SecRandomCopyBytes(kSecRandomDefault, length, out.mutableBytes) == errSecSuccess ? out : nil;
}

// A root's envelope key. `es` is ECDH with the envelope's one-time key; `ss` is ECDH between the two Macs' own keys, the
// ones the confirmed code covers, so only the Mac whose code the person confirmed can make an envelope the new Mac
// opens. The pairing's keys and nonces are bound in as the salt and the AAD.
static NSMutableData *WMEnvelopeKey(NSData *es, NSData *ss, NSData *transcript) {
  if (es.length != WMKeyBytes || ss.length != WMKeyBytes) return nil;
  NSMutableData *ikm = [es mutableCopy];
  [ikm appendData:ss];
  NSMutableData *key = [WMPersonKeyDerive(ikm, transcript, WMPersonKeyInfo(@"bp/person-envelope/v2", @[]), WMKeyBytes) mutableCopy];
  WMWipe(ikm);
  return key;
}

static NSData *WMEnvelopeTranscript(NSData *ephemeral, NSData *pubNew, NSData *pubGiver, NSData *nonceNew, NSData *nonceGiver) {
  return WMSHA256(WMPersonKeyInfo(@"bp/person-envelope/v2", @[ [NSData dataWithBytes:&WMEnvelopeVersion length:1], ephemeral, pubNew, pubGiver, nonceNew, nonceGiver ]));
}

@implementation WMPersonKeychainStore
- (NSMutableDictionary *)query:(NSString *)service account:(NSString *)account {
  NSMutableDictionary *query = [@{
    (id)kSecClass : (id)kSecClassGenericPassword,
    (id)kSecAttrService : service,
    (id)kSecAttrSynchronizable : (id)kSecAttrSynchronizableAny,
    (id)kSecUseDataProtectionKeychain : @YES,
  } mutableCopy];
  if (account) query[(id)kSecAttrAccount] = account;
  return query;
}
- (OSStatus)addData:(NSData *)data service:(NSString *)service account:(NSString *)account synchronizable:(BOOL)synchronizable {
  NSMutableDictionary *item = [self query:service account:account];
  item[(id)kSecAttrSynchronizable] = synchronizable ? @YES : @NO;
  item[(id)kSecValueData] = data;
  // AfterFirstUnlock, not ThisDeviceOnly, for the root: a ThisDeviceOnly item never syncs. This Mac's own keys stay.
  item[(id)kSecAttrAccessible] = synchronizable ? (id)kSecAttrAccessibleAfterFirstUnlock : (id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
  item[(id)kSecAttrLabel] = @"BrowserPilot profile key";
  return SecItemAdd((__bridge CFDictionaryRef)item, NULL);
}
- (OSStatus)copyData:(NSData **)data service:(NSString *)service account:(NSString *)account {
  NSMutableDictionary *query = [self query:service account:account];
  query[(id)kSecReturnData] = @YES;
  query[(id)kSecMatchLimit] = (id)kSecMatchLimitOne;
  CFTypeRef found = NULL;
  OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &found);
  if (status == errSecSuccess) *data = (__bridge_transfer NSData *)found;
  return status;
}
- (OSStatus)removeService:(NSString *)service account:(NSString *)account {
  return SecItemDelete((__bridge CFDictionaryRef)[self query:service account:account]);
}
- (OSStatus)accounts:(NSArray<NSString *> **)accounts service:(NSString *)service {
  NSMutableDictionary *query = [self query:service account:nil];
  query[(id)kSecReturnAttributes] = @YES;
  query[(id)kSecMatchLimit] = (id)kSecMatchLimitAll;
  CFTypeRef found = NULL;
  OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &found);
  if (status == errSecItemNotFound) {
    *accounts = @[];
    return errSecSuccess;
  }
  if (status != errSecSuccess) return status;
  NSMutableArray *names = [NSMutableArray array];
  for (NSDictionary *item in (__bridge_transfer NSArray *)found)
    if ([item[(id)kSecAttrAccount] isKindOfClass:NSString.class]) [names addObject:item[(id)kSecAttrAccount]];
  *accounts = names;
  return errSecSuccess;
}
@end

@interface WMPersonKey ()
@property(nonatomic, strong) id<WMPersonKeyStore> store;
// One pairing at a time on each side, held only in this process: a restart starts it again.
// The new Mac: its nonce, then the giver's key and nonce once revealed.
@property(nonatomic, strong) NSData *pairNonce, *pairGiver, *pairGiverNonce;
// The giving Mac: the commitment it received, its own nonce, then the new Mac's key and nonce once they matched it.
@property(nonatomic, strong) NSData *pairCommitment, *pairOwnNonce, *pairNewMac, *pairNewMacNonce;
@end

@implementation WMPersonKey
+ (NSArray<NSString *> *)commands {
  return @[
    @"personKeyState", @"personKeyCreate", @"personKeyErase", @"personKeyWrapHalf", @"personKeyProxySalt", @"personKeySpareShow", @"personKeySpareCheck",
    @"personKeySpareAccept", @"personKeyPairStart", @"personKeyPairOffer", @"personKeyPairReveal", @"personKeyPairCheck", @"personKeyPairCancel",
    @"personKeyEnvelope", @"personKeyOpenEnvelope"
  ];
}

- (instancetype)initWithStore:(id<WMPersonKeyStore>)store {
  if ((self = [super init])) _store = store;
  return self;
}

static NSString *WMFailure(NSString *what, OSStatus status) {
  CFStringRef text = SecCopyErrorMessageString(status, NULL);
  NSString *message = [NSString stringWithFormat:@"%@: keychain %d: %@", what, (int)status, text ? (__bridge NSString *)text : @""];
  if (text) CFRelease(text);
  return message;
}

// A root record's account: the account's id, the mark, and a number that grows with each rewrite, so a new record
// is added and read back before the one it replaces goes.
static NSString *WMRootPrefix(NSString *userId, NSData *check) {
  return [NSString stringWithFormat:@"%@.%@.", userId, WMHex(check)];
}

- (NSArray<NSString *> *)rootAccounts:(NSString *)prefix error:(NSString **)error {
  NSArray<NSString *> *all = nil;
  OSStatus status = [self.store accounts:&all service:WMRootService];
  if (status != errSecSuccess) return *error = WMFailure(@"the profile key records could not be listed", status), nil;
  NSMutableArray *found = [NSMutableArray array];
  for (NSString *name in all)
    if ([name hasPrefix:prefix]) [found addObject:name];
  return found;
}

// The root with mark `check`, or nil: absent, or every record under the mark fails it.
- (NSMutableData *)root:(NSString *)userId check:(NSData *)check error:(NSString **)error {
  NSArray *names = [self rootAccounts:WMRootPrefix(userId, check) error:error];
  if (!names) return nil;
  for (NSString *name in names) {
    NSData *data = nil;
    OSStatus status = [self.store copyData:&data service:WMRootService account:name];
    if (status == errSecItemNotFound) continue;
    if (status != errSecSuccess) return *error = WMFailure(@"the profile key could not be read", status), nil;
    if (data.length == WMKeyBytes && [WMPersonKeyCheck(data) isEqual:check]) return [data mutableCopy];
  }
  return nil;
}

// Writes `root` under its mark: a new record is added and read back, and only then do earlier records of the same
// mark go. A failed add leaves every earlier record as it was.
- (BOOL)keepRoot:(NSData *)root userId:(NSString *)userId error:(NSString **)error {
  NSData *check = WMPersonKeyCheck(root);
  NSString *prefix = WMRootPrefix(userId, check);
  NSArray<NSString *> *earlier = [self rootAccounts:prefix error:error];
  if (!earlier) return NO;
  long next = 1;
  for (NSString *name in earlier) next = MAX(next, [[name substringFromIndex:prefix.length] integerValue] + 1);
  NSString *account = [prefix stringByAppendingFormat:@"%ld", next];
  OSStatus status = [self.store addData:root service:WMRootService account:account synchronizable:YES];
  if (status != errSecSuccess) return *error = WMFailure(@"the profile key could not be saved", status), NO;
  NSData *back = nil;
  status = [self.store copyData:&back service:WMRootService account:account];
  if (status != errSecSuccess || ![back isEqual:root]) {
    // What was added is not the root: it goes, the earlier records stay.
    [self.store removeService:WMRootService account:account];
    return *error = status == errSecSuccess ? @"the profile key read back is not the one saved" : WMFailure(@"the profile key could not be read back", status), NO;
  }
  for (NSString *name in earlier) [self.store removeService:WMRootService account:name];
  return YES;
}

- (NSData *)deviceKey:(NSString **)error create:(BOOL)create {
  NSData *stored = nil;
  OSStatus status = [self.store copyData:&stored service:WMDeviceService account:WMDeviceAccount];
  if (status == errSecSuccess && stored.length == WMPointBytes + WMKeyBytes) return stored;
  if (status != errSecSuccess && status != errSecItemNotFound) return *error = WMFailure(@"this Mac's key could not be read", status), nil;
  if (!create) return nil;
  SecKeyRef made = WMNewPrivateKey();
  NSData *x963 = made ? (__bridge_transfer NSData *)SecKeyCopyExternalRepresentation(made, NULL) : nil;
  if (made) CFRelease(made);
  if (x963.length != WMPointBytes + WMKeyBytes) return *error = @"this Mac's key could not be made", nil;
  status = [self.store addData:x963 service:WMDeviceService account:WMDeviceAccount synchronizable:NO];
  if (status != errSecSuccess) return *error = WMFailure(@"this Mac's key could not be saved", status), nil;
  return x963;
}

static NSData *WMPointOf(NSData *x963) {
  return [x963 subdataWithRange:NSMakeRange(0, WMPointBytes)];
}

- (NSDictionary *)runAccount:(NSString *)op arguments:(NSDictionary *)c error:(NSString **)error {
  NSString *userId = [c[@"userId"] isKindOfClass:NSString.class] ? c[@"userId"] : @"";
  // The account's id is part of a record's name; it is never a path or a pattern.
  if (![userId length] || [userId rangeOfCharacterFromSet:[NSCharacterSet characterSetWithCharactersInString:@". /"]].location != NSNotFound)
    return *error = @"no userId", nil;
  NSData *check = WMBase64URL(c[@"keyCheck"], WMCheckBytes);

  if ([op isEqual:@"personKeyState"]) {
    // present: a record under the server's mark; other: records of this account under other marks only.
    NSArray *names = [self rootAccounts:[userId stringByAppendingString:@"."] error:error];
    if (!names) return nil;
    NSMutableOrderedSet *marks = [NSMutableOrderedSet orderedSet];
    for (NSString *name in names) {
      NSArray *parts = [name componentsSeparatedByString:@"."];
      if (parts.count == 3) [marks addObject:parts[1]];
    }
    NSString *state = @"missing";
    if (check) {
      NSMutableData *root = [self root:userId check:check error:error];
      if (!root && *error) return nil;
      state = root ? @"present" : marks.count ? @"other" : @"missing";
      WMWipe(root);
    } else if (marks.count)
      state = @"other";
    NSMutableArray *held = [NSMutableArray array];
    for (NSString *hex in marks) {
      NSMutableData *bytes = [NSMutableData data];
      for (NSUInteger i = 0; i + 1 < hex.length; i += 2) {
        unsigned value = 0;
        sscanf([[hex substringWithRange:NSMakeRange(i, 2)] UTF8String], "%2x", &value);
        uint8_t byte = (uint8_t)value;
        [bytes appendBytes:&byte length:1];
      }
      if (bytes.length == WMCheckBytes) [held addObject:WMJWSBase64URLEncode(bytes)];
    }
    return @{@"state" : state, @"held" : held};
  }

  if ([op isEqual:@"personKeyCreate"]) {
    // A new root: the first of the account, or "Start with a New Key", which leaves every earlier record where it is.
    NSMutableData *root = [NSMutableData dataWithLength:WMKeyBytes];
    if (SecRandomCopyBytes(kSecRandomDefault, WMKeyBytes, root.mutableBytes) != errSecSuccess) return *error = @"no random bytes", nil;
    NSData *made = WMPersonKeyCheck(root);
    BOOL kept = [self keepRoot:root userId:userId error:error];
    WMWipe(root);
    return kept ? @{@"keyCheck" : WMJWSBase64URLEncode(made)} : nil;
  }

  if (!check) return *error = @"no keyCheck", nil;

  if ([op isEqual:@"personKeyErase"]) {
    // Only for a root this Mac just made and the server refused (409 PERSON_KEY_EXISTS): nothing was born under it.
    NSArray *names = [self rootAccounts:WMRootPrefix(userId, check) error:error];
    if (!names) return nil;
    for (NSString *name in names) {
      OSStatus status = [self.store removeService:WMRootService account:name];
      if (status != errSecSuccess && status != errSecItemNotFound) return *error = WMFailure(@"the profile key could not be erased", status), nil;
    }
    return @{};
  }

  if ([op isEqual:@"personKeySpareAccept"]) {
    NSData *typed = WMPersonKeySpareRoot(c[@"spare"]);
    if (!typed) return @{@"accepted" : @NO, @"reason" : @"unreadable"};
    if (![WMPersonKeyCheck(typed) isEqual:check]) return @{@"accepted" : @NO, @"reason" : @"otherKey"};
    if (![self keepRoot:typed userId:userId error:error]) return nil;
    return @{@"accepted" : @YES};
  }

  if ([op isEqual:@"personKeyOpenEnvelope"]) {
    // Only after this Mac's person also pressed "The Codes Match" for the code of this pairing.
    if (!self.pairGiver) return *error = @"PERSON_KEY_NOT_PAIRING", nil;
    if (![c[@"confirmed"] isEqual:@YES]) return *error = @"PERSON_KEY_CODE_UNCONFIRMED", nil;
    NSData *envelope = WMJWSBase64URLDecode(c[@"envelope"]);
    NSData *device = [self deviceKey:error create:NO];
    if (!device) {
      if (!*error) *error = @"this Mac has no key to open an envelope";
      return nil;
    }
    if (envelope.length != 1 + WMPointBytes + WMKeyBytes + WMTagBytes || ((const uint8_t *)envelope.bytes)[0] != WMEnvelopeVersion)
      return @{@"accepted" : @NO, @"reason" : @"unreadable"};
    NSData *ephemeral = [envelope subdataWithRange:NSMakeRange(1, WMPointBytes)];
    NSData *point = WMPointOf(device);
    SecKeyRef mine = SecKeyCreateWithData((__bridge CFDataRef)device, (__bridge CFDictionaryRef)WMP256Attributes(YES), NULL);
    NSMutableData *es = mine ? WMSharedX(mine, ephemeral) : nil, *ss = mine ? WMSharedX(mine, self.pairGiver) : nil;
    if (mine) CFRelease(mine);
    NSData *transcript = WMEnvelopeTranscript(ephemeral, point, self.pairGiver, self.pairNonce, self.pairGiverNonce);
    NSMutableData *key = WMEnvelopeKey(es, ss, transcript);
    WMWipe(es);
    WMWipe(ss);
    NSMutableData *root = key ? WMOpen(key, [NSMutableData dataWithLength:WMNonceBytes], [envelope subdataWithRange:NSMakeRange(1 + WMPointBytes, WMKeyBytes + WMTagBytes)], transcript) : nil;
    WMWipe(key);
    // An envelope that does not open was not made by the Mac whose code the person confirmed: the server, or anyone
    // else, holds no key that makes one.
    if (!root) return @{@"accepted" : @NO, @"reason" : @"otherMac"};
    // The account's mark, as a second check: the giver's root is the one the account's profiles were made under.
    if (![WMPersonKeyCheck(root) isEqual:check]) {
      WMWipe(root);
      return @{@"accepted" : @NO, @"reason" : @"otherKey"};
    }
    BOOL kept = [self keepRoot:root userId:userId error:error];
    WMWipe(root);
    if (kept) [self endPairing];
    return kept ? @{@"accepted" : @YES} : nil;
  }

  NSMutableData *root = [self root:userId check:check error:error];
  if (!root) {
    if (!*error) *error = @"PERSON_KEY_MISSING";
    return nil;
  }
  NSDictionary *result = [self run:op root:root arguments:c error:error];
  WMWipe(root);
  return result;
}

// The commands that need the root itself.
- (NSDictionary *)run:(NSString *)op root:(NSData *)root arguments:(NSDictionary *)c error:(NSString **)error {
  if ([op isEqual:@"personKeyProxySalt"]) return @{@"salt" : WMJWSBase64URLEncode(WMPersonKeyProxySalt(root))};

  if ([op isEqual:@"personKeySpareShow"]) return @{@"spare" : WMPersonKeySpareText(root)};

  if ([op isEqual:@"personKeySpareCheck"]) {
    NSData *typed = WMPersonKeySpareRoot(c[@"spare"]);
    return @{@"match" : typed && [typed isEqual:root] ? @YES : @NO};
  }

  if ([op isEqual:@"personKeyWrapHalf"]) {
    // The agreement key and the profile come from a ticket the server signed for a sealed proof, never from the
    // controller: P_k goes only to a key the server saw in the proof it checked.
    NSString *reason = nil;
    NSString *ticket = [c[@"ticket"] isKindOfClass:NSString.class] ? c[@"ticket"] : nil;
    NSDictionary *claims = WMProfileTicketClaims(ticket, c[@"profileId"], &reason);
    if (!claims) return *error = reason ?: @"the ticket is not the server's", nil;
    NSString *purpose = claims[@"pur"];
    NSData *pid = WMUUIDBytes(claims[@"pid"]), *kid = WMBase64URL(claims[@"kid"], WMIDBytes), *kx = WMBase64URL(claims[@"kx"], WMPointBytes);
    if (!pid || !kid || !kx || ![claims[@"kg"] isKindOfClass:NSNumber.class] || ![purpose isKindOfClass:NSString.class])
      return *error = @"the ticket names no profile key", nil;
    uint32_t generation = [claims[@"kg"] unsignedIntValue];
    NSMutableArray *records = [NSMutableArray arrayWithObject:@{@"type" : @1, @"value" : WMPersonKeyHalf(root, kid, generation)}];
    if ([c[@"nextGeneration"] isEqual:@YES]) {
      if (![purpose isEqual:@"rewrap"]) return *error = @"only a rewrap ticket takes the next generation", nil;
      [records addObject:@{@"type" : @2, @"value" : WMPersonKeyHalf(root, kid, generation + 1)}];
    }
    NSDictionary *source = claims[@"src"];
    if ([source isKindOfClass:NSDictionary.class]) {
      NSData *sourceKid = WMBase64URL(source[@"kid"], WMIDBytes);
      if (![purpose isEqual:@"fork"] || !sourceKid || ![source[@"kg"] isKindOfClass:NSNumber.class]) return *error = @"the ticket's source is not a profile key", nil;
      [records addObject:@{@"type" : @3, @"value" : WMPersonKeyHalf(root, sourceKid, [source[@"kg"] unsignedIntValue])}];
    }
    NSDictionary *answer = @{};
    if (c[@"transferSecret"]) {
      if (![@[ @"rewrap", @"fork" ] containsObject:purpose]) return *error = @"only a rewrap or a fork ticket takes a transfer secret", nil;
      NSData *secret = nil;
      if ([c[@"transferSecret"] isEqual:@"new"]) {
        // The sender's T: made here, handed to the controller once, for the package's envelope.
        NSMutableData *made = [NSMutableData dataWithLength:WMKeyBytes];
        if (SecRandomCopyBytes(kSecRandomDefault, WMKeyBytes, made.mutableBytes) != errSecSuccess) return *error = @"no random bytes", nil;
        secret = made;
        answer = @{@"transferSecret" : WMJWSBase64URLEncode(made)};
      } else
        secret = WMBase64URL(c[@"transferSecret"], WMKeyBytes);
      if (!secret) return *error = @"the transfer secret is not 32 bytes of base64url", nil;
      [records addObject:@{@"type" : @4, @"value" : secret}];
    }
    NSData *ph = WMPersonKeySealHalf(nil, kx, ticket, pid, records);
    for (NSDictionary *record in records)
      if ([record[@"value"] isKindOfClass:NSMutableData.class]) WMWipe(record[@"value"]);
    if (!ph) return *error = @"the person half could not be sealed", nil;
    NSMutableDictionary *out = [answer mutableCopy];
    out[@"ph"] = WMJWSBase64URLEncode(ph);
    return out;
  }

  if ([op isEqual:@"personKeyEnvelope"]) {
    // The root for the new Mac, sealed to the key that matched its commitment: only after the person saw the same code
    // on both Macs and pressed "The Codes Match" here. The key is this pairing's, never one the caller names.
    NSData *peer = self.pairNewMac;
    if (!peer) return *error = @"PERSON_KEY_NOT_PAIRING", nil;
    if (![c[@"confirmed"] isEqual:@YES]) return *error = @"PERSON_KEY_CODE_UNCONFIRMED", nil;
    NSData *device = [self deviceKey:error create:NO];
    if (!device) {
      if (!*error) *error = @"this Mac has no key to make an envelope";
      return nil;
    }
    SecKeyRef own = SecKeyCreateWithData((__bridge CFDataRef)device, (__bridge CFDictionaryRef)WMP256Attributes(YES), NULL);
    SecKeyRef sender = WMNewPrivateKey();
    NSData *senderPoint = sender ? WMPublicPoint(sender) : nil;
    NSMutableData *es = sender ? WMSharedX(sender, peer) : nil, *ss = own ? WMSharedX(own, peer) : nil;
    if (sender) CFRelease(sender);
    if (own) CFRelease(own);
    NSData *transcript = senderPoint.length == WMPointBytes ? WMEnvelopeTranscript(senderPoint, peer, WMPointOf(device), self.pairNewMacNonce, self.pairOwnNonce) : nil;
    NSMutableData *key = transcript ? WMEnvelopeKey(es, ss, transcript) : nil;
    WMWipe(es);
    WMWipe(ss);
    NSData *sealed = key ? WMSeal(key, [NSMutableData dataWithLength:WMNonceBytes], root, transcript) : nil;
    WMWipe(key);
    if (!sealed || senderPoint.length != WMPointBytes) return *error = @"the envelope could not be made", nil;
    NSMutableData *envelope = [NSMutableData dataWithBytes:&WMEnvelopeVersion length:1];
    [envelope appendData:senderPoint];
    [envelope appendData:sealed];
    [self endPairing];
    return @{@"envelope" : WMJWSBase64URLEncode(envelope)};
  }

  return *error = @"unknown person key command", nil;
}

- (void)endPairing {
  self.pairNonce = self.pairGiver = self.pairGiverNonce = nil;
  self.pairCommitment = self.pairOwnNonce = self.pairNewMac = self.pairNewMacNonce = nil;
}

// The pairing's steps, which need no account. Every key and nonce is this Mac's own or one the other Mac sent; the
// code is computed here on both sides.
- (NSDictionary *)runPairing:(NSString *)op arguments:(NSDictionary *)c error:(NSString **)error {
  if ([op isEqual:@"personKeyPairCancel"]) {
    [self endPairing];
    return @{};
  }
  NSData *device = [self deviceKey:error create:YES];
  if (!device) return nil;
  NSData *mine = WMPointOf(device);
  if ([op isEqual:@"personKeyPairStart"]) {
    // The new Mac: a fresh nonce, and only the commitment leaves.
    [self endPairing];
    self.pairNonce = WMRandom(WMPairNonceBytes);
    if (!self.pairNonce) return *error = @"no random bytes", nil;
    return @{@"commitment" : WMJWSBase64URLEncode(WMPersonKeyPairCommit(mine, self.pairNonce))};
  }
  if ([op isEqual:@"personKeyPairOffer"]) {
    // The giving Mac: the commitment is kept before this Mac's own key and nonce leave.
    NSData *commitment = WMBase64URL(c[@"commitment"], CC_SHA256_DIGEST_LENGTH);
    if (!commitment) return *error = @"the commitment is not 32 bytes of base64url", nil;
    [self endPairing];
    self.pairCommitment = commitment;
    self.pairOwnNonce = WMRandom(WMPairNonceBytes);
    if (!self.pairOwnNonce) return *error = @"no random bytes", nil;
    return @{@"publicKey" : WMJWSBase64URLEncode(mine), @"nonce" : WMJWSBase64URLEncode(self.pairOwnNonce)};
  }
  NSData *peer = WMBase64URL(c[@"peer"], WMPointBytes), *peerNonce = WMBase64URL(c[@"nonce"], WMPairNonceBytes);
  if (!peer || !WMPublicKey(peer) || !peerNonce) return *error = @"the other Mac's key or nonce is malformed", nil;
  if ([op isEqual:@"personKeyPairReveal"]) {
    // The new Mac, once it has the giver's key and nonce: its own are revealed and the code shown.
    if (!self.pairNonce || self.pairGiver) return *error = @"PERSON_KEY_NOT_PAIRING", nil;
    self.pairGiver = peer;
    self.pairGiverNonce = peerNonce;
    return @{
      @"publicKey" : WMJWSBase64URLEncode(mine),
      @"nonce" : WMJWSBase64URLEncode(self.pairNonce),
      @"code" : WMPersonKeyPairCode(mine, peer, self.pairNonce, peerNonce),
    };
  }
  // personKeyPairCheck, the giving Mac: the revealed key and nonce must be the ones committed to.
  if (!self.pairCommitment || self.pairNewMac) return *error = @"PERSON_KEY_NOT_PAIRING", nil;
  if (![WMPersonKeyPairCommit(peer, peerNonce) isEqual:self.pairCommitment]) {
    [self endPairing];
    return *error = @"PERSON_KEY_COMMITMENT_WRONG", nil;
  }
  self.pairNewMac = peer;
  self.pairNewMacNonce = peerNonce;
  return @{@"code" : WMPersonKeyPairCode(peer, mine, peerNonce, self.pairOwnNonce)};
}

- (NSDictionary *)run:(NSString *)op arguments:(NSDictionary *)c error:(NSString **)error {
  if (![[WMPersonKey commands] containsObject:op]) return *error = @"unknown person key command", nil;
  if ([op hasPrefix:@"personKeyPair"]) return [self runPairing:op arguments:c error:error];
  return [self runAccount:op arguments:c error:error];
}

+ (void)perform:(NSString *)op arguments:(NSDictionary *)arguments done:(void (^)(NSDictionary *, NSString *))done {
  static WMPersonKey *shared;
  static dispatch_queue_t queue;
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    shared = [[WMPersonKey alloc] initWithStore:[WMPersonKeychainStore new]];
    queue = dispatch_queue_create("app.stealthpilot.browser.person-key", DISPATCH_QUEUE_SERIAL);
  });
  dispatch_async(queue, ^{
    NSString *error = nil;
    NSDictionary *result = [shared run:op arguments:arguments error:&error];
    dispatch_async(dispatch_get_main_queue(), ^{
      done(result, error);
    });
  });
}
@end
