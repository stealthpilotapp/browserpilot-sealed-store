// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

#import <Foundation/Foundation.h>

// The person's root P of an account: 32 random bytes the window host makes, keeps in the person's
// Keychain. What leaves this file is the root's mark (key_check), the proxy fingerprint salt, the per-profile
// half P_k sealed to a profile process's agreement key (ph), an envelope of the root for another Mac of the
// account, and, each time a person opens the spare key sheet, the root written as the spare key.

// Where the records live. The app uses the data protection keychain; tests give a store of their own, so no test
// ever writes the owner's keychain.
@protocol WMPersonKeyStore <NSObject>
// Adds a new item; never replaces one (errSecDuplicateItem when the account exists).
- (OSStatus)addData:(NSData *)data service:(NSString *)service account:(NSString *)account synchronizable:(BOOL)synchronizable;
// errSecItemNotFound when there is none.
- (OSStatus)copyData:(NSData **)data service:(NSString *)service account:(NSString *)account;
- (OSStatus)removeService:(NSString *)service account:(NSString *)account;
// Every account of `service`, synchronizable or not.
- (OSStatus)accounts:(NSArray<NSString *> **)accounts service:(NSString *)service;
@end

// The data protection keychain under the host's keychain access group (as WMBackupKey).
@interface WMPersonKeychainStore : NSObject <WMPersonKeyStore>
@end

@interface WMPersonKey : NSObject
- (instancetype)initWithStore:(id<WMPersonKeyStore>)store;
// One window command ("personKey…"). Answers the result, or nil with `error` set.
- (NSDictionary *)run:(NSString *)op arguments:(NSDictionary *)arguments error:(NSString **)error;
// The commands this class answers.
+ (NSArray<NSString *> *)commands;
// Answers on the main queue; the keychain is asked off it, one command at a time.
+ (void)perform:(NSString *)op arguments:(NSDictionary *)arguments done:(void (^)(NSDictionary *result, NSString *error))done;
@end

// The byte constructions, apart from the keychain, so the shared vectors can check them.
// HKDF-SHA256 (RFC 5869); `salt` nil means 32 zero bytes.
__attribute__((visibility("hidden"))) NSData *WMPersonKeyDerive(NSData *ikm, NSData *salt, NSData *info, size_t length);
// The label, one zero byte, then the fields.
__attribute__((visibility("hidden"))) NSData *WMPersonKeyInfo(NSString *label, NSArray<NSData *> *fields);
__attribute__((visibility("hidden"))) NSData *WMPersonKeyCheck(NSData *root);
__attribute__((visibility("hidden"))) NSData *WMPersonKeyHalf(NSData *root, NSData *keyID, uint32_t generation);
__attribute__((visibility("hidden"))) NSData *WMPersonKeyProxySalt(NSData *root);
// ph: version 1 ‖ the sender's one-time public key ‖ ciphertext ‖ tag; `records` are {type, value} in increasing
// type. `senderPrivate` is X9.63 (04 ‖ X ‖ Y ‖ K) for a vector; nil makes a new pair, as every real transfer does.
__attribute__((visibility("hidden"))) NSData *WMPersonKeySealHalf(NSData *senderPrivate, NSData *kx, NSString *ticket, NSData *profileID,
                                                                   NSArray<NSDictionary *> *records);
// The spare key: the root and a three-byte checksum in Crockford base32, groups of four. Parsing takes the groups
// with or without dashes and spaces, in any case, O as 0 and I or L as 1; nil when the checksum fails.
__attribute__((visibility("hidden"))) NSString *WMPersonKeySpareText(NSData *root);
__attribute__((visibility("hidden"))) NSData *WMPersonKeySpareRoot(NSString *text);
// The new Mac's pairing, numeric comparison as in Bluetooth SSP and ZRTP. The new Mac first posts only
// C = SHA-256(bp/pair-commit/v1 ‖ 0 ‖ pub_new ‖ nonce_new); the giving Mac answers with its key and nonce; only then
// does the new Mac reveal its own, which the giver checks against C. Neither side can choose its key after seeing the
// other's, so a relay cannot try keys until the six digits match.
__attribute__((visibility("hidden"))) NSData *WMPersonKeyPairCommit(NSData *pubNew, NSData *nonceNew);
// The first four bytes, big-endian, of SHA-256(bp/pair-code/v1 ‖ 0 ‖ pub_new ‖ pub_giver ‖ nonce_new ‖ nonce_giver)
// modulo one million, six digits with leading zeros.
__attribute__((visibility("hidden"))) NSString *WMPersonKeyPairCode(NSData *pubNew, NSData *pubGiver, NSData *nonceNew, NSData *nonceGiver);
