#import "CommonCryptoProbe.h"
#import <CommonCrypto/CommonCrypto.h>

static const char kInput[16] = "cryptoprobe-test";

static NSString *Hex(const void *bytes, size_t length) {
    const uint8_t *p = bytes;
    NSMutableString *out = [NSMutableString stringWithCapacity:length * 2];
    for (size_t i = 0; i < length; i++) {
        [out appendFormat:@"%02x", p[i]];
    }
    return out;
}

@implementation CPCommonCrypto

+ (NSString *)aesCbc {
    uint8_t key[kCCKeySizeAES256], iv[kCCBlockSizeAES128], out[64];
    size_t moved = 0;
    arc4random_buf(key, sizeof(key));
    arc4random_buf(iv, sizeof(iv));
    CCCryptorStatus status = CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding, key, kCCKeySizeAES256, iv,
                                     kInput, sizeof(kInput), out, sizeof(out), &moved);
    return status == kCCSuccess ? Hex(out, moved) : @"failed";
}

+ (NSString *)desEcb {
    uint8_t key[kCCKeySizeDES], out[64];
    size_t moved = 0;
    arc4random_buf(key, sizeof(key));
    CCCryptorStatus status = CCCrypt(kCCEncrypt, kCCAlgorithmDES, kCCOptionPKCS7Padding | kCCOptionECBMode, key,
                                     kCCKeySizeDES, NULL, kInput, sizeof(kInput), out, sizeof(out), &moved);
    return status == kCCSuccess ? Hex(out, moved) : @"failed";
}

+ (NSString *)runtimeChoice {
    uint8_t key[kCCKeySizeAES128], iv[kCCBlockSizeAES128], out[64];
    size_t moved = 0;
    arc4random_buf(key, sizeof(key));
    arc4random_buf(iv, sizeof(iv));
    BOOL useAes = arc4random_uniform(2) == 0;
    CCAlgorithm algorithm = useAes ? kCCAlgorithmAES : kCCAlgorithmDES;
    size_t keyLength = useAes ? kCCKeySizeAES128 : kCCKeySizeDES;
    CCCryptorStatus status = CCCrypt(kCCEncrypt, algorithm, kCCOptionPKCS7Padding, key, keyLength, iv,
                                     kInput, sizeof(kInput), out, sizeof(out), &moved);
    return status == kCCSuccess ? Hex(out, moved) : @"failed";
}

+ (NSString *)tripleDes {
    uint8_t key[kCCKeySize3DES], iv[kCCBlockSize3DES], out[64];
    size_t moved = 0, last = 0;
    arc4random_buf(key, sizeof(key));
    arc4random_buf(iv, sizeof(iv));
    CCCryptorRef cryptor = NULL;
    if (CCCryptorCreate(kCCEncrypt, kCCAlgorithm3DES, kCCOptionPKCS7Padding, key, kCCKeySize3DES, iv,
                        &cryptor) != kCCSuccess) {
        return @"failed";
    }
    CCCryptorStatus status = CCCryptorUpdate(cryptor, kInput, sizeof(kInput), out, sizeof(out), &moved);
    if (status == kCCSuccess) {
        status = CCCryptorFinal(cryptor, out + moved, sizeof(out) - moved, &last);
    }
    CCCryptorRelease(cryptor);
    return status == kCCSuccess ? Hex(out, moved + last) : @"failed";
}

+ (NSString *)rc4 {
    uint8_t key[16], out[64];
    size_t moved = 0;
    arc4random_buf(key, sizeof(key));
    CCCryptorRef cryptor = NULL;
    if (CCCryptorCreate(kCCEncrypt, kCCAlgorithmRC4, 0, key, sizeof(key), NULL, &cryptor) != kCCSuccess) {
        return @"failed";
    }
    CCCryptorStatus status = CCCryptorUpdate(cryptor, kInput, sizeof(kInput), out, sizeof(out), &moved);
    CCCryptorRelease(cryptor);
    return status == kCCSuccess ? Hex(out, moved) : @"failed";
}

+ (NSString *)md5 {
    uint8_t digest[CC_MD5_DIGEST_LENGTH];
    CC_MD5(kInput, (CC_LONG)sizeof(kInput), digest);
    return Hex(digest, sizeof(digest));
}

+ (NSString *)sha1 {
    uint8_t digest[CC_SHA1_DIGEST_LENGTH];
    CC_SHA1(kInput, (CC_LONG)sizeof(kInput), digest);
    return Hex(digest, sizeof(digest));
}

+ (NSString *)hmacSha256 {
    uint8_t key[32], mac[CC_SHA256_DIGEST_LENGTH];
    arc4random_buf(key, sizeof(key));
    CCHmac(kCCHmacAlgSHA256, key, sizeof(key), kInput, sizeof(kInput), mac);
    return Hex(mac, sizeof(mac));
}

+ (NSString *)pbkdf2 {
    uint8_t salt[16], derived[32];
    arc4random_buf(salt, sizeof(salt));
    int status = CCKeyDerivationPBKDF(kCCPBKDF2, kInput, sizeof(kInput), salt, sizeof(salt), kCCPRFHmacAlgSHA256,
                                      1000, derived, sizeof(derived));
    return status == kCCSuccess ? Hex(derived, sizeof(derived)) : @"failed";
}

@end
