#import "KeyProbe.h"
#import <Security/Security.h>

@implementation CPKeys

+ (NSString *)rsa1024 {
    NSDictionary *attributes = @{
        (__bridge id)kSecAttrKeyType: (__bridge id)kSecAttrKeyTypeRSA,
        (__bridge id)kSecAttrKeySizeInBits: @1024,
    };
    CFErrorRef error = NULL;
    SecKeyRef key = SecKeyCreateRandomKey((__bridge CFDictionaryRef)attributes, &error);
    NSString *result = key != NULL ? @"RSA key made" : @"failed";
    if (key != NULL) CFRelease(key);
    if (error != NULL) CFRelease(error);
    return result;
}

+ (NSString *)ecP256 {
    NSDictionary *attributes = @{
        (__bridge id)kSecAttrKeyType: (__bridge id)kSecAttrKeyTypeECSECPrimeRandom,
        (__bridge id)kSecAttrKeySizeInBits: @256,
    };
    CFErrorRef error = NULL;
    SecKeyRef key = SecKeyCreateRandomKey((__bridge CFDictionaryRef)attributes, &error);
    NSString *result = key != NULL ? @"EC key made" : @"failed";
    if (key != NULL) CFRelease(key);
    if (error != NULL) CFRelease(error);
    return result;
}

@end
