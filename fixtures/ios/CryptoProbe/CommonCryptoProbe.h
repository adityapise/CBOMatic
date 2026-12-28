#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// CommonCrypto calls with known answers (ANSWERS.md C01 to C09). Each returns hex so that no call can be optimised away.
@interface CPCommonCrypto : NSObject
+ (NSString *)aesCbc;
+ (NSString *)desEcb;
+ (NSString *)runtimeChoice;
+ (NSString *)tripleDes;
+ (NSString *)rc4;
+ (NSString *)md5;
+ (NSString *)sha1;
+ (NSString *)hmacSha256;
+ (NSString *)pbkdf2;
@end

NS_ASSUME_NONNULL_END
