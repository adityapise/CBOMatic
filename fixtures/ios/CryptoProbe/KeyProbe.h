#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// Security framework key generation (ANSWERS.md C10, C11). The keys are not stored.
@interface CPKeys : NSObject
+ (NSString *)rsa1024;
+ (NSString *)ecP256;
@end

NS_ASSUME_NONNULL_END
