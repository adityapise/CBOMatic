#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// Traps (ANSWERS.md T01 to T04): things that look like weak cryptography and are not used.

// The name says DES; the method only reverses the bytes.
@interface DESHelper : NSObject
- (NSData *)encrypt:(NSData *)data;
@end

NS_ASSUME_NONNULL_END
