#import "Traps.h"
#import <CommonCrypto/CommonCrypto.h>

// A text that nothing reads. "used" keeps it in the binary.
__attribute__((used)) const char *CPUnusedTransform = "DES/ECB";

// Nobody calls this. "used" keeps it in the binary all the same.
__attribute__((used)) void CPNeverCalledKept(const void *data, CC_LONG length, unsigned char *digest) {
    CC_SHA512(data, length, digest);
}

// Nobody calls this either. The linker's dead code stripping should remove it.
void CPNeverCalledStripped(const void *data, CC_LONG length, unsigned char *digest) {
    CC_SHA224(data, length, digest);
}

@implementation DESHelper

- (NSData *)encrypt:(NSData *)data {
    NSMutableData *out = [NSMutableData dataWithLength:data.length];
    const uint8_t *from = data.bytes;
    uint8_t *to = out.mutableBytes;
    for (NSUInteger i = 0; i < data.length; i++) {
        to[i] = from[data.length - 1 - i];
    }
    return out;
}

@end
