import CommonCrypto
import CryptoKit
import Foundation

// Calls inside an embedded framework (ANSWERS.md F01 to F03).
public enum ProbeKit {
    private static let input = [UInt8]("cryptoprobe-test".utf8)

    private static func hex<S: Sequence>(_ bytes: S) -> String where S.Element == UInt8 {
        bytes.map { String(format: "%02x", $0) }.joined()
    }

    @inline(never)
    public static func sha384() -> String {
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA384_DIGEST_LENGTH))
        _ = CC_SHA384(input, CC_LONG(input.count), &digest)
        return hex(digest)
    }

    @inline(never)
    public static func aesEcb() -> String {
        var key = [UInt8](repeating: 0, count: kCCKeySizeAES128)
        arc4random_buf(&key, kCCKeySizeAES128)
        var out = [UInt8](repeating: 0, count: 64)
        var moved = 0
        let status = CCCrypt(
            CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES),
            CCOptions(kCCOptionECBMode | kCCOptionPKCS7Padding),
            key, kCCKeySizeAES128, nil, input, input.count, &out, 64, &moved)
        return status == CCCryptorStatus(kCCSuccess) ? hex(out.prefix(moved)) : "failed"
    }

    @inline(never)
    public static func hmacSha384() -> String {
        let key = SymmetricKey(size: .bits256)
        return hex(HMAC<SHA384>.authenticationCode(for: Data(input), using: key))
    }
}
