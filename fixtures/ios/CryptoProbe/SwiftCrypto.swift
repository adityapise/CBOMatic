import CryptoKit
import Foundation

// CryptoKit calls with known answers (ANSWERS.md S01 to S06).
enum SwiftCrypto {
    static let input = Data("cryptoprobe-test".utf8)

    static func hex<S: Sequence>(_ bytes: S) -> String where S.Element == UInt8 {
        bytes.map { String(format: "%02x", $0) }.joined()
    }

    @inline(never)
    static func aesGcm() -> String {
        let key = SymmetricKey(size: .bits256)
        guard let box = try? AES.GCM.seal(input, using: key) else { return "failed" }
        return hex(box.tag)
    }

    @inline(never)
    static func chaChaPoly() -> String {
        let key = SymmetricKey(size: .bits256)
        guard let box = try? ChaChaPoly.seal(input, using: key) else { return "failed" }
        return hex(box.tag)
    }

    @inline(never)
    static func p256() -> String {
        let key = P256.Signing.PrivateKey()
        guard let signature = try? key.signature(for: input) else { return "failed" }
        return key.publicKey.isValidSignature(signature, for: input) ? "signature valid" : "failed"
    }

    @inline(never)
    static func curve25519() -> String {
        let mine = Curve25519.KeyAgreement.PrivateKey()
        let theirs = Curve25519.KeyAgreement.PrivateKey()
        guard let secret = try? mine.sharedSecretFromKeyAgreement(with: theirs.publicKey) else { return "failed" }
        return secret.withUnsafeBytes { "shared secret of \($0.count) bytes" }
    }

    @inline(never)
    static func sha256() -> String {
        hex(SHA256.hash(data: input))
    }

    @inline(never)
    static func md5() -> String {
        hex(Insecure.MD5.hash(data: input))
    }
}
