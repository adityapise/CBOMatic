import CryptoKit
import Foundation

// Post-quantum CryptoKit calls (ANSWERS.md S07 to S09). These types need iOS 26.
@available(iOS 26.0, *)
enum PostQuantum {
    @inline(never)
    static func mlkem768() -> String {
        do {
            let key = try MLKEM768.PrivateKey()
            let result = try key.publicKey.encapsulate()
            let secret = try key.decapsulate(result.encapsulated)
            return secret == result.sharedSecret ? "secrets match" : "failed"
        } catch {
            return "failed"
        }
    }

    @inline(never)
    static func mldsa65() -> String {
        do {
            let key = try MLDSA65.PrivateKey()
            let signature = try key.signature(for: SwiftCrypto.input)
            return key.publicKey.isValidSignature(signature, for: SwiftCrypto.input) ? "signature valid" : "failed"
        } catch {
            return "failed"
        }
    }

    @inline(never)
    static func xwing() -> String {
        do {
            let key = try XWingMLKEM768X25519.PrivateKey.generate()
            let result = try key.publicKey.encapsulate()
            let secret = try key.decapsulate(result.encapsulated)
            return secret == result.sharedSecret ? "secrets match" : "failed"
        } catch {
            return "failed"
        }
    }
}
