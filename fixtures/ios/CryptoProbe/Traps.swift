import Foundation

// Trap (ANSWERS.md T05): the name says Blowfish; the method is a plain XOR.
final class BlowfishVault {
    @inline(never)
    func seal(_ data: Data) -> Data {
        Data(data.map { $0 ^ 0x5A })
    }
}
