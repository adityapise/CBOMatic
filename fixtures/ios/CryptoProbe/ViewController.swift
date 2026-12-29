import ProbeKit
import UIKit

// One button per probe, so that every call is reachable and the linker keeps it.
final class ViewController: UIViewController {
    private let output = UILabel()
    private var probes: [(title: String, run: () -> String)] = []

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .white
        probes = makeProbes()

        let stack = UIStackView()
        stack.axis = .vertical
        stack.spacing = 8
        stack.translatesAutoresizingMaskIntoConstraints = false
        output.numberOfLines = 0
        output.textColor = .black
        stack.addArrangedSubview(output)
        for (index, probe) in probes.enumerated() {
            let button = UIButton(type: .system)
            button.setTitle(probe.title, for: .normal)
            button.tag = index
            button.addTarget(self, action: #selector(run(_:)), for: .touchUpInside)
            stack.addArrangedSubview(button)
        }

        let scroll = UIScrollView()
        scroll.translatesAutoresizingMaskIntoConstraints = false
        scroll.addSubview(stack)
        view.addSubview(scroll)
        NSLayoutConstraint.activate([
            scroll.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor),
            scroll.bottomAnchor.constraint(equalTo: view.safeAreaLayoutGuide.bottomAnchor),
            scroll.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            scroll.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            stack.topAnchor.constraint(equalTo: scroll.topAnchor, constant: 16),
            stack.bottomAnchor.constraint(equalTo: scroll.bottomAnchor, constant: -16),
            stack.leadingAnchor.constraint(equalTo: scroll.leadingAnchor, constant: 16),
            stack.widthAnchor.constraint(equalTo: scroll.widthAnchor, constant: -32),
        ])
    }

    @objc private func run(_ sender: UIButton) {
        output.text = probes[sender.tag].run()
    }

    private func makeProbes() -> [(title: String, run: () -> String)] {
        var list: [(title: String, run: () -> String)] = [
            ("C01", { CPCommonCrypto.aesCbc() }),
            ("C02", { CPCommonCrypto.desEcb() }),
            ("C03", { CPCommonCrypto.runtimeChoice() }),
            ("C04", { CPCommonCrypto.tripleDes() }),
            ("C05", { CPCommonCrypto.rc4() }),
            ("C06", { CPCommonCrypto.md5() }),
            ("C07", { CPCommonCrypto.sha1() }),
            ("C08", { CPCommonCrypto.hmacSha256() }),
            ("C09", { CPCommonCrypto.pbkdf2() }),
            ("C10", { CPKeys.rsa1024() }),
            ("C11", { CPKeys.ecP256() }),
            ("S01", { SwiftCrypto.aesGcm() }),
            ("S02", { SwiftCrypto.chaChaPoly() }),
            ("S03", { SwiftCrypto.p256() }),
            ("S04", { SwiftCrypto.curve25519() }),
            ("S05", { SwiftCrypto.sha256() }),
            ("S06", { SwiftCrypto.md5() }),
            ("F01", { ProbeKit.sha384() }),
            ("F02", { ProbeKit.aesEcb() }),
            ("F03", { ProbeKit.hmacSha384() }),
            ("T01", { SwiftCrypto.hex(DESHelper().encrypt(SwiftCrypto.input)) }),
            ("T05", { SwiftCrypto.hex(BlowfishVault().seal(SwiftCrypto.input)) }),
        ]
        if #available(iOS 26.0, *) {
            list.append(("S07", { PostQuantum.mlkem768() }))
            list.append(("S08", { PostQuantum.mldsa65() }))
            list.append(("S09", { PostQuantum.xwing() }))
        }
        return list
    }
}
