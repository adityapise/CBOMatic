# Security policy

## Report a problem in CBOMatic

Report privately. Do not open a public issue or discussion for a security problem.

| Channel | How |
|---|---|
| Fast channel | GitHub private vulnerability reporting: [open a private report](../../security/advisories/new) |
| E-mail | cbomatic@gmail.com, subject "SECURITY" |

Please tell us the version (`cbomatic version`), your operating system, what happens, and how to repeat it. A small file
that you made yourself is the best example. **Do not send a real bank's or customer's app, and do not send keys or
passwords.**

Examples of what we want to know:

- an app file that makes CBOMatic write outside its output or temp folder, or run code from the app
- a secret from the scanned app (private key, password, hard-coded key) in any output or log
- any network connection
- text from an app that becomes active content in a report or a CSV file
- a file that crashes the scan without a report, or makes it run without end

## What happens next

1. We confirm your report and check it.
2. We prepare a fix and tell you when it will be released.
3. We publish the problem together with the fix, at the latest **90 days** after your report. If a fix needs more time,
   we agree on a date with you.
4. We name you in the release notes if you want this.

There is no bug bounty. Fixes are made for the newest release only.

## Problems you find in other people's software

A scan can show a problem in an SDK or library that you did not write, for example a private key inside an SDK. CBOMatic
is not the place to report it:

1. **Tell the owner of that software first**, privately, through their security contact.
2. Give them time to fix it. We suggest 90 days.
3. **If they do not answer**, use CERT-In's vulnerability reporting route (see the CERT-In website, www.cert-in.org.in).
4. Do not publish the finding, the key or the name of an affected app before then.

Your contract or the law may ask for more, or for faster reporting. Ask your legal team. Scan only apps that you own or
are authorised to assess.

## Antivirus alerts in this repository

The test suite builds malicious-looking files on purpose: zip bombs, entries with dangerous names, a file that is both
an APK and a DEX, and broken app files. They prove that CBOMatic handles hostile input. They contain no working malware.

- Antivirus software may flag or delete them, mostly below the `build` folders. A test can then fail because its file is
  gone. If your company allows it, exclude the `build` folders of this repository from the scan.
- The release zips do not contain these files. **If your antivirus flags a release zip**, compare its checksum with
  `SHA256SUMS.txt` first, and then tell us.

How the tool protects your data: [docs/security-pack.md](docs/security-pack.md).
