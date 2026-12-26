# Check list before the first public push and rc1

Steps that only the owner can do. Nothing here is checked by a test.

- [ ] owner re-confirms the SECURITY.md address before the first public push (it is cbomatic@gmail.com, no postal address)
- [ ] GitHub: private vulnerability reporting is switched on (SECURITY.md names it as the fast channel)
- [ ] GitHub: Discussions and Issues are switched on (README.md and CONTRIBUTING.md link to them)
- [ ] GitHub: the address in `.github/ISSUE_TEMPLATE/config.yml` is this repository, and the three issue forms and the
      "CBOM results" form open without an error
- [ ] samples: the name check (L2) is closed before `samples/` goes on GitHub Pages
- [ ] samples: made again with the release version (`samples/regenerate.ps1 -ToolVersion <version>`), and the same version
      is in `samples/demo-bank-filled/cover-letter.md`
- [x] `release.yml`: every `TODO-PIN-SHA` is replaced by a commit SHA
- [ ] the first CI run on Linux and Windows is green
- [ ] the Linux quickstart in README.md was done by hand on a Linux machine
- [ ] the Windows quickstart was done by hand on a machine without developer tools
