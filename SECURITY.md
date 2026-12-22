# Security Policy

## Supported Versions

No version has been released yet. Once releases start, only the current minor
line receives fixes.

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Report them privately through GitHub's private vulnerability reporting: on the
repository, open the **Security** tab and choose **Report a vulnerability**.
This is the project's only reporting channel.

Include:

- Description of the vulnerability
- Steps to reproduce
- Potential impact assessment
- Suggested fix (if any)

## Response Timeline

- **Acknowledgement:** within 48 hours
- **Initial assessment:** within 7 days
- **Fix or mitigation:** within 30 days for critical issues

Fixed vulnerabilities are disclosed in `CHANGELOG.md` under **Security** and in
a GitHub security advisory.

## Dependency Auditing

Every change passes `cargo deny` in the pr tier of `sh scripts/check.sh`:
licenses, bans, sources and the RustSec advisories, against the committed
`Cargo.lock`, and against the fuzz crate's `fuzz/Cargo.lock` with
`fuzz/deny.toml`; that lock file is derived from `Cargo.lock` on each run, so
the fuzz targets build the crate versions the server ships. `cargo audit`
runs daily on both lock files, so an
advisory published after a change merged is still caught. An ignored
advisory is listed in both `deny.toml` and `.cargo/audit.toml` with the
reason it does not apply, and a policy test keeps the two lists equal.

Dependabot proposes dependency updates weekly for the GitHub Actions, the
root `Cargo.lock` (which the fuzz lock file follows) and the Docker images, and never proposes a release younger
than 7 days.
