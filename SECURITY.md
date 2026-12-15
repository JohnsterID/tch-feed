# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: the repository's **Security** tab, **Report a
vulnerability**. Don't open a public issue for a vulnerability. Include the package and version
(`tch-opkg list-installed`), the firmware (`opkg list-installed kernel`) and how to reproduce it.

In scope:

- the packages in this feed, their install, upgrade and removal scripts, and the build scripts;
- the feed's signing: the keyring package, `tch-opkg`, the index signature.

Out of scope, please report upstream: the stock Technicolor firmware, tch-gui-unhide, and the upstream projects
the packages are built from (WireGuard, dnsmasq, OpenSSL, OpenWrt). A flaw in one of those that this feed ships is
in scope too, so that the package can be fixed or withdrawn.

## What happens to a vulnerable package

Only the latest version of each package is supported. When a package has a known vulnerability, a fixed version is
published, or the package is withdrawn from the index until there is one. The advisory says which, and how to remove
or roll back the package (the roll-back steps are in the guides under `docs/`).

If the feed's signing key is compromised, the key is revoked, a new keyring package is published with the new key's
fingerprint, and the feed is re-signed. Keyrings are installed by hand, so the advisory says how to replace it.

The feed is maintained on a best-effort basis; there are no response-time guarantees.
