# Making a release

A release is a tag on `main`, a GitHub release with the signed feed as its files, and a deployment of those files to
GitHub Pages. The signing key stays on the maintainer's computer: nothing on GitHub can sign a feed.

1. **Build** what changed (each package's `BUILD.md`), raise its `Version:` and `SourceDateEpoch:`, and commit. A
   package file name never gets new bytes: a changed package always gets a new version. If the keyring changed, put
   its new file name and sha256 in `README.md`; `check-release.py` compares them.
2. **Pack and sign** from a clean checkout of the commit to release, with every build output staged:

   ```sh
   scripts/licence-notices.py write --dl DL
   scripts/pack-feed.py out/feed --key /path/to/release.sec --usign usign
   scripts/licence-notices.py check-ipk out/feed/*.ipk
   scripts/check-release.py out/feed --usign usign
   ```

3. **Try it on a router**: serve `out/feed` on the LAN, point `src/gz` in `/etc/tch-feed/opkg.conf` at it, then
   `tch-opkg update` and install what changed.
4. **Publish** with a signed tag named after the day:

   ```sh
   git push origin main
   git tag -s feed-YYYY.MM.DD -m 'feed YYYY.MM.DD' && git push origin feed-YYYY.MM.DD
   gh release create feed-YYYY.MM.DD --verify-tag --title 'Feed YYYY.MM.DD' --notes-file NOTES out/feed/*
   gh workflow run pages.yml -f tag=feed-YYYY.MM.DD
   ```

   The workflow (`.github/workflows/pages.yml`) downloads the release's files, checks them against the tag's tree and
   the committed public key, and deploys them with a small `index.html`. It deploys nothing if a check fails.
5. **Check the live feed** after ten minutes (Pages caches each file that long): `tch-opkg update` on a router says
   "Signature check passed".

**To go back**, run the workflow again with the earlier tag. If the keyring differs between the two, put the earlier
file name and sha256 back into `README.md` on `main` as well: users read that one. **To withdraw a package**, make a release without it
(`pack-feed.py --only …` for the others, `check-release.py --partial`) and run the workflow with `-f partial=true`.

**Once, for a new repository:** Settings, Pages, source "GitHub Actions"; Settings, Security, private vulnerability
reporting on (`SECURITY.md` relies on it).
