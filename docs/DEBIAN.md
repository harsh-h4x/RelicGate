# Offline Debian/Kali package

The release includes an optional architecture-independent Debian binary package built from the repository's Python sources. It requires Python 3.10+ and is not published in Kali or Debian's official repository. Verify the release asset checksum before installing.

```sh
sudo apt install ./relicgate_0.3.0-1_all.deb
relicgate --version
```

Built with dpkg-deb and checked by extracting to an isolated directory and invoking its installed entry point with the extracted Python module path. Native package installation on a Kali or Debian system is not claimed.

To reproduce local packaging on Debian/Kali with Python 3 and dpkg-deb, run `python scripts/build_deb.py`. The helper normalizes staged timestamps using SOURCE_DATE_EPOCH; local repeated builds can be compared with SHA-256.
