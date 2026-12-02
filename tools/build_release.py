"""
build_release.py  -  Build the public download files
=====================================================

Makes the two ZIPs that people download from GitHub Releases, with the PUBLIC
server address already inside the app, and tells the GitHub Pages website
which server address to show.

Usage:
    python tools/build_release.py HOST PORT
    python tools/build_release.py abc-xyz.gl.at.ply.gg 12345

Output:
    dist/SecureChat-Windows.zip    -> upload to a GitHub Release
    dist/SecureChat-Android.zip    -> upload to a GitHub Release
    docs/server.json               -> commit + push (the website shows this address)
"""

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import website  # noqa: E402  (uses the same ZIP builder as the local download website)


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    host, port = sys.argv[1].strip(), int(sys.argv[2])
    dist = os.path.join(ROOT, "dist")
    os.makedirs(dist, exist_ok=True)
    for kind, name in (("windows", "SecureChat-Windows.zip"), ("android", "SecureChat-Android.zip")):
        path = os.path.join(dist, name)
        with open(path, "wb") as f:
            f.write(website.build_zip(kind, host, port))
        print(f"built {path}  ({os.path.getsize(path) // 1024} KB)")
    with open(os.path.join(ROOT, "docs", "server.json"), "w", encoding="utf-8") as f:
        json.dump({"host": host, "port": port}, f)
    print(f"docs/server.json -> {host}:{port}")


if __name__ == "__main__":
    main()
