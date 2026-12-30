"""Reproduce three public lockfile observations with Python 3.11+ offline."""
from pathlib import Path
import hashlib
import json
import re
import sys
import tomllib
from urllib.parse import urlsplit

APP_REVISIONS = [
    "81f76549c4bb7dc8fcd779d812798e411e0723c6",
    "cb38171a39a5c3e93f1170591e8eecdf390e0da7",
    "9d23ee7da2504d1bc739be7d6b8b181ff541d2d2"
]
RUST = "vendor/zcash-swift-wallet-sdk/Cargo.lock"
SWIFT = "ios/Zignal/Zignal.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved"
PACKAGE = "zcash_client_backend"


def read_sample(checkout, revision):
    lock = (checkout / RUST).read_bytes()
    swift = (checkout / SWIFT).read_bytes()
    found = [p for p in tomllib.loads(lock.decode()).get("package", []) if p["name"] == PACKAGE]
    if len(found) != 1:
        raise ValueError(f"{revision}: expected one {PACKAGE} entry")
    package = found[0]
    source = urlsplit(package["source"])
    if (
        source.scheme != "git+https"
        or source.netloc != "github.com"
        or not re.fullmatch(r"[0-9a-f]{40}", source.fragment)
    ):
        raise ValueError(f"{revision}: expected a pinned GitHub source")
    return {
        "app_commit": revision,
        "cargo_lock_sha256": hashlib.sha256(lock).hexdigest(),
        "swift_resolved_sha256": hashlib.sha256(swift).hexdigest(),
        "version": package["version"],
        "source_repo": source.path.lstrip("/"),
        "source_commit": source.fragment,
        "upgrade_support": "unverified",
    }


def main():
    data = json.loads(Path(__file__).with_name("observations.json").read_text())
    samples = data["observations"]
    if (
        data["app_repository"] != "Zkignal/zignal"
        or data["cargo_lock"] != RUST
        or data["swift_resolved"] != SWIFT
        or data["package"] != PACKAGE
        or [r["app_commit"] for r in samples] != APP_REVISIONS
        or any(r["upgrade_support"] != "unverified" for r in samples)
    ):
        raise SystemExit("Unexpected sample metadata. Use the original observations.json.")
    if len(sys.argv) == 4:
        for path, revision, expected in zip(sys.argv[1:], APP_REVISIONS, samples, strict=True):
            if read_sample(Path(path), revision) != expected:
                raise SystemExit(f"Lockfiles differ from the recorded sample for {revision}.")
        print("All six local files match the recorded observations.")
    elif len(sys.argv) != 1:
        raise SystemExit("Usage: python3 compare.py [before-root backport-root later-root]")
    else:
        print("Showing saved metadata only. Supply three local checkouts to verify the files.")
    print("App commit   Version   Repository                  Source commit")
    for row in samples:
        print(f"{row['app_commit'][:10]}   {row['version']:<10}{row['source_repo']:<28}{row['source_commit'][:12]}")
    for earlier, later in zip(samples, samples[1:]):
        changes = [label for field, label in [
            ("version", "version"), ("source_repo", "repository"),
            ("source_commit", "source revision"), ("swift_resolved_sha256", "Swift lockfile")
        ] if earlier[field] != later[field]]
        print(f"{earlier['app_commit'][:7]} -> {later['app_commit'][:7]} changed: {', '.join(changes) or 'none'}")
    print("Upgrade support remains unverified by this comparison. See the project notes in README.md.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, ValueError, TypeError) as exc:
        raise SystemExit(f"Cannot check these files. {exc}") from exc
