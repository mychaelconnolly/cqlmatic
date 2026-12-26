#!/usr/bin/env python3
"""Write licenses/RUST-LIBRARIES.txt anew: the Rust libraries of Cargo.lock, and the license texts that have to come along."""
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
HEAD = """\
Rust libraries in CQLmatic

CQLmatic is built from the libraries below, as Cargo.lock names them. Some serve only one operating system, the build or the
tests. The Rust standard library is part of the programs too: MIT or Apache-2.0, https://www.rust-lang.org/policies/licenses

Where a library allows the Apache License 2.0, CQLmatic uses it under that license. Its text is in LICENSE. The other libraries
ask for their own text, and these texts follow after the list. Equal texts appear once.

"""


def texts(package):
    """The license files of a library, as far as LICENSE does not already hold their text."""
    folder = Path(package["manifest_path"]).parent
    alternatives = re.split(r" OR | ?/ ?", package["license"])
    kept = r"notice" if "Apache-2.0" in alternatives and " AND " not in package["license"] else r"licen[cs]e|unlicen[cs]e|copying|notice"
    found = [path for path in sorted(folder.iterdir()) if re.match(kept, path.name, re.I) and "APACHE" not in path.name.upper()]
    if not found and kept != "notice":
        # A library without a license file of its own: licenses/ holds the text of its project.
        found = [ROOT / "licenses" / (package["repository"].rstrip("/").rsplit("/", 1)[-1] + "-LICENSE.txt")]
    return [path.read_text(encoding="utf-8").strip() for path in found]


def main():
    metadata = subprocess.check_output([str(ROOT / "dev"), "metadata", "--offline", "--locked", "--format-version", "1"])
    libraries = sorted((package for package in json.loads(metadata)["packages"] if package["source"]),
                       key=lambda package: (package["name"], package["version"]))
    users = {}
    for package in libraries:
        for text in texts(package):
            users.setdefault(" ".join(text.split()), (text, []))[1].append(f"{package['name']} {package['version']}")
    listed = "".join("- {name} {version}, {license}, https://crates.io/crates/{name}/{version}\n".format(**package) for package in libraries)
    appended = "".join(f"\n{'=' * 80}\n{', '.join(names)}\n{'=' * 80}\n\n{text}\n" for text, names in users.values())
    (ROOT / "licenses/RUST-LIBRARIES.txt").write_text(HEAD + listed + appended, encoding="utf-8", newline="\n")
    print(f"{len(libraries)} libraries, {len(users)} texts")


if __name__ == "__main__":
    main()
