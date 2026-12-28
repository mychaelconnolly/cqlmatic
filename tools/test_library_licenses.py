"""Which license texts of a Rust library come along with a release."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("library_licenses", Path(__file__).with_name("library_licenses.py"))
TOOL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(TOOL)


class LibraryLicenseTests(unittest.TestCase):
    def test_a_library_brings_every_text_that_the_package_does_not_hold_yet(self):
        with tempfile.TemporaryDirectory(prefix="cqlmatic-licenses-test-") as folder, patch.object(TOOL, "ROOT", Path(folder)):
            (Path(folder) / "licenses").mkdir()
            (Path(folder) / "licenses/project-LICENSE.txt").write_text("project text")
            for number, (license, files, expected) in enumerate([
                    ("MIT", ["LICENSE", "NOTICES.md", "README.md"], ["LICENSE", "NOTICES.md"]),
                    ("MIT OR Apache-2.0", ["LICENSE-APACHE", "LICENSE-MIT"], []),
                    ("Apache-2.0 / MIT", ["LICENSE"], []),
                    ("Apache-2.0", ["LICENSE", "NOTICE"], ["NOTICE"]),
                    ("Apache-2.0 WITH LLVM-exception OR MIT", ["LICENSE-APACHE", "LICENSE-MIT"], ["LICENSE-MIT"]),
                    ("Apache-2.0 AND ISC", ["LICENSE", "LICENSE-APACHE", "LICENSE-other-bits"], ["LICENSE", "LICENSE-other-bits"]),
                    ("(MIT OR Apache-2.0) AND Unicode-3.0", ["LICENSE-APACHE", "LICENSE-UNICODE"], ["LICENSE-UNICODE"]),
                    ("(MIT OR Apache-2.0 OR Zlib) AND ISC", ["LICENSE-APACHE", "LICENSE-ISC"], ["LICENSE-ISC"]),
                    ("Unlicense OR MIT", ["COPYING", "UNLICENSE"], ["COPYING", "UNLICENSE"]),
                    ("MIT", ["README.md"], ["project text"])]):
                library = Path(folder) / str(number)
                library.mkdir()
                for name in files:
                    (library / name).write_text(name + "\n")
                package = {"license": license, "manifest_path": str(library / "Cargo.toml"), "repository": "https://example.com/project/"}
                with self.subTest(license=license, files=files):
                    self.assertEqual(TOOL.texts(package), expected)


if __name__ == "__main__":
    unittest.main()
