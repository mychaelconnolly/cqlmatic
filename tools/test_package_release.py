"""Fixture-free release membership, provenance, and tamper checks."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

SPEC = importlib.util.spec_from_file_location("package_release", Path(__file__).with_name("package-release.py"))
RELEASE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RELEASE)
REPO = Path(__file__).resolve().parents[1]


def pe_image(dependency="kernel32.dll", delayed=None, codeview=False):
    image = bytearray(0xa00)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 0x3c, 0x80)
    image[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", image, 0x84, 0x8664, 1, 0, 0, 0, 240, 0)
    struct.pack_into("<H", image, 0x98, 0x20b)
    struct.pack_into("<I", image, 0x98 + 60, 0x200)
    struct.pack_into("<I", image, 0x98 + 108, 16)
    struct.pack_into("<IIII", image, 0x188 + 8, 0x800, 0x1000, 0x800, 0x200)
    struct.pack_into("<II", image, 0x98 + 120, 0x1000, 40)
    struct.pack_into("<I", image, 0x200 + 12, 0x1080)
    image[0x280:0x280 + len(dependency) + 1] = dependency.encode() + b"\0"
    if delayed:
        struct.pack_into("<II", image, 0x98 + 112 + 13 * 8, 0x1100, 64)
        struct.pack_into("<II", image, 0x300, 1, 0x1180)
        image[0x380:0x380 + len(delayed) + 1] = delayed.encode() + b"\0"
    if codeview:
        struct.pack_into("<II", image, 0x98 + 112 + 6 * 8, 0x1200, 28)
        struct.pack_into("<I", image, 0x400 + 12, 2)
    return bytes(image)


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="cqlmatic-release-test-")
        self.base = Path(self.temporary.name)
        self.repo = self.base / "repo"
        self.repo.mkdir()
        self.old_root, RELEASE.ROOT = RELEASE.ROOT, self.repo
        self.git("init", "--quiet", "--initial-branch=main")
        version = RELEASE.VERSION
        guide = (f"npx cqlmatic@{version} setup\n"
                 f"cqlmatic-v{version}-windows-x86_64.zip\n"
                 f"https://github.com/example/cqlmatic/releases/tag/v{version}\n").encode()
        self.files = {"README.md": guide, "docs/SETUP.md": guide,
                      "Cargo.toml": f'[package]\nname = "cqlmatic"\nversion = "{version}"\n'.encode(),
                      "Cargo.lock": f'[[package]]\nname = "cqlmatic"\nversion = "{version}"\n'.encode(),
                      "package.json": json.dumps({"name": "cqlmatic", "version": version}).encode(),
                      "npm/native-manifest.json": json.dumps({"version": version}).encode(),
                      "LICENSE": b"Apache License\nVersion 2.0\n",
                      "licenses/RUST-LIBRARIES.txt": b"Synthetic fixture without libraries.\n",
                      "NOTICE": b"Synthetic fixture attribution.\n", "dev": b"#!/bin/sh\nexit 0\n"}
        self.files["SOURCE-SHA256SUMS"] = self.manifest(self.files)
        for name, data in self.files.items():
            (self.repo / name).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / name).write_bytes(data)
        (self.repo / "dev").chmod(0o755)
        self.git("add", "--", *self.files)
        self.git("-c", "user.name=Release Fixture", "-c", "user.email=release@example.invalid", "commit", "--quiet", "-m", "Synthetic release fixture")
        self.commit = self.git("rev-parse", "HEAD").decode().strip()
        self.manifest_path = self.base / "manifest.sha256"
        self.manifest_path.write_bytes(self.manifest(self.files))
        self.linux = self.base / "linux"
        elf = bytearray(64)
        elf[:6] = b"\x7fELF\x02\x01"
        struct.pack_into("<H", elf, 18, 62)
        self.linux.write_bytes(elf)
        self.windows = self.base / "windows.exe"
        self.windows.write_bytes(pe_image(delayed="api-ms-win-core-synch-l1-2-0.dll"))
        self.metadata = self.base / "BUILD-WINDOWS.json"
        self.meta = {"schema_version": 1, "product": "cqlmatic", "version": RELEASE.VERSION, "source_commit": self.commit,
                     "target": RELEASE.TARGET, "toolchain": "1.99.1",
                     "rustc": "rustc 1.99.1 (synthetic)\nhost: " + RELEASE.TARGET,
                     "runner": {"os": "Microsoft Windows Server", "version": "10.0.26100", "build": "26100",
                                "image": "win25", "image_version": "20261101.1"},
                     "binary": {"name": "cqlmatic.exe", "sha256": RELEASE.sha256(self.windows.read_bytes()),
                                "imports": ["kernel32.dll"], "delay_imports": ["api-ms-win-core-synch-l1-2-0.dll"]},
                     "checks": {"native_tests": True, "synthetic_setup_inventory": True,
                                "system_dlls_resolved": True, "no_codeview": True, "public_paths": True}}
        self.metadata.write_text(json.dumps(self.meta), encoding="utf-8")
        self.args = SimpleNamespace(manifest=self.manifest_path, linux=self.linux, windows=self.windows,
                                    linux_sha256=RELEASE.sha256(self.linux.read_bytes()),
                                    windows_sha256=RELEASE.sha256(self.windows.read_bytes()),
                                    windows_metadata=self.metadata, out=self.base / "out")

    def tearDown(self):
        RELEASE.ROOT = self.old_root
        self.temporary.cleanup()

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.repo, stderr=subprocess.PIPE)

    @staticmethod
    def manifest(files):
        return "".join(RELEASE.sha256(data) + "  " + name + "\n" for name, data in sorted(files.items())).encode()

    def build(self):
        with contextlib.redirect_stdout(io.StringIO()):
            RELEASE.build(self.args)

    def test_reproducible_archives_have_exact_sources_binaries_modes_and_notices(self):
        self.build()
        first = {path.name: path.read_bytes() for path in self.args.out.iterdir()}
        self.args.out = self.base / "second"
        self.build()
        self.assertEqual(first, {path.name: path.read_bytes() for path in self.args.out.iterdir()})
        for suffix, binary in (("source.zip", None), ("windows-x86_64.zip", "cqlmatic.exe")):
            with zipfile.ZipFile(self.args.out / ("cqlmatic-v" + RELEASE.VERSION + "-" + suffix)) as archive:
                expected = {RELEASE.PREFIX + name for name in self.files}
                if binary:
                    expected.add(RELEASE.PREFIX + binary)
                    self.assertEqual(archive.read(RELEASE.PREFIX + binary), self.windows.read_bytes())
                self.assertEqual(set(archive.namelist()), expected)
                for name, data in self.files.items():
                    self.assertEqual(archive.read(RELEASE.PREFIX + name), data)
        with tarfile.open(self.args.out / ("cqlmatic-v" + RELEASE.VERSION + "-linux-x86_64.tar.gz")) as archive:
            native = archive.getmember(RELEASE.PREFIX + "cqlmatic-linux-x86_64")
            self.assertEqual(native.mode, 0o755)
            self.assertEqual(archive.extractfile(native).read(), self.linux.read_bytes())
            self.assertEqual(set(archive.getnames()), {RELEASE.PREFIX + name for name in self.files} | {native.name})
        summary = json.loads(first["RELEASE-BUILD.json"])
        self.assertEqual(summary["source_commit"], self.commit)
        self.assertNotIn(str(self.base), first["RELEASE-BUILD.json"].decode())

    def test_the_list_of_libraries_must_match_the_lock_file(self):
        library = '\n[[package]]\nname = "example-lib"\nversion = "1.2.3"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n'
        line = "- {0} {1}, MIT, https://crates.io/crates/{0}/{1}\n".format
        files = dict(self.files, **{"Cargo.lock": self.files["Cargo.lock"] + library.encode()})
        files["licenses/RUST-LIBRARIES.txt"] = line("example-lib", "1.2.3").encode()
        RELEASE.release_metadata(files)
        for listed in ("", line("example-lib", "1.2.2"), line("example-lib", "1.2.3") + line("other-lib", "1.0.0")):
            files["licenses/RUST-LIBRARIES.txt"] = listed.encode()
            with self.subTest(listed=listed), self.assertRaisesRegex(ValueError, "differs from Cargo.lock"):
                RELEASE.release_metadata(files)

    def test_worktree_manifest_and_source_checksum_tampering_are_rejected(self):
        (self.repo / "README.md").write_bytes(b"Changed source\n")
        with self.assertRaisesRegex(ValueError, "clean and committed"):
            self.build()
        (self.repo / "README.md").write_bytes(self.files["README.md"])
        original = self.manifest_path.read_bytes()
        self.manifest_path.write_bytes(original.replace(b"README.md", b"MISSING.md"))
        with self.assertRaisesRegex(ValueError, "file sets differ"):
            self.build()
        self.manifest_path.write_bytes(original)
        (self.repo / "unexpected.txt").write_text("Unreviewed", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "clean and committed"):
            self.build()
        (self.repo / "unexpected.txt").unlink()
        self.files["SOURCE-SHA256SUMS"] = self.manifest({"LICENSE": self.files["LICENSE"]})
        (self.repo / "SOURCE-SHA256SUMS").write_bytes(self.files["SOURCE-SHA256SUMS"])
        self.git("add", "--", "SOURCE-SHA256SUMS")
        self.git("-c", "user.name=Release Fixture", "-c", "user.email=release@example.invalid", "commit", "--quiet", "-m", "Synthetic incomplete checksums")
        self.manifest_path.write_bytes(self.manifest(self.files))
        with self.assertRaisesRegex(ValueError, "complete index"):
            self.build()

    def test_extracted_archive_rejects_stale_install_guide_and_metadata(self):
        files = dict(self.files)
        old = b"0.0.1"
        files["docs/SETUP.md"] = files["docs/SETUP.md"].replace(RELEASE.VERSION.encode(), old)
        modes = {name: 0o755 if name == "dev" else 0o644 for name in files}
        archive = self.base / "stale.zip"
        RELEASE.write_zip(archive, files, modes)
        with self.assertRaisesRegex(ValueError, "Current install instructions missing"):
            RELEASE.verify_zip(archive, files, modes)
        files = dict(self.files)
        files["npm/native-manifest.json"] = b'{"version":"0.0.1"}'
        with self.assertRaisesRegex(ValueError, "metadata versions differ"):
            RELEASE.release_metadata(files)

    def test_changed_native_provenance_and_nonregular_inputs_are_rejected(self):
        self.windows.write_bytes(self.windows.read_bytes() + b"changed")
        with self.assertRaisesRegex(ValueError, "Native digest differs"):
            self.build()
        self.windows.write_bytes(pe_image(delayed="api-ms-win-core-synch-l1-2-0.dll"))
        self.meta["source_commit"] = "0" * 40
        self.metadata.write_text(json.dumps(self.meta), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "identity differs"):
            self.build()
        self.meta["source_commit"] = self.commit
        self.meta["checks"]["native_tests"] = False
        self.metadata.write_text(json.dumps(self.meta), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "gate is incomplete"):
            self.build()
        self.linux.unlink()
        self.linux.symlink_to(self.windows)
        with self.assertRaisesRegex(ValueError, "regular file"):
            self.build()

    def test_private_linux_paths_with_reviewed_hashes_are_rejected_before_archiving(self):
        clean = self.linux.read_bytes()
        for encoding in ("utf-8", "utf-16-le"):
            with self.subTest(encoding=encoding):
                self.linux.write_bytes(clean + "/home/synthetic/build/main.rs".encode(encoding))
                self.args.linux_sha256 = RELEASE.sha256(self.linux.read_bytes())
                self.args.out = self.base / ("out-" + encoding)
                with self.assertRaisesRegex(ValueError, "workstation path"):
                    self.build()
                self.assertFalse(self.args.out.exists())

    def test_import_delay_codeview_and_path_gates_reject_unsafe_images(self):
        self.assertEqual(RELEASE.pe_imports(pe_image(delayed="ucrtbase.dll")), [["kernel32.dll"], ["ucrtbase.dll"]])
        for data, message in ((pe_image("vcruntime140.dll"), "Non-system"),
                              (pe_image(delayed="msvcp140.dll"), "Non-system"),
                              (pe_image(codeview=True), "CodeView"),
                              (pe_image() + b"C:\\Users\\synthetic\\build\\main.rs", "workstation path"),
                              (pe_image() + "/home/synthetic/build/main.rs".encode("utf-16-le"), "workstation path")):
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                RELEASE.pe_imports(data)
        truncated = bytearray(pe_image())
        struct.pack_into("<II", truncated, 0x98 + 120, 0x1000, 20)
        with self.assertRaisesRegex(ValueError, "Unterminated"):
            RELEASE.pe_imports(truncated)

    def test_public_urls_pass_but_absolute_and_embedded_private_paths_fail(self):
        public = ('https://example.com/reference', 'http://example.com/reference',
                  'ftp://example.com/reference', 'git+https://example.com/reference',
                  'References: https://example.com/reference and mailto:public@example.com')
        paths = ('C:/synthetic/build/main.rs', r'C:\synthetic\build\main.rs',
                 'C://synthetic/build/main.rs', 'file:///C:/synthetic/build/main.rs',
                 'embeddedC:/synthetic/build/main.rs', 'embeddedC://synthetic/build/main.rs',
                 r'embeddedC:\synthetic\build\main.rs',
                 'https://example.com/?path=C:/synthetic/build/main.rs',
                 '/home/synthetic/build/main.rs')
        for encoding in ('ascii', 'utf-16-le'):
            for value in public:
                with self.subTest(encoding=encoding, kind='public URL'):
                    RELEASE.public_bytes(value.encode(encoding), 'synthetic public URL')
            for value in paths:
                with self.subTest(encoding=encoding, kind='absolute path'), self.assertRaisesRegex(ValueError, 'workstation path'):
                    RELEASE.public_bytes(value.encode(encoding), 'synthetic absolute path')
            with patch.dict(os.environ, {'CARGO_HOME': 'synthetic-private-cache'}):
                for value in ('embeddedSYNTHETIC-PRIVATE-CACHE/artifact',
                              'https://example.com/?path=synthetic-private-cache/artifact'):
                    with self.subTest(encoding=encoding, kind='private prefix'), self.assertRaisesRegex(ValueError, 'Private build path'):
                        RELEASE.public_bytes(value.encode(encoding), 'synthetic private prefix')

    def test_machine_code_that_looks_like_a_drive_passes_and_short_paths_fail(self):
        RELEASE.public_bytes(b"\x00yh:\\9H]\t9\xff", "synthetic machine code")
        for path in (rb"h:\9\src", b"h:/a/main.rs", b"build h:/tmp", rb"build h:\\src", rb"h:\%TEMP%\x"):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "workstation path"):
                RELEASE.public_bytes(path, "synthetic short path")

    def test_guides_inside_the_program_hold_no_absolute_path(self):
        # The release check reads the program, so an example path in a built-in guide stops the release.
        root = Path(__file__).resolve().parents[1]
        guides = {name for source in (root / "src").rglob("*.rs")
                  for name in re.findall(r'include_str!\("(?:\.\./)+([^"]+\.md)"\)', source.read_text(encoding="utf-8"))}
        self.assertIn("docs/QUERY-REFERENCE.md", guides)
        for guide in sorted(guides):
            with self.subTest(guide=guide):
                RELEASE.public_bytes((root / guide).read_bytes(), guide)

    def test_only_exact_public_literals_are_normalized_without_hiding_adjacent_paths(self):
        # The allowed paths name the locked version, so an update of serde without them fails here and not in the release build.
        lock = (Path(__file__).resolve().parents[1] / 'Cargo.lock').read_text(encoding='utf-8')
        serde = re.search(r'name = "serde"\nversion = "([^"]+)"', lock)[1]
        neutral = (f'/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/serde-{serde}/src/private/de.rs',
                   f'/cargo-registry/src/index.crates.io-1949cf8c6b5b557f/serde-{serde}/src/private/de.rs')
        literals = ('git+https://', 'https://', 'http://', 'ftp://', 'file://', 'radr://5614542',
                    'called `Result::unwrap()` on an `Err` value:',
                    'env:repo:env:source:env:view:/ida nonempty ID with the documented record prefix',
                    r'prov:api:prov:mcp:/rustc/58cf8f9c35b355199727627d07ae34a4e2846d67/library\alloc\src\rc.rs',
                    r'time:/rustc/58cf8f9c35b355199727627d07ae34a4e2846d67/library\core\src\option.rs',
                    r'time:/cargo\registry\src\index.crates.io-1949cf8c6b5b557f\tokio-1.54.1\src\lib.rs', *neutral)
        for encoding in ('ascii', 'utf-16-le'):
            for literal in literals:
                with self.subTest(encoding=encoding, kind='exact literal'):
                    RELEASE.public_bytes(('merged' + literal + 'public').encode(encoding), 'synthetic literal')
                for path in ('C:/tmp', r'embeddedC:\synthetic\file', 'embeddedC://synthetic/file', '/private/synthetic/file'):
                    for value in (path + literal, literal + path):
                        with self.subTest(encoding=encoding, kind='adjacent path'), self.assertRaisesRegex(ValueError, 'workstation path'):
                            RELEASE.public_bytes(value.encode(encoding), 'synthetic adjacent path')
                with patch.dict(os.environ, {'CARGO_HOME': literal}):
                    with self.subTest(encoding=encoding, kind='unconditional private prefix'), self.assertRaisesRegex(ValueError, 'Private build path'):
                        RELEASE.public_bytes(literal.encode(encoding), 'synthetic known prefix')
            for literal in neutral:
                for value in ('C:' + literal, '/private' + literal):
                    with self.subTest(encoding=encoding, kind='neutral path prefix'), self.assertRaisesRegex(ValueError, 'workstation path'):
                        RELEASE.public_bytes(value.encode(encoding), 'synthetic prefixed path')
            for value in ('radr://5614543', 'radr://56145420',
                          neutral[0].replace(serde, '1.0.1'),
                          'prov:mcp:c:/synthetic/file', r'env:view:d:\synthetic\file',
                          'called `Result::expect()` on an `Err` value:/assertion'):
                with self.subTest(encoding=encoding, kind='unrecognized literal'), self.assertRaisesRegex(ValueError, 'workstation path'):
                    RELEASE.public_bytes(value.encode(encoding), 'synthetic unrecognized literal')
            for scheme in ('git+https://', 'https://', 'http://', 'ftp://', 'file://'):
                for remainder in ('example.com/?path=C:/synthetic/file', '/private/synthetic/file'):
                    with self.subTest(encoding=encoding, kind='URI remainder'), self.assertRaisesRegex(ValueError, 'workstation path'):
                        RELEASE.public_bytes((scheme + remainder).encode(encoding), 'synthetic URI remainder')

    def test_only_complete_embedded_knowledge_is_decoded_and_adjacent_paths_survive(self):
        knowledge = self.repo / 'data/knowledge.json'
        knowledge.parent.mkdir()
        raw = json.dumps([{'body': 'Syntax:\n\n```\ncount()\n```'}]).encode()
        knowledge.write_bytes(raw)
        RELEASE.public_bytes(b'prefix' + raw + b'suffix' + raw, 'synthetic embedded knowledge')
        RELEASE.public_bytes(b'C:' + raw + b'/tmp', 'synthetic nonadjacent path')
        for encoding in ('ascii', 'utf-16-le'):
            path = 'C:/tmp'.encode(encoding)
            for value in (path + raw, raw + path):
                with self.subTest(encoding=encoding, kind='short adjacent path'), self.assertRaisesRegex(ValueError, 'workstation path'):
                    RELEASE.public_bytes(value, 'synthetic adjacent path')
        other = json.dumps([{'body': 'Example:\n\n```\ncount()\n```'}]).encode()
        with self.assertRaisesRegex(ValueError, 'workstation path'):
            RELEASE.public_bytes(other, 'synthetic different JSON')

    def test_decoded_knowledge_checks_duplicate_keys_values_and_escaped_private_prefixes(self):
        knowledge = self.repo / 'data/knowledge.json'
        knowledge.parent.mkdir()
        for raw in (b'{"body":"C:\\\\synthetic\\\\file","body":"public"}',
                    b'{"C:\\\\synthetic\\\\file":"public","body":"public"}',
                    b'{"nested":[{"body":"C\\u003a/synthetic/file"}]}'):
            knowledge.write_bytes(raw)
            with self.subTest(kind='decoded private path'), self.assertRaisesRegex(ValueError, 'workstation path'):
                RELEASE.public_bytes(raw, 'synthetic embedded knowledge')
        private = r'Z:\synthetic-private-cache'
        raw = json.dumps({'nested': [{'body': private}]}).encode()
        knowledge.write_bytes(raw)
        with patch.dict(os.environ, {'CARGO_HOME': private}):
            with self.assertRaisesRegex(ValueError, 'Private build path'):
                RELEASE.public_bytes(raw, 'synthetic escaped private prefix')

    def test_malformed_matching_knowledge_fails_before_serialized_bytes_are_excluded(self):
        knowledge = self.repo / 'data/knowledge.json'
        knowledge.parent.mkdir()
        for raw in (b'', b'{"body":', b'{"body":NaN}', b'\xff'):
            knowledge.write_bytes(raw)
            with self.subTest(kind='malformed exact knowledge'), self.assertRaises(ValueError):
                RELEASE.public_bytes(b'prefix' + raw + b'suffix', 'synthetic malformed knowledge')

    def test_unsafe_manifest_and_tampered_archive_members_are_rejected(self):
        for name in (".", "../escape", "/absolute", "dir\\file", "dir/../file", "CON.txt", "trailing."):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "Unsafe"):
                RELEASE.read_manifest(("0" * 64 + "  " + name + "\n").encode())
        self.build()
        archive = self.args.out / ("cqlmatic-v" + RELEASE.VERSION + "-source.zip")
        modes = {name: 0o755 if name == "dev" else 0o644 for name in self.files}
        with zipfile.ZipFile(archive, "a") as output:
            output.writestr(RELEASE.PREFIX + "unexpected.txt", b"Unexpected")
        with self.assertRaisesRegex(ValueError, "Unexpected ZIP member"):
            RELEASE.verify_zip(archive, self.files, modes)
        archive = self.args.out / ("cqlmatic-v" + RELEASE.VERSION + "-linux-x86_64.tar.gz")
        archive.write_bytes(archive.read_bytes() + b"unexpected gzip tail")
        with self.assertRaisesRegex(ValueError, "Invalid gzip stream"):
            RELEASE.verify_tar(archive, {}, {})


class ReleaseNameTests(unittest.TestCase):
    """Every place that tells a user which release to install or read about names this one."""

    @staticmethod
    def checkout(root=REPO):
        """The files that a release takes in: tracked files, or those an extracted release lists."""
        if (root / ".git").exists():
            names = subprocess.check_output(["git", "ls-files", "-z"], cwd=root).decode("utf-8").split("\0")[:-1]
        else:
            names = RELEASE.read_manifest((root / "SOURCE-SHA256SUMS").read_bytes())
        return {name: (root / name).read_bytes() for name in names if (root / name).is_file()}

    @staticmethod
    def findings(files):
        try:
            RELEASE.install_guides(files)
        except ValueError as error:
            return str(error).splitlines()
        return []

    def guide(self, line, name="docs/EXAMPLE.md"):
        version = RELEASE.VERSION
        current = f"npx cqlmatic@{version} setup\ncqlmatic-v{version}-windows-x86_64.zip\n".encode()
        return {"README.md": current, "docs/SETUP.md": current, name: ("# Example\n\n" + line + "\n").encode()}

    def test_only_files_of_the_release_are_read(self):
        with tempfile.TemporaryDirectory(prefix="cqlmatic-source-test-") as work:
            root = Path(work)
            for name in ("README.md", "note.md"):
                (root / name).write_text("npx cqlmatic@0.0.1 setup\n", encoding="utf-8")
            (root / "SOURCE-SHA256SUMS").write_text("0" * 64 + "  README.md\n", encoding="utf-8")
            self.assertEqual(set(self.checkout(root)), {"README.md"})
            (root / "SOURCE-SHA256SUMS").unlink()
            subprocess.check_output(["git", "init", "--quiet"], cwd=root)
            subprocess.check_output(["git", "add", "--", "README.md"], cwd=root)
            self.assertEqual(set(self.checkout(root)), {"README.md"})

    def test_checkout_names_one_release(self):
        RELEASE.install_guides(self.checkout())

    def test_stale_release_is_reported_with_file_line_and_expected_version(self):
        for line in ("npx cqlmatic@{} setup",
                     'npm install --prefix "$HOME/.local/share/cqlmatic-tools" cqlmatic@{}',
                     "- `cqlmatic-v{}-source.zip`",
                     "shasum -a 256 cqlmatic-{}.tgz",
                     "$Cqlmatic = Join-Path $env:LOCALAPPDATA 'Programs/CQLmatic/v{}/cqlmatic.exe'",
                     '$Cqlmatic = "$env:LOCALAPPDATA\\Programs\\CQLmatic\\v{}\\cqlmatic.exe"',
                     "https://github.com/example/cqlmatic/releases/tag/v{}",
                     "https://github.com/example/CQLmatic/releases/tag/v{}",
                     f"from [Release v{RELEASE.VERSION}](https://github.com/example/CQLmatic/releases/tag/v{{}})",
                     "https://github.com/example/cqlmatic/releases/download/v{}/SHA256SUMS",
                     "https://github.com/example/cqlmatic/blob/v{}/examples/example.plan.json",
                     "https://github.com/example/CQLmatic/blob/v{}/examples/example.plan.json",
                     "git rev-parse 'refs/tags/v{}^{{commit}}'",
                     "Create the annotated `v{}` tag.",
                     "[install v{} from GitHub](docs/SETUP.md#install-from-github)",
                     '<a href="https://example.com/setup/">install v{} from GitHub</a>',
                     "Download it from the [v{} release](https://example.com/).",
                     "from [Release v{}](https://example.com/)",
                     "### Try v{}",
                     "Version `{}` guides you through setup.",
                     "This reference describes CQLmatic **{}** and its profile.",
                     "This reference describes package **{}**.",
                     "This manual describes **CQLmatic {}**.",
                     "Align the metadata, docs and notes at `{}`.",
                     "Adoption requires the running release (`{}`)."):
            with self.subTest(line=line):
                self.assertEqual(self.findings(self.guide(line.format(RELEASE.VERSION))), [])
                found = self.findings(self.guide(line.format("0.0.1")))
                self.assertEqual(len(found), 1, found)
                self.assertRegex(found[0], r"^docs/EXAMPLE\.md:3: .*0\.0\.1.*expected " + RELEASE.VERSION)

    def test_expected_version_is_the_one_in_cargo_toml(self):
        with tempfile.TemporaryDirectory(prefix="cqlmatic-version-test-") as work:
            script = Path(work) / "tools" / "package-release.py"
            script.parent.mkdir()
            script.write_bytes((REPO / "tools" / "package-release.py").read_bytes())
            (Path(work) / "Cargo.toml").write_text('[package]\nversion = "0.0.2"\n', encoding="utf-8")
            (Path(work) / "package.json").write_text('{"version": "0.0.1"}', encoding="utf-8")
            spec = importlib.util.spec_from_file_location("package_release_copy", script)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        self.assertEqual(module.VERSION, "0.0.2")

    def test_link_to_the_try_heading_of_an_earlier_release_is_reported(self):
        line = "Use a [supported Node.js release](../README.md#try-v{})."
        self.assertEqual(self.findings(self.guide(line.format(RELEASE.VERSION.replace(".", "")))), [])
        found = self.findings(self.guide(line.format("001")))
        self.assertEqual(len(found), 1, found)
        self.assertRegex(found[0], r"^docs/EXAMPLE\.md:3: .*try-v001.*expected " + RELEASE.VERSION)

    def test_version_step_is_told_every_file_that_names_the_release(self):
        files = self.checkout()
        with patch.object(RELEASE, "VERSION", "99.0.0"):
            found = self.findings(files)
        for finding in found:
            place = re.fullmatch(r"(.+?):(\d+): found (.+), expected 99\.0\.0", finding)
            if place:
                self.assertIn(place[3], files[place[1]].decode("utf-8").splitlines()[int(place[2]) - 1], finding)
        self.assertTrue(all("expected 99.0.0" in finding for finding in found), found)
        self.assertLessEqual({"Cargo.toml", "Cargo.lock", "package.json", "npm/native-manifest.json", "npm/cqlmatic.cjs",
                              "site/package.json", "site/package-lock.json", "site/build.mjs", "site/public/index.html",
                              "tools/windows-release.ps1", ".github/ISSUE_TEMPLATE/tester_feedback.yml",
                              "README.md", "RELEASE-NOTES.md", "USAGE.md", "docs/RELEASING.md", "docs/SETUP.md",
                              "integrations/agent/AGENTS-snippet.md", "integrations/agent/SKILL.md"},
                             {finding.split(":")[0] for finding in found})
        for name, places in (("npm/cqlmatic.cjs", 2), ("site/build.mjs", 4), ("site/package-lock.json", 2)):
            self.assertEqual(sum(finding.startswith(name + ":") for finding in found), places, name)

    def site(self, versions, pages="(1, 2)", documents=2):
        listed = "".join(f"  ['docs/{number}.md', '/{number}/', 'Guide {number}', 'Reference'],\n" for number in range(documents))
        build = f"export const DOCUMENTS = [\n{listed}].map(([source]) => ({{ source }}));\n"
        lists = f"SITE_VERSIONS = {versions}\nSITE_DOCUMENTATION_PAGES = {pages}\n"
        return {**self.guide("Example."), "site/build.mjs": build.encode(), "tools/verify-site.py": lists.encode()}

    def test_release_missing_from_the_website_deploy_list_is_reported(self):
        version = RELEASE.VERSION
        for versions in (f'("0.0.1", "{version}")', f"('0.0.1', '{version}')", f'(\n    "0.0.1",\n    "{version}",\n)'):
            with self.subTest(versions=versions):
                self.assertEqual(self.findings(self.site(versions)), [])
        for versions in ('("0.0.1", "0.0.2")', '("0.0.1",\n                 "0.0.2")', f'("0.0.1", "{version}0")',
                         f'("0.0.1", "0.0.2" "{version}")', f'("0.0.1",  # "{version}" later\n                 "0.0.2")'):
            with self.subTest(versions=versions):
                found = self.findings(self.site(versions))
                self.assertEqual(len(found), 1, found)
                self.assertRegex(found[0], r"^tools/verify-site\.py:1: SITE_VERSIONS .*expected " + version + "$")

    def test_guide_page_that_the_website_deploy_would_refuse_is_reported(self):
        versions = f'("{RELEASE.VERSION}",)'
        self.assertEqual(self.findings(self.site(versions, documents=1)), [])
        for documents in (0, 3):
            with self.subTest(documents=documents):
                found = self.findings(self.site(versions, documents=documents))
                self.assertEqual(len(found), 1, found)
                self.assertRegex(found[0], rf"^tools/verify-site\.py:2: SITE_DOCUMENTATION_PAGES .*expected {documents}$")

    def test_website_deploy_lists_of_the_checkout_are_read(self):
        files = self.checkout()
        page = b"  ['docs/NEW.md', '/new/', 'New guide', 'Reference'],\n"
        files["site/build.mjs"] = files["site/build.mjs"].replace(b"  ['USAGE.md',", page + b"  ['USAGE.md',")
        with patch.object(RELEASE, "VERSION", "99.0.0"):
            found = [finding for finding in self.findings(files) if finding.startswith("tools/verify-site.py:")]
        self.assertEqual(len(found), 2, found)
        for finding, name in zip(found, ("SITE_VERSIONS", "SITE_DOCUMENTATION_PAGES")):
            line = files["tools/verify-site.py"].decode("utf-8").splitlines()[int(finding.split(":")[1]) - 1]
            self.assertTrue(line.startswith(name + " = "), finding)

    def test_sentences_about_earlier_releases_keep_their_version(self):
        for line in ("CQLmatic 0.0.1 rejects states and checkpoints that record a pause.",
                     "You can inspect checkpoints from `0.0.1` through `0.0.9` as history.",
                     "A partial listing from CQLmatic 0.0.1 or earlier stopped at 4,000 names.",
                     "CQLmatic v0.0.1 benchmark: 88% fewer rejected queries",
                     "Release v0.0.1 rejects states and checkpoints that record a pause.",
                     "Version `0.0.1` rejects them too, and the guide of that time describes CQLmatic **0.0.1**.",
                     "You can still install v0.0.1 or try v0.0.1 to resume such a run.",
                     "The annotated `v0.0.1` tag names the first release.",
                     "Never move the existing `v0.0.1` tag."):
            with self.subTest(line=line):
                self.assertEqual(self.findings(self.guide(line)), [])
        self.assertEqual(self.findings(self.guide("## 0.0.1\n\n- Run `npx cqlmatic@0.0.1 setup`.", "CHANGELOG.md")), [])

    def test_earlier_release_renamed_to_this_one_is_reported(self):
        for line in ("CQLmatic {} or earlier stopped it because a source had more than 4,000 field names.",
                     "An inventory from release `{}` or older does not hold the time.",
                     "Executables of {} and earlier refuse a path that passes through a link.",
                     "Releases up to {} reject an inventory that holds a known quiet source.",
                     "Up to release **{}**, a run ended there.",
                     "`plan-v6` for `0.0.1` through `{}`, and `plan-v7` for later releases."):
            files = self.guide(line.format(RELEASE.VERSION))
            files["CHANGELOG.md"] = f"# Changelog\n\n## {RELEASE.VERSION}\n\n- New.\n\n## 0.0.9\n\n- Old.\n".encode()
            files["changelog.d/released.sha256"] = b"0  CHANGELOG.md\n"
            with self.subTest(line=line):
                found = self.findings(files)
                self.assertEqual(len(found), 1, found)
                self.assertRegex(found[0], r"^docs/EXAMPLE\.md:3: .*" + RELEASE.VERSION + ".*expected .*0\\.0\\.9")
                self.assertEqual(self.findings({**files, **self.guide(line.format("0.0.9"))}), [])
                # Between releases the version still names the last release, so the sentence is right.
                files["changelog.d/example.md"] = b"- A change since the last release.\n"
                self.assertEqual(self.findings(files), [])

    def test_range_that_includes_this_release_is_accepted(self):
        for line in ("`plan-v6` for `0.0.1` through `{}`), and its target must match.",
                     "Since {}, later releases read it.",
                     "Releases before {} refuse the file."):
            with self.subTest(line=line):
                self.assertEqual(self.findings(self.guide(line.format(RELEASE.VERSION))), [])


if __name__ == "__main__":
    unittest.main()
