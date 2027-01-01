#!/usr/bin/env python3
"""Run the ignored upgrade tests using checksummed CQLmatic release assets."""
from collections import defaultdict
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from urllib.error import HTTPError
from urllib.request import urlopen
import zipfile

REPO = Path(__file__).resolve().parents[1]
RELEASES = "https://github.com/mychaelconnolly/cqlmatic/releases/download"
TARGETS = {
    ("cqlmatic", "lib"),
    ("cqlmatic", "bin"),
    ("inventory_upgrade", "test"),
    ("native_history", "test"),
}
PREVIOUS_MANIFEST = "CQLMATIC_PREVIOUS_WRITER_MANIFEST"
PREVIOUS_KNOWLEDGE = "CQLMATIC_PREVIOUS_KNOWLEDGE_BINARY"


def download(version, name, directory):
    destination = directory / name
    try:
        with urlopen(f"{RELEASES}/v{version}/{name}", timeout=60) as response:
            with destination.open("wb") as output:
                shutil.copyfileobj(response, output)
    except HTTPError as error:
        if error.code == 404:
            return None
        raise
    return destination


def verified_asset(version, name, directory):
    manifest = download(version, "SHA256SUMS", directory)
    if manifest is None:
        raise ValueError(f"v{version}: SHA256SUMS is unavailable")
    checksums = [
        entry[1] for line in manifest.read_text(encoding="ascii").splitlines()
        if (entry := re.fullmatch(r"([0-9a-f]{64}) [ *](.+)", line))
        and entry[2] == name
    ]
    archive = download(version, name, directory)
    if archive is None:
        if checksums:
            raise ValueError(f"v{version}: {name} is listed but unavailable")
        return None
    if len(checksums) != 1:
        raise ValueError(f"v{version}: expected one checksum for {name}")
    with archive.open("rb") as contents:
        if hashlib.file_digest(contents, "sha256").hexdigest() != checksums[0]:
            raise ValueError(f"v{version}: checksum mismatch for {name}")
    return archive


def extract_binary(archive_path, member, executable):
    with tarfile.open(archive_path, "r:gz") as archive:
        matching = [entry for entry in archive.getmembers() if entry.name == member]
        if len(matching) != 1 or not matching[0].isreg():
            raise ValueError(f"{archive_path.name}: expected one regular executable at {member}")
        with archive.extractfile(matching[0]) as contents, executable.open("wb") as output:
            shutil.copyfileobj(contents, output)
    executable.chmod(0o700)


def release_binary(version, directory, host):
    if host == ("Linux", "x86_64"):
        name = f"cqlmatic-v{version}-linux-x86_64.tar.gz"
        member = f"cqlmatic-v{version}/cqlmatic-linux-x86_64"
    else:
        name = f"cqlmatic-{version}.tgz"
        member = "package/native/darwin-arm64/cqlmatic"
    archive = verified_asset(version, name, directory)
    if archive is None:
        return None
    executable = directory / f"cqlmatic-{version}"
    extract_binary(archive, member, executable)
    return executable


def previous_manifest(directory, env):
    test_source = (REPO / "tests/inventory_upgrade.rs").read_text()
    versions = re.findall(r'^const PREVIOUS_PRODUCER: &str = "([0-9.]+)";$', test_source, re.M)
    if len(versions) != 1:
        raise ValueError("Expected one previous producer version in inventory_upgrade.rs")
    version = versions[0]
    name = f"cqlmatic-v{version}-source.zip"
    archive = verified_asset(version, name, directory)
    if archive is None:
        raise ValueError(f"v{version}: required previous writer source archive is unavailable")
    with zipfile.ZipFile(archive) as source:
        source.extractall(directory)
    manifest = directory / f"cqlmatic-v{version}" / "Cargo.toml"
    subprocess.run(["./dev", "fetch", "--locked", "--manifest-path", manifest], check=True, env=env)
    return manifest


def build_harnesses(env):
    built = subprocess.run(
        ["./dev", "test", "--offline", "--locked", "--no-run", "--lib", "--bin", "cqlmatic",
         "--test", "inventory_upgrade", "--test", "native_history", "--message-format=json"],
        check=True, stdout=subprocess.PIPE, text=True, env=env,
    )
    harnesses = {}
    for line in built.stdout.splitlines():
        event = json.loads(line)
        if event["reason"] == "compiler-artifact" and event["profile"]["test"] and event["executable"]:
            target = event["target"]
            harnesses[target["name"], target["kind"][0]] = Path(event["executable"])
    if harnesses.keys() != TARGETS:
        raise ValueError(f"Expected test harnesses {sorted(TARGETS)}, built {sorted(harnesses)}")
    return harnesses


def ignored_cases(executable):
    listed = subprocess.run([executable, "--ignored", "--list"], check=True,
                            stdout=subprocess.PIPE, text=True)
    cases = [line.removesuffix(": test") for line in listed.stdout.splitlines()
             if line.endswith(": test")]
    if not cases:
        raise ValueError(f"No ignored tests found in {executable.name}")
    return cases


def release_env_prefix(version):
    return f"CQLMATIC_V{version.replace('.', '')}"


def requirements(target, case):
    name = case.rsplit("::", 1)[-1]
    if name.startswith("genuine_previous_release"):
        return (), PREVIOUS_MANIFEST
    if name.startswith("exhaustive_policy"):
        return (), None
    if name.startswith("genuine_earlier"):
        return ("0.1.6", "0.1.7"), None
    if name == "same_plan_resumes_across_knowledge_revisions":
        return (), PREVIOUS_KNOWLEDGE
    if name == "version_0120_discovery_inventory_with_a_measured_tab_opens_after_upgrade":
        return ("0.1.20",), "CQLMATIC_V0120_DISCOVERY_FIXTURE_DIR"
    match = re.fullmatch(r"genuine_version_0([12])([0-9]+)_(.+)", name)
    if match:
        minor, patch, purpose = match.groups()
        version = f"0.{minor}.{patch}"
        fixture = f"{release_env_prefix(version)}_NATIVE_HISTORY_DIR"
        if purpose == "import_reuses_retained_pack_and_proof_after_upgrade":
            return (), fixture
        if target == "native_history":
            if version == "0.1.16":
                fixture = "CQLMATIC_NATIVE_HISTORY_DIR"
            return (version,) if purpose.startswith("retained_one_shot_") else (), fixture
        return (version,), None
    raise ValueError(f"No release inputs defined for {target}::{case}")


def run_cases(executable, cases, env):
    completed = subprocess.run(
        [executable, "--ignored", "--exact", "--format", "pretty", *cases],
        stdout=subprocess.PIPE, text=True, env=env,
    )
    print(completed.stdout, end="", flush=True)
    passed = set(re.findall(r"^test (.+) \.\.\. ok$", completed.stdout, re.M))
    if completed.returncode or passed != set(cases):
        raise ValueError(f"{executable.name}: expected cases did not pass: {sorted(set(cases) - passed)}")


def main():
    host = platform.system(), platform.machine()
    if host not in {("Linux", "x86_64"), ("Darwin", "arm64")}:
        raise ValueError(f"No release binary configured for {' '.join(host)}")
    env = {**os.environ, "TMPDIR": str(Path(tempfile.gettempdir()).resolve())}
    env.pop(PREVIOUS_MANIFEST, None)
    with tempfile.TemporaryDirectory(prefix="cqlmatic-upgrades-", dir=env["TMPDIR"]) as temporary:
        directory = Path(temporary)
        binaries = {}
        previous = None
        ran = skipped = 0
        for (target, kind), executable in sorted(build_harnesses(env).items()):
            groups = defaultdict(list)
            for case in ignored_cases(executable):
                if kind != "test" and "genuine_version_" not in case:
                    continue
                versions, input_name = requirements(target, case)
                if input_name not in (None, PREVIOUS_MANIFEST) and not env.get(input_name):
                    print(f"SKIP {case}: {input_name} was not supplied", flush=True)
                    skipped += 1
                    continue
                for version in versions:
                    if version not in binaries:
                        binaries[version] = release_binary(version, directory, host)
                missing = [version for version in versions if binaries[version] is None]
                if missing:
                    print(f"SKIP {case}: no {' '.join(host)} archive for {', '.join(missing)}", flush=True)
                    skipped += 1
                    continue
                groups[input_name == PREVIOUS_MANIFEST].append(case)

            for needs_source, cases in groups.items():
                case_env = dict(env)
                for version, binary in binaries.items():
                    if binary is not None:
                        case_env[f"{release_env_prefix(version)}_BINARY"] = str(binary)
                if needs_source:
                    if previous is None:
                        previous = previous_manifest(directory, env)
                    case_env[PREVIOUS_MANIFEST] = str(previous)
                run_cases(executable, cases, case_env)
                ran += len(cases)
        print(f"Upgrade tests: {ran} passed, {skipped} explicitly skipped", flush=True)


if __name__ == "__main__":
    os.chdir(REPO)
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
