#!/usr/bin/env python3

"""Prepare Fleet integration package archives for the Security Onion registry.

Phase 0 removes archives matching the unsupported-integration rules (an exact
integration name, so every version of that name, or a glob matched against the
full filename).  Rules apply to an archive and its signature.  Archives listed
in the versions directory are retained even when a rule matches, so a maintained
older release survives a name-based exclusion.

Phase 1 removes archives that only support the OpenTelemetry output: this Fleet
server uses the Logstash output, so packages whose only inputs are ``otelcol``
inputs, and ``opentelemetry`` content, are unusable.  Every archive in storage is
inventoried (including archives phase 2 skips).  Decisions are made per package
name from the newest archive and applied to older archives of the same name
unless they explicitly declare a non-OTel input.

Phase 2 removes screenshot metadata and assets from the surviving archives,
invalidating their signature.  The latest compatible version of each integration
is retained intact unless STRIP_ALL_SCREENSHOTS is true, and older versions stay
installable so a failed integration upgrade can roll back.  A dry run skips the
archives earlier phases would remove, so its totals match a real run.

Usage:
    python3 prepare-packages.py [--dry-run] [STORAGE_DIR] [COMPATIBLE_PACKAGES]
        [VERSIONS_DIR] [RULES_FILE]
"""

import argparse
import copy
import fnmatch
import os
import re
import sys
import tempfile
import zipfile
from pathlib import Path

import yaml


DEFAULT_RULES_FILE = "/scripts/unsupported-integrations.txt"


SCREENSHOTS_KEY = re.compile(r"^(?P<indent>\s*)screenshots:\s*(?:#.*)?$")
ICONS_KEY = re.compile(r"^(?P<indent>\s*)icons:\s*(?:#.*)?$")
SRC_KEY = re.compile(r"^\s*(?:-\s*)?src:\s*(?P<value>[^#\r\n]+)")

OTEL_INPUT_TYPE = "otelcol"
OPENTELEMETRY_CATEGORY = "opentelemetry"
MANIFEST_NAME = "manifest.yml"


class PackageError(Exception):
    """Raised when an archive cannot be inspected."""


def root_manifest_name(names):
    """Return the shallowest package manifest entry name, if any."""
    manifests = [
        name
        for name in names
        if name == MANIFEST_NAME or name.endswith("/" + MANIFEST_NAME)
    ]
    # Data-stream manifests may precede the package manifest in the archive.
    return min(manifests, key=lambda name: name.count("/"), default=None)


def read_manifest(archive):
    """Read and parse an archive's root manifest without extracting the archive."""
    try:
        with zipfile.ZipFile(archive) as source:
            manifest_name = root_manifest_name(source.namelist())
            if manifest_name is None:
                raise PackageError("archive has no package manifest")
            content = source.read(manifest_name)
    except (zipfile.BadZipFile, OSError) as error:
        raise PackageError(str(error)) from error
    try:
        manifest = yaml.safe_load(content.decode("utf-8"))
    except (UnicodeDecodeError, yaml.YAMLError) as error:
        raise PackageError(f"unreadable manifest: {error}") from error
    if not isinstance(manifest, dict):
        raise PackageError("manifest is not a mapping")
    return manifest


def package_reference(entry):
    """Return a declared input's composable package reference, if any."""
    package = entry.get("package")
    if isinstance(package, dict):
        package = package.get("name")
    return package.strip() if isinstance(package, str) and package.strip() else None


def version_key(version):
    """Return a comparison key for an Elastic package version string."""
    return tuple(
        (0, int(part)) if part.isdigit() else (1, part)
        for part in re.split(r"[.\-+]", str(version))
    )


def package_identity(archive, manifest):
    """Return the package name and version, preferring manifest metadata."""
    name = manifest.get("name")
    version = manifest.get("version")
    stem_name, _, stem_version = archive.stem.rpartition("-")
    if not isinstance(name, str) or not name.strip():
        name = stem_name or archive.stem
    if version is None or not str(version).strip():
        version = stem_version
    return name.strip(), str(version).strip()


def declared_inputs(manifest):
    """Collect every input descriptor declared by a package manifest."""
    inputs = [
        entry for entry in manifest.get("inputs") or [] if isinstance(entry, dict)
    ]
    for template in manifest.get("policy_templates") or []:
        if not isinstance(template, dict):
            continue
        value = template.get("input")
        if isinstance(value, str) and value.strip():
            inputs.append({"type": value})
        elif isinstance(value, dict):
            inputs.append(value)
        inputs.extend(
            entry for entry in template.get("inputs") or [] if isinstance(entry, dict)
        )
    return inputs


def categories(manifest):
    """Return the OpenTelemetry-related categories declared by a manifest."""
    found = set()
    templates = [
        item
        for item in manifest.get("policy_templates") or []
        if isinstance(item, dict)
    ]
    for source in [manifest, *templates]:
        values = source.get("categories")
        if isinstance(values, list):
            found.update(value for value in values if isinstance(value, str))
    return found


def input_kind(entry, index):
    """Classify one declared input as ``otel``, ``non-otel``, or ``unknown``.

    Composable inputs reference an input package via ``package`` (a string or a mapping with a
    ``name``); the reference decides the kind when it can be resolved from the storage directory.
    An unresolved reference is unknown, not evidence of OTel, and only an input package whose own
    inputs are all OTel makes the reference OTel.
    """
    package = package_reference(entry)
    explicit = entry.get("type")
    explicit = (
        explicit.strip() if isinstance(explicit, str) and explicit.strip() else None
    )
    if explicit == OTEL_INPUT_TYPE:
        return "otel"
    if package:
        target = (index or {}).get(package)
        if target is None:
            return "unknown"
        target_type = target.get("type")
        target = (
            target
            if isinstance(target_type, str) and target_type.strip() == "input"
            else {}
        )
        kinds = [input_kind(item, None) for item in declared_inputs(target)]
        return "otel" if kinds and all(kind == "otel" for kind in kinds) else "non-otel"
    return "non-otel" if explicit else "unknown"


def describe_input(entry):
    """Return a short, stable description of a declared input."""
    package = package_reference(entry)
    if package:
        return f"package:{package}"
    value = entry.get("type")
    return value.strip() if isinstance(value, str) and value.strip() else "unknown"


def classify(manifest, index):
    """Classify a root package manifest against the OTel-only exclusion rules."""
    package_type = manifest.get("type")
    package_type = package_type.strip() if isinstance(package_type, str) else ""
    declared = declared_inputs(manifest)
    kinds = [input_kind(entry, index) for entry in declared]
    result = {
        "type": package_type,
        "observed_inputs": [describe_input(entry) for entry in declared],
        "input_kinds": kinds,
        "excluded": False,
        "reason": None,
    }
    if kinds and all(kind == "otel" for kind in kinds):
        # Also catches nginx_otel_integration, whose templates break nginx upgrades.
        # https://github.com/elastic/integrations/issues/22575
        result.update(excluded=True, reason="otel-only-inputs")
    elif OPENTELEMETRY_CATEGORY in categories(manifest):
        if package_type == "content":
            result.update(excluded=True, reason="opentelemetry-content")
        elif package_type == "integration" and not declared:
            result.update(
                excluded=True, reason="opentelemetry-integration-without-inputs"
            )
    return result


def load_archives(storage_dir, skip=()):
    """Return readable package archives and any archives that could not be read.

    ``skip`` names archives an earlier phase only planned to remove, so a dry run
    treats them as already gone.
    """
    packages = []
    errors = []
    for archive in sorted(storage_dir.glob("*.zip")):
        if archive in skip:
            continue
        try:
            manifest = read_manifest(archive)
        except PackageError as error:
            errors.append({"archive": archive.name, "error": str(error)})
            continue
        name, version = package_identity(archive, manifest)
        packages.append(
            {"archive": archive, "manifest": manifest, "name": name, "version": version}
        )
    return packages, errors


def sort_key(package):
    """Return the deterministic ordering key for a package archive."""
    return version_key(package["version"]), package["archive"].name


def build_index(packages):
    """Return a name to newest-manifest index used to resolve composable inputs."""
    newest = {}
    for package in packages:
        if package["name"] not in newest or sort_key(package) > sort_key(
            newest[package["name"]]
        ):
            newest[package["name"]] = package
    return {name: package["manifest"] for name, package in newest.items()}


def plan_removals(packages, index):
    """Return the archives to remove and the kept archives with explicit non-OTel inputs."""
    groups = {}
    for package in packages:
        groups.setdefault(package["name"], []).append(package)
    removals = []
    kept = []
    for name in sorted(groups):
        members = sorted(groups[name], key=sort_key)
        canonical = members[-1]
        decision = classify(canonical["manifest"], index)
        if not decision["excluded"]:
            continue
        for package in members:
            classification = classify(package["manifest"], index)
            if package is not canonical and "non-otel" in classification["input_kinds"]:
                kept.append(package["archive"].name)
                continue
            reason = (
                decision["reason"]
                if package is canonical
                else f"family:{decision['reason']}"
            )
            removals.append(
                {
                    "name": name,
                    "version": package["version"],
                    "archive": package["archive"],
                    "reason": reason,
                    "observed_inputs": classification["observed_inputs"],
                }
            )
    return removals, kept


def remove_archive(archive, dry_run):
    """Remove an archive and its signature."""
    for path in (archive, archive.with_suffix(archive.suffix + ".sig")):
        if path.exists() and not dry_run:
            path.unlink()


def load_rules(rules_file):
    """Return the exact name prefixes and glob patterns of a rules file."""
    prefixes = []
    patterns = []
    for line in rules_file.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        target = patterns if "*" in line or "?" in line else prefixes
        target.append(line)
    return prefixes, patterns


def matching_rule(name, prefixes, patterns):
    """Return the (kind, value) unsupported-integration rule matching a filename, if any."""
    prefix = name.split("-", 1)[0]
    if prefix in prefixes:
        return "prefix", prefix
    pattern = next((item for item in patterns if fnmatch.fnmatchcase(name, item)), None)
    return ("glob", pattern) if pattern else None


def maintained_archives(versions_dir):
    """Return every archive filename listed in the versions directory."""
    names = set()
    for version_file in versions_dir.glob("*.txt"):
        names.update(
            line.strip()
            for line in version_file.read_text().splitlines()
            if line.strip()
        )
    return names


def remove_unsupported_packages(storage_dir, prefixes, patterns, versions_dir, dry_run):
    """Remove archives and signatures matching the unsupported-integration rules.

    Archives listed in the versions directory are retained even when a rule
    matches.  Returns the archive paths a dry run only planned to remove, so the
    later phases skip them.
    """
    maintained = maintained_archives(versions_dir)
    removals = []
    spared = 0
    for path in sorted(storage_dir.iterdir()):
        if not path.is_file():
            continue
        name = path.name
        rule = matching_rule(name, prefixes, patterns)
        if rule is None:
            continue
        # A signature is retained with the archive it belongs to.
        retained_name = name[: -len(".sig")] if name.endswith(".sig") else name
        if retained_name in maintained:
            spared += name.endswith(".zip")
            continue
        print(
            f"{'Would remove' if dry_run else 'Removed'} ({rule[0]} '{rule[1]}'): {name}"
        )
        removals.append(path)
        if not dry_run:
            path.unlink()
    archives = sum(path.name.endswith(".zip") for path in removals)
    print(
        f"{'Would remove' if dry_run else 'Removed'} {len(removals)} unsupported package file(s) "
        f"from {archives} package archive(s); spared {spared} archive(s) listed in {versions_dir}."
    )
    return [path for path in removals if path.name.endswith(".zip")]


def remove_otel_packages(storage_dir, dry_run, skip=()):
    """Remove OTel-only package archives, log each decision, and return the planned removals."""
    packages, errors = load_archives(storage_dir, skip)
    removals, kept = plan_removals(packages, build_index(packages))

    for removal in removals:
        remove_archive(removal["archive"], dry_run)
        verb = "Would remove" if dry_run else "Removed"
        inputs = ", ".join(removal["observed_inputs"]) or "none"
        print(
            f"{verb} {removal['name']} {removal['version']} ({removal['reason']}; inputs: {inputs})"
        )

    print(
        f"{'Would remove' if dry_run else 'Removed'} {len(removals)} "
        f"OpenTelemetry-only package archive(s) from {len({removal['name'] for removal in removals})} package name(s); "
        f"kept {len(kept)} archive(s) with explicit non-OTel inputs; "
        f"retained {len(packages) - len(removals)} package archive(s)."
    )
    for error in errors:
        print(f"ERROR: {error['archive']}: {error['error']}", file=sys.stderr)
    return [removal["archive"] for removal in removals], errors


def scan_block(lines, match, index):
    """Return the end index and source paths of the YAML block opened by match at index."""
    indent = len(match.group("indent"))
    paths = []
    index += 1
    while index < len(lines):
        line = lines[index]
        if line.strip() and len(line) - len(line.lstrip()) <= indent:
            break
        source = SRC_KEY.match(line)
        if source:
            value = source.group("value").strip().strip("'\"")
            if value:
                paths.append(value.lstrip("/"))
        index += 1
    return index, paths


def remove_screenshots(manifest):
    """Return a manifest without screenshots sections and their source paths."""
    lines = manifest.splitlines(keepends=True)
    output = []
    sources = []
    index = 0
    while index < len(lines):
        match = SCREENSHOTS_KEY.match(lines[index])
        if not match:
            output.append(lines[index])
            index += 1
            continue
        index, found = scan_block(lines, match, index)
        sources.extend(found)
    return "".join(output), sources


def icon_paths(manifest):
    """Return image paths referenced by the manifest's icons section."""
    lines = manifest.splitlines()
    paths = []
    index = 0
    while index < len(lines):
        match = ICONS_KEY.match(lines[index])
        if not match:
            index += 1
            continue
        index, found = scan_block(lines, match, index)
        paths.extend(found)
    return paths


def strip_archive(archive, dry_run):
    """Strip screenshot assets from one archive, returning (changed, files, bytes)."""
    with zipfile.ZipFile(archive, "r") as source:
        manifest_name = root_manifest_name(source.namelist())
        if manifest_name is None:
            return False, 0, 0

        manifest = source.read(manifest_name).decode("utf-8")
        updated_manifest, screenshot_paths = remove_screenshots(manifest)
        if not screenshot_paths:
            return False, 0, 0
        package_root = manifest_name[: -len(MANIFEST_NAME)]
        icons = {package_root + path for path in icon_paths(manifest)}
        excluded = {package_root + path for path in screenshot_paths} - icons
        entries = {entry.filename: entry for entry in source.infolist()}
        removed = excluded & entries.keys()
        removed_bytes = sum(entries[filename].file_size for filename in removed)
        if dry_run:
            return True, len(removed), removed_bytes

        fd, temporary_name = tempfile.mkstemp(dir=archive.parent, suffix=".zip")
        os.close(fd)
        try:
            # mkstemp creates a 0600 file; preserve the registry-readable mode.
            os.chmod(temporary_name, archive.stat().st_mode)
            with zipfile.ZipFile(temporary_name, "w") as target:
                target.comment = source.comment
                for entry in source.infolist():
                    if entry.filename in removed:
                        continue
                    contents = (
                        updated_manifest.encode("utf-8")
                        if entry.filename == manifest_name
                        else source.read(entry.filename)
                    )
                    target.writestr(copy.copy(entry), contents)
            os.replace(temporary_name, archive)
        finally:
            if os.path.exists(temporary_name):
                os.unlink(temporary_name)
    return True, len(removed), removed_bytes


def strip_screenshots(
    storage_dir, compatible_packages_file, versions_dir, dry_run, skip=()
):
    """Strip screenshots from maintained archives that are not the latest compatible.

    ``skip`` names archives a dry run only planned to remove, so its totals match a
    real run.
    """
    strip_all = os.environ.get("STRIP_ALL_SCREENSHOTS", "").lower() == "true"
    compatible_packages = set()
    if compatible_packages_file.is_file():
        compatible_packages = {
            package.strip()
            for package in compatible_packages_file.read_text().splitlines()
            if package.strip()
        }
    maintained_packages = maintained_archives(versions_dir)
    changed = 0
    retained = 0
    removed_files = 0
    removed_bytes = 0
    for archive in sorted(storage_dir.glob("*.zip")):
        if archive in skip:
            continue
        if not strip_all and archive.name not in maintained_packages:
            continue
        if not strip_all and archive.name in compatible_packages:
            retained += 1
            continue
        archive_changed, files, bytes_removed = strip_archive(archive, dry_run)
        if archive_changed:
            if not dry_run:
                archive.with_suffix(archive.suffix + ".sig").unlink(missing_ok=True)
            changed += 1
            removed_files += files
            removed_bytes += bytes_removed
    print(
        f"{'Would strip' if dry_run else 'Stripped'} {removed_files} screenshot assets ({removed_bytes} bytes) "
        f"from {changed} package archive(s); retained screenshots in "
        f"{retained} latest compatible package archive(s)."
    )


def main(argv=None):
    """Remove unsupported and OTel-only archives, then strip screenshots from the survivors."""
    parser = argparse.ArgumentParser(description="Prepare Fleet package archives.")
    parser.add_argument("storage_dir", nargs="?", default="/packages/package-storage")
    parser.add_argument(
        "compatible_packages", nargs="?", default="/compatible-packages.txt"
    )
    parser.add_argument("versions_dir", nargs="?", default="/versions")
    parser.add_argument("rules_file", nargs="?", default=DEFAULT_RULES_FILE)
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="report decisions without changing archives",
    )
    args = parser.parse_args(argv)

    storage_dir = Path(args.storage_dir)
    try:
        prefixes, patterns = load_rules(Path(args.rules_file))
    except OSError as error:
        print(f"ERROR: unsupported-integration rules: {error}", file=sys.stderr)
        return 1
    planned_unsupported = remove_unsupported_packages(
        storage_dir, prefixes, patterns, Path(args.versions_dir), args.dry_run
    )
    planned_otel, errors = remove_otel_packages(
        storage_dir, args.dry_run, planned_unsupported
    )
    strip_screenshots(
        storage_dir,
        Path(args.compatible_packages),
        Path(args.versions_dir),
        args.dry_run,
        planned_unsupported + planned_otel,
    )
    return 1 if errors else 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
