from contextlib import redirect_stderr, redirect_stdout
import importlib.util
from io import StringIO
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch
import zipfile


SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "prepare-packages.py"
SPEC = importlib.util.spec_from_file_location("prepare_packages", SCRIPT)
prepare = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(prepare)


def content_manifest(version="1.0.0", categories="[opentelemetry]"):
    return f"name: kubernetes_otel\ntype: content\nversion: {version}\ncategories: {categories}\n"


def integration_manifest(
    name, version, inputs=None, types="integration", categories=None
):
    """Return an integration/input manifest with the given input descriptors."""
    lines = [f"name: {name}", f"type: {types}", f"version: {version}"]
    if categories is not None:
        lines.append(f"categories: [{categories}]")
    if inputs:
        if types == "input":
            lines.append("policy_templates:")
            lines.extend(f"  - name: {name}\n    input: {kind}" for kind in inputs)
        else:
            lines.append("policy_templates:")
            lines.append(f"  - name: {name}")
            lines.append("    inputs:")
            lines.extend(f"      - type: {kind}" for kind in inputs)
    return "\n".join(lines) + "\n"


class TestPreparePackages(unittest.TestCase):
    manifest = "name: test\nicons:\n  - src: /img/icon.png\n" + (
        "screenshots:\n  - src: /img/screenshot.png\n    title: Screenshot\n"
    )
    icon_files = {"img/icon.png": b"icon", "img/screenshot.png": b"screenshot"}

    def setUp(self):
        """Give every test an empty temporary directory."""
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.rules = self.directory / "unsupported-integrations.txt"
        self.rules.write_text("# no unsupported-integration rules\n")

    def storage(self):
        """Create and return the package storage directory for the test."""
        return self.new_dir("packages")

    def new_dir(self, name):
        directory = self.directory / name
        directory.mkdir()
        return directory

    def create_archive(
        self, directory, name, manifest=None, files=None, signature=False
    ):
        archive = directory / name
        with zipfile.ZipFile(archive, "w") as target:
            if manifest is not None:
                target.writestr(f"{name[:-4]}/manifest.yml", manifest)
            for filename, contents in (files or {}).items():
                target.writestr(f"{name[:-4]}/{filename}", contents)
        if signature:
            archive.with_suffix(".zip.sig").write_text("signature")
        return archive

    def archive_contents(self, archive):
        with zipfile.ZipFile(archive) as source:
            return source.namelist(), source.read(
                f"{archive.stem}/manifest.yml"
            ).decode()

    def run_main(
        self, storage_dir, compatible=None, versions=None, *args, rules=None, env=None
    ):
        """Run main() hermetically, defaulting to absent compatibility/version inputs."""
        storage_dir = Path(storage_dir)
        compatible = (
            Path(compatible)
            if compatible
            else storage_dir / "missing-compatible-packages.txt"
        )
        versions = Path(versions) if versions else storage_dir / "missing-versions"
        rules = Path(rules) if rules else self.rules
        argv = [str(storage_dir), str(compatible), str(versions), str(rules)] + [
            str(arg) for arg in args
        ]
        output = StringIO()
        errors = StringIO()
        with (
            patch.dict(os.environ, env or {}),
            redirect_stdout(output),
            redirect_stderr(errors),
        ):
            code = prepare.main(argv)
        return code, output.getvalue(), errors.getvalue()

    def test_remove_screenshots(self):
        manifest = "name: test\nscreenshots: # remove this\n  - src: '/img/one.png'\n  - src: \"/img/two.jpg\"\nnext: value\n"

        updated, paths = prepare.remove_screenshots(manifest)

        self.assertEqual("name: test\nnext: value\n", updated)
        self.assertEqual(["img/one.png", "img/two.jpg"], paths)

    def test_icon_paths(self):
        manifest = (
            "icons:\n  - src: /img/one.png\n  - src: 'img/two.svg'\nnext: value\n"
        )

        self.assertEqual(["img/one.png", "img/two.svg"], prepare.icon_paths(manifest))

    def test_strip_archive_removes_declared_screenshots_preserves_icons_and_mode(self):
        storage = self.storage()
        manifest = self.manifest + "  - src: /assets/screenshot.svg\n"
        archive = self.create_archive(
            storage,
            "old-1.0.0.zip",
            manifest,
            dict(
                self.icon_files,
                **{
                    "data_stream/test/manifest.yml": "type: logs\n",
                    "assets/screenshot.svg": b"svg",
                    "img/unrelated.jpg": b"jpg",
                    "img/vector.svg": b"vector",
                },
            ),
        )
        archive.chmod(0o644)

        changed, removed, removed_bytes = prepare.strip_archive(archive, False)
        names, updated = self.archive_contents(archive)

        self.assertTrue(changed)
        self.assertEqual(2, removed)
        self.assertEqual(len(b"screenshot") + len(b"svg"), removed_bytes)
        self.assertNotIn("screenshots:", updated)
        self.assertIn("old-1.0.0/img/icon.png", names)
        self.assertIn("old-1.0.0/img/vector.svg", names)
        self.assertNotIn("old-1.0.0/img/screenshot.png", names)
        self.assertNotIn("old-1.0.0/assets/screenshot.svg", names)
        self.assertIn("old-1.0.0/img/unrelated.jpg", names)
        self.assertEqual(0o644, stat.S_IMODE(archive.stat().st_mode))

    def test_strip_archive_without_changes_or_manifest(self):
        storage = self.storage()
        no_screenshots = self.create_archive(
            storage, "plain-1.0.0.zip", "name: plain\n", {"img/unrelated.jpg": b"image"}
        )
        no_manifest = self.create_archive(
            storage, "invalid-1.0.0.zip", files={"readme": b"text"}
        )

        self.assertEqual((False, 0, 0), prepare.strip_archive(no_screenshots, False))
        self.assertEqual((False, 0, 0), prepare.strip_archive(no_manifest, False))
        self.assertIn(
            "plain-1.0.0/img/unrelated.jpg", self.archive_contents(no_screenshots)[0]
        )

    def test_strip_archive_removes_temporary_archive_when_replace_does_not(self):
        storage = self.storage()
        archive = self.create_archive(
            storage, "old-1.0.0.zip", self.manifest, self.icon_files
        )

        with patch.object(prepare.os, "replace"):
            prepare.strip_archive(archive, False)

        self.assertEqual(1, len(list(storage.glob("*.zip"))))

    def test_main_removes_signature_when_screenshot_asset_is_missing_or_an_icon(self):
        storage = self.storage()
        versions_dir = self.new_dir("versions")
        (versions_dir / "9.3.7.txt").write_text("old-1.0.0.zip\n")
        manifest = "icons:\n  - src: /img/icon.png\nscreenshots:\n  - src: /img/icon.png\n  - src: /missing.png\n"
        old = self.create_archive(
            storage, "old-1.0.0.zip", manifest, {"img/icon.png": b"icon"}
        )
        old.with_suffix(".zip.sig").write_text("signature")

        code, _, _ = self.run_main(
            storage, self.directory / "missing.txt", versions_dir
        )

        self.assertEqual(0, code)
        names, updated = self.archive_contents(old)
        self.assertNotIn("screenshots:", updated)
        self.assertIn("old-1.0.0/img/icon.png", names)
        self.assertFalse(old.with_suffix(".zip.sig").exists())

    def test_main_only_strips_maintained_non_latest_packages(self):
        storage = self.storage()
        versions_dir = self.new_dir("versions")
        compatible = self.directory / "compatible-packages.txt"
        compatible.write_text("latest-1.0.0.zip\n")
        (versions_dir / "9.3.7.txt").write_text("latest-1.0.0.zip\nold-1.0.0.zip\n")
        latest = self.create_archive(
            storage, "latest-1.0.0.zip", self.manifest, self.icon_files
        )
        old = self.create_archive(
            storage, "old-1.0.0.zip", self.manifest, self.icon_files
        )
        unmaintained = self.create_archive(
            storage, "other-1.0.0.zip", self.manifest, self.icon_files
        )
        old.with_suffix(".zip.sig").write_text("signature")

        code, output, _ = self.run_main(storage, compatible, versions_dir)

        self.assertEqual(0, code)
        self.assertIn(
            "Stripped 1 screenshot assets (10 bytes) from 1 package archive(s)", output
        )
        self.assertIn(
            "retained screenshots in 1 latest compatible package archive(s)", output
        )
        self.assertNotIn("screenshots:", self.archive_contents(old)[1])
        self.assertFalse(old.with_suffix(".zip.sig").exists())
        self.assertIn("screenshots:", self.archive_contents(latest)[1])
        self.assertIn("screenshots:", self.archive_contents(unmaintained)[1])

    def test_main_allows_missing_compatible_package_list(self):
        storage = self.storage()
        versions_dir = self.new_dir("versions")
        (versions_dir / "9.3.7.txt").write_text("old-1.0.0.zip\n")
        old = self.create_archive(
            storage, "old-1.0.0.zip", self.manifest, self.icon_files
        )

        self.run_main(storage, self.directory / "missing.txt", versions_dir)

        self.assertNotIn("screenshots:", self.archive_contents(old)[1])

    def test_main_strips_all_packages_when_enabled(self):
        storage = self.storage()
        versions_dir = self.new_dir("versions")
        compatible = self.directory / "compatible-packages.txt"
        compatible.write_text("latest-1.0.0.zip\n")
        latest = self.create_archive(
            storage, "latest-1.0.0.zip", self.manifest, self.icon_files
        )
        unmaintained = self.create_archive(
            storage, "other-1.0.0.zip", self.manifest, self.icon_files
        )

        self.run_main(
            storage, compatible, versions_dir, env={"STRIP_ALL_SCREENSHOTS": "true"}
        )

        self.assertNotIn("screenshots:", self.archive_contents(latest)[1])
        self.assertNotIn("screenshots:", self.archive_contents(unmaintained)[1])

    def test_otel_removal_precedes_screenshot_stripping(self):
        storage = self.storage()
        versions_dir = self.new_dir("versions")
        (versions_dir / "9.3.7.txt").write_text(
            "kubernetes_otel-1.4.0.zip\nnginx-1.0.0.zip\n"
        )
        excluded = self.create_archive(
            storage,
            "kubernetes_otel-1.4.0.zip",
            content_manifest("1.4.0"),
            self.icon_files,
            signature=True,
        )
        kept = self.create_archive(
            storage, "nginx-1.0.0.zip", self.manifest, self.icon_files, signature=True
        )

        code, output, _ = self.run_main(storage, None, versions_dir)

        self.assertEqual(0, code)
        self.assertFalse(excluded.exists())
        self.assertFalse(excluded.with_suffix(".zip.sig").exists())
        self.assertTrue(kept.exists())
        self.assertNotIn("screenshots:", self.archive_contents(kept)[1])
        self.assertLess(
            output.index("Removed kubernetes_otel 1.4.0"),
            output.index("Stripped 1 screenshot assets"),
        )

    def test_dry_run_reports_both_phases_without_changing_archives(self):
        storage = self.storage()
        versions_dir = self.new_dir("versions")
        (versions_dir / "9.3.7.txt").write_text(
            "kubernetes_otel-1.4.0.zip\nnginx-1.0.0.zip\n"
        )
        otel = self.create_archive(
            storage,
            "kubernetes_otel-1.4.0.zip",
            content_manifest("1.4.0") + "screenshots:\n  - src: /img/screenshot.png\n",
            self.icon_files,
            signature=True,
        )
        kept = self.create_archive(
            storage, "nginx-1.0.0.zip", self.manifest, self.icon_files, signature=True
        )

        code, output, _ = self.run_main(storage, None, versions_dir, "--dry-run")

        self.assertEqual(0, code)
        self.assertIn("Would remove kubernetes_otel 1.4.0", output)
        # The archive phase 1 would remove is skipped, so its screenshots are not counted.
        self.assertIn("Would strip 1 screenshot assets", output)
        self.assertTrue(otel.exists())
        self.assertTrue(otel.with_suffix(".zip.sig").exists())
        self.assertIn("screenshots:", self.archive_contents(otel)[1])
        self.assertIn("screenshots:", self.archive_contents(kept)[1])

    def test_read_manifest_selects_shallowest_manifest_and_supports_root_manifest(self):
        storage = self.storage()
        archive = self.create_archive(
            storage,
            "pkg-1.0.0.zip",
            "name: pkg\nversion: 1.0.0\n",
            {"data_stream/logs/manifest.yml": "type: logs\n"},
        )

        self.assertEqual("pkg", prepare.read_manifest(archive)["name"])

        top = storage / "top-1.0.0.zip"
        with zipfile.ZipFile(top, "w") as target:
            target.writestr("manifest.yml", "name: top\nversion: 1.0.0\n")
        self.assertEqual(
            "manifest.yml",
            prepare.root_manifest_name(["manifest.yml", "a/manifest.yml"]),
        )
        self.assertEqual("top", prepare.read_manifest(top)["name"])

    def test_read_manifest_rejects_missing_and_unreadable_manifests(self):
        storage = self.storage()
        self.assertIsNone(prepare.root_manifest_name([]))
        missing = self.create_archive(
            storage, "missing-1.0.0.zip", None, {"readme": "text"}
        )
        with self.assertRaises(prepare.PackageError):
            prepare.read_manifest(missing)

        garbled = storage / "garbled-1.0.0.zip"
        garbled.write_text("not a zip archive")
        with self.assertRaises(prepare.PackageError):
            prepare.read_manifest(garbled)

        invalid = self.create_archive(storage, "invalid-1.0.0.zip", "name: [unclosed\n")
        with self.assertRaises(prepare.PackageError):
            prepare.read_manifest(invalid)

        listing = self.create_archive(storage, "listing-1.0.0.zip", "- one\n- two\n")
        with self.assertRaises(prepare.PackageError):
            prepare.read_manifest(listing)

    def test_package_identity_prefers_manifest_and_falls_back_to_filename(self):
        storage = self.storage()
        named = self.create_archive(
            storage, "named-2.0.0.zip", "name: named\nversion: 2.0.0\n"
        )
        fallback_version = self.create_archive(
            storage, "plain-1.0.0.zip", "name: plain\n"
        )
        fallback_name = self.create_archive(storage, "other-3.0.0.zip", "{}\n")

        self.assertEqual(
            ("named", "2.0.0"),
            prepare.package_identity(named, prepare.read_manifest(named)),
        )
        self.assertEqual(
            ("plain", "1.0.0"),
            prepare.package_identity(
                fallback_version, prepare.read_manifest(fallback_version)
            ),
        )
        self.assertEqual(
            ("other", "3.0.0"),
            prepare.package_identity(
                fallback_name, prepare.read_manifest(fallback_name)
            ),
        )

    def test_version_key_orders_numeric_versions_naturally(self):
        self.assertLess(prepare.version_key("1.2.0"), prepare.version_key("1.10.0"))
        self.assertLess(prepare.version_key("0.9.0"), prepare.version_key("1.0.0"))
        self.assertEqual(prepare.version_key("1.0.0"), prepare.version_key("1.0.0"))
        self.assertIsInstance(prepare.version_key("1.0.0-beta"), tuple)

    def test_direct_otelcol_integration_and_mixed_inputs(self):
        storage = self.storage()
        self.create_archive(
            storage,
            "claude_code-0.2.0.zip",
            integration_manifest("claude_code", "0.2.0", ["otelcol"]),
            signature=True,
        )
        kept = self.create_archive(
            storage,
            "mixed-1.0.0.zip",
            integration_manifest(
                "mixed", "1.0.0", ["otelcol", "logfile"], categories="opentelemetry"
            ),
            signature=True,
        )

        code, output, errors = self.run_main(storage, None, None)

        self.assertEqual(0, code)
        self.assertEqual("", errors)
        self.assertFalse((storage / "claude_code-0.2.0.zip").exists())
        self.assertFalse((storage / "claude_code-0.2.0.zip.sig").exists())
        self.assertTrue(kept.exists())
        self.assertTrue(kept.with_suffix(".zip.sig").exists())
        self.assertIn(
            "Removed claude_code 0.2.0 (otel-only-inputs; inputs: otelcol)", output
        )
        self.assertIn(
            "Removed 1 OpenTelemetry-only package archive(s) from 1 package name(s)",
            output,
        )

    def test_input_package_with_singular_otel_input(self):
        storage = self.storage()
        self.create_archive(
            storage,
            "zipkin_input-1.0.0.zip",
            integration_manifest("zipkin_input", "1.0.0", ["otelcol"], types="input"),
            signature=True,
        )

        code, output, _ = self.run_main(storage)

        self.assertEqual(0, code)
        self.assertFalse((storage / "zipkin_input-1.0.0.zip").exists())
        self.assertIn("otel-only-inputs", output)

    def test_composable_references_resolve_to_input_packages(self):
        storage = self.storage()
        self.create_archive(
            storage,
            "k8s_input-1.0.0.zip",
            integration_manifest("k8s_input", "1.0.0", ["otelcol"], types="input"),
        )
        self.create_archive(
            storage,
            "k8s-1.0.0.zip",
            "name: k8s\ntype: integration\nversion: 1.0.0\npolicy_templates:\n  - name: k8s\n    inputs:\n"
            "      - type: kubernetes\n        package:\n          name: k8s_input\n          version: 1.0.0\n",
            signature=True,
        )
        self.create_archive(
            storage,
            "k8s_string-1.0.0.zip",
            "name: k8s_string\ntype: integration\nversion: 1.0.0\ninputs:\n  - type: kubernetes\n    package: k8s_input\n",
            signature=True,
        )

        code, _, _ = self.run_main(storage)

        self.assertEqual(0, code)
        self.assertFalse((storage / "k8s-1.0.0.zip").exists())
        self.assertFalse((storage / "k8s_string-1.0.0.zip").exists())
        self.assertFalse((storage / "k8s-1.0.0.zip.sig").exists())

    def test_non_otel_and_unknown_composable_references_are_kept(self):
        storage = self.storage()
        self.create_archive(
            storage,
            "logs_input-1.0.0.zip",
            integration_manifest("logs_input", "1.0.0", ["logfile"], types="input"),
        )
        self.create_archive(
            storage,
            "plain_integration-1.0.0.zip",
            integration_manifest("plain_integration", "1.0.0", ["logfile"]),
        )
        manifests = {
            "logs_ref-1.0.0.zip": ("logs_ref", "logs_input"),
            "unknown_ref-1.0.0.zip": ("unknown_ref", "missing_input"),
            "integration_ref-1.0.0.zip": ("integration_ref", "plain_integration"),
        }
        for archive_name, (name, referenced) in manifests.items():
            self.create_archive(
                storage,
                archive_name,
                f"name: {name}\ntype: integration\nversion: 1.0.0\npolicy_templates:\n  - name: logs\n    inputs:\n"
                f"      - type: logfile\n        package:\n          name: {referenced}\n",
                signature=True,
            )
        self.create_archive(
            storage,
            "empty_package-1.0.0.zip",
            "name: empty_package\ntype: integration\nversion: 1.0.0\npolicy_templates:\n  - name: logs\n    inputs:\n      - type: logfile\n        package: {}\n",
            signature=True,
        )

        code, output, _ = self.run_main(storage)

        self.assertEqual(0, code)
        for archive_name in [*manifests, "empty_package-1.0.0.zip"]:
            self.assertTrue((storage / archive_name).exists(), archive_name)
            self.assertTrue(
                (storage / archive_name).with_suffix(".zip.sig").exists(), archive_name
            )
        self.assertIn("Removed 0 OpenTelemetry-only package archive(s)", output)

    def test_zero_input_and_unclassified_packages_are_kept(self):
        storage = self.storage()
        self.create_archive(
            storage,
            "plain-1.0.0.zip",
            "name: plain\ntype: integration\nversion: 1.0.0\ncategories: [security]\npolicy_templates: {}\n",
        )
        # An input with neither type nor a resolvable package reference is unknown, not OTel.
        self.create_archive(
            storage,
            "unknown-1.0.0.zip",
            "name: unknown\ntype: integration\nversion: 1.0.0\npolicy_templates:\n  - name: unknown\n    inputs:\n      - {}\n      - just-a-string\n",
            signature=True,
        )
        self.create_archive(
            storage,
            "other-1.0.0.zip",
            "name: other\ntype: integration\nversion: 1.0.0\n",
            signature=True,
        )
        # A mapping-shaped input or a non-mapping policy template must not break classification.
        self.create_archive(
            storage,
            "mapping-1.0.0.zip",
            "name: mapping\ntype: integration\nversion: 1.0.0\npolicy_templates:\n  - just-a-string\n  - name: mapping\n    input:\n      type: logfile\n",
            signature=True,
        )

        code, output, _ = self.run_main(storage)

        self.assertEqual(0, code)
        for archive_name in (
            "plain-1.0.0.zip",
            "unknown-1.0.0.zip",
            "other-1.0.0.zip",
            "mapping-1.0.0.zip",
        ):
            self.assertTrue((storage / archive_name).exists(), archive_name)
        self.assertIn("Removed 0", output)

    def test_otel_content_including_ga_and_template_categories(self):
        storage = self.storage()
        self.create_archive(
            storage,
            "kubernetes_otel-1.4.0.zip",
            content_manifest("1.4.0", "[opentelemetry, 3]"),
            signature=True,
        )
        self.create_archive(
            storage,
            "traces_content-1.0.0.zip",
            "name: traces_content\ntype: content\nversion: 1.0.0\npolicy_templates:\n  - name: traces\n    categories: [opentelemetry]\n",
            signature=True,
        )

        code, output, _ = self.run_main(storage, None, None)

        self.assertEqual(0, code)
        self.assertFalse((storage / "kubernetes_otel-1.4.0.zip").exists())
        self.assertFalse((storage / "traces_content-1.0.0.zip").exists())
        self.assertIn(
            "Removed kubernetes_otel 1.4.0 (opentelemetry-content; inputs: none)",
            output,
        )
        self.assertIn(
            "Removed traces_content 1.0.0 (opentelemetry-content; inputs: none)",
            output,
        )

    def test_inputless_opentelemetry_integration_is_removed(self):
        storage = self.storage()
        self.create_archive(
            storage,
            "vercel-0.2.1.zip",
            "name: vercel\ntype: integration\nversion: 0.2.1\ncategories: [opentelemetry]\ndescription: Elastic Cloud managed OpenTelemetry endpoint\n",
            signature=True,
        )

        code, output, _ = self.run_main(storage, None, None)

        self.assertEqual(0, code)
        self.assertFalse((storage / "vercel-0.2.1.zip").exists())
        self.assertIn("opentelemetry-integration-without-inputs; inputs: none", output)

    def test_excluded_family_propagates_to_older_content_without_category(self):
        storage = self.storage()
        self.create_archive(
            storage,
            "kubernetes_otel-1.4.0.zip",
            content_manifest("1.4.0"),
            signature=True,
        )
        self.create_archive(
            storage,
            "kubernetes_otel-1.2.0.zip",
            content_manifest("1.2.0", "[]"),
            signature=True,
        )

        code, output, _ = self.run_main(storage, None, None)

        self.assertEqual(0, code)
        self.assertFalse((storage / "kubernetes_otel-1.2.0.zip").exists())
        self.assertFalse((storage / "kubernetes_otel-1.2.0.zip.sig").exists())
        self.assertIn(
            "Removed kubernetes_otel 1.4.0 (opentelemetry-content; inputs: none)",
            output,
        )
        self.assertIn(
            "Removed kubernetes_otel 1.2.0 (family:opentelemetry-content; inputs: none)",
            output,
        )

    def test_older_version_with_explicit_non_otel_input_is_kept(self):
        storage = self.storage()
        self.create_archive(
            storage,
            "claude_code-0.2.0.zip",
            integration_manifest("claude_code", "0.2.0", ["otelcol"]),
            signature=True,
        )
        exception = self.create_archive(
            storage,
            "claude_code-0.1.0.zip",
            integration_manifest("claude_code", "0.1.0", ["logfile"]),
            signature=True,
        )

        code, output, _ = self.run_main(storage, None, None)

        self.assertEqual(0, code)
        self.assertFalse((storage / "claude_code-0.2.0.zip").exists())
        self.assertTrue(exception.exists())
        self.assertTrue(exception.with_suffix(".zip.sig").exists())
        self.assertIn("kept 1 archive(s) with explicit non-OTel inputs", output)

    def test_dry_run_matches_real_run(self):
        storage = self.storage()
        versions_dir = self.new_dir("versions")
        (versions_dir / "9.3.7.txt").write_text(
            "kubernetes_otel-1.4.0.zip\nnginx-1.0.0.zip\n"
        )
        otel = self.create_archive(
            storage,
            "kubernetes_otel-1.4.0.zip",
            content_manifest("1.4.0") + "screenshots:\n  - src: /img/screenshot.png\n",
            self.icon_files,
            signature=True,
        )
        kept = self.create_archive(
            storage, "nginx-1.0.0.zip", self.manifest, self.icon_files, signature=True
        )

        code, dry_output, _ = self.run_main(storage, None, versions_dir, "--dry-run")

        self.assertEqual(0, code)
        self.assertTrue(otel.exists())
        self.assertTrue(otel.with_suffix(".zip.sig").exists())
        self.assertIn("Would remove kubernetes_otel 1.4.0", dry_output)
        self.assertIn("Would strip 1 screenshot assets", dry_output)

        code, second_output, _ = self.run_main(storage, None, versions_dir, "--dry-run")

        self.assertEqual(0, code)
        self.assertEqual(dry_output, second_output)

        code, real_output, _ = self.run_main(storage, None, versions_dir)

        self.assertEqual(0, code)
        self.assertFalse(otel.exists())
        self.assertFalse(otel.with_suffix(".zip.sig").exists())
        self.assertNotIn("screenshots:", self.archive_contents(kept)[1])
        self.assertEqual(
            dry_output.replace("Would remove", "Removed").replace(
                "Would strip", "Stripped"
            ),
            real_output,
        )

    def test_main_with_empty_storage_writes_nothing(self):
        storage = self.storage()

        code, _, _ = self.run_main(storage)

        self.assertEqual(0, code)
        self.assertEqual([], sorted(path.name for path in storage.iterdir()))

    def valid_archive(self, directory, name, signature=False):
        """Create a plain archive that no phase removes or strips."""
        return self.create_archive(
            directory,
            name,
            "name: plain\ntype: integration\nversion: 1.0.0\n",
            signature=signature,
        )

    def test_exact_prefix_removes_every_version_and_signature(self):
        storage = self.storage()
        (storage / "not-a-package").mkdir()
        self.rules.write_text("# unsupported integrations\n\n   \napm\n")
        removed = [
            self.valid_archive(storage, name, signature=True)
            for name in ("apm-0.1.0.zip", "apm-0.2.0.zip")
        ]
        kept = [
            self.valid_archive(storage, name, signature=True)
            for name in (
                "apm_otel-1.0.0.zip",
                "nginx-1.0.0.zip",
                "nginx_otel_input-1.0.0.zip",
            )
        ]

        code, output, errors = self.run_main(storage, None, self.new_dir("versions"))

        self.assertEqual(0, code)
        self.assertEqual("", errors)
        for archive in removed:
            self.assertFalse(archive.exists())
            self.assertFalse(archive.with_suffix(".zip.sig").exists())
            self.assertIn(f"Removed (prefix 'apm'): {archive.name}", output)
            self.assertIn(f"Removed (prefix 'apm'): {archive.name}.sig", output)
        for archive in kept:
            self.assertTrue(archive.exists(), archive.name)
            self.assertTrue(archive.with_suffix(".zip.sig").exists(), archive.name)
        self.assertIn(
            "Removed 4 unsupported package file(s) from 2 package archive(s)", output
        )

    def test_glob_rule_matches_full_filename(self):
        storage = self.storage()
        self.rules.write_text("*-beta*\n")
        removed = [
            self.valid_archive(storage, name, signature=True)
            for name in ("endpoint-9.4.0-beta.zip", "endpoint-9.4.0-beta2.zip")
        ]
        kept = self.valid_archive(storage, "endpoint-9.4.0-preview.zip", signature=True)

        code, output, _ = self.run_main(storage, None, self.new_dir("versions"))

        self.assertEqual(0, code)
        for archive in removed:
            self.assertFalse(archive.exists())
            self.assertFalse(archive.with_suffix(".zip.sig").exists())
            self.assertIn(f"Removed (glob '*-beta*'): {archive.name}", output)
        self.assertTrue(kept.exists())
        self.assertTrue(kept.with_suffix(".zip.sig").exists())
        self.assertIn(
            "Removed 4 unsupported package file(s) from 2 package archive(s)", output
        )

    def test_comment_and_blank_rule_lines_are_ignored(self):
        storage = self.storage()
        self.rules.write_text("# exact names\n\n   \n# globs\n\n")
        kept = self.valid_archive(storage, "apm-0.1.0.zip", signature=True)

        code, output, _ = self.run_main(storage, None, self.new_dir("versions"))

        self.assertEqual(0, code)
        self.assertTrue(kept.exists())
        self.assertIn(
            "Removed 0 unsupported package file(s) from 0 package archive(s)", output
        )

    def test_retained_archive_listed_in_versions_survives_name_rule(self):
        storage = self.storage()
        versions_dir = self.new_dir("versions")
        (versions_dir / "9.3.7.txt").write_text("openai-1.2.1.zip\n")
        self.rules.write_text("openai\n")
        current = self.valid_archive(storage, "openai-2.3.0.zip", signature=True)
        retained = self.valid_archive(storage, "openai-1.2.1.zip", signature=True)

        code, output, _ = self.run_main(storage, None, versions_dir)

        self.assertEqual(0, code)
        self.assertFalse(current.exists())
        self.assertFalse(current.with_suffix(".zip.sig").exists())
        self.assertTrue(retained.exists())
        self.assertTrue(retained.with_suffix(".zip.sig").exists())
        self.assertIn(
            "Removed 2 unsupported package file(s) from 1 package archive(s); spared 1 archive(s)",
            output,
        )

    def test_dry_run_skips_unsupported_archives_in_later_phases(self):
        storage = self.storage()
        versions_dir = self.new_dir("versions")
        (versions_dir / "9.3.7.txt").write_text("nginx-1.0.0.zip\n")
        self.rules.write_text("apm\n")
        unsupported = self.create_archive(
            storage,
            "apm-1.0.0.zip",
            content_manifest("1.0.0") + "screenshots:\n  - src: /img/screenshot.png\n",
            self.icon_files,
            signature=True,
        )
        maintained = self.create_archive(
            storage, "nginx-1.0.0.zip", self.manifest, self.icon_files, signature=True
        )

        code, dry_output, _ = self.run_main(storage, None, versions_dir, "--dry-run")

        self.assertEqual(0, code)
        self.assertTrue(unsupported.exists())
        self.assertTrue(unsupported.with_suffix(".zip.sig").exists())
        self.assertIn("Would remove (prefix 'apm'): apm-1.0.0.zip", dry_output)
        self.assertIn("Would remove 0 OpenTelemetry-only", dry_output)
        self.assertIn("Would strip 1 screenshot assets", dry_output)

        code, real_output, _ = self.run_main(storage, None, versions_dir)

        self.assertEqual(0, code)
        self.assertFalse(unsupported.exists())
        self.assertFalse(unsupported.with_suffix(".zip.sig").exists())
        self.assertNotIn("screenshots:", self.archive_contents(maintained)[1])
        self.assertEqual(
            dry_output.replace("Would remove", "Removed").replace(
                "Would strip", "Stripped"
            ),
            real_output,
        )

    def test_missing_rules_file_fails_before_changing_archives(self):
        storage = self.storage()
        versions_dir = self.new_dir("versions")
        (versions_dir / "9.3.7.txt").write_text("old-1.0.0.zip\n")
        old = self.create_archive(
            storage, "old-1.0.0.zip", self.manifest, self.icon_files, signature=True
        )

        code, output, errors = self.run_main(
            storage,
            None,
            versions_dir,
            rules=self.directory / "missing-rules.txt",
        )

        self.assertEqual(1, code)
        self.assertEqual("", output)
        self.assertIn("ERROR: unsupported-integration rules", errors)
        self.assertTrue(old.exists())
        self.assertTrue(old.with_suffix(".zip.sig").exists())
        self.assertIn("screenshots:", self.archive_contents(old)[1])

    def test_malformed_archives_fail_the_run_without_removing_others(self):
        storage = self.storage()
        valid = self.create_archive(
            storage, "kubernetes_otel-1.4.0.zip", content_manifest("1.4.0")
        )
        self.create_archive(storage, "missing-1.0.0.zip", None, {"readme": "text"})
        self.create_archive(storage, "invalid-1.0.0.zip", "name: [unclosed\n")
        self.create_archive(storage, "listing-1.0.0.zip", "- one\n- two\n")
        (storage / "garbled-1.0.0.zip").write_text("not a zip archive")

        code, output, errors = self.run_main(storage, None, None, "--dry-run")

        self.assertEqual(1, code)
        self.assertTrue(valid.exists())
        for name in (
            "garbled-1.0.0.zip",
            "missing-1.0.0.zip",
            "invalid-1.0.0.zip",
            "listing-1.0.0.zip",
        ):
            self.assertIn(name, errors)
        self.assertEqual(4, errors.count("ERROR:"))
        self.assertIn("Would remove kubernetes_otel 1.4.0", output)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
