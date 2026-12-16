"""Independent role pins and exact worksheet regeneration across a local move."""

from contextlib import contextmanager
from copy import deepcopy
from pathlib import Path, PurePosixPath
import os
import shutil
from stat import S_IMODE
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from zipfile import ZipFile

from relaymap.engine import digest, encode
from relaymap.inventory import decode_json, read_json
from relaymap import migration_project as project, project_transfer
from relaymap.project_index import ProjectIndexError, check_project_archive
from relaymap.migration_project_index import INDEX_PATH, validate_migration_project_index
from tests.test_route_evidence import LAB, cli


class MigrationProjectTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(cls.enterClassContext(TemporaryDirectory(prefix="Fictional worksheet archive ")))
        cls.enterClassContext(patch("socket.socket", side_effect=AssertionError("no network")))
        cls.enterClassContext(patch("socket.getaddrinfo", side_effect=AssertionError("no DNS")))
        cls.enterClassContext(patch("subprocess.Popen", side_effect=AssertionError("no external program")))
        cls.source, cls.target = cls.root / "source fixed", cls.root / "target fixed"
        cls.conflict = cls.root / "source held"
        fixture = cls.root / "Synthetic Nexus capture"
        shutil.copytree(LAB / "migration-source", fixture)
        port = fixture / "nexus-local" / "ports.txt"
        raw = port.read_bytes()
        altered = raw.replace(b"connected trunk     ", b"connected routed    ", 1)
        assert len(raw) == len(altered) and raw != altered
        port.write_bytes(altered)
        cls.pins = {}
        for name, values in {
            "source": (cls.source, LAB / "migration-source.json", LAB / "migration-source", 4),
            "target": (cls.target, LAB / "migration-target.json", LAB.parent / "switching/responses", 2),
            "conflict": (cls.conflict, LAB / "migration-source.json", fixture, 4),
        }.items():
            output, inventory, inputs, count = values
            rc, result, err = cli("import", inventory, inputs, "--out", output)
            assert (rc, result["parsed"], result["requested"]) == (0, count, count), err
            cls.pins[name] = result["sha256"]
        cls.plans = {}
        for role in ("source", "conflict"):
            spec = read_json(LAB / "migration-plan-template.json")
            spec.update(source_snapshot_sha256=cls.pins[role], target_snapshot_sha256=cls.pins["target"],
                        rows=deepcopy(spec["rows"][:1]))
            doc = cls.root / (role + " reviewed plan.json")
            doc.write_bytes(encode(spec))
            cls.plans[role] = (doc, digest(doc.read_bytes()))

    def setUp(self):
        self.home = Path(self.enterContext(TemporaryDirectory(prefix="Moved worksheet operator path ")))

    def arguments(self, variant="conflict"):
        planned, pin = self.plans[variant]
        return [getattr(self, variant), self.target, planned, "--source-expected", self.pins[variant],
                "--target-expected", self.pins["target"], "--expected-plan", pin]

    def pack(self, out, variant="conflict", *options):
        return cli("migration-project", "export", *self.arguments(variant), "--out", out, *options)

    @staticmethod
    def files(path):
        return {p.relative_to(path).as_posix(): (p.read_bytes(), p.stat().st_mtime_ns)
                for p in path.rglob("*") if p.is_file()}

    def test_reviewed_role_replay_exact_render_and_move_held_and_recorded(self):
        sources = {role: self.files(getattr(self, role)) for role in ("source", "target", "conflict")}
        for variant, expected in (("conflict", "needs_review"), ("source", "reviewed_fields_recorded")):
            with self.subTest(expected=expected):
                direct_html, direct_csv = self.home / f"{variant} direct.html", self.home / f"{variant} direct.csv"
                rc, old, err = cli("migration-worksheet", *self.arguments(variant), "--report", direct_html)
                rc_csv, from_csv, err_csv = cli("migration-worksheet", *self.arguments(variant), "--csv", direct_csv)
                self.assertEqual((rc, err, rc_csv, err_csv),
                                 (2 if variant == "conflict" else 0, "", 2 if variant == "conflict" else 0, ""))
                self.assertEqual(old, from_csv)
                external_receipt = digest(encode(old))
                bundle = self.home / (variant + " worksheet.zip")
                c, built, e = self.pack(bundle, variant, "--expected-receipt", external_receipt)
                self.assertEqual((c, e, built["integrity"], built["worksheet_status"]),
                                 (0, "", "verified", expected))
                self.assertEqual(built["anchors"], {"source": self.pins[variant], "target": self.pins["target"],
                                                  "plan": self.plans[variant][1], "receipt": external_receipt})
                repeat = self.home / (variant + " deterministic.zip")
                self.assertEqual(self.pack(repeat, variant)[0], 0)
                self.assertEqual(bundle.read_bytes(), repeat.read_bytes())
                if os.name == "posix":
                    self.assertEqual(S_IMODE(bundle.stat().st_mode), 0o600)
                bundle = bundle.rename(self.home / f"{variant} ZIP after moving.zip")
                out = self.home / f"{variant} reopened"
                c, opened, e = cli("migration-project", "reopen", bundle, "--expected-archive",
                                  built["archive_sha256"], "--out", out)
                self.assertEqual((c, e, opened["worksheet_status"]), (0, "", expected))
                self.assertEqual(opened["index_sha256"], built["index_sha256"])
                self.assertEqual(Path(opened["report"]).read_bytes(), direct_html.read_bytes())
                self.assertEqual(Path(opened["csv"]).read_bytes(), direct_csv.read_bytes())
                self.assertEqual(Path(opened["receipt"]).read_bytes(), encode(old))
                if variant == "conflict":
                    row, = decode_json(Path(opened["receipt"]).read_bytes())["rows"]
                    self.assertIsNone(row["source_endpoint"]["local_label_kind"])
                    self.assertEqual(row["source"]["port_status"]["value"]["vlan_id"], "routed")
                    self.assertEqual(row["source"]["switchport_membership"]["value"]["mode"], "trunk")
                if os.name == "posix":
                    self.assertEqual(S_IMODE(out.stat().st_mode), 0o700)
                    self.assertEqual(S_IMODE((out / INDEX_PATH).stat().st_mode), 0o600)
                for role in ("source", "target"):
                    self.assertTrue((out / role / "tables").is_dir())
                moved = out.rename(self.home / (variant + " whole folder relocated"))
                before = self.files(moved)
                c, again, e = cli("migration-project", "verify", moved, "--expected-index", built["index_sha256"])
                self.assertEqual((c, e, again["worksheet_status"]), (0, "", expected))
                self.assertEqual(self.files(moved), before)
                self._assert_legacy_cannot_open(bundle, moved, built)
        for role, old in sources.items():
            self.assertEqual(self.files(getattr(self, role)), old)

    def _assert_legacy_cannot_open(self, bundle, moved, built):
        # Distinct schema/namespace. The legacy reader is unchanged.
        with bundle.open("rb") as source, self.assertRaises(ProjectIndexError):
            check_project_archive(source, bundle.stat().st_size)
        self.assertEqual(cli("project-transfer", "verify", moved, "--expected-index",
                             built["index_sha256"])[0], 1)

    def test_refuses_roles_wrong_independent_pins_overwrite_and_nesting(self):
        refusals = []
        original = self.arguments()
        for at, value in [(4, self.pins["target"]), (6, self.pins["conflict"]), (8, "0" * 64)]:
            args = original[:]
            args[at] = value
            refusals.append(args)
        swapped = original[:]
        swapped[0], swapped[1] = swapped[1], swapped[0]
        swapped[4], swapped[6] = swapped[6], swapped[4]
        refusals.append(swapped)
        equal = original[:]
        equal[1], equal[6] = equal[0], equal[4]
        refusals.append(equal)
        for i, args in enumerate(refusals):
            out = self.home / f"invalid role {i}.zip"
            self.assertEqual(cli("migration-project", "export", *args, "--out", out)[0], 1)
            self.assertFalse(out.exists())
        modeled_alias = self.home / "Alias refused.zip"
        with patch("relaymap.migration_project.Path.samefile", return_value=True):
            self.assertEqual(self.pack(modeled_alias)[0], 1)
        self.assertFalse(modeled_alias.exists())
        in_root = self.conflict / "Forbidden output.zip"
        self.assertEqual(self.pack(in_root)[0], 1)
        self.assertFalse(in_root.exists())
        nested = self.home / "A" / "B"
        nested.mkdir(parents=True)
        with self.assertRaisesRegex(ValueError, "non-nested"):
            project._sources(nested.parent, nested, "1" * 64, "2" * 64)
        no_prior = self.home / "Wrong canonical prior.zip"
        self.assertEqual(self.pack(no_prior, "conflict", "--expected-receipt", "0" * 64)[0], 1)
        self.assertFalse(no_prior.exists())
        archive = self.home / "Existing.zip"
        archive.write_bytes(b"operator-owned")
        self.assertEqual(self.pack(archive)[0], 1)
        self.assertEqual(archive.read_bytes(), b"operator-owned")

    def test_wrong_archive_or_index_pin_and_no_overwrite(self):
        zip_path = self.home / "First.zip"
        code, ready, err = self.pack(zip_path)
        self.assertEqual(code, 0, err)
        elsewhere = self.home / "No folder at all"
        self.assertEqual(cli("migration-project", "reopen", zip_path, "--expected-archive", "0" * 64,
                             "--out", elsewhere)[0], 1)
        self.assertFalse(elsewhere.exists())
        c, found, err = cli("migration-project", "reopen", zip_path, "--expected-archive",
                            ready["archive_sha256"], "--out", elsewhere)
        self.assertEqual(c, 0, err)
        saved = self.files(elsewhere)
        self.assertEqual(cli("migration-project", "verify", elsewhere, "--expected-index", "a" * 64)[0], 1)
        self.assertEqual(cli("migration-project", "reopen", zip_path, "--expected-archive",
                             ready["archive_sha256"], "--out", elsewhere)[0], 1)
        self.assertEqual(self.files(elsewhere), saved)
        self.assertEqual(found["index_sha256"], ready["index_sha256"])

    def test_coherent_but_wrong_derived_output_and_extra_member_refused(self):
        zip_path = self.home / "Initial.zip"
        c, _, e = self.pack(zip_path)
        self.assertEqual(c, 0, e)
        with ZipFile(zip_path) as z:
            manifest = decode_json(z.read(INDEX_PATH))
            stored = {r["path"]: z.read(r["path"]) for r in manifest["entries"] if r["kind"] == "file"}
        bad = b"<html><body>an unrelated fictional report</body></html>"
        wrong = deepcopy(manifest)
        row = next(x for x in wrong["entries"] if x["path"] == "worksheet/index.html")
        row.update(size=len(bad), sha256=digest(bad))
        changed = self.home / "Reauthored but incompatible ZIP.zip"
        payload = {**stored, "worksheet/index.html": bad}
        file_paths = {}
        for r in wrong["entries"]:
            p = self.home / "contents" / PurePosixPath(r["path"])
            p.parent.mkdir(parents=True, exist_ok=True)
            if r["kind"] == "dir":
                p.mkdir(exist_ok=True)
            else:
                p.write_bytes(payload[r["path"]])
            file_paths[r["path"]] = (p, r["kind"] == "dir")
        raw = encode(wrong)
        self.assertEqual(validate_migration_project_index(raw), wrong)
        project_transfer._write_zip(changed, wrong, raw, file_paths, index_path=INDEX_PATH)
        output = self.home / "No incompatible outputs"
        c, result, err = cli("migration-project", "reopen", changed, "--expected-archive", digest(changed.read_bytes()),
                             "--out", output)
        self.assertEqual((c, result), (1, None))
        self.assertIn("differs from independent regeneration", err)
        self.assertFalse(output.exists())
        extra = deepcopy(manifest)
        extra["entries"].append({"path": "worksheet/alternate.csv", "kind": "file", "size": 0, "sha256": digest(b"")})
        extra["entries"].sort(key=lambda item: item["path"])
        with self.assertRaises(ProjectIndexError):
            validate_migration_project_index(encode(extra))

    def test_private_copy_parser_and_partial_output_does_not_have_index(self):
        zip_path = self.home / "Sealed before moving.zip"
        rc, summary, e = self.pack(zip_path)
        self.assertEqual(rc, 0, e)
        opened_fds = set()
        original_opener = project._opened_archive
        original_parser = project.check_migration_project_archive

        @contextmanager
        def observe(path, expected, *, private_copy=None):
            self.assertIsNotNone(private_copy)
            with original_opener(path, expected, private_copy=private_copy) as value:
                self.assertNotEqual(value[0].fileno(), private_copy.fileno())
                opened_fds.add(private_copy.fileno())
                yield value

        def parse(fd, size):
            self.assertIn(fd.fileno(), opened_fds)
            return original_parser(fd, size)

        root = self.home / "Only a partial final copy"
        write = project._write

        def interrupted(path, data):
            if path.is_relative_to(root) and path.name == "worksheet.csv":
                raise OSError("test controlled copy interruption")
            return write(path, data)

        with patch.object(project, "_opened_archive", side_effect=observe), \
                patch.object(project, "check_migration_project_archive", side_effect=parse), \
                patch.object(project, "_write", side_effect=interrupted):
            with self.assertRaises(OSError):
                project.reopen_migration_project(zip_path, root, expected_archive=summary["archive_sha256"])
        self.assertTrue(root.is_dir())
        self.assertFalse((root / INDEX_PATH).exists())
        self.assertEqual(cli("migration-project", "verify", root, "--expected-index", summary["index_sha256"])[0], 1)

    def test_unrelated_artifact_excluded_from_closed_copy(self):
        copy = self.home / "Source and unrelated scratch"
        shutil.copytree(self.conflict, copy)
        private = copy / "scratch-note.txt"
        private.write_bytes(b"not a worksheet input")
        args = self.arguments()
        args[0] = copy
        target = self.home / "Selected only.zip"
        rc, status, e = cli("migration-project", "export", *args, "--out", target)
        self.assertEqual(rc, 0, e)
        with ZipFile(target) as bundle:
            self.assertFalse(any("scratch-note" in n for n in bundle.namelist()))
        self.assertEqual(private.read_bytes(), b"not a worksheet input")
        self.assertIn("unencrypted", status["scope"].lower())


    def test_failed_final_seal_never_leaves_verified_index(self):
        zip_path = self.home / "Sealed archive.zip"
        c, proof, e = self.pack(zip_path)
        self.assertEqual(c, 0, e)
        output = self.home / "Unsealed local result"
        with patch.object(project.os, "link", side_effect=OSError("modeled exclusive seal failure")):
            c, body, error = cli("migration-project", "reopen", zip_path, "--expected-archive",
                                 proof["archive_sha256"], "--out", output)
        self.assertEqual((c, body), (1, None))
        self.assertIn("exclusively", error)
        self.assertTrue((output / "worksheet" / "receipt.json").is_file())
        self.assertFalse((output / INDEX_PATH).exists())
        self.assertEqual(cli("migration-project", "verify", output, "--expected-index",
                             proof["index_sha256"])[0], 1)
