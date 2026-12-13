"""Check source ownership, assignment boundaries and offline replay."""

from relaymap import archive_jobs as jobs
from relaymap import collection_scope, engine, site_jobs
from relaymap.archive_reader import decode, encoded
from relaymap.inventory import inventory
from tests.test_archives import Local


class Assignment(Local):
    def swap(self):
        a, b = self.devices[1:3]
        a["host"], b["host"] = b["host"], a["host"]
        self.config.write_bytes(encoded({"devices": self.devices}))

    def test_swapped_addresses_cannot_restore_or_plan_another_known_device(self):
        self.swap()
        self.build(before=False)
        for mode in ("restore", "plan"):
            with self.subTest(mode=mode):
                result = self.assign(mode)
                rows = decode((self.base / mode / jobs.MANIFEST).read_bytes())[
                    "decisions"
                ]
                for d in rows[1:3]:
                    self.assertIsNone(d["match"])
                    self.assertEqual(
                        {v["reason"] for v in d["tables"]}, {"name_conflict"}
                    )
                self.assertEqual(result["selected"], 9 if mode == "restore" else 1)

    def test_filtered_alias_remains_reserved(self):
        self.swap()
        self.devices[2]["name"] = self.devices[2]["name"].upper()
        active = collection_scope.prepare(
            inventory({"devices": self.devices}),
            {
                "rules": [
                    {"name": "outside", "devices": ["FLOOR-02"], "omit_device": True}
                ]
            },
        )
        self.config.write_bytes(encoded(active.receipt()))
        self.build(identify=True)
        result = self.assign("restore")
        self.assertEqual(result["selected"], 9)
        job = site_jobs.read_job(self.base / "restore" / jobs.JOB, result["job_sha256"])
        self.assertEqual(set(job.devices.reserved()), {"floor-01", "floor-02"})
        self.assertEqual([d.name for d in job.devices], ["core-01", "floor-03"])

    def test_arbitrary_local_alias_does_not_override_another_host(self):
        self.devices[1]["name"] = "local_alias"
        self.config.write_bytes(encoded({"devices": self.devices}))
        self.build()
        self.assertEqual(self.assign("restore")["selected"], 17)
        self.assertTrue((self.base / "restore/responses/local_alias/arp.txt").is_file())

    def test_missing_duplicate_and_blank_are_three_review_positions(self):
        self.build()
        result = self.assign("plan")
        self.assertEqual((result["selected"], result["selected_devices"]), (3, 3))
        job = site_jobs.read_job(self.base / "plan" / jobs.JOB, result["job_sha256"])
        self.assertEqual(job.method, "live")
        self.assertEqual(
            [(x.name, x.datasets) for x in job.devices],
            [
                ("floor-01", ("ports",)),
                ("floor-02", ("vlans",)),
                ("floor-03", ("arp",)),
            ],
        )
        self.assertFalse((self.base / "plan" / "responses").exists())
        self.assertEqual(job.devices.reserved(), {"core-01": "192.0.2.1"})
        self.assertTrue(
            all(
                d.commands
                == {
                    k: v
                    for k, v in inventory({"devices": self.devices})[
                        n + 1
                    ].commands.items()
                    if k in d.datasets
                }
                for n, d in enumerate(job.devices)
            )
        )

    def test_restored_job_and_offline_round_trip(self):
        self.build()
        result = self.assign("restore")
        root = self.base / "restore"
        job = site_jobs.read_job(root / jobs.JOB, result["job_sha256"])
        self.assertEqual(job.method, "files")
        self.assertEqual(len(list((root / "responses").rglob("*.txt"))), 17)
        self.assertFalse((root / "responses/floor-02/vlans.txt").exists())
        out = self.base / "snapshot"
        snap = engine.run(
            job.devices, engine.Files(root / "responses"), out, site_job=job
        )
        self.assertEqual(snap, engine.verify(out))
        records = [r for d in snap["devices"] for r in d["results"]]
        self.assertEqual(len(records), 17)
        self.assertTrue(
            all(r["status"] == "ok" and r["delivery"] == "offline" for r in records)
        )
        self.assertEqual(snap["source"], "files")
        with self.assertRaises(ValueError):
            job.bind(job.devices, "ssh")

    def test_restoration_never_uses_filtered_or_truncated_requests(self):
        def variant(entries):
            cmd = entries[-1]["command"]
            self.assertEqual(cmd["name"], "show ip arp")
            original = cmd["name"]
            cmd["name"] = original + "  | e #^$"
            cmd["responseRaw"] = cmd["responseRaw"].replace(original, cmd["name"], 1)

        self.change_log(1, variant)
        data = self.build()
        record = data["sources"][-1]["devices"][1]["events"][-1]
        self.assertEqual((record["match"], record["status"]), ("recorded", "parsed"))
        self.assertEqual(self.assign("restore")["selected"], 16)
        self.assertFalse((self.base / "restore/responses/floor-01/arp.txt").exists())
        follow = self.assign("plan")
        job = site_jobs.read_job(self.base / "plan" / jobs.JOB, follow["job_sha256"])
        self.assertEqual(job.devices[0].commands["arp"], "show ip arp")
        self.assertNotIn(b"| e", (self.base / "plan" / jobs.JOB).read_bytes())

    def test_session_limits_and_seed_status_follow_the_input(self):
        self.build()
        self.devices[1]["seed"] = False
        self.devices[2]["account"] = "Branch"
        self.config.write_bytes(encoded({"devices": self.devices}))
        limits = self.base / "limits.json"
        limits.write_bytes(
            encoded(
                {
                    "per_account": 1,
                    "sites": [
                        {
                            "name": "North",
                            "devices": ["floor-01", "core-01"],
                            "limit": 1,
                        },
                        {
                            "name": "South",
                            "devices": ["floor-02", "floor-03"],
                            "limit": 2,
                        },
                    ],
                }
            )
        )
        result = self.assign("plan", limits=limits, workers=3)
        job = site_jobs.read_job(self.base / "plan" / jobs.JOB, result["job_sha256"])
        self.assertEqual([x.name for x in job.devices], ["floor-02", "floor-03"])
        self.assertEqual(job.devices[0].account, "Branch")
        self.assertEqual(job.workers, 3)
        self.assertEqual(
            job.limits.record(),
            {
                "per_account": 1,
                "sites": [
                    {"name": "South", "devices": ["floor-02", "floor-03"], "limit": 2}
                ],
            },
        )
        self.assertEqual(set(job.devices.reserved()), {"floor-01", "core-01"})

    def test_mismatched_profile_unknown_address_and_auto_profile_stay_out(self):
        self.build()
        tests = [
            {**self.devices[1], "platform": "cisco_nxos"},
            {**self.devices[2], "host": "192.0.2.104"},
            {
                "name": "guess",
                "platform": "auto",
                "host": "192.0.2.13",
                "datasets": ["version"],
            },
        ]
        self.config.write_bytes(encoded({"devices": tests}))
        for mode in ("restore", "plan"):
            result = self.assign(mode)
            self.assertIsNone(result["job_sha256"])
            self.assertFalse((self.base / mode / jobs.JOB).exists())

    def test_no_reassignment_under_an_old_receipt_or_assignment_digest(self):
        self.build()
        result = self.assign("restore")
        path = self.base / "restore"

        def check():
            jobs.prepare(
                self.report,
                self.source,
                self.config,
                path,
                "restore",
                expected=self.pin,
                before=self.old,
                assignment_sha256=result["sha256"],
            )

        changed = path / "responses/core-01/arp.txt"
        original = changed.read_bytes()
        changed.write_bytes(original + b" ")
        with self.assertRaises(ValueError):
            check()
        changed.write_bytes(original)
        check()
        self.config.write_bytes(self.config.read_bytes() + b" ")
        with self.assertRaises(ValueError):
            check()
        with self.assertRaises(ValueError):
            jobs.prepare(
                self.report,
                self.source,
                self.config,
                self.base / "new",
                "plan",
                before=self.old,
                expected="1" * 64,
            )
        self.assertFalse((self.base / "new").exists())

    def test_repeated_run_cannot_overwrite_prior_job(self):
        self.build()
        self.assign("plan")
        with self.assertRaises(FileExistsError):
            self.assign("plan")
