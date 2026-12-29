import hashlib
import json
import unittest

import sync


class Snapshots(unittest.TestCase):
    def test_bundle(self):
        data = (sync.OUT/"websites.json").read_bytes()
        meta = json.loads((sync.OUT/"manifest.json").read_bytes())
        self.assertEqual(hashlib.sha256(data).hexdigest(), meta["sha256"])
        groups = json.loads(data)
        sync.validate(groups, historic=True)
        for code, fields in groups.items():
            self.assertEqual(meta["counts"][code], {k:len(v) for k,v in fields.items()})
            for key, items in fields.items():
                self.assertEqual(len(items), len(set(items)))
            self.assertTrue((sync.OUT/(code+".yaml")).is_file())
        self.assertNotIn("security",sync.SITES)
        for k in {"ads","ads_plus","adult"} & groups.keys():
            self.assertNotIn(k,sync.SITES)
            self.assertGreater(len(groups[k]["domain_suffix"]),500)
        for exp in groups.get("adult",{}).get("domain_regex",[]):
            self.assertTrue(exp.startswith("^") and exp.endswith("$"))

    def test_incomplete_or_conflicting(self):
        data = json.loads((sync.OUT/"websites.json").read_bytes())
        data["google"]["ip_cidr"].append(data["telegram"]["ip_cidr"][0])
        with self.assertRaises(ValueError):
            sync.validate(data)
        with self.assertRaises(ValueError):
            sync.meet_ranges("login required")
        with self.assertRaises(ValueError):
            sync.group([], ["0.0.0.0/0"])

    def test_ad_filter(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d/"a").write_text("include:b @ads\n")
            (d/"b").write_text("keep.example.org\nads.example.org @ads\n")
            self.assertEqual(list(sync.domains(d,"a")),[("domain_suffix","ads.example.org")])
