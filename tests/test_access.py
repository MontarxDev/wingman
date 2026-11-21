import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.access import (
    assert_private,
    grants_for_groups,
    group_grants,
    is_public_grant,
    membership_edits,
    public_grants,
    reconcile_membership,
)


class AccessTests(unittest.TestCase):
    def test_group_grants_are_private(self):
        grants = group_grants("group-uuid")
        assert_private(grants)
        self.assertEqual(grants[0]["principal_type"], "group")
        self.assertFalse(any(is_public_grant(grant) for grant in grants))

    def test_wildcard_group_is_refused(self):
        with self.assertRaises(ValueError):
            group_grants("*")
        with self.assertRaises(ValueError):
            grants_for_groups(["ok", ""])

    def test_public_grant_is_recognized(self):
        self.assertTrue(is_public_grant(public_grants()[0]))
        self.assertTrue(is_public_grant({"principal_type": "anyone", "principal_id": "x", "permission": "read"}))
        with self.assertRaises(ValueError):
            assert_private(public_grants())

    def test_empty_directory_list_drops_managed_groups(self):
        result = reconcile_membership({"staff", "local-only"}, set(), {"staff", "finance"})
        self.assertEqual(result, {"local-only"})

    def test_partial_removal_keeps_remaining_managed_group(self):
        result = reconcile_membership({"staff", "finance"}, {"staff"}, {"staff", "finance"})
        self.assertEqual(result, {"staff"})

    def test_membership_edits_follow_reconcile(self):
        members = {"staff": {"user-1"}, "finance": {"user-1"}, "other": {"user-1"}}
        add, remove = membership_edits(members, "user-1", set(), {"staff", "finance"})
        self.assertEqual(add, set())
        self.assertEqual(remove, {"staff", "finance"})

    def test_folder_router_addon_is_not_imported(self):
        import lib.access as access

        self.assertFalse(hasattr(access, "decide_route"))
        self.assertFalse(hasattr(access, "filter_attachments"))


if __name__ == "__main__":
    unittest.main()
