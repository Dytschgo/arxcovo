"""Proof 3 staging builds only the one account image its guest mounts."""

from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import harness  # noqa: E402
import pinned  # noqa: E402


class Accounts(unittest.TestCase):
    def test_only_the_control_view_is_built(self):
        images = pinned.account_images
        built = []

        def build_one(work, tool, source, deadline):
            built.append(source)
            self.assertTrue(work.is_dir())
            return b"control-image"

        with (patch.object(images, "_remaining", return_value=1.0) as remaining,
              patch.object(images, "_check_job") as check,
              patch.object(images, "_caller_uid", return_value=1001),
              patch.object(images, "_build_one", side_effect=build_one),
              patch.object(images, "build_userdb_images", side_effect=AssertionError("pair built"))):
            job = Path(__file__).resolve().parent
            with patch.object(harness.tempfile, "TemporaryDirectory") as temporary:
                temporary.return_value.__enter__.return_value = str(job)
                image = harness.control_account_image(job, Path("/job/mke2fs"), 123)
        self.assertEqual(image, b"control-image")
        self.assertEqual(built, [images._userdb_tar(changed=False)])
        self.assertNotEqual(built[0], images._userdb_tar(changed=True))
        check.assert_called_once_with(job, Path("/job/mke2fs"), 1001)
        self.assertEqual(remaining.call_count, 2)

    def test_staging_uses_the_single_image_builder(self):
        source = Path(harness.__file__).read_text("utf-8")
        self.assertNotIn("build_userdb_images", source.split("def staged(")[1])
        self.assertIn("accounts = control_account_image(work, mke2fs, deadline)", source)


if __name__ == "__main__":
    unittest.main()
