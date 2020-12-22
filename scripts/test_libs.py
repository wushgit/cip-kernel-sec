#!/usr/bin/python3

# Copyright 2020 Codethink Ltd.
#
# This script is distributed under the terms and conditions of the GNU General
# Public License, Version 3 or later. See http://www.gnu.org/copyleft/gpl.html
# for details.

# ------------------------------------------------------------------------------
# Run from the 'scripts' directory using: python3 -m unittest test_libs.py -vv
# ------------------------------------------------------------------------------

import os
import re
import unittest

import kernel_sec.branch

from libs.debiandistinfo import DebianDistInfo
from libs.debiankernelreleases import DebianKernelReleases
from libs.gitrepo import GitRepo
from libs.tagver import dpkg_version_cmp, dpkg_version_max, strip_from_hyphen, version_from_vtag, vtag_key
from libs.timer import Timer

# ------------------------------------------------------------------------------


class TestCaseWithConfDir(unittest.TestCase):

    remove_conf = False

    # --------------------------------------------------------------------------

    @classmethod
    def setUp(cls):
        # Running in ./scripts/ means that ./conf/ isn't available...
        if not os.path.exists("conf"):
            os.symlink("../conf", "conf")
            cls.remove_conf = True

    # --------------------------------------------------------------------------

    @classmethod
    def tearDown(cls):
        if cls.remove_conf and os.path.exists("conf") and os.path.islink("conf"):
            os.remove("conf")

# ------------------------------------------------------------------------------


class TestDebianKernelReleases(TestCaseWithConfDir):

    def test_update_from_repo(self):
        dkr = DebianKernelReleases()
        self.assertIsNone(dkr._releases)
        dkr.update_from_repo()
        self.assertIsNotNone(dkr._releases)
        # Check some known values
        self.assertEquals(dkr._releases[2][6][0], 12)
        self.assertEquals(dkr._releases[5][8][0], 3)

    # --------------------------------------------------------------------------

    def test_earliest(self):
        dkr = DebianKernelReleases()

        # Display releases
        # releases = dkr.get_releases()
        # for maj, mins in releases.items():
        #     for min, points in mins.items():
        #         print(f"{maj}.{min}.{points}")

        tests = [("v4.19.16", "4.19.16"),
                 ("v4.19.14", "4.19.16"),
                 ("v999.0.0", None),
                 ("v0.1.1", "2.6.12"),
                 ("v2.6.40", "3.0.0")]

        for input, expected in tests:
            got = dkr.earliest(input)
            self.assertEquals(expected, got)

        with self.assertRaises(AssertionError) as _:
            _ = dkr.earliest("invalid input")

# ------------------------------------------------------------------------------


class TestDebianDistInfo(TestCaseWithConfDir):

    @classmethod
    def setUp(cls):
        super().setUp()

        cls.branches = {
            branch['short_name']: branch
            for branch in kernel_sec.branch.get_live_branches(
                    kernel_sec.branch.get_remotes([]))
        }

    # --------------------------------------------------------------------------

    def test_update_latest_kernel_versions(self):
        # Hard to test, but can display timings of function calls

        with Timer() as _:
            DebianDistInfo(self.branches, skip_cache=True)

        with Timer() as _:
            DebianDistInfo(self.branches, skip_cache=False)

        self.assertTrue(True)

    # --------------------------------------------------------------------------

    def test_stable_branch_and_tag_from_version(self):
        ddi = DebianDistInfo(self.branches)

        tests = [("1.2.3-4", ("stable/1.2.y", "v1.2.3-4"))]
        for input, expected in tests:
            got = ddi.stable_branch_and_tag_from_version(input)
            self.assertEqual(got, expected)

    # --------------------------------------------------------------------------

    def test_get_latest_deb_version(self):
        ddi = DebianDistInfo(self.branches)

        got = ddi.get_latest_deb_version("stable", "apt")
        m = re.match(r"^\d+\.\d+.*", got)
        self.assertTrue(m)

# ------------------------------------------------------------------------------


class TestGitRepo(unittest.TestCase):

    def test_get_next_tag_from_refs(self):
        TEST_REPO_DIR = "../../kernel"
        repo = GitRepo(TEST_REPO_DIR)
        refs1 = ["c215e9397b00b3045a668120ed7dbd89f2866e74",
                 "6b44d9b8d96b37f72ccd7335b32f386a67b7f1f4"]
        refs2 = refs1[:]
        refs2.reverse()

        for refs in [refs1, refs2]:
            with Timer() as _:
                result = repo.get_next_tag_from_refs(refs)
                self.assertEqual(result, "v4.19-rc1~140^2~122^2~50")


# ------------------------------------------------------------------------------

class TestTagVer(unittest.TestCase):

    def test_dpkg_version_cmp(self):

        dpkg_version_cmp_tests = [("1.2.3", "1.2.3",  0),
                                  ("1.2.3", "1.4.3", -1),
                                  ("1.4.3", "1.2.3",  1),
                                  ("1.2.3", "4.2.3", -1),
                                  ("4.2.3", "1.2.3",  1),
                                  ("1.2.3-1", "1.2.3-1",  0),
                                  ("1.2.3-1", "1.2.3-4", -1),
                                  ("1.2.3-4", "1.2.3-1",  1),
                                  ("1.2.3-4", "1.2.4-1", -1),
                                  ("1.2.4-1", "1.2.3-4",  1)]
        for left, right, expected in dpkg_version_cmp_tests:
            got = dpkg_version_cmp(left, right)
            self.assertEqual(got, expected)

    # --------------------------------------------------------------------------

    def test_dpkg_version_max(self):

        dpkg_version_max_tests = [("1.2.3", "1.2.3", "1.2.3"),
                                  ("1.2.3", "1.4.3", "1.4.3"),
                                  ("1.4.3", "1.2.3", "1.4.3"),
                                  ("1.2.3", "4.2.3", "4.2.3"),
                                  ("4.2.3", "1.2.3", "4.2.3"),
                                  ("1.2.3-1", "1.2.3-1", "1.2.3-1"),
                                  ("1.2.3-1", "1.2.3-4", "1.2.3-4"),
                                  ("1.2.3-4", "1.2.3-1", "1.2.3-4"),
                                  ("1.2.3-4", "1.2.4-1", "1.2.4-1"),
                                  ("1.2.4-1", "1.2.3-2", "1.2.4-1")]
        for left, right, expected in dpkg_version_max_tests:
            got = dpkg_version_max(left, right)
            self.assertEqual(got, expected)

    # --------------------------------------------------------------------------

    def test_version_from_tag(self):

        version_from_vtag_tests = [("v2.3",   (2, 3, None)),
                                   ("v2.3-1", (2, 3, None)),
                                   ("v2.3.4", (2, 3, 4))]
        for input, expected in version_from_vtag_tests:
            got = version_from_vtag(input)
            self.assertEqual(got, expected)

    # --------------------------------------------------------------------------

    def test_vtag_key(self):

        vtag_key_tests = [("v2.3",   ("2", "3", None)),
                          ("v2.3-1", ("2", "3", None)),
                          ("v2.3.4", ("2", "3", "4"))]
        for input, expected in vtag_key_tests:
            got = vtag_key(input)
            self.assertEqual(got, expected)

    # --------------------------------------------------------------------------

    def test_strip_from_hyphen(self):

        strip_from_hyphen_tests = [("", ""), ("v1.2", "v1.2"), ("v1.2-3", "v1.2"),
                                   ("v1.2-3other-cruft", "v1.2"), ("abcd", "abcd"),
                                   ("ab-c-d", "ab")]
        for input, expected in strip_from_hyphen_tests:
            got = strip_from_hyphen(input)
            self.assertEqual(got, expected)

# ------------------------------------------------------------------------------
