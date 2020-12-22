#!/usr/bin/python3

# Copyright 2017,2020 Codethink Ltd.
#
# This script is distributed under the terms and conditions of the GNU General
# Public License, Version 3 or later. See http://www.gnu.org/copyleft/gpl.html
# for details.

# Import information from Debian's kernel-sec repository.  The format is
# not documented but is based on Debian's variant of RFC822. See
# active/00boilerplate and scripts/filter-active.py in that repository.

import argparse
from debian import deb822
from enum import Enum
import glob
import os.path
import re
import shutil
import sys

import kernel_sec.branch
import kernel_sec.issue

from libs.debiandistinfo import DebianDistInfo
from libs.debiankernelreleases import DebianKernelReleases
from libs.gitrepo import GitRepo
from libs.tagver import dpkg_version_cmp, strip_from_hyphen, version_from_vtag

DEBIAN_KERNELSEC_REPO_URI = 'https://salsa.debian.org/kernel-team/kernel-sec.git'
IMPORT_DIR = 'import/debian'
KERNEL_REPO_DIR = '../kernel'

LINE_BREAK_RE = re.compile(r'\n\s*')
COMMA_SEP_RE = re.compile(r',\s*')
BRANCH_RE = re.compile(
    r'^(?:(?P<mainline>upstream)'
    r'|(?P<base_ver>[\d.]+)-(?:upstream-stable|(?P<debian>\w+(-security)?)))$'
)
COMMENT_RE = re.compile(r'^(\w+)>\s+(.*)$')
STATUS_RE = re.compile(r'^\s*(?P<state>\S*)'
                       r'(?:\s*\((?P<version>(\S*,\s*)*\S*\s*)\))?'
                       r'(?:\s*\[(?P<changerefs>(\S*,\s*)*\S*)\s*\])?'
                       r'(?:\s*"(?P<reason>.+)")?')


class BranchFormat(Enum):
    STANDARD = 1
    PATCH_QUEUE = 2

# ------------------------------------------------------------------------------


def bug_url(ref):
    """Convert bug number to URL of entry in Debian bugs site."""
    try:
        bug_nr = int(ref)
    except ValueError:
        # Not a number: should be a URL already
        return ref
    else:
        # Just a number: return a Debian bug tracker URL
        return 'https://bugs.debian.org/%d' % bug_nr

# ------------------------------------------------------------------------------


class App:
    """Import CVE data from Debian"""

    def __init__(self):
        self.config = self.get_config()

        self.branches = {
            branch['short_name']: branch
            for branch in kernel_sec.branch.get_live_branches(
                    kernel_sec.branch.get_remotes([]))
        }

        self.debian_dist_info = DebianDistInfo(self.branches, verbose=self.config.verbose)
        self.debian_kernel_releases = DebianKernelReleases()

        # Remove obsolete Subversion working directory
        if os.path.isdir(IMPORT_DIR + '/.svn'):
            shutil.rmtree(IMPORT_DIR)

        # Create/update Git repositories
        self.kernel_repo = GitRepo(KERNEL_REPO_DIR,
                                   pull=False,  # Expect user to have handled this
                                   verbose=self.config.verbose)

        if self.config.update_repos:
            GitRepo(IMPORT_DIR, uri=DEBIAN_KERNELSEC_REPO_URI, verbose=self.config.verbose).update()

    # --------------------------------------------------------------------------

    def main(self):
        """Loop over Debian's issues, merge with our issues, and validate."""
        our_issues = set(kernel_sec.issue.get_list())
        their_issues = dict((os.path.basename(name), name) for name in
                            glob.glob(IMPORT_DIR + '/active/CVE-*'))

        # Also look at retired issues that we already track, but not the
        # huge number of historical ones
        if self.config.verbose:
            print("\nOur issues")

        for cve_id in our_issues:
            if self.config.verbose > 1:
                print(f"[{cve_id}]")
            if cve_id not in their_issues:
                retired_name = IMPORT_DIR + '/retired/' + cve_id
                if os.path.exists(retired_name):
                    their_issues[cve_id] = retired_name

        if self.config.verbose:
            print("\nTheir issues")

        for cve_id in their_issues:
            if self.config.verbose > 1:
                print(f"[{cve_id}]")

            their_filename = their_issues[cve_id]
            with open(their_filename) as f:
                try:
                    theirs = self.load_debian_issue(cve_id, f)
                except (KeyError, ValueError, UnicodeDecodeError):
                    print('Failed to parse %s' % their_filename, file=sys.stderr)
                    continue

            changes = False

            if cve_id not in our_issues:
                if self.config.verbose:
                    print(f"{cve_id} not in ours")
                # Copy theirs
                ours = theirs
                changes = True
            else:
                # Check that it's good to start with, then merge into ours
                ours = kernel_sec.issue.load(cve_id)
                kernel_sec.issue.validate(ours)
                if kernel_sec.issue.merge_into(ours, theirs):
                    changes = True

            if self.update_introduced_by(cve_id, ours):
                changes = True

            if changes:
                try:
                    kernel_sec.issue.validate(ours)
                except ValueError as e:
                    print('%s: %s' % (their_filename, e), file=sys.stderr)
                    continue

                kernel_sec.issue.save(cve_id, ours)

    # --------------------------------------------------------------------------

    def update_introduced_by(self, cve_id, issue):
        """Update the 'introduced-by' section with Debian kernel release info."""
        """Information is drawn from the Debian apt repos, and the Debian kernel git repo."""

        # To dump 'introduced-by' content from all issues:
        #
        #    awk 'BEGIN{found=0};
        #         /^introduced-by/{found=1; next};
        #         /^ /{if (found == 1) print; next};
        #         !/^ /{if (found == 1) {found=0; nextfile}}' issues/CVE*.yml

        if 'introduced-by' not in issue:
            if self.config.verbose > 2:
                print(f"{cve_id} has no 'introduced-by' section")
            return False

        updated = False

        for _, max_info in self.debian_dist_info.maxes.items():
            dist = max_info["dist"]

            if f"debian/{dist}" in issue['introduced-by']:
                continue

            tag = max_info["tag"]
            target_ref = strip_from_hyphen(tag)
            version = version_from_vtag(tag)
            stable_label = f"stable/{version[0]}.{version[1]}"

            mainline_refs = None

            # Prioritize relevant mainline stable branch
            if stable_label in issue['introduced-by']:
                mainline_refs = issue['introduced-by'][stable_label]
            elif 'mainline' in issue['introduced-by']:
                mainline_refs = issue['introduced-by']['mainline']

            if not mainline_refs or mainline_refs == "never":
                continue

            if target_ref and self.kernel_repo.are_ancestors(mainline_refs, target_ref):
                # Get the earliest Debian kernel to include the mainline ref(s)
                mainline_next_tag = self.kernel_repo.get_next_tag_from_refs(mainline_refs)
                ancestral_deb_rel = self.debian_kernel_releases.earliest(mainline_next_tag)

                if ancestral_deb_rel:
                    issue['introduced-by'][f"debian/{dist}"] = [f"version:debian/{ancestral_deb_rel}"]
                    updated = True
                else:
                    print(f"{cve_id} : Can't find an earliest Debian release for '{mainline_next_tag}'?!")

        return updated

    # --------------------------------------------------------------------------

    def load_debian_issue(self, cve_id, f):
        """Parse the Debian CVE file."""

        deb_issue = deb822.Deb822(f)
        issue = {}

        issue['description'] = deb_issue['Description']

        references = \
            [ref
             for ref in LINE_BREAK_RE.split(deb_issue['References'].strip())
             if ref] + \
            [bug_url(ref)
             for ref in LINE_BREAK_RE.split(deb_issue['Bugs'].strip())
             if ref]
        if references:
            issue['references'] = references

        # Group and join comment lines by name
        comments = {}
        for line in LINE_BREAK_RE.split(deb_issue['Notes'].strip()):
            if not line:
                continue
            match = COMMENT_RE.match(line)
            if match:
                name = 'debian/' + match.group(1)
                rest = match.group(2)
            else:
                name = 'debian'
                rest = line
            comments.setdefault(name, []).append(rest)
        if comments:
            issue['comments'] = dict((name, '\n'.join(lines))
                                     for (name, lines) in comments.items())

        # Branch status
        for key in deb_issue:
            # Parse the branch name and determine format of the branch
            # dependent on state
            match = BRANCH_RE.match(key)
            if not match:
                continue
            base_ver = match.group('base_ver')
            if match.group('mainline'):
                branch_format = {
                    'pending':  BranchFormat.STANDARD,
                    'released': BranchFormat.STANDARD,
                }
                branch_name = 'mainline'
            elif not match.group('debian'):
                branch_format = {
                    'pending':  BranchFormat.PATCH_QUEUE,
                    'released': BranchFormat.STANDARD,
                }
                branch_name = 'stable/' + base_ver
            else:
                branch_format = {
                    'pending':  BranchFormat.PATCH_QUEUE,
                    'released': BranchFormat.PATCH_QUEUE,
                }
                branch_name = 'debian/' + match.group('debian')
            if branch_name not in self.branches:
                continue

            match = STATUS_RE.match(deb_issue[key])
            if not match:
                continue
            state = match.group('state')
            if state in ['pending', 'released']:
                fixes = App.get_fixes(branch_name, branch_format[state], match)
                if fixes:
                    issue.setdefault('fixed-by', {})[branch_name] = fixes
            if state == 'ignored' and match.group('reason'):
                issue.setdefault('ignore', {})[branch_name] = match.group('reason')

        # Fill in status for Debian stable branches fixed before the
        # Debian branch point.  These will only be explicitly marked as
        # fixed in sid, though they may have a free-form comment
        # explaining why the stable branch wasn't affected.
        if 'sid' in deb_issue:
            match = STATUS_RE.match(deb_issue['sid'])
            version = match and match.group('version')
            if match \
               and match.group('state') == 'released' \
               and version and ',' not in version:
                fixes = App.get_fixes('debian/sid', BranchFormat.PATCH_QUEUE, match)
                if fixes:
                    for branch_name, branch in self.branches.items():
                        if branch_name.startswith('debian/') \
                           and branch_name not in issue.get('fixed-by', {}) \
                           and dpkg_version_cmp(
                               version, branch['debian_branch_point']) <= 0:
                            issue.setdefault('fixed-by', {})[branch_name] = fixes

        return issue

    # --------------------------------------------------------------------------

    @staticmethod
    def get_fixes(branch_name, branch_format, match):
        """Extract refs or patches or just the version for fix(es)"""

        if branch_format == BranchFormat.STANDARD:
            if match.group('changerefs'):
                hashes = [
                    ref_name
                    for ref_name
                    in COMMA_SEP_RE.split(match.group('changerefs'))
                    if kernel_sec.issue.change_is_git_hash(ref_name)
                ]
                if hashes:
                    return hashes
        else:
            assert branch_format == BranchFormat.PATCH_QUEUE
            is_debian = branch_name.startswith('debian/')
            state = match.group('state')

            if is_debian:
                if state == 'released':
                    version = match.group('version')
                    if version is None or ',' in version or '-' not in version:
                        return None
                    ref_name = 'debian/' + version.replace('~', '_')
                else:
                    assert state == 'pending'
                    ref_name = branch_name[7:]
            else:
                ref_name = 'master'

            if match.group('changerefs'):
                assert branch_format == BranchFormat.PATCH_QUEUE
                patches = COMMA_SEP_RE.split(match.group('changerefs'))
                if patches:
                    return ['patch:%s:%s' % (ref_name, file_name)
                            for file_name in patches]
            elif is_debian and state == 'released':
                # Fixed in this version but without any changes listed.
                # Probably fixed by importing a newer upstream.
                return ['version:' + ref_name]

        return None

    # --------------------------------------------------------------------------

    def get_config(self):
        """Parse config from command line arguments.

        Returns:
            Argparse.Namespace: The config object
        """

        parser = argparse.ArgumentParser()
        parser.add_argument("--no-update-repos", dest="update_repos", action="store_false")
        parser.set_defaults(update_repos=True)
        parser.add_argument("-v", "--verbose", action="count", default=0)
        return parser.parse_args()

# ------------------------------------------------------------------------------


if __name__ == '__main__':
    app = App()
    app.main()
