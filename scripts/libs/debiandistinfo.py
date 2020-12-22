#!/usr/bin/python3

# Copyright 2020 Codethink Ltd.
#
# This script is distributed under the terms and conditions of the GNU General
# Public License, Version 3 or later. See http://www.gnu.org/copyleft/gpl.html
# for details.

from apt_repo import APTSources, APTRepository
from typing import Dict, Optional, Tuple

from .cache import Cache
from .tagver import dpkg_version_max, UPSTREAM_VER_RE

DEBIAN_DIST_INFO_CACHE = 'conf/debian_dist_info.cache'

# ------------------------------------------------------------------------------


class DebianDistInfo:
    def __init__(self, branches: Dict[str, Dict], *, skip_cache: bool = False, verbose: int = 0):
        self.verbose = verbose
        self.cache = Cache(DEBIAN_DIST_INFO_CACHE)
        self.maxes = None
        self.versions = None
        self.load(branches, skip_cache=skip_cache)

    # --------------------------------------------------------------------------

    def load(self, branches: Dict, skip_cache: bool = False) -> None:
        """Fetches the information unless it's viable from the cache."""

        info = None if skip_cache else self.cache.load()

        if info:
            self.versions = info["versions"] if "versions" in info else None
            self.maxes = info["maxes"] if "maxes" in info else None

        if not info or not self.versions or not self.maxes:
            # Cache wasn't viable
            if self.verbose:
                print("Loading from repo")
            self.update_latest_kernel_versions(branches)

    # --------------------------------------------------------------------------

    def update_latest_kernel_versions(self, branches: Dict[str, Dict]) -> None:
        """Update dict of Debian branches/dists and their latest kernel version"""

        debian_branches = dict(
            filter(lambda item: item[0][0:6] == "debian", branches.items())
        )

        if debian_branches:
            versions: Dict[str, Dict[str, str]] = {}

            # Get the kernel version for all given dists (expected to be DIST and DIST-security)
            # DIST will be referred to as 'core' and DIST-security as 'security'
            # 'core' will be the latest out of DIST and DIST-updates

            for short_name, v in debian_branches.items():
                dist_name = short_name[7:]  # Skip leading "debian/"
                core_name = dist_name[0:-9] if dist_name.endswith("-security") else dist_name

                if core_name not in versions:
                    versions[core_name] = {"core": "0.0.0-0", "security": "0.0.0-0"}

                max_version = DebianDistInfo.get_latest_deb_version(
                    dist_name, f"linux-source-{v['base_ver']}", verbose=self.verbose
                )

                if max_version:
                    if dist_name.endswith("-security"):
                        versions[core_name]["security"] = max_version
                    else:
                        versions[core_name]["core"] = max_version

            maxes: Dict[str, Dict[str, str]] = {}

            # Having gathered the info, select the max for each dist
            for core_name, v in versions.items():
                version = dpkg_version_max(v["core"], v["security"])
                stable_branch, tag = DebianDistInfo.stable_branch_and_tag_from_version(version)
                if core_name not in maxes:
                    maxes[core_name] = {}
                maxes[core_name]["version"] = version
                maxes[core_name]["dist"] = core_name if version == v["core"] else f"{core_name}-security"
                if tag:
                    maxes[core_name]["tag"] = tag
                if stable_branch:
                    maxes[core_name]["stable_branch"] = stable_branch

            self.versions = versions
            self.maxes = maxes

            self.cache.save({"versions": self.versions, "maxes": self.maxes})

    # --------------------------------------------------------------------------

    @staticmethod
    def stable_branch_and_tag_from_version(version_in: str) -> Tuple[Optional[str], Optional[str]]:
        """Return a tuple of the branch name and tag coresponding to the given version."""

        stable_branch_name = None
        tag = None

        match = UPSTREAM_VER_RE.match(version_in)
        if match:
            version = match.group('version')
            major = match.group('major')
            minor = match.group('minor')
            release = match.group('release')

            stable_branch_name = f"stable/{major}.{minor}.y"
            tag = f"v{version}-{release}"

        else:
            print(f"Can't find semantic version in '{version_in}'")

        return stable_branch_name, tag

    # --------------------------------------------------------------------------

    @staticmethod
    def get_latest_deb_version(dist_in: str, deb_name: str, *, verbose: int = 0) -> Optional[str]:
        """Return latest version of a package in a dist."""

        versions = []

        repo_tuples = [
            ("http://deb.debian.org/debian/", dist_in, "main"),
            ("http://deb.debian.org/debian/", f"{dist_in}-updates", "main"),
        ]

        if dist_in.endswith("-security"):
            repo_tuples = [
                ("http://deb.debian.org/debian-security/", dist_in[0:-9], "updates/main")
            ]

        for url, dist, component in repo_tuples:
            if verbose:
                print(f"Querying {url} {dist} {component} about {deb_name}")
            apt_sources = APTSources([APTRepository(url, dist, [component])])
            debs = apt_sources.get_packages_by_name(deb_name)
            for deb in debs:
                versions.append(deb.version)

        max_version: Optional[str] = None

        for version in versions:
            max_version = (
                dpkg_version_max(max_version, version) if max_version else version
            )

        return max_version

# ------------------------------------------------------------------------------
