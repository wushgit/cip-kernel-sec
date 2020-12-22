# Copyright 2020 Codethink Ltd.
#
# This script is distributed under the terms and conditions of the GNU General
# Public License, Version 3 or later. See http://www.gnu.org/copyleft/gpl.html
# for details.

from typing import Dict, List, Optional

from .cache import Cache
from .gitrepo import get_git_repo_tags
from .tagver import TAG_VER_RE, version_from_vtag

DEBIAN_KERNEL_REPO_URI = 'https://salsa.debian.org/kernel-team/linux.git'
DEBIAN_KERNEL_RELEASES_CACHE = 'conf/debian_kernel_releases.cache'

# ------------------------------------------------------------------------------


class DebianKernelReleases:
    """Retrieve Debian kernel release versions from repo tags"""

    def __init__(self, *, verbose: int = 0):
        self._releases = None
        self.cache = Cache(DEBIAN_KERNEL_RELEASES_CACHE)
        self.verbose = verbose

    # --------------------------------------------------------------------------

    def update_from_repo(self):
        """Retrieve information from the repository"""
        releases = {}

        tags = get_git_repo_tags(DEBIAN_KERNEL_REPO_URI, verbose=self.verbose)

        for tag in tags:
            match = TAG_VER_RE.match(tag)
            major = int(match.group('major'))
            minor = int(match.group('minor'))
            point = match.group('point')

            if point is None:
                # Ignore e.g. -rc's from sid
                continue
            else:
                point = int(point)

            if major not in releases:
                releases[major] = {}
            if minor not in releases[major]:
                releases[major][minor] = {}
            releases[major][minor][point] = True

        # Bounce sparse points dicts down to sorted lists
        for major, minors in releases.items():
            for minor, points in minors.items():
                releases[major][minor] = list(points.keys())
                releases[major][minor].sort()

        self.cache.save(releases)
        self._releases = releases

    # --------------------------------------------------------------------------

    def get_releases(self) -> Dict[int, Dict[int, List[int]]]:
        """Return the releases information from the cache if viable, otherwise from the repo."""
        if not self._releases:
            self._releases = self.cache.load()

            if not self._releases:
                self.update_from_repo()
                assert (self._releases), "Failed to get Debian releases."

        return self._releases

    # --------------------------------------------------------------------------

    def earliest(self, mainline_tag: str) -> Optional[str]:
        """Returns the earliest Debian release following the given mainline tag."""
        self.get_releases()

        # convert the given vtag to version tuple
        mlv = version_from_vtag(mainline_tag)

        if self._releases and mlv:
            target_maj, target_min, target_point = mlv

            # lowest maj.minor.point release above mlv
            for maj, mins in self._releases.items():
                # If maj is already higher than target
                if maj > target_maj:
                    # Use first available min and point
                    min = list(mins.keys())[0]
                    return f"{maj}.{min}.{mins[min][0]}"

                elif maj == target_maj:
                    for min, points in mins.items():
                        if min >= target_min:
                            # Default to first available point
                            point = points[0]

                            # ... unless there's a minimum criterion for point
                            if target_point:
                                point = next((p for p in points if p >= target_point), None)

                            if point:
                                return f"{maj}.{min}.{point}"

        return None

# ------------------------------------------------------------------------------
