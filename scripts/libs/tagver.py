#!/usr/bin/python3

# Copyright 2017,2020 Codethink Ltd.
#
# This script is distributed under the terms and conditions of the GNU General
# Public License, Version 3 or later. See http://www.gnu.org/copyleft/gpl.html
# for details.

import itertools
import re
from typing import Optional, Tuple

UPSTREAM_VER_RE = re.compile(r'^(?P<version>(?P<major>\d+)\.(?P<minor>\d+)\.(?P<point>\d+))-(?P<release>\d+).*')
TAG_VER_RE = re.compile(r'^(v|debian/)(?P<version>(?P<majmin>(?P<major>\d+)\.(?P<minor>\d+)))(\.(?P<point>\d+))?'
                        r'(-(?P<release>\d+))?(?P<remainder>.*)')

# Match sequence of decimal digits (sorted numerically) or any other
# single character
DPKG_VERSION_PART_RE = re.compile(r'\d+|.')

# ------------------------------------------------------------------------------
# Return the larger of two dpkg version strings


def dpkg_version_max(left: str, right: str) -> str:
    if dpkg_version_cmp(left, right) < 0:
        return right
    else:
        return left

# ------------------------------------------------------------------------------
# Compare two dpkg version strings.  This makes no attempt to detect
# invalid version strings.


def dpkg_version_cmp(left: str, right: str) -> int:
    def version_parts(ver):
        # Add any implicit epoch
        if ':' not in ver:
            ver = '0:' + ver

        for part in DPKG_VERSION_PART_RE.findall(ver):
            # ~ sorts before anything, including empty string
            if part == '~':
                yield (0,)
            # Decimal digits are sorted numerically, and before any
            # other characters except ~
            if part.isdigit():
                yield (1, int(part))
            # Letters are sorted lexically, after digits
            if part.isalpha():
                yield (2, part)
            # Remaining characters are sorted lexically, after letters
            yield (3, part)

    for lpart, rpart in itertools.zip_longest(version_parts(left),
                                              version_parts(right),
                                              # empty string sorts like 0
                                              fillvalue=(1, 0)):
        if lpart != rpart:
            return -1 if lpart < rpart else 1
    return 0

# ------------------------------------------------------------------------------
# Extract a tuple of ints from a vtag


def version_from_vtag(vtag: str) -> Optional[Tuple[int, int, Optional[int]]]:
    version = None

    match = TAG_VER_RE.match(vtag)

    assert (match), f"vtag '{vtag}' doesn't match TAG_VER_RE"

    if match:
        major = int(match.group('major'))
        minor = int(match.group('minor'))
        point = None
        point_str = match.group('point')

        if point_str:
            point = int(point_str)

        version = (major, minor, point)

    return version

# ------------------------------------------------------------------------------
# Key comparison function for use with sorted() or list.sort() on vtags


def vtag_key(vtag: str) -> Tuple[str, str, str]:

    match = TAG_VER_RE.match(vtag)

    assert (match), f"vtag '{vtag}' doesn't match TAG_VER_RE"

    major = match.group('major')
    minor = match.group('minor')
    point = match.group('point')

    return major, minor, point

# ------------------------------------------------------------------------------
# Debian tags include release and other info after a hyphen


def strip_from_hyphen(tag: str) -> str:
    pos = tag.find("-")
    if pos > 0:
        tag = tag[0:pos]
    return tag

# ------------------------------------------------------------------------------
