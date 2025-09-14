# Copyright 2017 Codethink Ltd.
#
# This script is distributed under the terms and conditions of the GNU General
# Public License, Version 3 or later. See http://www.gnu.org/copyleft/gpl.html
# for details.

import re
import subprocess
import yaml

_RC_RE = re.compile(r'-rc(\d+)$')

REGREX_STR_MAINLINE = re.compile(r"^v\d+\.\d+(?:\.\d+)?(?:-rc\d+)?$")
REGREX_STR_CIP = re.compile(r"^v\d+\.\d+\.\d+-cip\d+$")
REGREX_STR_CIP_RT = re.compile(r"^v\d+\.\d+\.\d+-cip\d+-rt\d+$")
REGREX_STR_CIP_ST = re.compile(r"^v\d+\.\d+-st\d+$")
REGREX_STR_STABLE_RT = re.compile(r"^v\d+\.\d+\.\d+-rt\d+$")
REGREX_STR_STABLE = re.compile(r"^v\d+\.\d+\.\d+(?:\.\d+)?$")

ST_KERNELS = ["cip/4.4-st", "cip/4.19-st"]

def get_regrex_string_by_kernel_name(name):
    if name == "mainline":
        return REGREX_STR_MAINLINE

    tmp = name.split("/")
    upstream = tmp[0]
    kver = tmp[1]

    if upstream == "cip":
        if kver.endswith("-rt"):
            return REGREX_STR_CIP_RT
        if kver.endswith("-st"):
            return REGREX_STR_CIP_ST
        return REGREX_STR_CIP

    if upstream == "stable":
        if kver.endswith("-rt"):
            return REGREX_STR_STABLE_RT
        return REGREX_STR_STABLE

    return None

def is_target_kernel(name):
    return name.startswith("cip/") or \
         name.startswith("stable/") or \
         name == "mainline"

def find_all_tags(git_repo, commit_hash):
    #print(f"git tag --sort=taggerdate --contains {commit_hash} -l 'v*'")
    res = subprocess.run(['git', 'tag', '--sort=taggerdate', '--contains', commit_hash, '-l', 'v*'],
                 capture_output=True, text=True,
                 cwd=git_repo)

    if res.returncode:
        #print(f"Couldn't find any tag contains {commit_hash}")
        return None

    return res.stdout.split('\n')

def find_all_tags_by_kernel_name(git_repo, target_name, cvedata):
    if not is_target_kernel(target_name):
        return None

    commit_hashes = cvedata[target_name]
    if commit_hashes == "never":
        return None
    
    tags = []
    for h in commit_hashes:
        if not h == "never":
            tags.append(find_all_tags(git_repo, h))

    return tags

def find_first_version(tags, target_name):
    pattern = get_regrex_string_by_kernel_name(target_name)
    if pattern is None:
        return None

    matched_tags = list(filter(pattern.fullmatch, tags))
    if not matched_tags:
        return None

    search_str = None
    if pattern == REGREX_STR_MAINLINE:
        search_str = r'v(\d+)\.(\d+)'
    elif pattern == REGREX_STR_CIP:
        search_str = r"-cip(\d+)"
    elif pattern == REGREX_STR_CIP_RT:
        search_str = r"-rt(\d+)"
    elif pattern == REGREX_STR_CIP_ST:
        search_str = r"-st(\d+)"
    elif pattern == REGREX_STR_STABLE_RT:
        search_str = r"-rt(\d+)"
    elif pattern == REGREX_STR_STABLE:
        search_str = r'v(\d+)\.(\d+)\.(\d+)'

    if pattern == REGREX_STR_MAINLINE:
        sorted_versions = sorted(matched_tags, key=lambda x: tuple(map(int, re.search(search_str, x).groups())))
    elif pattern == REGREX_STR_STABLE:
        sorted_versions = sorted(matched_tags, key=lambda x: tuple(map(int, re.search(search_str, x).groups())))
    else:
        sorted_versions = sorted(matched_tags, key=lambda x: int(re.search(search_str, x).group(1)))

    if sorted_versions:
        return sorted_versions[0]

    return None

def find_versions(git_repo, data, attr):
    versions = {}

    if attr in data:
        for name in data[attr]:
            all_tags = find_all_tags_by_kernel_name(git_repo, name, data[attr])
            if all_tags is None:
                continue

            for tags in all_tags:
                if tags is None:
                    continue

                version = find_first_version(tags, name)
                if not name in versions:
                    versions[name] = []

                versions[name].append(version)

    if attr == "fixed-by":
        attr_for_version = "fixed-version"
    elif attr == "introduced-by":
        attr_for_version = "introduced-version"
    else:
        return None

    if len(versions) == 0:
        return None
    
    return {attr_for_version: versions}

def _split(ver_str):
    # Split off any '-rc' part; split rest at dots; map to integers
    match = _RC_RE.search(ver_str)
    if match:
        ver_str = ver_str[:match.start()]
        rc_n = int(match.group(1))
    else:
        rc_n = None
    return [int(comp) for comp in ver_str.split('.')], rc_n


def get_sort_key(ver_str):
    # Treat x -rc y as (x-1), (large), y so it sorts between x-1 stable updates
    # and x
    ver_comp, rc_n = _split(ver_str)
    if rc_n is not None:
        ver_comp[-1] -= 1
        ver_comp.append(1000000)
        ver_comp.append(rc_n)
    return ver_comp
