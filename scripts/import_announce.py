#!/usr/bin/python3

# Copyright 2024 Cybertrust Japan Co., Ltd.
#
# This script is distributed under the terms and conditions of the GNU General
# Public License, Version 3 or later. See http://www.gnu.org/copyleft/gpl.html
# for details.

# This script only checks mainline commit information from CVE announce.
# Backport information can be imported by import_stable.py.

import os
import subprocess
import glob
import json
import sys
import re
import argparse

from html.parser import HTMLParser

import kernel_sec.branch
import kernel_sec.issue

IMPORT_DIR = 'import/linux-kernel-vulns'

FIXES_TAG_PATTERN = r'Fixes: (.*)'

def check_commit_hash(commit_hash, git_repo):
    cmd = ["git", "branch", "-r", "--contains", commit_hash, "torvalds/master"]

    try:
        result = subprocess.run(cmd, check=True, cwd=git_repo, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except subprocess.CalledProcessError as e:
        print(f"Error: {e}")
        raise ValueError(f"Invalid commit hash: {commit_hash}")

    return len(result.stdout.strip()) > 0

def find_mainline_commit(commit_hashes, git_repo):
    for h in commit_hashes:
        ret = check_commit_hash(h, git_repo)
        if ret:
            # print(f"Found mainline commit: {h}")
            return h
        
def find_first_introduced_version(git_repo, commit_hash):
    res = subprocess.run(['git', 'tag', '--sort=taggerdate', '--contains', commit_hash, '-l', 'v*'],
                 capture_output=True, text=True,
                 cwd=git_repo)

    if res.returncode:
        #print(f"Couldn't find any tag contains {commit_hash}")
        return None

    tags = []
    tmp = res.stdout.split('\n')
    for tag in tmp:
        if not ('-st' in tag or
            '-cip' in tag or
            '-rt' in tag):
            tags.append(tag)

    return tags[0]

def run_git_rev_parse(git_repo, short_hash):
    res = subprocess.run(['git', 'rev-parse', short_hash],
                 capture_output=True, text=True,
                 cwd=git_repo)
 
    if res.returncode:
        #print(f"Couldn't parse hash {short_hash}")
        return None

    return res.stdout.strip()

def get_fixes(git_repo, commit_hash):
    res = subprocess.run(['git', 'log', '-n', '1',
                commit_hash],
                capture_output=True, text=True,
                cwd=git_repo)
 
    if res.returncode:
        return None

    match = re.findall(FIXES_TAG_PATTERN, res.stdout)

    fixes = []
    if match:
        for line in match:
            tmp = line.split(' ')
            introduced_hash = run_git_rev_parse(git_repo, tmp[0].strip())
            if introduced_hash:
                fixes.append({
                    'introduced_hash': introduced_hash,
                    'subject': ' '.join(tmp[1:]).strip(),
                })
        return fixes

    return []

def create_vulnerable_file_path(cve_id):
    year = cve_id.split('-')[1]
    return f"{IMPORT_DIR}/cve/published/{year}/{cve_id}.vulnerable"

def check_exists_vulnerable_file(cve_id):
    filepath = create_vulnerable_file_path(cve_id)
    return os.path.exists(filepath)

def read_vulnerable_file(cve_id):
    filepath = create_vulnerable_file_path(cve_id)
    with open(filepath) as f:
        return f.read().strip()
    return None

def load_cve_announce(f, branches, git_repo):
    data = json.load(f)

    description = data['containers']['cna']['title']
    cve_id = data['cveMetadata']['cveID']

    versions = {}

    # Get Fixed commit information
    affected = data['containers']['cna']['affected']

    if len(affected) > 2:
        print(f"{cve_id} has more than two entries in affected")
    
    fixed_commit_hashes= []

    versions = affected[0]['versions']
    for version in versions:
        if version["status"] == "affected":
            if "lessThan" in version:
                fixed_commit_hashes.append(version["lessThan"])


    mainline_fixed_commit = find_mainline_commit(fixed_commit_hashes, git_repo)
    if not mainline_fixed_commit:
        print(f"{cve_id} does not have mainline fixed commit")
        print("Please check the CVE announcement manually.")
        return None

    mainline_fixed_version = find_first_introduced_version(git_repo, mainline_fixed_commit)

    track_target_versions = []
    for branch in branches: 
        track_target_versions.append(branch.split('/')[-1])
 
    issue = {
        'description': description,
        'references': [
            f"https://www.cve.org/CVERecord?id={cve_id}",
        ],
        'fixed-by': {
            "mainline": [ mainline_fixed_commit ],
        },
        "fixed-version": {
            "mainline": [ mainline_fixed_version ],
        },
    }

    for url in data['containers']['cna']['references']:
        issue['references'].append(url['url'])

    mainline_introcued_commits = []
    mainline_introduced_versions = []
    comment = ""

    if check_exists_vulnerable_file(cve_id):
        introduced_hash = read_vulnerable_file(cve_id)
        ver = find_first_introduced_version(git_repo, introduced_hash)
        comment += f"According to the .vulnerable file, this bug was introduced by commit {introduced_hash[0:7]} in {ver}.\n"
        mainline_introcued_commits.append(introduced_hash)
        mainline_introduced_versions.append(ver)
    else:
        # Read fixes tag from mainline fixed commit.
        # Then list all fixes commit information.
        commit_info = get_fixes(git_repo, mainline_fixed_commit)
        for ci in commit_info:
            ver = find_first_introduced_version(git_repo, ci['introduced_hash'])
            comment += f"Introduced by commit {ci['introduced_hash'][0:7]} {ci['subject']} in {ver}.\n"
            mainline_introcued_commits.append(ci['introduced_hash'])
            mainline_introduced_versions.append(ver)

    if not len(mainline_introcued_commits) == 0:
        issue['introduced-by'] = {
            "mainline": mainline_introcued_commits,
        }

        issue["introduced-version"] = {
            "mainline": mainline_introduced_versions,
        }
    else:
        comment += "Introduced commit is not determined."

    comment += f"Fixed in {find_first_introduced_version(git_repo, mainline_fixed_commit)}."

    issue['comments'] = {
        'cip/cip-kernel-sec': comment,
    }

    return issue

def find_published_cves():
    target = f"{IMPORT_DIR}/cve/published/**/CVE-*"
    files = glob.glob(target)

    pattern = re.compile(r'CVE-\d{4}-\d+$')
    cves = []
    for f in files:
        tmp = f.split("/")[-1]
        if pattern.match(tmp):
            cves.append(tmp)
 
    return cves

def find_created_cves():
    target = "./issues/CVE-*"
    files = glob.glob(target)

    cves = []

    for f in files:
        cve = f.split("/")[-1].split(".")[0]
        cves.append(cve)

    return cves 

def main(git_repo, new_cve_only, force_update_comment, target_cveid):
    branches = {
        branch['short_name']: branch
        for branch in kernel_sec.branch.get_live_branches(
            kernel_sec.branch.get_remotes([]))
    }

    new_published_cves = {}

    # Create/update Git repository
    os.makedirs(IMPORT_DIR, 0o777, exist_ok=True)
    if os.path.isdir(IMPORT_DIR + '/.git'):
        pull_result = subprocess.run(['git', 'pull'], cwd=IMPORT_DIR, capture_output=True, text=True)
        if not pull_result.returncode == 0:
            print("Failed to pull cve announce from repo")
            return -1

        for line in pull_result.stdout.split('\n'):
            line = line.strip()
            print(line)

    else:
        subprocess.check_call(
            ['git', 'clone',
             'https://git.kernel.org/pub/scm/linux/security/vulns.git', '.'],
            cwd=IMPORT_DIR)

    our_issues = set(kernel_sec.issue.get_list())

    if new_cve_only:
        published_cves = find_published_cves()
        created_cves = find_created_cves()
        cves_diff = list(set(published_cves) - set(created_cves))

        for cveid in cves_diff:
            tmp = cveid.split('-')
            path = f"{IMPORT_DIR}/cve/published/{tmp[1]}/{cveid}.json"
            new_published_cves[cveid] = path
        cve_announces = new_published_cves
    else:
        cve_announces = dict((os.path.basename(name.replace('.json', '')), name) for name in
                            glob.glob(IMPORT_DIR + '/cve/published/**/CVE-*.json'))
    
    for cve_id in cve_announces:
        # Test pattern
        # CVE-2021-47073: an introduced commit is determined.
        # CVE-2021-47069: contains 3 fixes tag.
        # CVE-2023-52476: an introduced commit is not determined.
        # CVE-2021-46985: an introduced commit is backported to older kernels.
        # CVE-2021-46922: backport issue. only stable/5.10 is vulnerable.
        # CVE-2021-46926: no fixes tag in commit log.
        # CVE-2023-52525: doesn't have mainline's fixed commit
        if target_cveid:
            if not cve_id == target_cveid:
                continue

        print(f"\rChecking {cve_id}", end='')
        announce = cve_announces[cve_id]
        with open(announce) as f:
            theirs = load_cve_announce(f, branches, git_repo)
            if theirs is None:
                continue

            if cve_id not in our_issues:
                # New CVE
                ours = theirs
            else:
                # Remove comment by cip/cip-kernel-sec from theirs to not modify old data
                if not force_update_comment:
                    theirs.pop('comments', None)
                ours = kernel_sec.issue.load(cve_id)

                # if introduced commit information is changed, we use theirs data.
                if "introduced-by" in ours and "introduced-by" in theirs:
                    del ours["introduced-by"]

                if "introduced-version" in ours and "introduced-version" in theirs:
                    del ours["introduced-version"]

                if not kernel_sec.issue.merge_into(ours, theirs):
                    continue
                kernel_sec.issue.validate(ours)

            try:
                kernel_sec.issue.validate(ours)
            except ValueError as e:
                print('%s: %s' % (announce, e), file=sys.stderr)
                continue
            print(f"\nSave file issues/{cve_id}.yml")
            kernel_sec.issue.save(cve_id, ours)

    print("")
if __name__ == '__main__':
    parser = argparse.ArgumentParser(
            description=('Import CVE information from https://git.kernel.org/pub/scm/linux/security/vulns.git'))
    parser.add_argument('--git-repo',
                        dest='git_repo', default='../kernel',
                        help=('git repository from which to get commit infomation '
                            '(default: ../kernel)'),
                        metavar='DIRECTORY')
    parser.add_argument('--new-cve-only',
                        action='store_true',
                        help='only check new CVEs')
    parser.add_argument('--force-update-comment',
                        action='store_true',
                        help='force update comments')
    parser.add_argument('--cveid',
                        dest='target_cveid',
                        help='Only import specific CVS')
    args = parser.parse_args()

    try:
        main(args.git_repo, args.new_cve_only, args.force_update_comment, args.target_cveid)
    except Exception as e:
        print(f"Error: {e}")
        exit(1)
