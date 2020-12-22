# Copyright 2020 Codethink Ltd.
#
# This script is distributed under the terms and conditions of the GNU General
# Public License, Version 3 or later. See http://www.gnu.org/copyleft/gpl.html
# for details.

import os
import subprocess
from typing import Iterable, List, Optional

from .tagver import vtag_key

# ------------------------------------------------------------------------------


class GitRepo:
    """Customised git commands for managing and interrogating local repos."""

    def __init__(self, directory: str, *, pull: bool = True, metadata_only: bool = False,
                 tags_only: bool = False, uri=None, verbose=False):
        self.directory = directory
        self.pull = pull
        self.metadata_only = metadata_only
        self.tags_only = tags_only
        self.uri = uri
        self.verbose = verbose

    # --------------------------------------------------------------------------

    def update(self) -> None:
        """Create/update Git repository"""
        os.makedirs(self.directory, 0o777, exist_ok=True)
        if os.path.isdir(self.directory + '/.git'):
            if self.pull:
                self.command_success("git pull")
        else:
            assert (self.uri is not None), f"Can't clone a repo with no URI for {self.directory}"
            flags = "-n " if self.metadata_only else ""
            self.command_success(f"git clone {flags}{self.uri} .")

    # --------------------------------------------------------------------------

    def command_output(self, cmd: str) -> Optional[str]:
        """Run the given command, returning its stdout, or None on failure."""

        output = None

        if self.verbose:
            print(f"cmd: {cmd}")

        try:
            output = subprocess.check_output(cmd.split(" "),
                                             cwd=self.directory,
                                             text=True).strip()
        except subprocess.CalledProcessError as e:
            if self.verbose:
                print(f"git command failed with {e.returncode} : {e.output}")

        return output

    # --------------------------------------------------------------------------

    def command_success(self, cmd: str) -> bool:
        """Run the given command, returning success or failure."""
        result = False

        if self.verbose:
            print(f"cmd: {cmd}")

        try:
            subprocess.check_call(cmd.split(" "),
                                  cwd=self.directory)
            result = True
        except subprocess.CalledProcessError as e:
            if self.verbose:
                print(f"Command '{cmd}' failed with {e.returncode}'")

        return result

    # --------------------------------------------------------------------------

    def is_ancestor(self, ref1: str, ref2: str) -> bool:
        """"Is ref1 an ancestor of ref2?"""
        return self.command_success(f"git merge-base --is-ancestor {ref1} {ref2}")

    # --------------------------------------------------------------------------

    def are_ancestors(self, refs: Iterable[str], ref: str) -> bool:
        """Are all refs ancestors of ref?"""
        result = False

        for r in refs:
            result = self.is_ancestor(r, ref)
            if not result:
                break

        return result

    # --------------------------------------------------------------------------

    def get_next_tag_from_refs(self, refs: str) -> Optional[str]:
        """Find next tag after the given commit(s)"""

        result = None

        tags_arr = self.command_output(f"git describe --contains {' '.join(refs)}")
        if tags_arr:
            tags = tags_arr.split("\n")
            tags.sort(key=vtag_key, reverse=True)
            result = tags[0]

        return result

# ------------------------------------------------------------------------------


def get_git_repo_tags(uri: str, *, reversed: bool = False, sorted: bool = False,
                      verbose: int = 0) -> List[str]:
    """Fetch a remote repo's tags.

       Unlike the GitRepo class above, this function does not require a local
       copy of the repo.
    """

    tags = []

    reverse_flag = "-" if reversed else ""
    sort_flag = f"--sort={reverse_flag}v:refname " if sorted or reversed else ""

    cmd = f"git ls-remote {sort_flag}--tags {uri}"

    if verbose:
        print(cmd)

    try:
        output = subprocess.check_output(cmd.split(" "),
                                         universal_newlines=True).split("\n")
        tags = [line.split("refs/tags/")[1] for line in output if len(line)]

    except subprocess.CalledProcessError as e:
        print(f"`{cmd}` failed with {e.returncode} : {e.output}")

    return tags

# ------------------------------------------------------------------------------
