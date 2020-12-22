# Copyright 2020 Codethink Ltd.
#
# This script is distributed under the terms and conditions of the GNU General
# Public License, Version 3 or later. See http://www.gnu.org/copyleft/gpl.html
# for details.

import os
import time
from typing import Any
import yaml

SECONDS_IN_DAY = 86400

# ------------------------------------------------------------------------------


class Cache:
    def __init__(self, filename: str, stale_timeout: int = SECONDS_IN_DAY):
        self.filename = filename
        self.stale_timeout = stale_timeout

    # --------------------------------------------------------------------------

    def save(self, thing_to_cache: Any) -> None:
        """Write thing_to_cache to the cache"""

        try:
            with open(self.filename, "w") as f:
                yaml.safe_dump(thing_to_cache, f)
        except IOError as e:
            print(f"Failed to cache. Error: {e}")

    # --------------------------------------------------------------------------

    def load(self) -> Any:
        """Returns the cached data if i) available and ii) not stale, otherwise returns None"""

        data = None

        try:
            with open(self.filename) as f:
                cache_time = os.stat(f.fileno()).st_mtime
                if cache_time and time.time() - cache_time < self.stale_timeout:
                    data = yaml.safe_load(f)
        except IOError:
            pass

        return data

# ------------------------------------------------------------------------------
