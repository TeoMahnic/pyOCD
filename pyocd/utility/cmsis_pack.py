# pyOCD debugger
# Copyright (c) 2026 Arm Limited
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import os
import platform
from pathlib import Path


def get_cmsis_pack_root() -> Path:
    """@brief Return the CMSIS-Pack root without modifying the environment or filesystem.

    An explicit CMSIS_PACK_ROOT takes precedence over the CMSIS-Toolbox defaults:
    https://open-cmsis-pack.github.io/cmsis-toolbox/installation/#environment-variables

    Native Linux Python uses the Linux default, including under WSL. Windows Python
    uses the Windows default even when launched from WSL.

    @exception ValueError The root is empty or a platform default cannot be determined.
    """
    pack_root = os.environ.get('CMSIS_PACK_ROOT')
    if pack_root is not None:
        pack_root = os.path.expandvars(pack_root)
        if not pack_root.strip():
            raise ValueError("CMSIS_PACK_ROOT is empty. Set it to the CMSIS-Pack root directory or unset it.")
        return Path(pack_root).expanduser().resolve()

    system = platform.system()
    if system == 'Windows':
        local_app_data = os.environ.get('LOCALAPPDATA')
        if not local_app_data:
            raise ValueError("Cannot determine CMSIS_PACK_ROOT because LOCALAPPDATA is not set. "
                             "Please set CMSIS_PACK_ROOT manually.")
        return (Path(local_app_data).expanduser() / 'Arm' / 'Packs').resolve()
    elif system in {'Linux', 'Darwin'}:
        home = os.environ.get('HOME')
        try:
            home_path = Path(home).expanduser() if home else Path.home()
        except RuntimeError as err:
            raise ValueError("Cannot determine CMSIS_PACK_ROOT because the home directory is unavailable. "
                             "Please set CMSIS_PACK_ROOT manually.") from err
        return (home_path / '.cache' / 'arm' / 'packs').resolve()
    else:
        raise ValueError(f"Unsupported platform '{system}' for CMSIS_PACK_ROOT. "
                         "Please set the CMSIS_PACK_ROOT environment variable manually.")
