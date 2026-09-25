# Copyright (c) Meta Platforms, Inc. and affiliates.
# All rights reserved.
#
# This source code is licensed under the license found in the
# LICENSE file in the root directory of this source tree.

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("carrybench-stage1")
except PackageNotFoundError:
    # Allow running directly from a source checkout via PYTHONPATH.
    __version__ = "0+local"
