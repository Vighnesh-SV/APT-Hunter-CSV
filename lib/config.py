"""
Deprecated shim. The real configuration lives in ``lib/mlconfig.py``.

This module name (`lib.config`) collides with the pre-existing ``lib/config/``
directory used by the Sigma converter, so the ML extension uses ``lib.mlconfig``
instead. This shim simply re-exports everything from ``lib.mlconfig`` for any
older import that still says ``from lib import config``.
"""

from lib.mlconfig import *  # noqa: F401,F403
