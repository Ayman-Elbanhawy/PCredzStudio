# ============================================================================
# PCredz Studio
# Module launcher
#
# Copyright (c) Ayman Elbanhawy - SoftwareMile.com
# Code updates and packaging work for the public GitHub edition.
# ============================================================================

"""Run the Qt desktop application when the package is executed as a module."""

from .main import main


if __name__ == "__main__":
    raise SystemExit(main())
