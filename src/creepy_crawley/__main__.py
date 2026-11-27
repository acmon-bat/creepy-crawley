"""Allow ``python -m creepy_crawley``."""

import sys

from creepy_crawley.cli import main

if __name__ == "__main__":
    sys.exit(main())
