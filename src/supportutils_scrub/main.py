import sys

SCRIPT_VERSION = "1.14.1"
SCRIPT_DATE = "2026-12-18"

EXIT_OK           = 0   # success
# fatal error. supportconfig -j calls with --quiet: on 1 it packs the original
# data, on 3 it packs nothing.
EXIT_ERROR        = 3 if '--quiet' in sys.argv else 1
EXIT_WARNING      = 2   # completed with warnings
EXIT_VERIFY_FAIL  = 3   # --verify found remaining sensitive data

def main():
    from supportutils_scrub.cli import main as _main
    _main()


if __name__ == "__main__":
    main()
