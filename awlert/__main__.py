"""Allow ``python -m awlert`` execution."""
from awlert.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
