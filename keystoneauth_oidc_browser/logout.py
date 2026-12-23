"""``keystoneauth-oidc-logout``: forget the cached Keystone tokens.

Local only. Nothing is revoked in Keystone, and the single sign-on session at
the identity provider stays open.
"""

from __future__ import annotations

import argparse
import os
import sys

from keystoneauth_oidc_browser.token_cache import FileTokenCache


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="keystoneauth-oidc-logout",
        description="Delete the cached Keystone tokens of all clouds. Nothing "
        "is revoked, and the identity provider session stays open.",
    )
    parser.add_argument(
        "--cache-dir",
        default=os.environ.get("OS_TOKEN_CACHE_DIR"),
        help="token cache directory (default: $OS_TOKEN_CACHE_DIR, or the "
        "per-user cache directory)",
    )
    args = parser.parse_args(argv)

    cache = FileTokenCache(args.cache_dir)
    try:
        removed = cache.clear()
    except OSError as e:
        print("Logout failed, tokens may remain: %s" % e, file=sys.stderr)
        return 1
    print("Removed %d cached token file(s) from %s" % (removed, cache.cache_dir))
    return 0


if __name__ == "__main__":
    sys.exit(main())
