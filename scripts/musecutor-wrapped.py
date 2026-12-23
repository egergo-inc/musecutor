#!/usr/bin/env python3
"""Fetch the vault surrogate and exec musecutor-client with it.

The Rust client stays agnostic to Muse internals: it sends whatever
bearer value it is given. This wrapper is the only piece that knows
about authd. The surrogate value is never printed or logged.

Configuration (environment):
  MUSECUTOR_CREDENTIAL_NAME  vault credential name for the master token
  MUSECUTOR_BASE_URL       public coordinator base URL (passed through)
  MUSECUTOR_CLIENT_BIN    client binary path (default: musecutor-client)

Requires dynamic_credentials.py on PYTHONPATH (Muse custom-connector
helper). Usage: musecutor-wrapped.py start-session <machine> <user> ...
"""

import os
import sys

from dynamic_credentials import dynamic_credential_entry


def main() -> int:
    credential_name = os.environ.get("MUSECUTOR_CREDENTIAL_NAME")
    if not credential_name:
        print("MUSECUTOR_CREDENTIAL_NAME is not set", file=sys.stderr)
        return 2
    entry = dynamic_credential_entry(credential_name)
    if entry.get("placement") != "bearer_header":
        print("credential placement is not bearer_header", file=sys.stderr)
        return 2
    surrogate = str(entry["surrogate"]).strip()
    env = dict(os.environ)
    env["MUSECUTOR_BEARER_TOKEN"] = surrogate
    client = os.environ.get("MUSECUTOR_CLIENT_BIN", "musecutor-client")
    os.execvpe(client, [client, *sys.argv[1:]], env)
    return 1  # unreachable; exec either replaces us or raises


if __name__ == "__main__":
    raise SystemExit(main())
