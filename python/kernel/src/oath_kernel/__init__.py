"""The oath persistent Python kernel.

Trusted host-runtime code: the host launches it inside the session's sandbox
and speaks to it over its standard streams, newline-delimited JSON. It holds
working state only; the host holds everything canonical.
"""

# 1.1 added `display_chunk` and `display_data`, which only a kernel sends. One
# protocol, so the host's version and this one move together.
PROTOCOL_VERSION = "1.1"
