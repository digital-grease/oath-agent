"""The oath persistent Python kernel.

Trusted host-runtime code: the host launches it inside the session's sandbox
and speaks to it over its standard streams, newline-delimited JSON. It holds
working state only; the host holds everything canonical.
"""

PROTOCOL_VERSION = "1.0"
