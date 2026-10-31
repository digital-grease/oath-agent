"""Typed errors a host call can raise.

Each carries the host's kind, so code can catch what it means rather than
match on a message.
"""


class OathError(Exception):
    """Base of every error a host call raises."""

    kind = "failed"


class CapabilityDenied(OathError):
    """Authority refused the call."""

    kind = "denied"


class ApprovalRequired(OathError):
    """The call needs a person's approval and cannot wait for it here: on a
    host with no person to ask, an evaluation lab's, or from an executable
    skill's runner. Everywhere else a call that needs an approval asks the
    person and waits for the answer inside its execution, and raises
    `CapabilityDenied` if they deny it
(item 3)."""

    kind = "approval_required"


class NotFound(OathError):
    """What the call named does not exist, or is not this session's."""

    kind = "not_found"


class InvalidArguments(OathError):
    """The call's arguments were refused."""

    kind = "invalid_arguments"


class Unsupported(OathError):
    """The host does not offer this call."""

    kind = "unsupported"


class HostError(OathError):
    """The call failed for a reason that is not one of the above."""

    kind = "failed"


_BY_KIND = {
    cls.kind: cls
    for cls in (CapabilityDenied, ApprovalRequired, NotFound, InvalidArguments, Unsupported)
}


def from_host(kind, message):
    """The exception for a host error of `kind`."""
    return _BY_KIND.get(kind, HostError)(message)
