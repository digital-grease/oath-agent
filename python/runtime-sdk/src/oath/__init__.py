"""The oath runtime SDK: what code in the persistent Python kernel uses to act.

Thin by design: every function here is a host call, and the host decides it.
Authority lives in the host's capability broker, never in this package. Pure
Python needs nothing from here; an effect does.

    from oath import fs, proc, artifacts

    text = await fs.read("src/lib.rs")
    run = await proc.run(["cargo", "test"])
    server = await proc.start(["npm", "run", "dev"])
    report = await skills.release_audit.audit(version="2.4.0")
"""

from . import artifacts, fs, proc, skills
from .errors import (
    ApprovalRequired,
    CapabilityDenied,
    HostError,
    InvalidArguments,
    NotFound,
    OathError,
    Unsupported,
)
from .handles import ArtifactRef, ProcessHandle

__all__ = [
    "ApprovalRequired",
    "ArtifactRef",
    "CapabilityDenied",
    "HostError",
    "InvalidArguments",
    "NotFound",
    "OathError",
    "ProcessHandle",
    "Unsupported",
    "artifacts",
    "fs",
    "proc",
    "skills",
]
