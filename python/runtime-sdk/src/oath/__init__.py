"""The oath runtime SDK: what code in the persistent Python kernel uses to act.

Thin by design: every function here is a host call, and the host decides it.
Authority lives in the host's capability broker, never in this package. Pure
Python needs nothing from here; an effect does. Each method is the direct tool
it names, decided, recorded and refused as the model's call of that tool is,
and each result names the operation it was.

    from oath import fs, proc, artifacts, memory, history, agents
    from oath import browser, integrations, workspace, task, skills, web

    text = await fs.read("src/lib.rs")
    run = await proc.run(["cargo", "test"])
    server = await proc.start(["npm", "run", "dev"])
    hits = await memory.search("how deploys go out")
    pages = await web.search("tokio 2.0 release notes")
    seen = await browser.run([{"do": "navigate", "url": "localhost:3000"}])
    child = await agents.delegate("find where add is defined", "explorer")
    issues = await integrations.mcp.github.list_issues(state="open")
    mine = await task.current()
    report = await skills.release_audit.audit(version="2.4.0")
"""

from . import (
    agents,
    artifacts,
    browser,
    fs,
    history,
    integrations,
    memory,
    proc,
    skills,
    task,
    web,
    workspace,
)
from .errors import (
    ApprovalRequired,
    CapabilityDenied,
    HostError,
    InvalidArguments,
    NotFound,
    OathError,
    SignInDeclined,
    SignInRequired,
    Unsupported,
)
from .handles import AgentHandle, ArtifactRef, ChangeSetRef, MemoryRef, ProcessHandle, TaskRef

__all__ = [
    "AgentHandle",
    "ApprovalRequired",
    "ArtifactRef",
    "CapabilityDenied",
    "ChangeSetRef",
    "HostError",
    "InvalidArguments",
    "MemoryRef",
    "NotFound",
    "OathError",
    "ProcessHandle",
    "SignInDeclined",
    "SignInRequired",
    "TaskRef",
    "Unsupported",
    "agents",
    "artifacts",
    "browser",
    "fs",
    "history",
    "integrations",
    "memory",
    "proc",
    "skills",
    "task",
    "web",
    "workspace",
]
