# Security

oath runs code a model asks for, on your machine, with your credentials
nearby. Its sandbox, its grants and its handling of credentials are what
make that safe, so a weakness in any of them matters, and a report of one
is welcome.

## Reporting a vulnerability

Report it privately, through GitHub:
[**Report a vulnerability**](https://github.com/digital-grease/oath-agent/security/advisories/new),
on the repository's Security tab. Please do not open an issue, a discussion
or a pull request for it.

Say:

- the version (`oath version`) and the system it ran on, with the output of
  `oath doctor --environment`, anything personal in it removed;
- what an attacker controls: a repository's files, a skill, an MCP server, a
  web page the agent reads, a model's output, another local user;
- what they gain;
- the steps, or a proof of concept.

You will get an answer in the advisory. Once the problem is confirmed, the
fix, a new release and the advisory's publication are agreed with you, and
you are credited unless you would rather not be.

## What counts

Anything that breaks one of the guarantees oath makes:

- a process the agent starts getting out of its sandbox, or reaching a file,
  a network destination or a resource its grant does not cover;
- an action taken without a grant, beyond one, or after it was revoked;
- text, whether a repository's, a skill's, an MCP server's, a web page's or
  a model's, granting authority, or a child agent getting more than its
  parent;
- approving a call turning a sandbox off, or a machine that cannot build a
  sandbox running anything;
- a credential reaching a sandboxed process, the ledger, a log, an artifact,
  or a destination it does not belong to;
- an external effect repeated after a crash when its outcome was unknown;
- a change set published past its verification, or without the answer that
  publishing it needs;
- an approval or a standing answer outliving what it was given for;
- another local user acting as you through the daemon's socket or its
  protocol.

## What does not

- What a grant you gave allows. A model doing what you let it do is oath
  working as designed.
- Text that steers what the agent tries without letting it do more than its
  grants allow. Planted instructions are expected; that they cannot raise
  authority is what oath guarantees.
- An attack that already needs root, or your own account.
- A provider's own service, or what a model chooses to say.
- A finding in a dependency with no path through oath: report it to the
  dependency, and say here if oath reaches it.

## Supported versions

oath is before its 1.0, and fixes go into the next release, not into older
ones. Run the latest release.
