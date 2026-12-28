# Examples

A commented example of each file oath reads, laid out as they are in your
configuration directory, `~/.config/oath/` (or `/etc/oath/` for everyone on
the machine):

```text
config.toml                   your daily settings
models.toml                   models and deployments, one of each kind of provider
credentials.toml              where each deployment's key or sign-in is found
harness.toml                  how the agent's context is put together
eval.toml                     what evaluation's own agents may spend
policies/*.toml               rules that allow, deny or ask, and protected and secret paths
profiles/<name>.toml          an agent profile
themes/<name>.toml            a theme for the full-screen client
integrations/<name>.toml      an MCP server, or an agent program as a worker
plugins/<name>/plugin.toml    a runtime plugin's manifest
```

Copy one, change it, and `oath config validate` says whether the host
reads it, naming the file, line and key of anything it does not take;
for a theme, `oath theme check` does. A
test reads every file here with the host's own reader and fails on any
error or warning, so these stay what the host reads. The guide's
[configuration page](../guide/configuration.md) describes each file and
every key.
