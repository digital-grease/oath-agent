# Anthropic with no API key

An API key is a secret that works until someone revokes it. oath can use
Claude without one, with access that lasts minutes or hours and is renewed
as you work, in two ways:

- **Workload identity federation.** Your cloud, cluster or CI already signs
  a token that says which machine or job this is. Anthropic exchanges it for
  access. Use it wherever oath runs with such an identity.
- **A program that prints access**, such as Anthropic's `ant` after you sign
  in with your browser. Use it on your own computer.

`oath setup` offers both beside a key: choose Anthropic, then how oath gets
access, and it asks for what that way needs. The rest of this page is what
to have ready, and the same by flags.

Anthropic's verification program for security work limits API keys or turns
them off, depending on the tier: [its
article](https://support.claude.com/en/articles/14604842) says which and
from when, and recommends federation. It does not say whether signing in
with `ant` counts, so ask Anthropic before you rely on that there.

## Federation

First, in the [Claude Console](https://platform.claude.com/keys/workload-identity),
an administrator connects the workload: who signs its tokens, which of them
to accept, and the workspace they are for. The scope `workspace:inference` is
all oath needs. You come away with your organization's id, a rule's id
(`fdrl_...`) and perhaps a workspace's (`wrkspc_...`).

Then run `oath setup` and choose the identity your cloud, cluster or CI
gives this machine. By flags, with where the identity token comes from, a
file, where something keeps one fresh for you:

```sh
oath setup --provider anthropic --model claude-sonnet-5-5 --yes \
  --organization 00000000-0000-0000-0000-000000000000 --rule fdrl_... \
  --identity-token-file /var/run/secrets/anthropic.com/token
```

Or a program that prints one, its flag last, since everything after it is
the program's:

```sh
oath setup --provider anthropic --model claude-sonnet-5-5 --yes \
  --organization 00000000-0000-0000-0000-000000000000 --rule fdrl_... \
  --identity-token-command aws sts get-web-identity-token --region us-east-1 \
    --audience https://api.anthropic.com --signing-algorithm RS256 \
    --duration-seconds 900 --query WebIdentityToken --output text
```

`oath model add anthropic <model>` takes the same flags for another
deployment. Two deployments with the same settings share one exchange.

| Where oath runs | Where its identity token comes from |
| --- | --- |
| Kubernetes, EKS, GKE or AKS with a projected token | the file the pod's `serviceAccountToken` volume writes, its audience `https://api.anthropic.com` |
| AWS | the `aws sts get-web-identity-token` command above |
| Google Cloud | `gcloud auth print-identity-token --audiences=https://api.anthropic.com --include-email` |
| Azure | a script that asks the managed identity endpoint, as Anthropic's guide shows |
| GitHub Actions | a script that asks the job's token endpoint, below |

Anthropic has [a guide for
each](https://platform.claude.com/docs/en/manage-claude/workload-identity-federation#identity-providers).

In GitHub Actions, with `permissions: id-token: write`, keep this script
outside the checkout, in `$RUNNER_TEMP` for example, and make it executable
(`chmod +x`):

```sh
#!/bin/sh
curl -sS -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
  "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=https://api.anthropic.com" | jq -r .value
```

and name the variables it reads, which oath passes on to it alone:

```sh
oath setup --provider anthropic --model claude-sonnet-5-5 --yes \
  --organization 00000000-0000-0000-0000-000000000000 --rule fdrl_... \
  --keep-variable ACTIONS_ID_TOKEN_REQUEST_TOKEN \
  --keep-variable ACTIONS_ID_TOKEN_REQUEST_URL \
  --identity-token-command "$RUNNER_TEMP/identity-token"
```

## Your own computer

Install Anthropic's [`ant`](https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart),
sign in once, then run `oath setup` and choose `ant`, which it finds for
you. By flags, name the command that prints your access:

```sh
ant auth login
oath setup --provider anthropic --model claude-sonnet-5-5 --yes \
  --access-token-command "$(command -v ant)" auth print-credentials --access-token
```

It signs in to the Claude Console and is billed there, not to a claude.ai
plan. When the sign-in runs out, the next turn says so: `ant auth login`
again, and nothing in oath changes.

## What oath does with it

- The access is kept in your keyring, or, where none can be reached, in
  `~/.local/state/oath/workload/`, readable by you alone. What a program
  prints as access is kept in memory only. Neither is in a log, a record or a
  backup.
- It is renewed about two minutes before it runs out, without holding you up.
  If that fails, the access you have is used to its end.
- What federation gives is sent to Anthropic's own endpoint and nowhere else, so
  such a deployment names no other `endpoint`. What a program prints goes to the
  `endpoint` you wrote for its deployment, a cloud's or a gateway's among them
  ([Models through a cloud](clouds.md)).
- A program you name is run by oath itself, as you, outside the sandbox, so
  it is taken only from your `credentials.toml` or the system's, never a
  project's. It is run as written, with no shell, and ended after 30 seconds.
  Of your environment it is given what oath's background daemon keeps (your
  home, user and locale, the XDG directories, the session bus, `OATH_LOG` and
  where certificates are) and the variables you name, nothing else.
- No session works in a folder that holds that program, a script or folder it
  is given by its full path, or the identity token's file: an agent there could
  change what oath runs, or read the token. Keep them outside your projects,
  with anything else the program loads, which oath cannot see.

## When it does not work

`oath model key status` says how each deployment's access is got, what is
held and until when. `oath doctor --environment` says when the file or
program is not there. `oath model probe <deployment>` tries the whole.

| What oath says | What to do |
| --- | --- |
| the identity token was refused | Anthropic gives the reason only on the Console's [authentication history](https://platform.claude.com/keys/workload-identity?tab=history). If your rule covers more than one workspace, name one with `--workspace` |
| it is the one already exchanged | most identity tokens work once. Make the rule's token lifetime longer than the time between two tokens in the file, or use a command that asks for a new one each time |
| the program is not in `/usr/local/bin:/usr/bin:/bin` | give its full path: oath does not use your shell's `PATH` |
| a variable is not set where the host runs | the background daemon has only the variables you named, as they were where it was started: run `oath daemon restart` in a shell that has them. The user service is started by no shell, so there let the program read a file |
| printed JSON with no `access_token` | ask the program for the token alone, as text, or for JSON that names it `access_token` |
