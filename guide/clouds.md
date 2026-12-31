# Models through a cloud, and with no API key

Claude, Gemini and OpenAI's models are also served by clouds, at addresses
of their own, billed to the account you have there. And each can be
reached with no key kept: as you are signed in, as the machine oath runs on,
or by a program that prints access. `oath setup`, or `oath model add` beside
what you have, asks for all of it: choose the provider, then how oath gets
access. This page is what to have ready, and the same by flags. Claude at
Anthropic itself has [a page of its own](anthropic-without-a-key.md).

Two things are answered apart. **Where** a call goes is the deployment's
`endpoint`, in `models.toml`. **Who** is calling is its credential, in
`credentials.toml`. oath knows each cloud's addresses and speaks to each as
it asks.

## Where

| The models | Where they run | `endpoint` | A model's name there |
| --- | --- | --- | --- |
| Claude | Amazon Bedrock | `https://bedrock-runtime.<region>.amazonaws.com/model` | `global.anthropic.claude-opus-5-5`; `us.`, `eu.`, `jp.` or `au.` in place of `global.` keeps it there, for a tenth more |
| Claude, but for the newest | Amazon Bedrock's newer endpoint | `https://bedrock-mantle.<region>.api.aws/anthropic/v1/messages` | `anthropic.claude-opus-5-5` |
| Claude | Claude Platform on AWS, run by Anthropic | `https://aws-external-anthropic.<region>.api.aws/v1/messages`, and `workspace` | Anthropic's own |
| Claude | Google Cloud, run by Google | `https://aiplatform.googleapis.com/v1/projects/<project>/locations/global/publishers/anthropic/models` | Anthropic's own |
| Claude | Google Cloud, run by Anthropic | `https://claude.googleapis.com/v1/projects/<project>/locations/global/workspaces/<workspace>/invoke/v1/messages` | Anthropic's own |
| Claude | Microsoft Foundry | `https://<resource>.services.ai.azure.com/anthropic/v1/messages` | the name you gave its deployment |
| Gemini | Google Cloud | `https://aiplatform.googleapis.com/v1/projects/<project>/locations/global/interactions` | Google's own |
| OpenAI's | Amazon Bedrock | `https://bedrock-runtime.<region>.amazonaws.com/openai/v1/responses` | `global.openai.gpt-6.1-terra` |
| OpenAI's | Amazon Bedrock's newer endpoint | `https://bedrock-mantle.<region>.api.aws/openai/v1/responses`, or `/v1/responses` for its open models | `openai.gpt-6.1-terra`, `openai.gpt-oss-120b` |
| OpenAI's | Microsoft Foundry or Azure OpenAI | `https://<resource>.openai.azure.com/openai/v1/responses` | the name you gave its deployment |

To keep calls on Google Cloud in the United States or the European Union, both
the host and the location change: `aiplatform.us.rep.googleapis.com` with
`locations/us`, or `eu` in both places. At Microsoft it is the type of the
deployment you make there, `US Data Zone Standard`. `inference_geo` is
Anthropic's own and is refused where a cloud would not follow it, as `speed` is
where a cloud has one speed; at Microsoft the faster one is a deployment of its
own, of a model whose name ends in `-fast`.

Claude Platform on AWS asks which workspace a call is made in: `--workspace
wrkspc_...`, which Amazon's console shows.

Some models answer only once you have accepted something at the cloud, and
oath tells you what it knows of before it writes anything. Claude Opus 5.6
is one: on Google's own service you turn on data sharing for the project,
which gives Anthropic access to what you send it, and on Amazon the account
lets what is sent be kept for 30 days. Gemini Neon is served on Google Cloud
to customers Google has verified.

A cloud may ask its own price. Setup writes the model's maker's, a tenth more
where a call is kept to a region: change `pricing` where you pay another.

## Who

**Amazon**, as its own `aws` program knows you: a sign-in, a profile, a role or
the machine's own. oath runs it for a session, signs each request with that
session, and sends neither your secret key nor anything that would work twice.

```sh
oath model add anthropic global.anthropic.claude-opus-5-5 --yes --deployment bedrock \
  --endpoint https://bedrock-runtime.us-east-1.amazonaws.com/model \
  --aws-credentials-command aws configure export-credentials --profile work --format process
```

Any program that prints the same JSON (`credential_process`) will do. Name the
variables it needs with `--keep-variable`: in a container, for example,
`AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`. A key made in Bedrock's console
works too, kept as any key is.

**Google**, by Google's own credentials, with or without `gcloud` on the
machine:

```sh
gcloud auth application-default login
oath model add google gemini-4-carbon --yes --deployment vertex \
  --endpoint https://aiplatform.googleapis.com/v1/projects/my-project/locations/global/interactions \
  --google-credentials default
```

`default` is what that sign-in keeps. `machine` is the identity of the machine
itself, in Google's cloud. A path is a service account's key or a federation's
file; setup shows whose it is and every address in it before it uses it.
`--impersonate name@project.iam.gserviceaccount.com` has any of them stand in for a
service account. oath sends what proves you to Google's own addresses, whatever
such a file says, and runs nothing a file names: where a federation's file
names a program, give the program as `--identity-token-command`.

**Microsoft**, by the resource's key, or as `az` knows you:

```sh
oath model add anthropic claude-opus-5-5 --yes --deployment foundry \
  --endpoint https://my-resource.services.ai.azure.com/anthropic/v1/messages \
  --access-token-command "$(command -v az)" account get-access-token \
    --resource https://ai.azure.com --output json
```

**OpenAI, with the identity your cloud, cluster or CI gives a machine.** An
owner of your organization sets it up in OpenAI's settings, under workload
identity, and gives you two ids. The identity token's audience is
`https://api.openai.com/v1`, and it comes from the same places as [for
Anthropic](anthropic-without-a-key.md#federation). A project kept to a region is
at `--endpoint https://us.api.openai.com/v1/responses`, or `eu.`.

```sh
oath setup --provider openai --model gpt-6.1-terra --yes \
  --identity-provider idp_... --service-account sa_... \
  --identity-token-file /var/run/secrets/tokens/token
```

**Any address at all**, a company's gateway for one, by a program that prints an
access token: `--endpoint` and `--access-token-command`. It may print the token
alone, or JSON with `access_token` and when it ends (`expires_in`), which has
oath run it less often. The token goes to the address you wrote for that
deployment and nowhere else, by HTTPS or on this machine alone.

## A key several people use

- `headers` in a deployment goes with every request. For OpenAI,
  `headers = { OpenAI-Organization = "org_...", OpenAI-Project = "proj_..." }`
  says who pays. A gateway or a guardrail has names of its own. It never
  holds a credential: oath refuses one there. Set up again at another address, a
  deployment leaves its `headers` behind.
- `identify = true` has each call to OpenAI or Anthropic say which person it is
  for, by a name this machine made up and nobody can trace back to you, so
  that what one person does need not stop everybody. It is off unless you turn it
  on.

## What oath does with it

What a sign-in or an identity token buys is kept in your keyring, or in
`~/.local/state/oath/workload/` where there is none, readable by you alone. What
a program prints and what a machine is given are kept in memory. All of it is
renewed before it runs out, and had again at once where a provider says it no
longer holds. None of it is in a log, a record or a backup. No session works in
a folder that holds a credential file or a program named here. The programs run
as you, outside the sandbox, as [the other page](anthropic-without-a-key.md#what-oath-does-with-it)
says.

`oath model key status` says who each deployment calls as. `oath doctor
--environment` says when a file or a program is not there. `oath model probe
<deployment>` tries the whole. When a call is refused because this machine's
clock is wrong, oath says by how much.
