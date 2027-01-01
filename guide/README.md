# The oath guide

How to install oath, set it up and use it day to day.

1. [Install](install.md): what the machine needs, `just install`, release
   binaries, the user service and uninstalling.
2. [First run](first-run.md): `oath setup` for Anthropic, a ChatGPT plan,
   a Gemini key, an OpenAI key or an OpenAI-compatible server, and every setting oath has.
3. [Anthropic with no API key](anthropic-without-a-key.md): workload
   identity federation, and signing in with your browser.
4. [Models through a cloud, and with no API key](clouds.md): Amazon,
   Google Cloud, Microsoft Foundry, and OpenAI with no key.
5. [Configuration](configuration.md): every file oath reads, every key,
   its default and its layers, and where an error says it is.
6. [The shell](shell.md): the full-screen client, its keys and commands.
7. [Your editor](editor.md): Neovim through ACP, and Fresh.
8. [Pictures, documents and recordings](files.md): what an agent can look
   at, and what of it leaves your computer.
9. [Searching the web](web-search.md): who searches for your agents, what you
   are asked, and what each costs.
10. [A browser for your agents](browser.md): what they do in it, what you are
   asked, and what a page may do.
11. [Agent programs as workers](agent-programs.md): giving tasks to
   Antigravity, on the plan you have, or to any other agent you run.
12. [Models on your own machine](local-models.md): Ollama, LM Studio,
   llama.cpp, vLLM, and how much of a prompt they read.
13. [The sandbox](sandbox.md): what an agent's commands can see, your
   toolchain, kernels, and answering what they ask.
14. [Data](data.md): every place oath writes, backup, restore and
   uninstall.
15. [Headless use](headless.md): exit codes, JSON lines, `--no-wait` and
   standard input.
16. [Troubleshooting](troubleshooting.md): where every file lives, what
   doctor finds and what each provider failure means.
17. [Common questions](questions.md): short answers, in the words people ask
   in.

An installed oath has all of it: `oath guide` lists the pages, and `oath guide
--find <words>` says where something is said.

Commented copies of every configuration file are in
[`examples/`](../examples/README.md).
