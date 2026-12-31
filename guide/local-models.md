# Models on your own machine

oath works with any server that speaks OpenAI's Chat Completions format or
its Responses API: Ollama, LM Studio, llama.cpp's server, vLLM and others,
on this machine or on your network.

```sh
oath setup --provider compatible        # or `oath model add compatible` beside what you have
```

Give the server's address, `http://127.0.0.1:11434` for Ollama,
`http://127.0.0.1:1234` for LM Studio. Plain HTTP goes to this machine, or
to your own network once you say the server is there, and nowhere else.
oath asks the server what it has, and drafts what the server says of each
model: how much it reads at once, whether it sees pictures, whether it calls
tools and the levels it thinks at. An agent needs a model that calls tools.

## How much it reads at once

An agent's policy, tools and files take room. **64,000 tokens or more** is
what an agent's work wants. A server often serves far less than its model
could read, to save your graphics card's memory, and cuts what is past it
without a word. So setup asks the server what it serves now:

- **Ollama** picks by the memory your card has: 4,096 tokens under 24 GiB. Setup
  has it load the model and tell. Where that is too little, setup offers to make a
  model there from the one you chose that reads more, named
  `<model>:oath-64000`. `ollama rm` takes it away. Or raise it for every
  model: start Ollama with `OLLAMA_CONTEXT_LENGTH=64000`.
- **LM Studio** loads a model with the length set for it. Setup offers to load it
  with more, which holds until the model is unloaded; to keep it, set the same
  context length for the model in LM Studio.
- **llama.cpp's server** takes `--ctx-size 64000` as it starts.
- **vLLM** takes `--max-model-len 64000` as it starts.

A model that reads more takes more memory, and a card with too little of it
runs part of the model on the processor, slower. `oath doctor --deployments`
says when a server reads less than your entry in `models.toml` says it does.

## What a request carries besides

Some models want a sampler's settings or a template's switches from their
maker's page. `request` in the deployment's entry is sent with every request:

```toml
[deployments.compatible.request]
temperature = 0.6
top_p = 0.95
top_k = 20
chat_template_kwargs = { enable_thinking = true }
```

What the server takes is its own: vLLM takes all of these, Ollama's
compatible address takes `temperature`, `top_p` and `seed` and no others of
these. What oath sets itself (the model, the messages, the tools, how it
streams, how long an answer may be, how hard the model thinks) is refused
there and has settings of its own.

## Which way it is spoken to

By default oath speaks Chat Completions, which every one of these servers
has. Give an address that ends in `/v1/responses` and it speaks the Responses
API instead, which Ollama, LM Studio, llama.cpp and vLLM serve too, and
which has a place of its own for a model's reasoning. Either way a model's
reasoning goes back to it with the calls it led to, for the rest of the
turn, as long as the server takes it. If a model loses its way after its
first tool call on one, try the other: `oath model probe <deployment>` checks what works.

A model that thinks unless told not to is told not to when you set the
level to `off`.
