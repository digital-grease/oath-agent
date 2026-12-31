# Searching the web

Your agent can search the web for what it does not know, or for what may have
changed since its model was trained: a version, a price, the words of an
error, what a project's own pages say. It is given numbered pages with their
addresses and what they say, and what it tells you from one ends with a link
to it.

## Who searches

`oath setup --search` asks, and shows what each costs:

| Who | Whichever model you use | What it costs | Who is given the words |
|---|---|---|---|
| the model that answers you | no: Anthropic's and OpenAI's, by a key or a ChatGPT plan | $10 for 1,000 searches, and what the model reads of them; or your plan | its provider, as with everything you say to it |
| a smaller model named for it | yes | the same searches, less for what it reads | that provider |
| Tavily or Exa | yes | what your plan with them says | that service. By its terms Tavily may keep your words and train on them |
| SearXNG, a server of your own | yes | nothing | your server, and the search engines it asks |

Unless you choose, the model that answers you searches where its provider can.
Models at Amazon Bedrock have no search. Google's own cannot be used here: its
terms let only the person who asked see what it finds, and not a program that
works on with it. Models through Azure, and through a gateway, search only
where you name one for it, since Azure sends the words outside what its
agreement covers.

To name a model for it yourself, give its deployment in `models.toml`
`workloads = ["WEB_SEARCH"]`, or run
`oath model add anthropic claude-haiku-5-5 --set deployment.workloads=WEB_SEARCH`.

Without a question asked:

```sh
echo "$TAVILY_KEY" | oath setup --search --set search.by=tavily --key-stdin --yes
oath setup --search --yes --set search.by=searxng --set search.address=http://127.0.0.1:8080
```

A SearXNG server must allow the `json` format: `search.formats` in its
`settings.yml`. One on another machine of your network, by plain HTTP, needs
`local_network = true`. Where it asks who calls, setup keeps the key, or the name
and password, that you give it.

## What you are asked

The first time a task would search, you are asked, by the words that would go,
who gets them and what it may cost. `task` allows every search of that task,
and of the workers it is given to; `policy` allows them from then on, for the
one who searches now and for nobody else. A file of [rules](configuration.md)
may say it too:

```toml
[[rule]]
effect = "allow"
capability = "web.search"
search = "tavily"            # or "exa", "searxng", "deployment:<its name>"
```

`effect = "deny"` keeps every agent from searching, and
`[search] by = "off"` takes the tool away.

You are asked again, whatever you allowed before, once a task has read a file
or a value that may be a secret, or data you marked private; and in a session
you keep to this computer, where only a SearXNG of yours is asked at all.

Only the words of the search are sent, and the sites it is kept to or out of:
a line of at most 400 characters and a few names, all of it shown to you when
you are asked, and none of it anything that looks like it holds a key. Nothing
else of your session goes with them.

## What your agent reads

A service's pages come as it gives them. Where a model searches, what your
agent reads of a page is that model's account of it, each statement with the
page it gives for it, and marked where it gives none; Anthropic never says what
stands on a page, OpenAI does where it can. So oath remembers nothing it was
told this way as something it saw.

An answer that takes something from a page names it. Under the answer stands
the page's title, whose it is and a link, and `(not checked)` where the words
said to stand there were not among those the search was given. A page no search
found is said to be so.

A page is found and not opened. To read one, your agent asks to reach its site
with a command, as for any other.

## How much

`[search] searches` is how many searches a model may make for one question,
three unless you say, up to ten. `country`, `region`, `city` and `timezone` say
where you are, for what is found near you: they go to whoever searches.

What a search costs is counted with its turn's, by the deployment's `pricing`
(`search`, for a thousand, is $10 unless you say), and one that could pass
`[turn] max_cost` is not made. One that fails is not sent to anybody else.
