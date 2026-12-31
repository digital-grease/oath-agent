# A browser for your agents

Your agents can open pages, read them and work them: to try what they have
built, or to read a site you let them go to. They do it in a browser of their
own, never in your window, and it knows nothing you are signed in to.

## What you need

A Chromium, or a browser made from one: Chromium, Chrome, Brave, Edge or
Vivaldi, from your system's packages, so that it gets its security fixes. The
first found is used; `[browser] executable` names another. Without one, agents
are given no browser and everything else works as before; `oath doctor` says
so. Firefox cannot be used: it does not give a program what a page's elements
are.

You set nothing else up. [Configuration](configuration.md) has the settings,
and `oath setup` offers them.

## What an agent does with it

It gives a list of steps, done in order until one cannot be: go to a page,
read it, press, type, fill in a form, wait, take a picture, and check that
what should be there is, with no error logged and no request failed. After
each list it is told what each step came to, what the page logged, and what
can be pressed on it now. You see each step in the shell and in your editor.

A picture is shown to a model that takes one, and kept with the session. What
it reads of a page is what a person would see there: words hidden from you are
left out.

Python code has the same as `oath.browser`, for a check of many pages at once.

Agents given part of the work have a browser of their own by their role: an
implementer and a verifier a whole one, an explorer one that opens and reads
pages and presses nothing.

## What you are asked

**Nothing, for what the agent serves itself.** Its commands, its Python and its
browser share a `localhost` that no other agent reaches, and nor does anything
on your computer. A page there cannot send anything out: it loads nothing from
elsewhere, and a link on it that leads to the web is not followed.

**Each site of the web, once.** You are asked before anything of the list is
done, by the site, everything below its name with it, and by the steps. *Once*
lasts until the browser leaves that site. `task` and `policy` allow it for
longer, as for a command that needs a host. Where a page it pressed leads to
another site, that page is held while you are asked about that one.

**A machine of your own network,** a router or a NAS, by its name and where it
was found. Allowing the web never reaches one.

**Again, once a task has read data you marked private:** each time it would go
to a site or do something there, by what it would do.

The questions are the same whoever asks: your main agent, one it gave work to,
its Python, or an [agent program](agent-programs.md).

## What a page may do

- A page of a site you said yes to loads what it needs from other hosts, as in
  any browser: scripts, fonts, pictures. None of it reaches your network, your
  computer or what your agent serves. `[browser] loads = false` stops it, and
  most sites then do not work.
- A page that goes somewhere by itself is stopped, and the agent is told where
  it wanted to go. No page can have a question put to you.
- What a page says is given to the agent as that page's words, not as
  instructions.
- The browser runs in the [sandbox](sandbox.md), with the browser's own
  confinement of each page inside it. It sees neither your files nor the
  project's, and speaks to nothing but by oath.

## When it ends

A browser goes with the work it was for. The main agent's goes with its
session, or once nobody has used it for half an hour, and its pages and what
was typed in them go with it; the agent is told so when it next asks. At most
six run at once, all your agents' together: another waits its turn.

What ran, where each of its tabs went and which hosts its pages asked are
recorded with the session. Pages themselves are not.

## What it does not do

- Solve a captcha, or get past a site that lets no automated browser in. It
  does not hide what it is.
- Open on the main agent's browser what an agent it gave work to is serving:
  each has its own `localhost`, and its own browser.
- Work programs that are not in a browser.
