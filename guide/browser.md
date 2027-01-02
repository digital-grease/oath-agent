# A browser for your agents

Your agents can open pages, read them and work them: to try what they have
built, or to read a site you let them go to. They do it in a browser of their
own, never in your window, and it knows nothing you are signed in to unless you
[sign in to a site for it](#where-you-are-signed-in). You can
[watch it and take it over](#watching-it-and-taking-it-over) at any time.

## What you need

A Chromium, or a browser made from one: Chromium, Chrome, Brave, Edge or
Vivaldi, from your system's packages, as a Flatpak or as a snap, so that it gets
its security fixes. The first found is used, one of your system's packages before
the others; `[browser] executable` names another. Without one, agents are given
no browser and everything else works as before. `oath doctor` says so, and starts
the one it finds to see that it works. Firefox cannot be used: it does not give a
program what a page's elements are.

You set nothing else up, but [on Ubuntu](#on-ubuntu). [Configuration](configuration.md)
has the settings, and `oath setup` offers them.

### On Ubuntu

A browser keeps each page in a sandbox of its own, inside the one oath runs it
in. Ubuntu lets bubblewrap make a sandbox and holds every program in one from
making another, so there your agents' browser does not start until you let it.
Only root can change that rule, so oath prints what does and runs nothing:

```text
oath browser allow
oath browser allow | sudo sh
```

The first shows you the script, the second runs it. It is the same for every
browser, so it is done once, whichever you have and whatever you change to. It
adds four lines to `/etc/apparmor.d/local/bwrap-userns-restrict`, the file Ubuntu
leaves for your own additions, and has AppArmor read them. They name four paths
that are there only inside oath's sandboxes, where it puts the browser and what
starts it. Everything else is held as before: each program an agent runs, and
each one in another program's sandbox.

What it gives away: a program of yours that is in no sandbox could have
bubblewrap start it at such a path, and would then have what Ubuntu keeps from
it, a sandbox of its own making. Where Chrome is installed a program can have
that already, through the exception Ubuntu itself makes for Chrome.

If you name a browser as `[browser] executable`, name its own program. A starter
that came with it is taken for the browser it starts, but a script of your own is
run as it is, and what it starts is held.

`oath browser allow --remove | sudo sh` takes the lines away. Deleting them by
hand is not enough, since AppArmor may go on with what it read before.

This is the same on Ubuntu 24.04 once bubblewrap has the rule later versions
come with ([Install](install.md#on-ubuntu)), and is needed on no system without
one: there `oath browser allow` says that there is nothing to let.

## What an agent does with it

It gives a list of steps, done in order until one cannot be: go to a page,
read it, press, type, fill in a form, wait, take a picture, and check that
what should be there is, with no error logged and no request failed. It can
name what it presses as you would, *the button "Save"*. After each list it is
told what each step came to, what the page logged, and what came into view. You
see each step in the shell and in your editor.

A picture is shown to a model that takes one, and kept with the session. What
it reads of a page is what a person would see there: words hidden from you are
left out.

For a page it is making, it can also:

- open a file of your project as a page, with nothing served. One that looks like
  it holds a secret is asked about, as when it reads one;
- run a script in the page and read what it comes to, and try a browser extension
  of your project's;
- see it as another device has it: another size, a phone's, dark, another
  language and time zone, slow or offline, with a camera and a microphone given
  from files;
- open it as a second person, who shares no cookies with the first, or as somebody
  who was never there;
- open it with answers of its own in place of a server's: an error, a slow one, one
  that is not built yet;
- have it looked over for what keeps people out of it, colours too faint to read or
  a picture with no words for it, and for what makes it slow to come up;
- keep the page as a PDF or a picture, film what it does, and record what makes
  it slow. What it keeps goes to the session's artifacts and to the agent's
  `/tmp`, and into your project only as its commands put it there.

A check it makes with `expect` of a page it serves counts as a test that ran: a
worker that verifies another's change can rest its verdict on it.

Python code has the same as `oath.browser`, for a check of many pages at once.

Agents given part of the work have a browser of their own by their role: an
implementer and a verifier a whole one, an explorer one that opens and reads
pages and presses nothing.

## What you are asked

**Nothing, for what the agent serves itself.** Its commands, its Python and its
browser share a `localhost` that no other agent reaches, and nor does anything
on your computer.

**Whom such a page asks, once.** A page the agent serves may want a font, a
script or an interface of the web, or lead there. It waits while you are asked,
by the hosts it wants. Say yes and its pages may ask those for as long as that
browser runs, and could send them anything the page is given. Say no and it does
without: your agent is told that you did not let it, and that nothing is broken.

**Each site of the web, once.** You are asked before anything of the list is
done, by the site, everything below its name with it, and by the steps. *Once*
lasts until the browser leaves that site. `task` and `policy` allow it for
longer, as for a command that needs a host. Where a page it pressed leads to
another site, that page is held while you are asked about that one.

**What a page of the web would change,** once your agent has pressed or typed
something on it: a post, an order, a message, whatever the page sends that is not
plain reading. You are asked before it is sent, by what was pressed, where it
goes and what it says. What looks like a password or a token is named and not
shown. What a page reports by itself of whoever reads it, to those it already
reports to, is not asked about, as in your own browser. What it would report to its
own site or to a new one without waiting for an answer is not sent, and your agent
is told so. *For the session* lets that site's changes through from then on.

The page stays while you decide, though your agent, or the page itself, was about to
go elsewhere or to close it: a yes still sends what you were shown, and then it goes
on. What a page sends in the moment it goes, when no answer could reach it, is not
sent, and your agent is told. What your agent was doing is then finished: words it
was typing are typed whole, and it is told where a step could not be.

A no is to the same thing for as long as that step lasts, though the page tries it
again, and after a second one nothing more is asked in it. Stopping the work while
you are asked is no answer: nothing is sent, and you are asked again if it is wanted
again.

**A machine of your own network,** a router or a NAS, by its name and where it
was found. Allowing the web never reaches one. Where it shows a certificate it
made itself, you are asked once more, with the certificate's SHA-256 to compare
with what the machine says of itself; that one alone is taken there from then on. At
a site of the web such a certificate is never taken. Your own machines open in a
browser apart from the one for the web, as what your agent serves does, so no page of
the web reaches one, or takes your agent there. A page of the web that one of them
shows within its own is left out, and your agent is told.

**Again, once a task has read data you marked private:** each time it would go
to a site or do something there, by what it would do.

The questions are the same whoever asks: your main agent, one it gave work to,
its Python, or an [agent program](agent-programs.md).

## Where you are signed in

```sh
oath browser sign-in example.com
```

A window of your browser opens, with a profile of its own. You sign in there as
you would anywhere, with your passkey or your phone too, and no agent is there.
Press Enter in the terminal or close the window when you are done. You are then
told every name your sign-in is sent to, and asked about each other site you went
by on the way: yours at that one is kept only if you say so. The window's profile
is deleted. What is kept is sealed in a file, with a key in your keyring.

On a machine with no screen the sign-in is on a page that opens in your browser,
and the terminal says how to bring it to the computer you are at. A passkey does
not answer there. `--by-page` does the same where there is a screen.

Your agents are then offered that site. When one wants to go there as you:

- **You are asked, for a session at most.** What it reads there goes to its model,
  the pictures it takes of a page and the files it is given there too.
- **It goes there and nowhere else,** in a browser of its own. One browser at a time
  is signed in at a site.
- **Each change is put to you before it is sent,** as at any site, and here also what
  the page sends by itself, and a line it would keep open.
- **With a password or a card's number filled in on the page you are asked every
  time,** whatever you said before.
- **It runs no script there** and is shown nothing that could hold the sign-in itself.
- From then on the task holds your private data: anything it would send elsewhere is
  asked about.

A link that changes something when it is merely opened, a sign-out or an unsubscribe,
looks like any other link, and is not asked about.

`oath browser sites` lists where you are signed in, and `oath browser sign-out
example.com` forgets one. The site may still show it among your sessions until you
end it there.

## Watching it, and taking it over

`:browser` in the shell, `/browser` in your editor or `oath browser` in a terminal
opens a page in your own browser that shows your agent's, live, with the real
address of what it is at.

**Take over** gives it to you: your mouse and your keyboard, for a captcha, a
sign-in or a look around, and a file of yours if the page asks for one. Your agent
waits meanwhile, and nothing you do is asked about. **Give it back** and it goes on.
It is told that you had it and where it is now, not what was done, logged or sent.
**Stop this browser** ends it, and your agent is told to ask before it opens another.

If you type anything at a site of the web, that browser is yours there from then on.
You are told so before the first key. Given back, your agent works it on the terms
above: at that site alone, no scripts, and each change put to you. If you typed
nothing but the site keeps something new of whoever is there, as after a code you
scanned with your phone, you are asked as you give it back whether that is yours.

Where a server asks for a name and a password in a box of the browser's own, you are
shown it once you have taken over. Your agent is told neither. For a server of its
own it opens the page with them: `http://name:password@localhost:3000`.

The page is served to your browser alone, on this computer, at an address that works
once. It works with an oath on another machine too.

## What a page may do

- A page of a site you said yes to loads what it needs from other hosts, as in
  any browser: scripts, fonts, pictures. None of it reaches your network, your
  computer or what your agent serves. `[browser] loads = false` stops it, and
  most sites then do not work.
- A page that goes somewhere by itself is stopped, and the agent is told where
  it wanted to go. No page can have a question put to you.
- Once the agent has run a script in a page of the web, that browser loads from no
  host it had not already used, until the page is closed: a script could otherwise
  send what it finds anywhere.
- A machine of your network is asked for things by its own pages alone, not by a page
  of the web in another tab.
- A page of the web that your agent's own page leads to, a payment's for one, asks
  nothing of what your agent serves. While one is open beside it, and for ten seconds
  after, only what the browser shows to be asked by the agent's own page is let. A
  page of its own that hides its address (`Referrer-Policy: no-referrer`) may then
  have a few things refused: the first a worker asks for, and what a window asks for
  that it opened empty. Your agent is told of each.
- No page pays by the browser's own payment window, as some do for Google Pay: the
  browser would ask an address of the page's choosing by itself, where nothing of
  oath's hears it. Such pages offer their form.
- What a page says is given to the agent as that page's words, not as
  instructions.
- The browser runs in the [sandbox](sandbox.md), with the browser's own
  confinement of each page inside it. It sees neither your files nor the
  project's, and speaks to nothing but by oath.

## When it ends

A browser goes with the work it was for. The main agent's goes with its
session, or once nobody has used it for half an hour, and its pages and what
was typed in them go with it; the agent is told so, and why, when it next asks.

At most six run at once, all your agents' together. Another that is wanted then
takes the place of the one longest unused, if nobody used that for a minute and
you have not taken it over, and else waits up to two minutes for one to be done.
`[browser] max` and `idle_minutes` change the six and the half hour.

What ran, where each of its tabs went and which hosts its pages asked are
recorded with the session. Pages themselves are not.

## What it does not do

- Solve a captcha, or get past a site that lets no automated browser in. It
  does not hide what it is. You can take it over for a captcha.
- Open on the main agent's browser what an agent it gave work to is serving:
  each has its own `localhost`, and its own browser.
- Work programs that are not in a browser.
