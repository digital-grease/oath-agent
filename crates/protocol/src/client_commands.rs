//! Every command a client offers its person: one table.
//!
//! [`CLIENT_COMMANDS`] names each command a person types into a client,
//! its arguments and a line of help, and for each of the three clients,
//! the line shell, the full-screen client and the editor (whose available
//! commands are sent as ACP's), whether it offers the command and, where
//! it does not, why. The full-screen client's `:help` shows it beside its
//! keys, the line shell's `:help` prints the part it offers, the editor's
//! adapter sends the part the editor offers, and each client's parser is
//! held to it by a test, so a command added to one client and not to the
//! table, or to the table and to no parser, fails a test.
//!
//! A command is a method the protocol has, or a client's own (`:edit`,
//! `:copy file`): nothing crosses the wire for the table, and it grants
//! nothing.

/// Whether a client offers a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offered {
    /// It parses and runs it.
    Yes,
    /// It does not, and why: what a person uses there instead.
    No(&'static str),
}

impl Offered {
    /// Whether the client offers it.
    #[must_use]
    pub const fn yes(self) -> bool {
        matches!(self, Self::Yes)
    }
}

/// One command, as a person types it into a shell.
#[derive(Debug, Clone, Copy)]
pub struct ClientCommand {
    /// Its name as typed, with its sigil: `:cancel`, `:show approval`,
    /// `/mcp.<integration>.<prompt>`. A name of several words is one
    /// command, matched before a shorter name it begins with.
    pub name: &'static str,
    /// Other spellings a shell takes for it: `:q` for `:quit`.
    pub aliases: &'static [&'static str],
    /// What follows the name, as the help writes it; empty for none.
    pub arguments: &'static str,
    /// A line of help.
    pub help: &'static str,
    /// Whether the line shell offers it.
    pub line_shell: Offered,
    /// Whether the full-screen client offers it.
    pub client: Offered,
    /// Whether the editor offers it, as `/<name>` among ACP's available
    /// commands.
    pub editor: Offered,
    /// A line that is the command, for the tests holding each parser to
    /// the table.
    pub example: &'static str,
}

impl ClientCommand {
    /// Its name without its sigil, as ACP's available commands name it.
    #[must_use]
    pub fn bare(&self) -> &'static str {
        &self.name[1..]
    }

    /// Whether `line`, trimmed, is this command: its name or an alias,
    /// alone or followed by a space and its arguments. An MCP prompt's
    /// name stands for every `/mcp.` command.
    #[must_use]
    pub fn names(&self, line: &str) -> bool {
        let line = line.trim();
        if self.name.starts_with("/mcp.") {
            return line.starts_with("/mcp.");
        }
        std::iter::once(self.name)
            .chain(self.aliases.iter().copied())
            .any(|name| {
                line.strip_prefix(name)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace))
            })
    }
}

/// The command `line` is, if it is one: the entry whose name it begins
/// with, the longest name winning (`:undo list` before `:undo`, `:show
/// approval` before `:show`). `None` for a line that names none, which a
/// client reads as a prompt unless it begins with `:` and a letter.
#[must_use]
pub fn named(line: &str) -> Option<&'static ClientCommand> {
    CLIENT_COMMANDS
        .iter()
        .filter(|command| command.names(line))
        .max_by_key(|command| command.name.len())
}

/// Whether `line` reads as a command no client knows: `:` and a letter,
/// which a client refuses rather than sending as a prompt (a command is never
/// sent as a prompt, and a mistyped one is not either).
#[must_use]
pub fn unknown(line: &str) -> bool {
    let line = line.trim();
    named(line).is_none()
        && line
            .strip_prefix(':')
            .and_then(|rest| rest.chars().next())
            .is_some_and(|c| c.is_ascii_alphabetic())
}

const SHELL: Offered = Offered::Yes;
const CLIENT: Offered = Offered::Yes;
const EDITOR: Offered = Offered::Yes;
/// The full-screen client's own, which reads the person's keys and draws
/// the screen; the line shell reads a line per prompt.
const CLIENTS_OWN: Offered =
    Offered::No("the full-screen client's own: the line shell reads a line per prompt");
/// ACP gives the editor no place for it.
const NO_ACP: Offered = Offered::No("ACP has no place for it; the shell or `oath` shows it");

/// Every command a client offers, in the order `:help` lists them.
pub const CLIENT_COMMANDS: &[ClientCommand] = &[
    ClientCommand {
        name: ":help",
        aliases: &[],
        arguments: "",
        help: "list the commands, and in the full-screen client the keys",
        line_shell: SHELL,
        client: CLIENT,
        editor: Offered::No("the editor lists the commands it offers itself"),
        example: ":help",
    },
    ClientCommand {
        name: ":quit",
        aliases: &[":q"],
        arguments: "",
        help: "leave; the session goes on",
        line_shell: SHELL,
        client: CLIENT,
        editor: Offered::No("closing the editor's agent panel leaves the session going on"),
        example: ":quit",
    },
    ClientCommand {
        name: ":a",
        aliases: &[],
        arguments: "[<approval>] <d|o|t|s|p> [yes]",
        help: "answer the oldest pending approval, or the one named: deny, once, task, session \
               or policy; a policy answer, a standing rule, is sent only with yes",
        line_shell: SHELL,
        client: CLIENT,
        editor: Offered::No("the editor answers an approval in its own permission dialog"),
        example: ":a o",
    },
    ClientCommand {
        name: ":answer",
        aliases: &[],
        arguments: "<question> <words>",
        help: "answer the agent's question named with your words",
        line_shell: SHELL,
        client: CLIENT,
        editor: Offered::No("the editor's next prompt answers its agent's question"),
        example: ":answer 4f2a1c9b yes, the second one",
    },
    ClientCommand {
        name: ":drop",
        aliases: &[],
        arguments: "",
        help: "discard the prompt held while a question waits",
        line_shell: Offered::No(
            "the line shell holds no prompt: a line typed while a question waits is sent",
        ),
        client: CLIENT,
        editor: Offered::No("the editor holds no prompt"),
        example: ":drop",
    },
    ClientCommand {
        name: ":next",
        aliases: &[],
        arguments: "<words>",
        help: "keep a prompt for the next turn, once this one ends, rather than say it to the \
               turn at work, as a line alone does",
        line_shell: SHELL,
        client: CLIENT,
        editor: EDITOR,
        example: ":next and then the docs",
    },
    ClientCommand {
        name: ":now",
        aliases: &[],
        arguments: "<words>",
        help: "stop what the turn is writing or running and have it read this at once",
        line_shell: SHELL,
        client: CLIENT,
        editor: EDITOR,
        example: ":now not that file, the other one",
    },
    ClientCommand {
        name: ":show approval",
        aliases: &[],
        arguments: "<approval>",
        help: "show an approval whole, everything its call sends, as `oath approval show` does",
        line_shell: SHELL,
        client: CLIENT,
        editor: Offered::No("the editor's permission dialog shows the call"),
        example: ":show approval 4f2a1c9b",
    },
    ClientCommand {
        name: ":cancel",
        aliases: &[],
        arguments: "",
        help: "cancel the running turn, as `oath session cancel` does",
        line_shell: SHELL,
        client: CLIENT,
        editor: Offered::No("the editor cancels a turn with its own stop"),
        example: ":cancel",
    },
    ClientCommand {
        name: ":pause",
        aliases: &[],
        arguments: "",
        help: "pause the session: its turn stops at the next step, until `:resume`",
        line_shell: SHELL,
        client: CLIENT,
        editor: EDITOR,
        example: ":pause",
    },
    ClientCommand {
        name: ":resume",
        aliases: &[],
        arguments: "",
        help: "resume a paused session, or continue a task the daemon held for you",
        line_shell: SHELL,
        client: CLIENT,
        editor: EDITOR,
        example: ":resume",
    },
    ClientCommand {
        name: ":status",
        aliases: &[],
        arguments: "",
        help: "the session's state, route, pending questions, processes, usage and context",
        line_shell: SHELL,
        client: CLIENT,
        editor: EDITOR,
        example: ":status",
    },
    ClientCommand {
        name: ":usage",
        aliases: &[],
        arguments: "",
        help: "the session's tokens and calls so far",
        line_shell: SHELL,
        client: CLIENT,
        editor: EDITOR,
        example: ":usage",
    },
    ClientCommand {
        name: ":context",
        aliases: &[],
        arguments: "",
        help: "the latest context budget, as `oath context budget` shows it",
        line_shell: SHELL,
        client: CLIENT,
        editor: EDITOR,
        example: ":context",
    },
    ClientCommand {
        name: ":attach",
        aliases: &[],
        arguments: "[<path>]",
        help: "give a file with your next message, read as you from anywhere you can: a picture, \
               a document, a sheet, a recording; with no path, the picture on the clipboard",
        line_shell: SHELL,
        client: CLIENT,
        editor: Offered::No("the editor attaches files with its own controls"),
        example: ":attach ~/Downloads/report.pdf",
    },
    ClientCommand {
        name: ":detach",
        aliases: &[],
        arguments: "[<name>]",
        help: "leave out a file `:attach` gave, or every one with none named",
        line_shell: SHELL,
        client: CLIENT,
        editor: Offered::No("the editor removes files with its own controls"),
        example: ":detach report.pdf",
    },
    ClientCommand {
        name: ":pin",
        aliases: &[],
        arguments: "[<model>]",
        help: "hold the session's routing to a model `models.toml` declares; with none named, \
               the models it can be pinned to, to pick from in the full-screen client",
        line_shell: SHELL,
        client: CLIENT,
        editor: Offered::No("the editor pins a model with its own model option"),
        example: ":pin box",
    },
    ClientCommand {
        name: ":unpin",
        aliases: &[],
        arguments: "",
        help: "let the session's routing choose again",
        line_shell: SHELL,
        client: CLIENT,
        editor: Offered::No("the editor pins a model with its own model option"),
        example: ":unpin",
    },
    ClientCommand {
        name: ":reasoning",
        aliases: &[":effort"],
        arguments: "[<level>|default]",
        help: "how hard the session's turns think, from the next model call: off, minimal, \
               low, medium, high, xhigh or max, the nearest a model offers where it lacks it; \
               `default` for the host's; with none named, the level now, and in the \
               full-screen client the levels to pick from",
        line_shell: SHELL,
        client: CLIENT,
        editor: Offered::No("the editor sets it with its own reasoning option"),
        example: ":reasoning high",
    },
    ClientCommand {
        name: ":speed",
        aliases: &[],
        arguments: "[<speed>|default]",
        help: "how fast the session's calls are served, from the next: standard, fast at about \
               twice the price, or ultrafast, OpenAI's fastest, at up to six times it; `default` \
               for each deployment's own; with none named, the speed now, and in the full-screen \
               client the speeds to pick from",
        line_shell: SHELL,
        client: CLIENT,
        editor: Offered::No("the editor sets it with its own speed option"),
        example: ":speed fast",
    },
    ClientCommand {
        name: ":title",
        aliases: &[],
        arguments: "[<words>|default]",
        help: "what the session is called in every list of sessions; with words, what you call it \
               from now on, whatever its agent does; `default` for its agent's own title again",
        line_shell: SHELL,
        client: CLIENT,
        editor: EDITOR,
        example: ":title the sign-in's timeouts",
    },
    ClientCommand {
        name: ":fork",
        aliases: &[],
        arguments: "",
        help: "a new session that goes on from where this one is, beside it: each goes its own way",
        line_shell: SHELL,
        client: CLIENT,
        editor: EDITOR,
        example: ":fork",
    },
    ClientCommand {
        name: ":archive",
        aliases: &[],
        arguments: "",
        help: "put the session away: it takes no more prompts and is left out of the lists until \
               `oath session unarchive` brings it back",
        line_shell: SHELL,
        client: CLIENT,
        editor: EDITOR,
        example: ":archive",
    },
    ClientCommand {
        name: ":sessions",
        aliases: &[],
        arguments: "",
        help: "list this folder's sessions",
        line_shell: SHELL,
        client: CLIENT,
        editor: Offered::No("the editor lists sessions itself"),
        example: ":sessions",
    },
    ClientCommand {
        name: ":new",
        aliases: &[],
        arguments: "",
        help: "leave this session, going on, for a new one in this folder that your next \
               prompt starts",
        line_shell: SHELL,
        client: CLIENT,
        editor: Offered::No("the editor starts a new session itself"),
        example: ":new",
    },
    ClientCommand {
        name: ":verbose",
        aliases: &[],
        arguments: "",
        help: "show each frame raw as well, on and off",
        line_shell: SHELL,
        client: CLIENT,
        editor: NO_ACP,
        example: ":verbose",
    },
    ClientCommand {
        name: ":thinking",
        aliases: &[],
        arguments: "",
        help: "show what a model says as it works, and its thinking, on and off",
        line_shell: SHELL,
        client: CLIENT,
        editor: Offered::No("the editor shows an agent's thoughts its own way"),
        example: ":thinking",
    },
    ClientCommand {
        name: ":signin",
        aliases: &[],
        arguments: "[<integration>]",
        help: "sign in to the MCP server a call waits on, printing the address to open",
        line_shell: SHELL,
        client: CLIENT,
        editor: Offered::No("the editor asks for a sign-in in its own permission dialog"),
        example: ":signin",
    },
    ClientCommand {
        name: ":decline",
        aliases: &[],
        arguments: "[<integration>|<question>]",
        help: "say you would rather not answer what your agent asked, or decline the sign-in a call waits on",
        line_shell: SHELL,
        client: CLIENT,
        editor: Offered::No("the editor asks for each in a dialog of its own"),
        example: ":decline",
    },
    ClientCommand {
        name: ":show",
        aliases: &[],
        arguments: "<path>",
        help: "show an instruction file an agent may have changed, as the host read it",
        line_shell: SHELL,
        client: CLIENT,
        editor: Offered::No("`oath instructions show` shows it"),
        example: ":show AGENTS.md",
    },
    ClientCommand {
        name: ":accept",
        aliases: &[],
        arguments: "<path>",
        help: "accept the instruction file `:show` showed, as it showed it",
        line_shell: SHELL,
        client: CLIENT,
        editor: Offered::No("`oath instructions accept` accepts it"),
        example: ":accept AGENTS.md",
    },
    ClientCommand {
        name: ":undo",
        aliases: &[],
        arguments: "[<turn> | before <turn>]",
        help: "show the plan of undoing the latest turn, or the one named and every later one",
        line_shell: SHELL,
        client: CLIENT,
        editor: EDITOR,
        example: ":undo #3",
    },
    ClientCommand {
        name: ":undo list",
        aliases: &[],
        arguments: "",
        help: "the session's history as undo sees it",
        line_shell: SHELL,
        client: CLIENT,
        editor: Offered::No("`oath session restore-points` lists it"),
        example: ":undo list",
    },
    ClientCommand {
        name: ":redo",
        aliases: &[],
        arguments: "",
        help: "show the plan of redoing the latest undo",
        line_shell: SHELL,
        client: CLIENT,
        editor: EDITOR,
        example: ":redo",
    },
    ClientCommand {
        name: ":restore",
        aliases: &[],
        arguments: "",
        help: "make the plan the shell printed last",
        line_shell: SHELL,
        client: CLIENT,
        editor: Offered::No("the editor makes a plan from its own permission dialog"),
        example: ":restore",
    },
    ClientCommand {
        name: ":publish",
        aliases: &[],
        arguments: "<change set>",
        help: "publish one of the session's change sets",
        line_shell: SHELL,
        client: CLIENT,
        editor: Offered::No("`oath changeset publish` publishes it"),
        example: ":publish changeset_018f2c1e-0000-7000-8000-00004f2a1c9b",
    },
    ClientCommand {
        name: ":programs",
        aliases: &[],
        arguments: "[resume|cancel [<program's task>] [--minutes <n> ...]]",
        help: "list the tasks the session gave agent programs and what each is at; have a paused \
               one go on, with more to work with if you say so; or cancel one",
        line_shell: SHELL,
        client: CLIENT,
        editor: EDITOR,
        example: ":programs",
    },
    ClientCommand {
        name: ":processes",
        aliases: &[],
        arguments: "[<which> | stop|interrupt|reload|close [<which>] | type [<which>] <words>]",
        help: "list the programs your agents keep running; see what one prints, as it does; stop \
               one, send it Ctrl-C or a hang-up; or type to it, --hidden for a secret",
        line_shell: SHELL,
        client: CLIENT,
        editor: EDITOR,
        example: ":processes",
    },
    ClientCommand {
        name: ":browser",
        aliases: &[],
        arguments: "",
        help: "watch the browser your agent has, in your own; take it over by hand, for a \
               captcha or a sign-in, and give it back; or stop it",
        line_shell: SHELL,
        client: CLIENT,
        editor: EDITOR,
        example: ":browser",
    },
    ClientCommand {
        name: ":waiting",
        aliases: &[],
        arguments: "",
        help: "all that waits for you in the session, each with how it is answered",
        line_shell: Offered::No("`:status` lists what waits, with everything else of the session"),
        client: Offered::No("`:status` lists what waits, with everything else of the session"),
        editor: EDITOR,
        example: ":waiting",
    },
    ClientCommand {
        name: ":servers",
        aliases: &[],
        arguments: "[enable <name> [with read, write, web, network] | disable <name>]",
        help: "the MCP servers your editor passes the session: what each runs and is given, letting one run \
               and do what you say, or stopping it",
        line_shell: Offered::No(
            "`oath extension list` lists every server, and `oath extension enable` lets one run",
        ),
        client: Offered::No(
            "`oath extension list` lists every server, and `oath extension enable` lets one run",
        ),
        editor: EDITOR,
        example: ":servers",
    },
    ClientCommand {
        name: ":proposals",
        aliases: &[],
        arguments: "[yes|no|undo] [<number>]",
        help: "the changes of your settings your agent proposed: list them, show one by its \
               number, apply it with `yes`, let it go with `no`, or see what `undo` would put back",
        line_shell: SHELL,
        client: CLIENT,
        editor: EDITOR,
        example: ":proposals yes 3",
    },
    ClientCommand {
        name: ":tell",
        aliases: &[],
        arguments: "[<program's task>] <words>",
        help: "tell an agent program at work something, or answer what it asked; the only one \
               at work, where none is named",
        line_shell: SHELL,
        client: CLIENT,
        editor: EDITOR,
        example: ":tell 4f2a1c9b leave the tests alone",
    },
    ClientCommand {
        name: ":prompts",
        aliases: &[],
        arguments: "",
        help: "list the prompts the MCP integrations offer",
        line_shell: SHELL,
        client: CLIENT,
        editor: Offered::No("the editor lists each prompt among its commands"),
        example: ":prompts",
    },
    ClientCommand {
        name: "/mcp.<integration>.<prompt>",
        aliases: &[],
        arguments: "[name=value ...] [-- words]",
        help: "invoke an MCP prompt, with your words after --",
        line_shell: SHELL,
        client: CLIENT,
        editor: EDITOR,
        example: "/mcp.github.review -- the parser",
    },
    ClientCommand {
        name: ":edit",
        aliases: &[],
        arguments: "",
        help: "compose a prompt in your editor, as Ctrl-X Ctrl-E does",
        line_shell: CLIENTS_OWN,
        client: CLIENT,
        editor: Offered::No("the editor is where the prompt is written"),
        example: ":edit",
    },
    ClientCommand {
        name: ":open",
        aliases: &[],
        arguments: "[<path>[:<line>] | <n>]",
        help: "open a file of the folder in your editor at a line, or the nth of `:changes`; \
               with none named, the files `:changes` lists to pick from",
        line_shell: CLIENTS_OWN,
        client: CLIENT,
        editor: Offered::No("the editor opens files itself"),
        example: ":open src/lib.rs:12",
    },
    ClientCommand {
        name: ":changes",
        aliases: &[],
        arguments: "",
        help: "list the files the latest turn changed, numbered for `:open <n>`",
        line_shell: CLIENTS_OWN,
        client: CLIENT,
        editor: Offered::No("the editor shows each change as its tool call"),
        example: ":changes",
    },
    ClientCommand {
        name: ":copy file",
        aliases: &[],
        arguments: "",
        help: "write the selected message, else the latest answer, to a file only you can read",
        line_shell: CLIENTS_OWN,
        client: CLIENT,
        editor: Offered::No("the editor copies itself"),
        example: ":copy file",
    },
    ClientCommand {
        name: ":theme",
        aliases: &[],
        arguments: "[<name>]",
        help: "pick a theme from a list, each drawn as it is moved to, or switch this client \
               to the one named; `:theme reload` reads them again",
        line_shell: Offered::No("the line shell writes for what is not a terminal, in no theme"),
        client: CLIENT,
        editor: Offered::No("the editor draws in its own theme"),
        example: ":theme nord",
    },
    ClientCommand {
        name: ":history clear",
        aliases: &[],
        arguments: "",
        help: "empty the prompts kept across clients",
        line_shell: CLIENTS_OWN,
        client: CLIENT,
        editor: Offered::No("the editor keeps its own history"),
        example: ":history clear",
    },
];

/// The table's lines as a help shows them for one client: each command
/// `offered` names, its arguments and its help.
#[must_use]
pub fn help_lines(offered: impl Fn(&ClientCommand) -> Offered) -> Vec<String> {
    CLIENT_COMMANDS
        .iter()
        .filter(|command| offered(command).yes())
        .map(|command| {
            let typed = if command.arguments.is_empty() {
                command.name.to_owned()
            } else {
                format!("{} {}", command.name, command.arguments)
            };
            format!("{typed}  {}", command.help)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Each command's example is that command and no other, the longest name
    // winning; no name is given twice; a command no client offers is no
    // command; every one a client does not offer says why; and `:` with a
    // letter that names nothing is unknown, never a prompt.
    #[test]
    fn the_table_names_each_command_once_and_says_why_one_is_not_offered() {
        let mut seen = std::collections::HashSet::new();
        for command in CLIENT_COMMANDS {
            assert!(seen.insert(command.name), "{} twice", command.name);
            for alias in command.aliases {
                assert!(seen.insert(alias), "{alias} twice");
            }
            assert_eq!(
                named(command.example).map(|c| c.name),
                Some(command.name),
                "{}",
                command.example
            );
            assert!(
                command.line_shell.yes() || command.client.yes() || command.editor.yes(),
                "{} is offered by no client",
                command.name
            );
            for offered in [command.line_shell, command.client, command.editor] {
                if let Offered::No(why) = offered {
                    assert!(!why.is_empty(), "{}", command.name);
                }
            }
            // The full-screen client drives the line shell's loop, so it
            // offers everything the line shell does.
            assert!(
                !command.line_shell.yes() || command.client.yes(),
                "{}",
                command.name
            );
        }
        assert_eq!(named(":undo list").map(|c| c.name), Some(":undo list"));
        assert_eq!(named(":undo 3").map(|c| c.name), Some(":undo"));
        assert_eq!(
            named(":show approval 1a2b3c").map(|c| c.name),
            Some(":show approval")
        );
        assert_eq!(named(":show AGENTS.md").map(|c| c.name), Some(":show"));
        assert_eq!(named(":q").map(|c| c.name), Some(":quit"));
        assert!(named(":quitting").is_none());
        assert!(named("fix the parser").is_none());
        assert!(unknown(":stauts"));
        assert!(unknown(" :frobnicate now"));
        assert!(!unknown(":) thanks"));
        assert!(!unknown("fix it: now"));
        assert!(!unknown(":status"));
        assert!(
            help_lines(|c| c.line_shell)
                .iter()
                .all(|line| !line.starts_with(":edit"))
        );
    }
}
