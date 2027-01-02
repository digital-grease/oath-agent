//! What lets a browser make its own sandbox where the system holds it from making one.
//!
//! Ubuntu lets bubblewrap make a sandbox, and has AppArmor take from all that bubblewrap runs
//! what making another needs (`/etc/apparmor.d/bwrap-userns-restrict`). Only root loads a rule,
//! so nothing here does: its person is given a script to read and run, [`script`]'s, which adds
//! to the file the system leaves for such additions. It is the same for everybody, since every
//! browser is run by one name at one path in its sandbox ([`crate::sandbox::BROWSER_TARGET`]),
//! as is each step to it. What is held once stays held, so no program in a sandbox gains by it.
//!
//! The script is a file of its own, `allow.sh`, so that the checks of this repository run it for
//! real on such a system.

/// The script as it stands, which allows.
const SCRIPT: &str = include_str!("allow.sh");

/// Where it adds its lines.
pub const ADDED: &str = "/etc/apparmor.d/local/bwrap-userns-restrict";

/// What each line it adds ends with there.
pub const MARK: &str = "# oath browser allow";

/// Why a browser does not start where one is held, for its person and for an agent alike.
pub const HELD: &str = "this system holds what bubblewrap runs from making a sandbox, by a rule \
                        of AppArmor's that Ubuntu has, and a browser keeps each page in one of \
                        its own";

/// What its person does about it.
pub const TO_LET_IT: &str = "`oath browser allow` prints a short script that lets it: read that, \
                             then run `oath browser allow | sudo sh`";

/// What its person runs as root to let their agents' browser make its own sandbox; or, to
/// `remove` that, what takes it away again.
#[must_use]
pub fn script(remove: bool) -> String {
    if remove {
        SCRIPT.replacen("\nwhat=allow\n", "\nwhat=remove\n", 1)
    } else {
        SCRIPT.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    use super::*;
    use crate::sandbox::landlock::BROWSERS_TARGET;
    use crate::sandbox::{BROWSER_PRLIMIT, BROWSER_PROGRAM, BROWSER_SHELL};

    // The script lets what a browser's sandbox runs up to the browser itself, each by its whole
    // name, which every AppArmor takes, and nothing else.
    #[test]
    fn every_step_to_a_browser_is_let_and_nothing_else() {
        let lets: Vec<&str> = SCRIPT.lines().filter(|l| l.contains("-> bwrap,")).collect();
        let expected = [
            BROWSER_PRLIMIT,
            BROWSERS_TARGET,
            BROWSER_SHELL,
            BROWSER_PROGRAM,
        ]
        .map(|path| {
            let ends = if path == BROWSER_PROGRAM { "\"" } else { "" };
            format!("allow px {path} -> bwrap, $mark{ends}")
        });
        assert_eq!(lets, expected);
        assert!(SCRIPT.contains(&format!("\nmark='{MARK}'\n")));
        assert!(ADDED.ends_with("/local/bwrap-userns-restrict"));
        assert!(SCRIPT.contains("\nadded=$folder/local/bwrap-userns-restrict\n"));
        let removes = script(true);
        assert!(removes.contains("\nwhat=remove\n") && !removes.contains("\nwhat=allow\n"));
    }

    /// A system made up in a folder: its rule, its AppArmor, which takes what it is given but for
    /// a file holding `nonsense` and holds what it last read, and its root.
    struct System(tempfile::TempDir);

    /// The rule's own file, as Ubuntu has it.
    const RULE: &str = "profile bwrap /usr/bin/bwrap {\n  \
                        include if exists <local/bwrap-userns-restrict>\n}\n";

    impl System {
        fn new() -> Self {
            let system = Self(tempfile::tempdir().unwrap());
            for folder in ["apparmor.d/local", "apparmor.d/disable", "bin"] {
                std::fs::create_dir_all(system.at(folder)).unwrap();
            }
            system.writes("apparmor.d/bwrap-userns-restrict", RULE);
            system.writes("profiles", "bwrap (enforce)\nunpriv_bwrap (enforce)\n");
            system.program("id", "echo 0");
            // It reads the rule it is given, by a file or its input, with what that takes in;
            // what it keeps for later is what it read, unless it is told to pass over that.
            system.program(
                "apparmor_parser",
                "here=$(dirname \"$0\")/..\n\
                 for word; do rules=$word; done\n\
                 case $rules in --*) rules=-;; esac\n\
                 text=$(cat -- \"$rules\")\n\
                 of=$(printf '%s' \"$text\" | grep '^ *include \"' | cut -d '\"' -f 2)\n\
                 if [ -z \"$of\" ] && printf '%s' \"$text\" | grep -q '^[[:space:]]*#\\{0,1\\}include'; then\n\
                 of=$here/apparmor.d/local/bwrap-userns-restrict; fi\n\
                 [ ! -e \"$of\" ] || text=$text$(cat -- \"$of\" | tr -d '\\0')\n\
                 case $text in *nonsense*) echo 'nonsense' >&2; exit 1;; esac\n\
                 case \" $* \" in *' --write-cache '*) printf '%s\\n' \"$text\" > \"$here/kept\";; esac\n\
                 case \" $* \" in\n\
                 *' --replace '*)\n\
                   if [ -e \"$here/stops\" ]; then rm \"$here/stops\"; kill -TERM $PPID; exit 1; fi\n\
                   printf '%s\\n' \"$text\" > \"$here/in-force\";;\n\
                 esac",
            );
            system.program(
                "bwrap",
                "if grep -aq 'steps/sh -> bwrap' \"$(dirname \"$0\")/../in-force\"; then\n\
                 echo 'bwrap (enforce)'; else echo 'bwrap//&unpriv_bwrap (enforce)'; fi",
            );
            system
        }

        fn writes(&self, name: &str, text: impl AsRef<[u8]>) {
            std::fs::write(self.at(name), text).unwrap();
        }

        fn at(&self, name: &str) -> PathBuf {
            self.0.path().join(name)
        }

        fn program(&self, name: &str, body: &str) {
            let at = self.at("bin").join(name);
            std::fs::write(&at, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        fn added(&self) -> PathBuf {
            self.at("apparmor.d/local/bwrap-userns-restrict")
        }

        /// `script` run on it: whether it did what it was for, and what it said.
        fn runs(&self, script: &str) -> (bool, String) {
            let here = self.0.path().to_str().unwrap();
            let script = script
                .replace(
                    "folder=/etc/apparmor.d",
                    &format!("folder={here}/apparmor.d"),
                )
                .replace(
                    "/sys/kernel/security/apparmor/profiles",
                    &format!("{here}/profiles"),
                )
                .replace("export PATH=", &format!("export PATH={here}/bin:"));
            let mut sh = Command::new("/bin/sh")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            // Piped, as its person runs it.
            std::io::Write::write_all(&mut sh.stdin.take().unwrap(), script.as_bytes()).unwrap();
            let output = sh.wait_with_output().unwrap();
            let said = [output.stdout, output.stderr].concat();
            (
                output.status.success(),
                String::from_utf8_lossy(&said).into_owned(),
            )
        }

        /// The files beside the rule's own additions, which nothing is left among.
        fn left(&self) -> Vec<String> {
            let folder = self.at("apparmor.d/local");
            let mut all: Vec<String> = (std::fs::read_dir(folder).unwrap())
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            all.sort();
            all
        }

        /// Whether what AppArmor has `in-force`, or has `kept` for when it next reads the rule,
        /// lets a browser.
        fn lets(&self, which: &str) -> bool {
            let told = std::fs::read(self.at(which)).unwrap_or_default();
            String::from_utf8_lossy(&told).contains(MARK)
        }
    }

    fn bytes(at: &Path) -> Vec<u8> {
        std::fs::read(at).unwrap()
    }

    // What a person added of their own is kept to the byte, whatever it holds: the lines are added
    // once however often it is run, and taken away with nothing of theirs.
    #[test]
    fn a_persons_own_additions_are_kept_to_the_byte() {
        let system = System::new();
        let theirs = b"deny \"/srv/caf\xe9/**\" r,\n# mine".to_vec();
        std::fs::write(system.added(), &theirs).unwrap();
        for _ in 0..2 {
            let (done, said) = system.runs(&script(false));
            assert!(done && said.starts_with("Done"), "{said}");
            let now = bytes(&system.added());
            assert!(now.starts_with(&theirs), "{now:?}");
            let text = String::from_utf8_lossy(&now).into_owned();
            assert_eq!(text.matches(MARK).count(), 4, "{text}");
            assert!(system.lets("in-force") && system.lets("kept"));
        }
        let (done, said) = system.runs(&script(true));
        assert!(done, "{said}");
        assert_eq!(bytes(&system.added()), [theirs, b"\n".to_vec()].concat());
        assert!(!system.lets("in-force") && !system.lets("kept"));
        assert_eq!(system.left(), ["bwrap-userns-restrict"]);
    }

    // Taken away where the rule is not in force, they are not in what AppArmor has kept of it
    // either, which it would go by as it next reads it; the rule is not put in force for that; and
    // nothing is left of them.
    #[test]
    fn what_is_taken_away_while_the_rule_is_off_does_not_come_back_with_it() {
        let system = System::new();
        let (done, said) = system.runs(&script(false));
        assert!(done, "{said}");
        system.writes("profiles", "chrome (unconfined)\n");
        system.writes("in-force", "");
        let (done, said) = system.runs(&script(true));
        assert!(done && !said.contains("does not start"), "{said}");
        assert!(!system.lets("kept"));
        assert!(bytes(&system.at("in-force")).is_empty());
        assert!(system.left().is_empty(), "{:?}", system.left());
    }

    // The rule is found in whatever file its person has it in and however that takes additions in,
    // and never in an old copy of it, which AppArmor passes over and its person does not go by.
    #[test]
    fn the_rule_is_found_where_it_is_and_an_old_copy_is_not_taken_for_it() {
        for takes_in in [
            "  include if exists <local/bwrap-userns-restrict>",
            "#include <local/bwrap-userns-restrict>",
            "\tinclude if exists \"/etc/apparmor.d/local/bwrap-userns-restrict\"",
        ] {
            let system = System::new();
            std::fs::remove_file(system.at("apparmor.d/bwrap-userns-restrict")).unwrap();
            system.writes(
                "apparmor.d/bwrap",
                format!("profile bwrap {{\n{takes_in}\n}}\n"),
            );
            for old in ["bwrap.dpkg-old", "a~", "b.orig"] {
                system.writes(&format!("apparmor.d/{old}"), format!("# old\n{RULE}"));
            }
            system.writes("apparmor.d/off", RULE);
            let off = system.at("apparmor.d/disable/off");
            std::os::unix::fs::symlink(system.at("apparmor.d/off"), off).unwrap();
            let (done, said) = system.runs(&script(false));
            assert!(done, "{takes_in}: {said}");
            let read = String::from_utf8(bytes(&system.at("in-force"))).unwrap();
            assert!(!read.contains("# old"), "{takes_in}: {read}");
        }
    }

    // Refused by AppArmor, stopped as it is read, taken and without effect, cut short on its way,
    // not run as root, run where no such rule is in force, or where two files hold it: everything
    // is as it was, and it says so.
    #[test]
    fn whatever_stops_it_leaves_all_as_it_was() {
        type Makes = fn(&System);
        let allows = script(false);
        let cut = &allows[..allows.len() - "main\n".len()];
        let all: [(&str, Makes, &str, &[u8]); 7] = [
            ("nonsense", |_| (), &allows, b"nonsense\n"),
            (
                "stopped",
                |system| system.writes("stops", ""),
                &allows,
                b"# mine\n",
            ),
            (
                "holds a browser all the same",
                |system| system.program("bwrap", "echo 'bwrap//&unpriv_bwrap (enforce)'"),
                &allows,
                b"# mine\n",
            ),
            ("", |_| (), cut, b"# mine\n"),
            (
                "run as root",
                |system| system.program("id", "echo 1000"),
                &allows,
                b"# mine\n",
            ),
            (
                "does not hold what bwrap runs",
                |system| system.writes("profiles", "chrome (unconfined)\n"),
                &allows,
                b"# mine\n",
            ),
            (
                "hold the rule",
                |system| system.writes("apparmor.d/bwrap", RULE),
                &allows,
                b"# mine\n",
            ),
        ];
        for (why, makes, script, theirs) in all {
            let system = System::new();
            std::fs::write(system.added(), theirs).unwrap();
            makes(&system);
            let (done, said) = system.runs(script);
            assert!(
                why.is_empty() == done && (why.is_empty() || said.contains("Nothing was changed")),
                "{why}: {said}"
            );
            assert!(said.contains(why), "{why}: {said}");
            assert_eq!(bytes(&system.added()), theirs, "{why}");
            assert!(!system.lets("in-force") && !system.lets("kept"), "{why}");
            assert_eq!(system.left(), ["bwrap-userns-restrict"], "{why}");
        }
    }

    // A file its person has for their additions, elsewhere and linked to, is followed, and is a
    // link after it.
    #[test]
    fn a_link_to_a_persons_additions_is_followed_and_kept() {
        let system = System::new();
        let kept = system.at("mine");
        std::fs::write(&kept, "# mine\n").unwrap();
        std::os::unix::fs::symlink(&kept, system.added()).unwrap();
        let (done, said) = system.runs(&script(false));
        assert!(done, "{said}");
        assert!(String::from_utf8(bytes(&kept)).unwrap().contains(MARK));
        assert!(system.added().is_symlink());
        assert!(system.runs(&script(true)).0);
        assert_eq!(bytes(&kept), b"# mine\n");
        assert!(system.added().is_symlink());
    }
}
