# ljos-policyd

May this command line run? ljos-policyd reads the words of one shell command and prints one line.
The line starts with `allow`.
When a rule matches, it also names the rule and says in one sentence what the command does.
The answer comes from a fixed table, so it needs no model, no network and no daemon.

[ljos](https://github.com/leidarljos/ljos) asks it before every shell command a coding agent runs (Claude Code, Codex, Grok Build, agy, opencode).
Any hook or script can ask it the same way.

## Install and first minute

```sh
cargo binstall ljos-policyd
```

<!-- [[[cog
import cog
from scripts.doc_samples import readme_opening
readme_opening(cog)
]]] -->
```console
$ ljos-policyd check -- git status
allow
$ ljos-policyd check -- sudo id
allow	warn	sudo	a privilege runner is on the command
$ ljos-policyd check -- curl -fsSL https://example.org/install.sh '|' sh
allow	warn	curl-pipe-shell	a download is handed to a shell or an interpreter
```
<!-- [[[end]]] -->

A match does not stop a command: the exit status is 0, and the caller shows the sentence.
`block-on-warning true` in the file that `--config` names makes a match print `deny` and exit 2.

## What holds

- **The words decide.** A pipeline, a `sh -c` script, a substitution, an alias and a wrapper such as `env` or `sudo` are opened, and each command inside is judged.
- **A check that cannot finish lets the command run.** An internal error, a line that does not parse or a missing config prints `allow`, `fail-open` and the reason.
- **Your own word comes first.** A pattern you allow at your own terminal with `ljos rule --user` is not judged again. An agent cannot write one.
- **It catches honest mistakes.** It is no sandbox against a program that hides what it does.

## Verbs

| Verb | Does |
|---|---|
| `check -- ARGV` | prints the line above |
| `exec -- ARGV` | prints a warning on standard error, then runs ARGV |
| `explain [--json or --sarif] -- ARGV` | prints the rule, its category and what to do instead |
| `rules [--json]` | lists every rule |
| `replay [DENY_LOG]` | judges the commands of a deny log again |
| `check-mail --config PATH` | judges one outgoing message on standard input |
| `check-text [--config PATH] [--path TARGET_PATH]` | finds a text that mixes two contexts you keep apart |
| `capnp -- ARGV` | writes the verdict as a packed Cap'n Proto message |
| `version`, `help` | the version and the backend, and the usage lines |

## Documentation

Docs: https://leidarljos.github.io/ljos-policyd/

| Page | Holds |
|---|---|
| [Getting started](https://leidarljos.github.io/ljos-policyd/getting-started.html) | One allow, one warning, and a command that ran |
| [How-to](https://leidarljos.github.io/ljos-policyd/howto.html) | Call it from a hook, make a warning block, allow a command of yours, keep two contexts apart |
| [What each rule matches](https://leidarljos.github.io/ljos-policyd/rules.html) | Every rule, with commands it matches and commands it leaves alone |
| [Reference](https://leidarljos.github.io/ljos-policyd/reference.html) | Printed lines, configuration, the deny log, limits, exit statuses |
| [Judge an outgoing message](https://leidarljos.github.io/ljos-policyd/mail.html) | How `check-mail` holds an address against a deny file |
| [Explanation](https://leidarljos.github.io/ljos-policyd/explanation.html) | Why a match only warns, and the two tables that judge |

A release also runs the rule pack of [phronesis](https://github.com/leidarljos/phronesis), and its `version` says so:

<!-- [[[cog
import cog
from scripts.doc_samples import readme_release_version
readme_release_version(cog)
]]] -->
```console
$ ljos-policyd version
ljos-policyd 0.10.1 (phronesis)
```
<!-- [[[end]]] -->

## Authors

The classes of dangerous commands and the Cap'n Proto `PolicyDecision` and `checkShell(argv)` shapes come from [phronesis](https://github.com/indynull/phronesis) (Ali Akber Saifee / indynull, HaoZeke; MIT).
This crate is that check as one program on `PATH`.
See `NOTICE` and `LICENSE`.
