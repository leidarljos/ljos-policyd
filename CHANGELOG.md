# Changelog

<!-- towncrier release notes start -->

## 0.10.1 (2026-12-23)

### Documentation

- The README and the docs say what ljos does when the binary is missing: the command runs. `POLICYD_REQUIRED=1` makes the missing binary a failing row of `ljos doctor`. The pages said that it refuses every command.
- `llms.txt`, `llms-full.txt` and the page metadata no longer describe a daemon.
  Each call is one process, and `LJOS_POLICYD_DAEMON` is not read.

### Miscellaneous

- Release binaries link phronesis 0.4.0. Its pack reads push flags after `git push` alone, takes the word after `-o` as the value of that flag, and does not judge a dry run. `git commit -m push --force`, `git push -o -f origin main`, `git push -o :main origin feature` and `git push --dry-run --force origin main` are allowed without a warning, as the table already does. The warnings for a setuid mode, a recursive `chmod` or `chown`, and `git reflog expire` give the rule name without a sentence after it.


## 0.10.0 (2026-12-18)

### Features

- `ljos-policyd rules` lists each rule with its warning, marking `irreversible` rules that `--user-allow` may lift, with `--json` output support.

### Fixes

- Harden shell policy parsing, context-separation matching, and performance edge cases across argv inspection and text scanning.
- A force push denies when the remote side is `main`, `master`, `develop`, or the remote HEAD, including when `--force-with-lease` is also set. A lease push to another named branch still warns.
- One positional word on `git push --force` is the remote, so `git push --force host:feature` follows the checkout. An SCP-like remote (`git@host:org/repo.git`, `host:~/repo`, `github.com:org/repo`) is not a refspec. A colon inside `{...}` stays in the source revision, so `HEAD^{/http://x}:main` writes `main`.
- The push-site destination list uses those same remote and refspec rules.
- A `push` word that is not the subcommand does not hide `git push`. `git -C` of a directory named `push`, then `push --force origin`, denies when that checkout is `main`.


## 0.9.0 (2026-12-18)

### Features

- `check-text` reads stdin or `--file` against a private context-separation config. Terms from two contexts in one group, or a term from another context when `--path` matches one context, print `deny`, `context-separation`, the group, the context names, and the line numbers. The terms and the path are not printed. The config is resolved before the text is read. A missing default or `LJOS_POLICYD_CONTEXT_CONFIG` file prints `allow` and does not read stdin or `--file`. An explicit `--config` that is missing, unreadable, or malformed exits 2 without reading the text. A default or env file that is present but unreadable or malformed exits 2 the same way.

### Fixes

- `patch -C` and `patch --check` name no file to write, as `patch --dry-run` already did.
- A Python `Path(...).read_text().replace(...)`, `Path(...).name.replace(...)`, `Path(...).open().read().replace(...)`, `Path(...).open().readline().replace(...)`, `str(Path(...)).replace(...)`, or a string literal's `.replace(...)` is not a file write. `Path(...).replace(...)`, a later `p.replace(...)`, and `os.replace(...)` still are. A newline between a name and `(`, a `1.` or `...` before a name, and an f-string format spec cannot hide `Path.replace`.
- A context term is bounded only on a Unicode alphanumeric end, so `@employer.nl` matches inside `user@employer.nl` and a short term does not match inside `coördinatie`, `café`, or `leiðarljós`.
- Context paths collapse repeated slashes, drop `.`, and resolve `..` before the segment match. A pattern that ends in `/` keeps that slash.
- An unknown key in a context-separation file is reported as `line N: unknown key`. The key is not printed.

## 0.8.1 (2026-12-16)

### Fixes

- Replace fixed 10 ms `git_line` polling with sub-millisecond exponential backoff and concurrent pipe draining.
- Cache parsed `person::allows` rules keyed by `(mtime, len, ino)` and bound `/proc` parent walks at 512 frames.
- Enforce explicit Cap'n Proto `ReaderOptions` traversal and nesting limits on request and decision decoding.
- Add bounded worker `recv_timeout`, bounded `PackSwapLock` backoff, fsync before `.ready`, and advisory `LOCK_EX` + `sync_data` on `deny_log` appends.


## 0.8.0 (2026-12-08)

### Features

- A `block-on-warning true` line in the `--config` file makes a warning print `deny` and exit 2. It is off by default. `exec` then prints the warning and does not run the command. `capnp` and `check-mail` do not read the line.
- A `block-on-warning true` line in the `check --config` file makes a warning block, and it is off by default.
  With it on, a line that would warn prints `deny` with the same rule and warning, and `check` exits 2.
  A check that fails open still allows.
- Harden policy parsing, canonicalize git repository keys, add a Cap'n Proto codec, reduce IPC and allocation overhead, and add Unicode smuggling detection, agentic containment rules, and explainable JSON/SARIF policy traces.
- `help`, `--help` and `-h` print the usage lines on stdout and exit 0.
  One line points at the verb table in README.md.
  An unknown verb still prints `allow	fail-open	unknown verb` and exits 0.

### Fixes

- A check no longer connects when `LJOS_POLICYD_DAEMON` is set.
  The variable is not read, so a missing daemon does not add the connect timeout.
- A check now reads every parent up to init to find a terminal, sshd or tmux.
  In 0.7.0 it stopped after 64 parents.
  A parent it cannot read also ends the walk, and so does a pid it has already read.
  macOS chains and step cost were not measured.
- A command passed as one argv word is now read as a shell line when that word has whitespace or a shell operator in it.
  `git push --force origin main` and `sudo id` passed that way warn, and a longer argv is unchanged.
- A command past the depth or brace cap is allowed, with the label nesting-unread or brace-cap.
- A deny log that cannot be written no longer hides the warning: the line keeps its rule and warning, and stderr names the log path and the error.
  It had printed `allow fail-open io` in place of the warning.
- A deny-log line written by this build starts with the word 'quoted', then the argv.
  An older line has no such word.
  A shell -c script on an older line stays one word, even when it holds a quote.
  So bash -c cat '/a b' is still that script, not a command whose $0 is /a b.
- A read of a curl config file now warns as `reads-credential`, and inline program text that names one asks with `credential-mention`.
  The names are `.curlrc` and `_curlrc` anywhere, and `curlrc` with no dot under `.config` or `$XDG_CONFIG_HOME`, which cover every file curl 7.x to 8.23.0 reads by default, including `~/.config/curlrc` from curl 7.82.0 and `$XDG_CONFIG_HOME/curlrc` from 8.10.0.
  `_curlrc` was the only name on Windows, and on MS-DOS from 7.10.6, before 7.66.0, and is the Windows-only second choice after `.curlrc` from 7.66.0.
  A bare `curlrc` elsewhere, such as `tests/fixtures/curlrc` or a search word, stays allowed.
- On macOS, a check run under tmux, over ssh, or in a known terminal now adds `ancestry=person`, as on Linux.
  Terminal and iTerm2 count as terminals.
  Policyd had looked up the parent processes in /proc, which macOS does not have.
- On macOS, a consent or `LJOS_USER_ALLOW` file the current user can write is now ignored, as on Linux.
  It was honoured there because policyd read the user id from /proc, which macOS does not have.
- The deny log single-quotes a word with a space, a quote, or a shell character in it.
  So replay judges the argv that was logged.
  A line with no quote characters still splits as before.
- The pattern of `grep`, `egrep` and `fgrep`, the script of `sed`, `awk` and `gawk`, and the filter of `jq` and `yq` are no longer read as file paths, so `grep -rn '.netrc' src/` is allowed.
  A pattern given with `-e` or `--regexp`, or a script with `-e` or `--expression`, leaves every operand a file.
  The files they read still warn as `reads-credential`, including a `-f` pattern or program file and a `jq --rawfile` or `--slurpfile` file, so `grep x ~/.netrc` warns.
- When `exec` panics while reading its own flags, it runs the command.
  It prints `allow`, `fail-open` and `user_allows` on stderr.
  The line had been printed on stdout, and the command did not run.
- With no deny-log path set the old code printed nothing; the empty path came only from LJOS_POLICYD_DENY_LOG="".
  Now, with no HOME, XDG_STATE_HOME or deny-log variable, every hit prints a new stderr line.
- `AUDIT.md` counts the Rust with `wc -l` from the tree.
  The bash lexer row names the modules the lexer lives in.
- `exec` reads `block-on-warning` from the `--config` file, as `check --config` already does.
  By default the setting is off, and `exec` prints the warning, runs the command, and exits with the command's status.
  With it on, `exec` prints the warning, says on stderr that the command was not run, and exits 2.
- `git branch -d` and `git branch -D` warn as `git-branch-delete`. A local branch delete is not stopped.
- `replay` counts lines that still warn apart from lines that now allow.
  It names a rewrite, a user rule, consent, or a fail-open.
  The summary had treated every verdict as freed, so it was always N of N.
- `seats.toml` and `ljos.toml` under `.config/ljos` are allowed when a directory above them only contains a credential name, such as `~/x.netrc.d/.config/ljos/seats.toml` or `~/.ssh-notes/.config/ljos/ljos.toml`.
  A credential name there now has to be a whole path part, as it does for every other path.

### Documentation

- Fail-open text no longer names a missing daemon, because `LJOS_POLICYD_DAEMON` is not read.
  The git lookup limit stays at 300 ms, and its comment says that nothing in the repo derives it from git.
- The README verb table now has a row for help and its flags.
- The README, `AUDIT.md` and the docs now show the lines the binary prints, and CI checks them.
- The deny log section names the stderr line `deny log not written: <no path>: no log path is set` when no path is set.
- The shell check comment names the table, then phronesis on a plain allow, then the cap label.
  The unused depth argument is gone.
- `capnp` and `check-mail` do not read `block-on-warning`.

### Miscellaneous

- A fresh HOME in the deny-log check left XDG_CONFIG_HOME set, so the guard watched another config directory than the tests wrote.
  Any fresh HOME must also set or unset XDG_CONFIG_HOME and XDG_DATA_HOME.
- Continuous integration (CI) checks the crate with the rust-version in Cargo.toml.
  The license allow-list keeps only licenses a dependency uses.
- Tests and `cargo run` append denies to `target/test-deny.log` instead of the developer deny log.
  The installed binary still uses `$XDG_STATE_HOME/ljos-policyd/deny.log`, or `~/.local/state/ljos-policyd/deny.log`.
- The code-point mail test judges the ends of each category and script run, so a debug suite finishes in a few seconds.
- The documented samples match the usage line that points to the README verb table, and the samples check passes again.
- The exec sample stays on one warning, and the reference pages match the org sources.
  The version-copy check imports its scripts in any file order.
- The seat-guard tests take the ljos config directory from `XDG_CONFIG_HOME` when it is set.
  The guard does the same.
- release.yml checks the tag against Cargo.toml before it builds archives, and the release text says a rule warns.


## Unreleased

### Fixes

- `git branch -d` and `git branch -D` warn as `git-branch-delete`. A local branch delete is not stopped.

### Features

- A `block-on-warning true` line in the `--config` file makes a warning print `deny` and exit 2. It is off by default. `exec` then prints the warning and does not run the command. `capnp` and `check-mail` do not read the line.

## 0.7.0 (2026-11-03)

### Fixes

- A check that used to deny or ask now prints allow, the rule name, and a one-line warning.
  It no longer waits out a missing daemon.
- A linked pack finishes its answer. A queued check no longer prints allow, fail-open, and timeout while that pack is still working.
  Concurrent checks in one workspace stay allow. They no longer print allow, fail-open, and bind-failed.
- A uv rewrite keeps the program.
  `python -m` stays a module, and `pip install -r` and `-e` stay that install.
  Flags and here-documents stay with the interpreter that reads them.
  A form uv cannot spell is the original line plus a note.
- On macOS, `rm -rf` under /tmp or /var/tmp is allowed when the path stays inside that directory.
- Policyd now reads a quoted here-document body as data, as bash does.
  A note written with `cat` or `git commit -F` allows with no warning.
  Inside an unquoted body, bash still runs `$(...)`, backticks and `<(...)` even after a `#` or a quote, and policyd judges each one.
  A process substitution outside a here-document gets the verdict of the command it runs.
  A download saved with `curl -o` or `wget` and then run by a shell gets the same warning as a pipe into `sh`.
  A pipe from `curl` into `python3` only warns, and a pipe into `jq` allows.
  Reading `seats.toml` or `ljos.toml` counts as config, not as a credential read.
  Policyd only reads a consent record and never writes one.
  Policyd prints `allow consent` with no warning when a record's push URL and destination branch match the push.
  A record that expires more than 24 hours ahead, or has already expired, is ignored.
  A lost-work prompt warns and no longer exits 2.
  A fault, an empty argument list or an unknown verb allows.
- When policyd hits an error or finds no config, it allows the call and names the reason.
  Removing a tree outside the temporary directory, `find -delete`, `find -exec rm`, `rsync --delete` outside the tree, a force-push, deleting a remote default branch, reading a credential file, and piping a download into a shell each allow with a warning and add a line to the deny log.
  A `wc` count of a secrets path warns.
  That count with `head -c` of at most 4 bytes of the same path warns too.
  A longer `head -c`, `head -n`, plain `head`, `cat`, `tail`, `cp` or `base64` of that path warns and adds a line to the deny log.
  A history rewrite now warns, and so does every other hit.
  For a hit the deny log records, a matching consent record or a user allow prints `allow consent` or `allow user-rule` in place of the warning, and the deny log gets no line.
  Policyd names the process ancestry in the reason, but ancestry never changes the verdict.

### Documentation

- The reference matches its org source again.
  It drops three sentences that were edited only into the rst.

### Miscellaneous

- CI builds the towncrier draft and fails on a fragment name that is not a configured type.
- CI fails when a version copy in a cog block was not regenerated from Cargo.toml.
- `cargo bench --bench check_latency` times `ljos-policyd check` on the 4008 fixture command lines, and `measurements/check-latency.md` keeps the table.
- `src/lib.rs` is split into modules by concern, with the public API and every verdict unchanged.


## 0.6.4 (2026-10-31)

### Fixes

- `ljos-policyd replay` re-judges without appending to the deny log; it wrote every refused line it replayed back into the log it was reading.


## 0.6.3 (2026-10-31)

### Features

- A rule the person wrote at their own terminal with the verdict `allow` (ljos's `user-rules.json`) clears the check for the lines it matches before the table or the pack is asked. The person's word is the verdict.
- `ljos-policyd replay [DENY_LOG]` re-judges every line of a deny log with this build and the person's rules, prints the old reason beside the verdict now, and counts how many would run.

### Fixes

- Index-only `git restore` (`-S`, `--staged=...`, clustered shorts, `--source`, and paths after `--`) is allowed with phronesis linked the same way the table allows it.
  `-W`, `--worktree`, `-SW`, and `-WS` still ask.


## 0.6.2 (2026-10-31)

### Fixes

- `git restore -S .` is `--staged` over the whole tree, which only unstages, and is allowed as the long form is; `-W`, alone or clustered as `-SW`, is `--worktree` and still asks.

### Miscellaneous

- Tests that only allowed make, npm and just recipes are removed. Those recipes are not read. A read only xargs line stays allowed, including one whose script redirects stderr. xargs into rm or a force push stays refused. An inline program that names a private key, a pgpass file or a secrets directory asks with credential-mention.
- ljos-policyd links phronesis 0.2.7, whose pack reads `git restore --staged .`, `-S` included, as an unstage and not a discard; the table reads the short flags the same way.


## 0.6.1 (2026-10-30)

### Features

- A phronesis seat-pack refusal of bare `python x.py` (`python-requires-uv-run`) is answered as `allow`, a tab, `rewrite`, a tab, `uv run x.py`, so the hook runs the uv line in place of stopping. Before, only a host-table allow was rewritten, and a pack that required uv refused the call it could have fixed. `-c` and `-m` keep the refusal.


## 0.6.0 (2026-10-29)

### Features

- Recipes of make, npm, pnpm, yarn, bun and just are not read, and a python program is not analysed. A script the line writes and then runs is judged only if it is already a file. `python x.py` and `python3 x.py` print `allow`, a tab, `rewrite`, a tab, and `uv run x.py`. A `-c` or `-e` program of python, perl, ruby or node that names a credential path asks (`prompt`, `credential-mention`) instead of refusing. A deny is appended to the deny log.

### Fixes

- A script that runs itself again with `"$0" on` lost every variable it had set, so a log write to `$D/tunnel.log` earlier in it was refused as a path the line does not show. When the script was started by a path with a `/`, `"$0"` runs that file in a child and binds nothing in this shell, and the names keep their values. Started as `bash tunnel`, after `eval`, `trap` or `BASH_ARGV0`, or under `-c`, `"$0"` still loses them.

- `sha256sum FILE > SUMS` beside a sourced env file was refused, as if `sha256sum` might have written the sourced script. md5sum, sha1sum, sha224sum, sha256sum, sha384sum, sha512sum, b2sum and cksum print to stdout and write no file, so they no longer count as writers. A command the guard does not know still does.

- The seat guard took any word with the file name of the policyd config as a word that may name it. So a write such as `cp x .cargo/config.toml` was walked as a possible seat write. A word is now placed against the working directory and matched on the full config path or its directory. The file name alone counts only where the line can move or hide the path. That is after `cd`, with a variable, a command or `~`, or from inside the config dir. `cp x .cargo/config.toml` is allowed, and a write to the config by its full or relative path is still refused as `seat-guard-path`.

- A file under `~/.secrets/` was not a credential path, so inline python could read it, as `python3 -c 'print(open("/home/u/.secrets/x").read())'`. It is one now, beside `.aws`, `.gnupg` and the others. The shell readers and inline perl, node and ruby did not check credential paths at all. Each of these is now refused as `reads-credential` when it names one, for every seat. That covers a file reader such as `cat`, `head`, `less` or `base64`, and the source of `cp` or `dd if=`. It also covers an input redirect and a path an inline perl, node or ruby program spells. The place a copy writes to is still judged by the write checks. Listing the directory, and reading a file whose name only contains the word, are allowed. The policyd config is no longer read as a credential, since it names the relay secret but does not contain it.

- export, readonly, declare, typeset and local store NAME=value in this shell. A later $NAME is that command, so readonly cmd=rm and then $cmd -rf outside /tmp is refused, on the same line and on the next one.

- A download into a protected directory through `curl --output-dir` or `wget -P`/`--directory-prefix` was not placed. Only the bare file name was read, so a seat file or a path out of the tree could be written. The directory is now put in front of each name curl saves that is not absolute. It also goes in front of each name wget takes from a URL, and a URL with no file name saves as `index.html`. A write into a seat directory is refused as `seat-guard-path`, and one out of the tree as `writes-outside`. `wget -O` ignores `-P`, and a directory in the tree or under `/tmp` is allowed.

- A script run by its path after the ljos hook's `printf %s x > "$_ljos_seen"` was still refused as `script-written-on-line`. The marker write may name it. A command word runs a text file with no `#!` line in a shell. Such a run is now judged on the text a fully shown write leaves, as a sourced script is. That is so even where the line does not show the path. The hook's `x` is no script, and `. ENV; /path/audit.sh` after it runs. A write whose text starts with `#!` still refuses. So do an append and a write whose text the line does not show.

- A redirection, and cp, ln, mv, install, tee or dd, no longer returns before the deny rules. export, readonly, alias, unalias, declare, typeset and local do not either. observe runs on that early return too. A plain echo with no redirection still returns as soon as the words are known.

- A write out of the tree through `curl -o`/`--output`, `wget -O`, `ln`, `rsync`, `truncate` or `tar` was not placed. Only a redirect, `cp`, `mv`, `install`, `dd`, `sed -i`, `perl -i` or `awk` to the same path was refused. Each now resolves to the path its target names and is refused as `writes-outside` when that path is out of the tree. This covers what `curl` and `wget` save, the link `ln` makes, the destination of `rsync`, a file `truncate` sizes, the `-C` directory a `tar` extract writes into, and the archive a `tar -c` creates. A remote `rsync` destination, a download to stdout and the same writes inside the tree or under `/tmp` are allowed.

- A write through the name of a `for` loop over literal words was read as a write to any path, as in `for c in a.md b.md; do printf x > "$c"; done`. A script run later on the line was then refused with `$c` may name it. The name now takes each listed word in turn, and the write is placed at each of them. A list with a glob, a quote or an expansion, and a name the loop binds again, are read as before.

- A here-document body that only a text reader takes was split into shell words and judged as commands. A `.md` or `PROMPT.md` note that quoted `curl ... | sh` was refused as `curl-pipe-shell`, and a note line with `sudo` as `sudo`. A python script written from a quoted here-document with a `*`, a quote or a backslash in it could not be read back. So running it on the same line was refused as `script-written-on-line`. A body is now kept as written when its delimiter is quoted or it has nothing to expand. A text reader's body is data, one word per line, and a script written from it is judged on that text. A body fed to a shell, and a substitution in an unquoted body, are judged as before. A script that reads a secret or writes the policyd config or a hook file still refuses.

- A here-document body starts on the line after the one that opens it. A command after `&&` or `;` on that opening line was read as the first line of the body. So `cat > s.py <<'EOF' && python3 s.py` ran a script that was never judged, even when it read a secret. That command is now judged as a command of the line, and the script it runs is judged on the body text. Only the pipeline that has the `<<` decides whether the body is data. So a run after `&&` no longer makes a `cat` body split into shell commands.

- A mail text written with an unquoted here-document was refused once the line later ran a script. The shell runs an address in backticks or `$( )` in such a body as a command. Any command the guard does not know counts as one that may write files, so the address was taken as a writer of the script. A word shaped as `name@host.tld` names no program on `PATH`, and it now writes nothing. An unknown command in such a body still refuses, and so does a body the line runs that reads a secret.

- A quoted here-document fed to `at`, `batch`, `crontab`, `ssh` or `docker exec` (or `podman exec`) was read as text, so its body went unjudged though each of them runs it, later or on another host or in a container. Those commands now have the body read as a script, the same as one fed to a shell. A quoted here-document fed to a reader such as `cat`, `ljos note`, `docker logs` or `ssh-keygen` is still text.

- A note or lesson passed to `ljos` through a quoted here-document was refused as `script-written-on-line` when its prose named a script in backticks, such as `foo/gf.py`. The body of a here-document with a quoted delimiter is not expanded, so when every command on its line only reads it the body is now text. An unquoted delimiter, or a body fed to a shell or an interpreter, is read as before.

- An inline `perl -e`, `node -e` or `ruby -e` program could write a file out of the tree, as `perl -e 'open(F, ">/srv/x")'` or `node -e 'fs.writeFileSync("/srv/x", d)'`, where the same write by inline python or a redirect was refused. A program that names a call that may write files now has each path it spells placed: a quoted string that, past a perl open mode such as `>` or `+<`, starts at `/` or `~` or climbs with `..`. One out of the tree refuses the line as `writes-outside`. Paths in the tree, under `/tmp`, and programs that only read are allowed.

- Quoted body text passed to `ljos file`, `vissue`, and `git commit -m` is treated as data, not as script-written command text.

- A write to `$D/tunnel.log` was refused as a path the line does not show, even when the script set `D` to a literal. A variable the line assigns only from literals, or from other such variables, is now that path, and the existing path rules judge it. A name set from `$1`, the environment, `read`, a substitution, a branch that may leave it unset, a loop, `unset` or `eval` still refuses.

- A write out of the tree, or onto a seat file, through the name of a `for` loop over literal words was allowed, as in `for f in a.json /srv/example/a.json; do sed -i s/a/b/ "$f"; done`. The path walk now takes the name as each listed word in turn. It also finds the writer after a keyword such as `do`, `then` or `{`, and keeps an assignment made after one.

- The ljos hook starts each seat line with `printf %s x > "$_ljos_seen"`. That is a write to a path the line does not show, so every script the line ran after it was refused as `script-written-on-line`. This hit a python helper in the tree, an env file sourced with `.`, and a report build script. A write whose whole text the line shows is now judged by that text when a shell or python reads the script. The hook's `x` is no script, so these runs are judged as themselves. An append, a write with text the line does not show, and a program run as a command still refuse. Data piped into `python3 -c` and quoted ljos text stay allowed, and `curl` piped to a shell stays refused.

- A mail wrapper, run twice on a line from its own directory, was refused with "`mktemp` may write any file under" that directory, as if its first run's `mktemp` might have written the wrapper. `mktemp` makes one new empty file or directory and overwrites nothing, as `touch` and `mkdir` do, so it no longer counts as a writer. A command the guard does not know still does.

- A mail wrapper that spools its message to `$tmp`, set only from `$(mktemp)`, was refused as a write to a path the line does not show. A name set only from `mktemp`, with `-d` and one literal template at most, is now a new private file, and a path under it is too. `$tmp.log`, `x$tmp`, `..` under it, `mktemp -u`, and a temp the line writes and then runs are judged as before.

- `nohup $BIN -c $D/tunnel.conf >>$D/tunnel.log &` was refused when any command word on the line had a `$`, such as `"$@"` or `$BIN` itself. The command is read a second time with `$BIN` filled in from its literal, and that read started with no variables set. It is still the command this shell runs, so `$D` keeps the value it had there and the log write is placed. A `-c` script or `eval` it hands over still starts with no variables.

- Seat path guarding now covers nimvault config locations, including `~/.vault/config` and XDG nimvault config paths.

- A command with a hidden head and hidden next word now refuses as `nimvault-subcommand-unshown`, after all existing rule checks.

- Bots now refuse `nimvault hook` in the same command spellings and wrappers already blocked for key-handing nimvault subcommands.

- Setting `NIMVAULT_GPG_RECIPIENT` through shell assignment forms (`VAR=...`, `export`, `env`) is now refused.

- A renamed copy, hardlink or symlink of nimvault is now judged as nimvault. Policyd matches it by inode or by file hash against the nimvault binaries on PATH.

- `nimvault run [options] ENTRY [--] PROGRAM` sets a vault entry as a variable and execs the program, but the program was read as words nimvault takes, so `nimvault run --env X e -- rm -rf /srv/example` was allowed. The program after the entry is now judged as if the line ran it. Other `nimvault` commands are read as before.

- The relay line refused `--allow-unsigned` only when spelled exactly. `nimvault run` parses its options with cligen. That also takes a unique prefix such as `--allow`, and another spelling such as `--allowunsigned` or `--allow_Unsigned`. It takes the short letter `-a` and a value such as `--allow-unsigned=true` too. The walk over the line skipped every one of them. Now a `nimvault run` may only give `--env`/`-e`, `--vault`/`-v` and `--recipient`/`-r`. Each must use a value form cligen reads. Any other option refuses the line as `nimvault-run-option` for every seat, before or after the entry.

- A `nimvault run` was walked only when its subcommand was the word `run`. cligen normalizes a subcommand and takes a unique prefix, so `rUn`, `r_un` and `ru` run it too. Those spellings skipped the walk, the sealed secret checks and the relay line checks. The subcommand is now read the way cligen reads it, also after a lone double dash. Any spelling of `run` but the word itself refuses the line for every seat. A spelling refuses as `nimvault-run-spelling`, and a double dash before it as `nimvault-run-option`.

- A `nimvault run` word the shell fills in as the line runs was read as written. An entry such as `"$(printf %s --allow-unsigned)"` passed, so the expanded option reached nimvault unseen. On the relay line, a substitution in the entry's place also passed as the entry. A nimvault subcommand, entry or option word is now refused when it has a `$` or a backtick. Any of `*?[`, or a brace or quote left after the shell parse, refuses it too. The word the program starts at is checked as well when no double dash comes before it. Such a word refuses the line as `nimvault-run-word` for every seat and on the relay line.

- `nimvault get` prints an entry's plaintext, and `nimvault unseal` writes it to disk. Both were allowed on every seat. They are now refused on every seat and on the relay line, as `nimvault-shows`. That covers every spelling cligen reads, such as `gEt`, `ge`, `un_seal`, `u` and a lone `--` first. It also covers a wrapper such as `env`, `sh -c`, `find -exec` or `xargs`, and the program `nimvault run` runs. A command word the shell fills in, or a link to `nimvault`, counts when `get` or `unseal` follows it. A `nimvault` that `xargs` or `parallel` hands its subcommand refuses as `nimvault-subcommand-unshown`. A seat uses a secret only through `nimvault run`.

  The subcommands that may hand over plaintext or a data key another way are refused the same way. `status` may decrypt into a work directory the seat's user can read, and `mv` moves the plaintext file. `seal`, `add`, `add-dir`, `rm`, `remove`, `mv` and `rotate` wrap every data key to the recipient `--recipient` or `NIMVAULT_GPG_RECIPIENT` names. `init` names the recipient that later commands wrap to. `list`, `check`, `who`, `doctor`, `scan`, `gc`, `lock`, `hook`, `help` and `version` still run.

- The tunnel script, run from the home its program lives under, was refused with "`pgrep` may write any file under" that home, as if its `pgrep` might have written the program it starts next. `pgrep` and `pkill` read the process table and send signals, as `kill` does, so they no longer count as writers. A command the guard does not know still does.

- A seat could write the policyd config that names the relay, and so make itself the relay or point the relay at its own directory. `~/.config/ljos-policyd/`, `$XDG_CONFIG_HOME/ljos-policyd/` and the file `$LJOS_POLICYD_CONFIG` names are now seat files, refused as `seat-guard-path` for every write form and every seat, as the ljos config is. Reading them is still allowed.

- Inline python could write the policyd config when `LJOS_POLICYD_CONFIG` put it in the tree or under `/tmp`. Only `~/.config/ljos-policyd` was refused, and a write in the tree counts as inside it. A python program that may write files is now refused as `writes-policyd-config` when it names that file, its directory, or a file in the directory. When the directory is the tree or above it, only the file and the directory itself are refused. The rest of the tree stays writable. Reading the config is allowed.

- A python with no program that a pipe or a here-string fed was not judged on that program. So `printf ... | python3`, `cat f | python3 -` and `python3 <<< '...'` could read a secret or write a hook file. That text is now judged as a `python3 -c` program is, for reads, writes and the commands it runs. A pipe is read from `echo` or `printf` with literal words, or from `cat` of the files it names, its here-document or its here-string. A file `cat` feeds there is also taken as run by python, as `python3 FILE` runs it. So a file the line writes first is judged as before. Any other feed, or one that expands something, refuses the line as `python-stdin-unshown`.

- A python with no program reads it from a here-document fed to it, as in `python3 <<'EOF'`. That body was never judged as python, so a program that read a secret or wrote a hook file was allowed. Its body was split as shell instead, so prose in it could be read as a write or a script run. The body is now judged as `python3 -c` judges its program, and the shell reads none of it. A body that expands a variable or a command is not shown in full, so it is refused as `python-stdin-unshown`.

- A python program that writes its own state file in the tree was refused as `python-writes-outside` after a `cd` the shell writers allow. Two such cases are an absolute `cd` into a state directory of the tree, and `cd sub` with a write to `../.state/run.json`. Python's writes are now placed where the shell's are: in the directory each command runs in, against the tree the line began in. A `cd` inside a subshell, a function or a `-c` script keeps the directory unknown. So do a `cd` through a variable and a `cd` to a missing directory the line did not make, and the write is refused as before.

- Python programs run from disk are now read like inline python. This covers `python3 script.py`, `python3 -I script.py`, and `./script.py` with a python shebang.

- Inline python that `nimvault run --env NAME` hands a secret may now use it but not show it. The program is refused as `shows-secret` when the value, or a name built from it, reaches `print`, a stream or file write, a log call or an error it raises. It is also refused when it reads the whole environment or starts a child process, which would inherit the value. A value spent on a request, or only measured, is not shown.

- `python3 < file.py` and `python3 -I < file.py` now read `file.py` as python code, matching `python3 file.py`.

- An inline perl or ruby program could spell a path with a quote operator and go unread. Perl `q{}`, `qq{}` and `qw()` and ruby `%q()`, `%Q()`, `%w[]` and `%W[]` were not taken as strings. A write to such a path out of the tree or into a seat file was allowed. These bodies are now read as string literals with any delimiter, and a paired one may nest. A word list gives each of its words. The same literals are read for a credential path, so `perl -e 'open(F, q{~/.secrets/x})'` is refused.

- Every word with a `{` in it was brace-expanded, whether quoted or not. A read-only audit script built jq objects in single-quoted programs. It was refused as `brace-expansion-unshown` once one program had more than 32 alternatives. Bash expands only a `{` outside quotes and outside a substitution. Each word the shell splits now records whether it has such a bare brace, and only those are expanded. An argv word, a single- or double-quoted program, a literal here-document body and the text of `$(...)` are left as they are. A bare `rm -rf ~/{.cursor,x}` or `echo {1..40}` is still refused. So is one in a `bash -c` script, a substitution or a body fed to a shell.

- A clock time in quoted prose, as in `echo "(23:04) done"`, was read as a subshell running `23:04`, an unknown program that may write any file, so a script run later on the line was refused. A parenthesis inside quotes now opens nothing. An unquoted subshell and a `$(...)` or backtick substitution are read as before.

- A backtick or `$(` inside a single-quoted argument, or in an argument handed over as argv, was read as a command the line runs. Markdown in `ljos file --body` then looked like a script write and was refused. Those are text now. A double-quoted or bare substitution is still read.

- The relay could use its secret but not send it, so a relay that puts its token in a request was refused as `sends-local-data`. The `[relay]` table now names a `host`, and the relay program may send the secret in a request to `https://HOST/` and nowhere else. Each network call it makes must be `urlopen`, `Request`, or a `requests` or `httpx` call, with a URL whose leading literal is `https://HOST/`, given in the call or through a name bound once. Any other host, plain http, a port, a user in the URL, a URL built some other way, or any other network call is refused as `sends-secret`. Printing, logging, writing or raising the secret is still refused, and a program that is not the relay still may not send a sealed secret at all.

- The relay line must now run its script as `python3 -I SCRIPT.py`, so python leaves the environment, the user site and the script's directory out of its import path. The line is also refused when the relay dir contains any `.py` other than the script, at any depth, since a `json.py`, `sitecustomize.py`, `usercustomize.py` or package there could be imported in place of the module the script names.

- The relay could only run its secret through `python3 -c`, so its script
  file had no way to read the token. It may now run
  `nimvault run --env SECRET ENTRY python3 SCRIPT.py [args]`. The script
  must be a regular file in the relay dir, reached with no symlink or `..`,
  owned by the user and not group or world writable. Its text is judged by
  the same rules as inline code, so printing the secret is refused and
  sending it to the configured host is allowed.

- The relay line may no longer hand its secret to inline `python3 -c` code. Only `nimvault run --env SECRET ENTRY python3 SCRIPT.py [args]`, with a script the relay dir owns, reads the secret, so the code that sees it is a file on disk and not a string on the line. An inline relay line is refused as a credential read, as it is for any other seat.

- One relay may read one secret in inline python, and only when a config file names it. The file is `$LJOS_POLICYD_CONFIG`, else `$XDG_CONFIG_HOME/ljos-policyd/config.toml`, else `~/.config/ljos-policyd/config.toml`, with a `[relay]` table giving `seat`, `dir` and `secret`. A file owned by someone else, or writable by group or world, is ignored, and with no file there is no relay. The pass needs `LJOS_SEAT` set to the seat, the line in that exact directory with no change of directory, and nothing on it but `nimvault run --env SECRET ENTRY python3 -c CODE` with a bare `nimvault` and `python3`. The secret is no longer read from an env file. The program may use the secret but not print, log, write or raise it, and any other seat, directory, variable or credential is still refused.

- The relay line is refused when it passes `--allow-unsigned` to `nimvault run`, before or after the entry, so the secret the relay reads is always one the vault has checked the signature of. The same line without it is allowed as before.

- The same short command was judged again, and a shell copy was kept on every command in case a later one was backgrounded. The first judgment is reused while the words, the scratch and the depth stay the same. A shell copy is kept only for a list that runs in the background. A script of about 240KB is allowed in about 384 ms.

- `script -c '...'` and `script -qc '...'` now unwrap their command string like `sh -c`.

- A mail wrapper, run in a loop on the line, was refused with "`$tmp` may name it": its `tmp=$(mktemp ...)` counted as a binding inside that loop. A script file the line runs is a new process each time, so a loop around the run no longer reaches the bindings in the file. Its writes still count before the loop, and a loop inside the script still refuses.

- Judging a long shell script copied its function bodies on every command and walked each command again after the line that already walked it. A plain program the deny rules do not read now returns as soon as the words are known. A script of this shape, about 240KB, is allowed or refused in under a second instead of several seconds past the guard's deadline.

- A program `nimvault run --env NAME` hands a secret may show it in ways the line cannot read. A program that prints its environment (`env`, `printenv`, `set`), a shell, a task runner, `find`, `xargs`, and an interpreter whose program is not on the line are now refused as `shows-secret` when they run under it.

- A write through a link already on the disk reached a seat file unseen. With `/tmp/c` linked to `~/.config/ljos` on an earlier line, `echo x > /tmp/c/env` was allowed. The seat guard compared paths as text only, and its quick scan skipped a line whose words named no seat file. A written path is now read from the disk with each existing link followed before it is matched against the seat files. A line that writes through such a link now reaches the path walk. A write through a link the same line makes with `ln` is refused as before. A plain `/tmp` write, and a write through a link to anywhere else, stay allowed.

- git config --file and --system, a cd, a symlink, and curl, wget, rsync, tar, unzip, patch, perl, awk, chown and rmdir can write a seat file. Those writes are refused.

- A script can write the seat hook files, the ljos config, the global git hooks directory or the global git config. Those writes are refused. A read of the same path stays allowed.

- An `sftp -b -` here-document is read as a script, but a batch line that runs a local shell starts with `!`. That mark hid the command, so `!cat ~/.secrets/x` was allowed. The `!` is now dropped before the line is judged, after any `-` or `@` mark. A plain batch line such as `put` or `get` is still allowed.

- A script the line writes and then runs by its own path is judged on its text. That text was judged as a shell script, whatever its `#!` line named. A python script run that way could read a secret and be allowed. A text whose `#!` line names python, directly or through `env`, is now judged as python. Any other text is judged as before.

- More commands run what they read on stdin somewhere the line cannot see. These are `docker run -i` and `podman run -i`, `kubectl exec -i`, `nsenter`, `chroot`, `systemd-run --pipe`, `lxc exec`, `incus exec` and `sftp -b -`. A quoted here-document fed to any of them is now read as a script, not as text. A pipe, a here-string or a `<` file that feeds one is refused as `shell-stdin-unshown`. That happens when it runs a shell that reads stdin, an interpreter with no program, or no command at all. `ssh` and `docker exec` are read the same way, and the command `ssh` is given is split as the remote shell splits it. A runner that does not pass stdin on, or that hands it to a program such as `psql` or `tar`, is allowed.

- Temp-path exemptions now require both lexical and on-disk paths to stay under temp roots, closing symlink escapes out of `/tmp`.
  Temp-path exemptions now require both lexical and on-disk paths to stay under temp roots, closing symlink escapes out of `/tmp`.

- A python or shell write to a state file in the tree was refused when the line spelled the tree through a symlink. An example is `/srv/tree/state/seen.json` with `/srv/tree` a link. The tree is the directory the line runs in, which the system names by its real path. The written path was only folded as text, so it did not start with that real path. A link in the tree that points out of it was let through the same way. The written path and the tree are now both read from the disk before they are compared, with each link followed. A link with no target yet is followed too. Temp and device paths are judged as spelled, as before.

- The relay's send script was refused as `python-writes-outside` when it
  also appended to a log in its own directory. The check read
  `"/sendMessage"`, a literal joined onto an https URL, as a path out of
  the tree. A literal that a `+` joins after a leading URL literal is now
  read as part of that URL. A part with `..` is still judged as a path,
  and so is a literal the program also writes to.

- A command named by a variable was allowed when a wrapper ran it. env, nice, timeout, command, exec, xargs, eval and a shell -c string now use the value the line assigned, so that delete is refused.

- A write that `python-writes-outside` refuses was allowed when the line wrote the same file another way, such as `sed -i` on a state file out of the tree. The target now decides. A redirection, `tee`, `cp`, `mv`, `install`, `dd of=`, `sed -i`, `perl -i`, `awk -i inplace` and an awk `print > "file"` are refused as `writes-outside` when they write out of the tree the line started in. They get the same code python's refusal has. The path is placed the way the seat files are, through `cd`, `~`, `$HOME` and a literal variable. A temp directory and the tree itself stay writable.

### Documentation

- A relay that sources its env file and then runs its script, as `. ./env && python3 -I send.py`, is still allowed for every seat. A test now covers this form, and also an inline program on that line that prints the secret, which is refused.

## 0.5.1 (2026-10-26)

### Fixes

- A `read` gave every name the whole line, and an unquoted expansion stayed one word. Each name takes one field, and an unquoted expansion splits on IFS.
- A `read` in a pipeline stage, or after the command that expands the name, was taken as that command's value. The name keeps the assignment this shell made before the `read`.
- A local part could hide a denied address with an unassigned code point the ignorable list missed, such as U+FFF0 or U+FFF8 between the letters of `other`. A recipient local part that contains a default ignorable, a noncharacter, an unassigned or private-use code point, a format or control character, or a space separator is now `recipient-unparsed`. A zero-width space and a braille blank are still removed.
- A local part that mixes Latin with Cyrillic or Greek is now `mixed-script`, as a domain label already was, and a local part wholly in Cyrillic or Greek stays a different mailbox. A decimal digit folds to the ASCII digit of the same value, so U+0661 and U+0967 meet a rule for `1`; ASCII `0` does not meet `o`. An enclosing mark is stripped with the nonspacing marks, and a spacing mark on an ASCII base is refused. An `address` line whose local part the check refuses (a joiner, VS16, a quoted space, or any other closed code point) is `deny-file-invalid`, and that failed load denies every send. A recipient local part with ZWJ or ZWNJ (Devanagari, Persian, Sinhala), a Mongolian variation selector, an emoji ZWJ sequence, emoji VS16, a keycap, a tag flag, or a quoted space (ASCII or NBSP) is `recipient-unparsed`. Plain Devanagari, Arabic including tatweel, CJK, Hangul, Thai, a single emoji, and an emoji with a skin tone are still accepted.
- A one-word `parallel` command is a shell string. `parallel 'rm -rf {}'` was not seen as `rm`.
- A pipeline whose first stage is the opener of a brace group, `if`, `while`, `until` or `case` left `read` in the shell that follows the group. The opener's separator is part of the pipeline, so the last stage stays in its own shell.
- A python program `ljos hook` writes to `ljos-stdin.py` was refused whatever it held, so 99 of 371 ordinary `python3 -c` lines were refused. Such a file is now judged on its text, as the same program passed with `-c`. An inline program is refused when it reads a credential, writes a hook or out of the tree, sends local data or runs a download. It is also refused when it runs code or a command its text does not show, runs a file it wrote, or skips git hooks or writes history. `printf` text is decoded where bash and dash agree, and a quoted glob or newline is literal text.
- A recipient domain that is not a hostname after IDNA (an underscore, a `!`, `+`, `%` or other atext symbol, a label that starts or ends with a hyphen, a label over 63 characters or a name over 253) was allowed, though no `domain`, `deny-domain` or `address` rule could name it. It is now `recipient-unparsed`, or `argv-recipient-unparsed` and the matching `-unparsed` code on the other watched headers. Domain labels are case folded like the address skeleton, so `straße.test`, `ınfo.test` and `İnfo.test` meet a rule for `strasse.test` or `info.test`, and the other way round; a label wholly in Cyrillic or Greek is still a different domain. A braille blank (U+2800), a Hangul filler (U+3164, U+FFA0) or a typographic space (U+2000 to U+200A, which NFKC made a plain space) in a local part no longer hides an address from an `address` rule.
- A temp the line shows to `read` or to an `xargs -I` mark was allowed by the table and refused by the pack, which still saw `$x` or `{}`. Those words are the path under `/tmp` the line wrote.
- A valued flag of `parallel` or `xargs` was read as the command, so the command after it was never judged. The value stays with the flag.
- An `xargs -I` mark is rewritten for the pack only inside that `xargs`. The same word in a later command stays the operand it is.
- An unknown `make` long option was ignored, and so was a prefix of one that names a file or a recipe. Make accepts an unambiguous prefix, and any other long option is refused.
- Inline python longer than 64 KiB is refused as unread instead of being read. The reader scans a call's arguments and a subscript's closers from each token on, so a program of nested calls cost the square of its length, and a `python3 -c` of a few hundred kilobytes held the check for minutes.
- Job, output and diagnostic make options (`-j`, `-O`, `--jobserver-auth`, `--trace`, `--no-print-directory`) no longer close the makefile read as `make-flags-unshown`. A long option make only diagnoses is the same. `-e`, `-o`, `-W`, `--what-if` and `--eval` still close it, and `-f`, `-C` and `-I` still name the makefile.
- Words `xargs`, `parallel`, `find -exec` or `read` add are part of the command. A command whose verdict depends on an operand or flag the line does not show is refused as `operand-unshown`. A `printf` or `echo` that shows the words is judged as that command, so `printf '/\n' | xargs rm -rf` is `rm-rf-outside-tmp`.
- `find -exec env rm` was judged as `env`. The command after the wrapper, and the words of a shell `-c` string, are what find runs.
- `find -exec {}` is a path find walks, and `xargs -0` keeps a NUL-separated name whole. A missing operand is refused only when a value it can take would be. `make -L` is `--check-symlink-times`.
- `find -fprint`, `-fprint0`, `-fprintf` and `-fls` create or truncate the file they name. A path that is not under `/tmp` or `/var/tmp` is refused.
- `srm` and `wipe` remove a tree the way `rm` does, and `strace` runs the command after it. `git checkout` from `xargs` can discard the work tree.


## 0.5.0 (2026-10-22)

### Features

- An outbound envelope is refused when From is not the configured identity, when Reply-To, Sender or Return-Path names a deny-file identity, or when a recipient domain is named by the deny file or the pack-law file. Domains are compared after NFKC and IDNA, so a fullwidth or punycode form of a denied domain is that domain. An empty result is not a grant to send.
- Folded headers, encoded-words and a repeated From are read as one message. A fold stays the same header and keeps the space where the line broke, an encoded-word is the text it names, and a second From stays a second header so a later check can refuse it instead of picking one copy.
- `ljos-policyd check-mail` reads an RFC 5322 message on stdin and a config path, and prints a JSON allow or deny. Allow means this check found nothing to refuse. A send still needs its own grant.

### Fixes

- A Resent-* header replaces the envelope after the check. Errors-To, Disposition-Notification-To and Return-Receipt-To name a mailbox the same way Reply-To does, so a deny-file identity on those headers is a refusal too.
- A `#` that starts a word in a script comments out the rest of its line, so `true # ; cd safe` followed by `make clean-all` on the next line no longer follows the commented-out `cd` and reads `make` where the shell is.
- A `$NAME` or `${NAME}` in an `env -S` string is read as the value the line assigned it, when the line assigns it one value and sets it no other way, since the shell expands the string before env splits it. `CMD="git push --force origin main"; env -S "${CMD}"` is refused, and `env -S "$CMD"` with `CMD='-C evil make clean-all'` reads `evil/Makefile`.
- A `>&file`, `>& file` or `1>&file` redirection counts as a write of that file, so `echo 'git push -f' >&x.sh; sh x.sh` is refused as `script-written-on-line`. `>&` was read only as a copy of a descriptor; it is one only when the word after it is a number or `-` (`2>&1`, `>&-`).
- A `BASHOPTS` or `SHELLOPTS` set in front of a shell, or exported before it, to a value that names `lastpipe` or that the line does not show may turn `lastpipe` on in that shell, so `BASHOPTS=lastpipe bash -c "true | cd evil; make clean-all"` is refused.
- A `BASH_ENV` file that starts another `bash` is read only a bounded number of times and then refused as `startup-script-unshown`. `export BASH_ENV=loop.sh; bash -c 'echo ok'`, with a `bash -c` in `loop.sh`, overflowed the guard's stack, since each bash the file starts sources it again.
- A `BASH_ENV` or `ENV` in the guard's own environment counts as exported to every shell the line starts: with `BASH_ENV=evil.sh` inherited, `bash -c 'echo ok'` was allowed, although that bash sources evil.sh first. The file is judged as one the line exported, and `env -u BASH_ENV`, `env -i` and `unset BASH_ENV` still take it out.
- A `BASH_ENV` or `ENV` startup file is judged for every form of a non-interactive `bash` or `sh`, not only for a `-c` script: `BASH_ENV=evil.sh bash ok.sh`, `export BASH_ENV=evil.sh; bash ok.sh` and `BASH_ENV=evil.sh bash < ok.sh` were allowed, although the shell sources the file before a script file or stdin as well.
- A `CDPATH` set earlier on the line, alone or with `export`, `declare`, `readonly` or `typeset`, is searched by a later `cd` or `pushd`: `export CDPATH=../lib; cd proj && make clean-all` read only `proj/Makefile` here and allowed the `rm -rf ~/` in `../lib/proj/Makefile`, where the shell runs make. One set in a pipeline stage, a subshell or a background list is not followed, one set past `&&` or `||` is searched along with the one before it, and one the line sets some other way (`read CDPATH`, `${CDPATH:=dir}`, `CDPATH=dir :`) leaves the runner after the `cd` refused.
- A `CDPATH` set in front of a `cd` or `pushd`, or of the shell that runs one, is the one searched: `CDPATH=../lib cd proj && make clean-all` and `CDPATH=../lib sh -c 'cd proj && make clean-all'` read only `proj/Makefile` here and allowed the `rm -rf ~/` in `../lib/proj/Makefile`, where the shell runs make. A value the line does not show (`CDPATH=$LIB cd proj`) leaves the runner after the `cd` refused.
- A `HOME` set in front of a bare `cd`, or of the shell that runs it, is the one entered, and one set earlier on the line is also where `~` and a later bare `cd` go: `HOME=project cd && make clean-all` and `export HOME=project; cd ~ && make clean-all` read the Makefile in the environment's home and allowed the `rm -rf ~` in `project/Makefile`, where the shell runs make. A `HOME` the line does not show (`HOME=$(mktemp -d) cd`), or that may hold either of two values, leaves the runner after the `cd` refused.
- A `NAME+=value` word is read as an assignment, as the shell and `env` read it, so it no longer hides the command after it: `FOO+=1 git push -f origin main` and `env A+=1 git push --force` were allowed, `FOO+=1 make clean-all` did not read the Makefile, and `FOO+=1 cd project && make clean-all` read the Makefile where the line started instead of in `project`.
- A `case` arm is judged on the command after its pattern, so `case "$x" in a) git push --force ;; esac` is refused as `git-force-push`, and a `cd` in an arm moves the runner after `esac` as any other `cd` that may not run.
- A `case` pattern with the `)` on its own (`*[!_$as_cr_alnum]* )`)
  was read as the command. The `$` in the brackets dropped the
  directory. A pattern cannot move the shell, so the directory stays.
- A `cd` or `pushd` now takes `..` off the path by name, as the shell's
  default logical `cd` does, so `cd lnk/.. && make clean-all` reads the
  Makefile where the line started even when `lnk` is a symbolic link to
  another directory. `cd -P`, and `set -P` earlier on the line, still
  resolve the link.
- A `cd` or `pushd` through `CDPATH` enters only the first entry that holds the path, as bash does, with an empty or `.` entry standing for the working directory, so `CDPATH=:../lib cd proj && make clean-all` and `CDPATH=.:../lib cd proj && make clean-all` read `./proj/Makefile` alone and are allowed again when `proj` is here. Every entry that held the path was read, so a `../lib/proj` the shell never enters refused the line.
- A `cd` or `pushd` to a path the line does not show, through a variable, a substitution or `~user` (`PWD=evil; cd "$PWD"`, `cd "$X"`), leaves the line in a directory it does not follow, so a runner after it is refused rather than read where the line was. `$PWD` is still read as the one directory the line is in when the line shows that and does not set `PWD`.
- A `cd` or `pushd` to a relative path whose first part is not `.` or `..` also enters each `CDPATH` entry that holds the path, as the shell may: with `CDPATH=~/lib`, `cd proj && make clean-all` read only `./proj/Makefile` and allowed the `rm -rf ~` in `~/lib/proj/Makefile`, where the shell runs it.
- A `cd` or `pushd` whose target is a glob or a brace is not a directory the line shows, and a relative `source` after an unresolved `cd` is not read from the last directory the walk could name.
- A `cd` whose path by name is no directory is now also judged through the
  links, where bash enters it when the logical path fails. `cd lnk/../x &&
  make clean-all`, with `x` only beside the target of `lnk`, read no
  Makefile and let the recipe there run.
- A `cd` whose target the line does not resolve left the directory
  untracked, so `cd "$X" && source .venv/bin/activate` was refused
  unread even when that file was in the directory the line had just
  left. The directory is unknown, and a relative `source` is read from
  the last directory the walk could name. A runner there stays
  untracked, and a file that is missing or unreadable stays unread.
- A `cd` written in a here-document was run, so the commands after the
  document were read in that directory. The body is text for anything
  other than a shell. A shell that takes the document as its script
  still runs it, and an expansion in an unquoted body still runs.
- A `cd`, `pushd` or `env -C` path that starts with `$HOME` or `${HOME}`
  now expands from the `HOME` the line shows, as `~` does, and `~login`
  expands from the password database. `cd $HOME/proj && make test` and
  `cd ~user/proj && make test` now read the Makefile in proj, where every
  make after such a cd was refused as one that may run anywhere. Such a
  path searches `CDPATH` only when `HOME` is relative, and a `CDPATH`
  entry with `$` in it still names no directory the line shows, since the
  shell expanded it when `CDPATH` was set.
- A `cp`, `mv`, `ln` or `install` into a directory now counts as writing
  each source's name there, not the whole directory, so
  `cp config.mk . && sh ./configure` is no longer refused. A recursive
  copy still counts as writing all of the directory.
- A `popd` that fails, on a word it does not take (`popd x`, `popd +x`, `popd -q`) or with nothing left to pop on the stack the line built (after `dirs -c`, or past its last `pushd`), leaves a runner after it refused as running in an untracked directory. Each was read as a bare `popd`, or as staying put, so `pushd evil && popd x; make clean-all` read the Makefile where the line started while bash runs make in `evil`.
- A `sed` or `cat` of `$0` was the script being judged, so the copy could be sourced without being read. `sed` `i`, `a`, `c` and `e`, `sed -f`, a `y` or `s` that drops `#`, and `cat` with a file argument write a different script. A variable counts only when it is exactly `$0`, and a `cd` drops that trust.
- A `set -P` in a file the line sources, or `physical` in a `SHELLOPTS`
  given to a bash the line starts, now counts for each later `cd`, as
  `set -P` on the line does. `source ./p.sh; cd lnk/.. && make clean-all`
  and `env SHELLOPTS=physical bash -c 'cd lnk/.. && make clean-all'` read
  the Makefile where the line started, while bash enters the one that
  holds the link's target.
- A `shopt` with an option or flag the line does not show (`opt=lastpipe; shopt -s $opt`, `shopt -s last*`), or a command word the line does not show, is taken to turn `lastpipe` on, so a `cd` or an assignment in the last stage of a pipeline after it is not followed.
- A `source` or `.` of a file the guard can read is judged by the same
  rules as the line. `source ../evil/force.sh` was allowed when the file
  ran `git push -f` or `make -C ../evil clean-all`, because only the
  directory walk saw the text. The walk now hands that text to the deny
  rules before it tracks the directory.
- A `source` or `.` of a literal path to a regular file the guard can
  read keeps the directory when that file does not move the shell or set
  `HOME`, `CDPATH` or `PWD`. `source .venv/bin/activate && make test` is
  allowed again. `eval`, a command word the line does not show, and a
  file that cannot be read still leave the line untracked.
- A `trap` action is judged as a script, so `trap "git push -f" EXIT` is refused as `git-force-push`. A `trap` whose action may move the shell (`trap 'cd evil' DEBUG`, `trap "$X" DEBUG`) leaves the line untracked, so a runner after it is refused.
- A `|` between `case` patterns was read as a pipeline, so `a | sh | b)`
  was an unshown script on `sh`'s stdin. The pattern is not a command
  either: `cd` or a glob there moved the shell or counted as a write.
  A `|` in an arm body is still a pipeline, and the arm is still judged.
- A backslash before a newline in a shell script now joins the two lines,
  as the shell does, instead of keeping the newline in the next word. This
  closes bypasses such as `cd project && \` followed by `make clean-all` on
  the next line, which now reads the recipe in project.
- A backtick inside `(test ...)` was read as a command of this shell,
  so the directory was dropped and `make` after it was untracked. The
  subshell runs in its own shell, and its body is walked there. A `cd`
  in that subshell still moves only the subshell, and `$c` when `c` is
  `cd` still drops this one.
- A bare dotted-quad domain was accepted as a name, so it never met a domain rule, and a resolver connects to that address. An all-numeric domain, including one written with fullwidth digits, is a refusal.
- A brace group no longer hides directory changes. A line such as
  `{ cd project && make clean-all; }` now tracks `cd` before the runner is
  read.
- A command that writes `PWD` through a name glued to its option (`printf -vPWD`, `wait -pPWD`) sets it, so `$PWD` after it is no longer read as the directory the line is in and a `cd "$PWD"` is not followed.
- A command the guard does not know to leave files alone (`rsync`, `tar`,
  `unzip`, `patch`, `git checkout`, `python -c`, `make`, a binary, ...)
  now counts as writing anything under the directory it runs in, so a
  shell script the same line runs after it is refused as
  `script-written-on-line`. A short list of commands known to write
  nothing (`echo`, `cat`, `grep`, `ls`, `test`, `cd`, read-only `git`,
  ...) does not count, and a binary run after a build is not a script.
- A command word containing a glob and a slash was a program that might
  write any file, so `/usr/bin/foo*` made a later script look written by
  the line. A glob is not one program. A command the guard does not know,
  with no glob in its name, may still write anything where it runs.
- A command word that an `alias` earlier on the line defines is judged as the alias's body, so `alias m="make clean-all"; cd ../evil; m` reads the Makefile in `../evil` and `alias p='git push -f'; p` is refused as `git-force-push`. An alias whose body the line does not show leaves the line untracked, so a runner after it is refused.
- A control keyword in front of `cd` now keeps directory tracking aligned
  with shell behavior. Lines such as
  `if cd project; then make clean-all; fi` and
  `while cd project; do make clean-all; done` now read the runner in the
  directories those forms can reach.
- A deny-file `domain` or pack-law `deny-domain` rule for an all-numeric domain such as a dotted quad loaded, but a recipient at that domain is refused before it is compared, so the rule matched nothing. Rule domains are now read by the same parser as recipient domains, and such a line refuses the file with only the line number as detail.
- A deny-file address blocked that mailbox in Reply-To and not in To, Cc or Bcc, so the message could be sent straight to an address the file had refused. The same address is a refusal in those recipient headers. It is still that mailbox, not the whole domain.
- A domain or deny-domain value that is not a hostname after IDNA refuses the file. A star, a colon, a slash, an at-sign and whitespace are in that set. The error names the line and not the value. A domain rule already covers subdomains, so a wildcard is not how to write one.
  An address rule with a star, or with a character a parsed recipient cannot carry, is refused the same way. A rule that loaded and matched nothing would let the recipient through.
- A download handed to an interpreter as `/dev/stdin`, or with only a valued flag in front of it (`python3 -W ignore`, `node --require mod`), now reads as `curl-pipe-shell`, as does a file a redirection or `tee` saves and a later command runs (`curl URL > i.sh && sh i.sh`, `curl URL | tee i.sh && ./i.sh`). An inline `chmod` with a setuid or setgid mode (`os.chmod(path, 0o4755)`, `chmodSync(path, 0o2755)`, `File.chmod(04755, path)`) reads as `chmod-setuid`. `curl URL | python3 parse.py`, `curl URL > data.json`, `os.chmod(path, 0o755)`, `chmod 0755` and `git push --force-with-lease origin feature` stay allowed, including a branch whose name only contains `main`.
- A file redirected onto the stdin of a shell that has no script operand is that shell's script, and is judged: `sh <evil.sh`, `sh 0<evil.sh`, `sh < evil.sh`, `bash -s < evil.sh` and `busybox ash <evil.sh` were allowed, or refused as unshown stdin, without the file being read. It counts as a script the line runs, so `cp evil.sh ok.sh; sh < ok.sh` is refused as `script-written-on-line`. A path the line does not show, or a process substitution there, is still unshown.
- A file run by its path (`./build.sh`, `exec ./x`, `env ./x`, `sub/run`) is read and judged, where before only a script handed to a shell was: `./direct.sh` holding `git push -f` was allowed. A compiled program, known by its ELF or Mach-O magic number, is not read. A file with a shell's `#!` line, or none, is judged as a shell's script file; one for Python, Perl, Ruby, Node, Deno or Bun as that interpreter's inline program; and one for any other interpreter is refused as `script-unread`, as is a relative path in a directory the walk does not follow. A leading `~` is read from `HOME`, and an interpreter name keeps its version and any suffix off (`perl5.38-x86_64-linux-gnu`).
- A file that a `source` or `.` reads is scanned with the aliases the line defined before it expanded, so `alias go='cd evil'; source ./env.sh && make clean-all` with `env.sh` calling `go` leaves the line untracked and the runner is refused.
- A fullwidth percent or at-sign in a local part passed the route check, because NFKC folds it only later. A local part that NFKC changes into ASCII punctuation, including fullwidth `@`, `%`, `!` and the other fullwidth marks, is a refusal.
- A generated configure removes `confdefs.h`, `a.out` and `conf$$*`
  along with `conftest*`. The comment the file starts with is only a
  hint that those names are that file's temps. `/`, a home directory
  and a variable assigned to a real path stay refused, and a file
  without the comment does not get the temps.
- A generated configure runs `. "./$as_me.lineno"` only on the
  failure side of `||`, then `exit`. That side cannot fall through,
  so losing the directory there was sticking for every later command,
  including `. ./conftest.sh`. The commands after the list now keep
  the side that does not exit. A command before `exit` is still judged,
  and the same source without `exit` still drops the directory.
- A generated configure writes `name ()` and `{` on the next line. The
  newline was a separator, so the body ran at the definition and `eval`
  inside it dropped the directory. The brace still closes the
  definition. A call of that function still runs the body.
- A group in From was accepted when its mailbox was the identity. RFC 5322 does not allow a group there, and receivers parse the syntax differently. A group in From is a refusal. A group in a recipient header still contributes its mailboxes.
- A header block that mixes CRLF and a bare LF has two places a reader can split off the body. The earlier split drops the headers between them, including a recipient the other reader still sends. That block is refused.
- A header line over 998 octets was accepted. A hop that wraps the line without folding turns the tail into a new header, so a Bcc past column 998 was never judged. A header line over that limit is a refusal.
- A later word that only names `HOME` or `CDPATH` (a grep pattern, a commit message, `printenv HOME`, `${#HOME}`, `docker -e HOME=...`, `env HOME=dir cmd`) no longer loses the value the line set, so `HOME=dir; printenv HOME; cd ~ && make test` is allowed again. Only a command that writes the variable in this shell (`read`, `mapfile`, `getopts`, `printf -v`, `wait -p`, `for`, `select`, `declare` with other flags, `let`, `eval`, or `${NAME:=value}`) leaves it untracked.
- A leading `command`, `command -p` or `builtin` no longer hides a `cd`
  or `pushd` from the directory tracker. A line like
  `command cd project && make clean-all` now reads the runner where it
  actually runs.
- A make, npm or just target's recipe is now also judged as one script,
  its lines in order, so a recipe line that writes a script a later line
  runs is refused as `script-written-on-line`.
- A non-interactive `bash` reads `BASH_ENV` and a non-interactive `sh`
  reads `ENV` before its `-c` script. `BASH_ENV=../evil/force.sh bash -c
  'echo ok'` was allowed when that file ran `git push -f`. A literal file
  is judged as a sourced script, including one `export` set earlier on
  the line. A value the line does not show leaves the shell unknown.
- A parent that is not there yet, or that the same line creates, may be a symlink by the time `rm -rf` runs. The check was reading the starting directory and treating a missing parent as a real one, so `cd` and an earlier `ln` were ignored.
- A quote in a here-document ran on past the delimiter and hid every
  command after it, so a force-push that followed help text was allowed.
  The body is read on its own up to the delimiter line. A quote in the
  body stops there, and the next command is still judged. A shell whose
  script is the document is still judged on that text.
- A quoted or escaped `;`, `&&`, `||`, `|` or `&` in a script (`echo ';'`, `find ... \;`) is an argument, not a separator, so `echo ';' cd safe && make clean-all` no longer follows a `cd` that never runs and reads `make` where the shell is.
- A recipient or reply domain whose label mixes Latin with Cyrillic or Greek is a lookalike of a name it is not. The check reads each label after NFKC and IDNA, including a punycode form of the same label, and refuses the mix.
- A redirection in a `pushd` no longer hides a bare `pushd` or a stack index: `pushd safe >/dev/null && pushd >/dev/null && make clean-all` and `pushd safe && pushd 2>/dev/null +1 && make clean-all` swap back to where the line started, and read its Makefile there. Both read only `safe` and allowed the `rm -rf ~` in the Makefile the shell runs.
- A redirection standing before the command was taken as the command,
  so `>conftest.c echo` counted as a program that might write any file.
  The command is the word after the redirection. An unknown command
  there may still write anything, and a script the redirection names is
  still judged when a later command runs it.
- A redirection that closes a descriptor (`2>&-`, `>&-`, `<&-`) is read as a whole word, so the word after it is the `cd` or `pushd` target: `cd 2>&- project && make clean-all` took `project` for the redirection's file, read the Makefile in home, and allowed the `rm -rf ~` in `project/Makefile`, where the shell runs it.
- A redirection that stores its descriptor in a variable, `{fd}>file`, is no longer taken for the `cd` or `pushd` target, so `cd {fd}>/dev/null evil && make clean-all` follows the `cd` and refuses the `rm -rf ~` in `evil/Makefile`. `{HOME}>file` or `{CDPATH}>file` sets that variable in the shell, so it is no longer followed after one.
- A script a command earlier on the line may write, and a later command sources or runs, is refused as `script-written-on-line`: `echo 'git push -f' > x.sh; source x.sh`, `echo hi | tee run.sh && sh run.sh`, `curl -o x.sh URL; source x.sh` and `echo ... > x.sh; BASH_ENV=x.sh bash -c ...` were judged by what the file held on disk before the line ran. Paths are placed the way the `cd` walk places directories, through subshells, `-c` scripts and `&`, and a write to a path the line does not show (`> "$OUT"`) counts for any script run after it. A file only read (`echo x > out.txt; cat out.txt`) stays allowed.
- A script file was judged as one flat argv, so a subshell or a substitution in the file never met the deny rules. A file and a shell's `-c` text are the same parse. `sh -c "$(cat s.sh)"` and `eval "$(cat s.sh)"` read that file, and a `cat` whose path is not shown is refused.
- A script reached through a symlink is read as the file the link names, the way the kernel opens it, so `sh link.sh`, `source link.sh` and `BASH_ENV=link.sh bash -c ...` with link.sh pointing at a refused script are refused. The file was opened without following links and nothing was read, so the line was allowed. A loop of links still opens nothing, and a link to a missing file runs nothing.
- A script refused as `script-written-on-line` now says why when the
  write is not a plain path: the variable that may name the script, with
  a hint to write to a literal path, or the unknown command that may
  write any file where it runs.
- A script the guard cannot judge is refused as `script-unread` rather than allowed unread: one past the read limit, now 4 MiB rather than 64 KiB, a loop of links, a fifo or other file that is not a regular file, or a relative path run or sourced in a directory the line may be in but the walk does not follow (`cd "$X" && sh x.sh`). `sh big.sh` with a refused command past the first 64 KiB was allowed. A script the line may run from several directories (`cd evil; bash force.sh`) is read in each. A missing file, or a directory, runs nothing and stays allowed.
- A script the line writes with `echo`, `printf` or a here-document whose
  every word is literal, and then runs, is now judged on that text
  instead of refused, so `echo 'echo ok' > build/run.sh && sh
  build/run.sh` passes. Lines of a here-document something other than a
  shell reads no longer count as commands that may write a script.
- A script with bytes that are not UTF-8 is judged with each bad byte replaced, as bash still runs the commands it can parse: `sh bin.sh`, with a stray byte before `git push -f`, was allowed because the file was not read as text.
- A shell `-c` script that runs one of its positional parameters as code
  (`eval "$1"`, `. "$1"`, `exec "$@"`) is now refused as
  `xargs-script-unshown` when `xargs`, `parallel` or a variable read from
  stdin fills those parameters.
- A shell function runs in the shell that calls it. `go() { cd evil; }; go
  && make clean-all` was allowed, because the `cd` in the body never
  moved the walk and `make` was read where the line started. The walk now
  keeps a function defined on the line or in a sourced file and judges
  the body at the call, so the recipe is the one in `evil`. A body or a
  name the line does not show leaves the line untracked. `command` and
  `builtin` still run the program.
- A shell that reads its script from stdin is judged on it: the text of a here-string (`bash <<< "git push -f"`) is read as the script, and a pipe into a shell (`echo "git push -f" | bash`), a `bash -s` fed no here-string or heredoc, or a here-string holding an expansion is refused as `shell-stdin-unshown`.
- A shell whose script operand is `<(...)` runs that substitution's
  output. `bash <(echo git push -f)` and `bash <(cat ../evil/force.sh)`
  were allowed: a process substitution was judged only when it
  downloaded. Literal `echo` or `printf` text, and a `cat` of a literal
  file, are judged as the script. Anything else is unknown.
- A short address rule stays on its own domain. ed@outlook.com denies that mailbox and a subaddress, and not ed@hotmail.com. A longer rule still crosses the family: john@outlook.com denies john@hotmail.com, john@live.com, john@msn.com and john@outlook.de. Those domains are not one mailbox. The skeleton prefix is what crosses.
- A source route was parsed and then discarded, so only the final mailbox was judged. An MTA that honours the route relays through those hosts. The route is a refusal.
- A stage before a `|` in a sourced file runs in a subshell and no longer makes the file look like it moves the shell, so the `case "$(uname)" in CYGWIN*|MSYS*|MINGW*)` block in a Python 3.13 venv's `activate` keeps `source .venv/bin/activate && make test` allowed.
- A subshell or command substitution reads a task runner's file where the command holding it runs, so `cd project && (make clean-all)` and `cd project && echo $(make clean-all)` read `project/Makefile`. Inside a `sh -c` script both were read where the line started, and allowed. `cd project && (make test)` stays allowed.
- A task runner that `xargs` runs is refused as `xargs make may take a target from stdin`, since the words `xargs` adds can name any target: `cd project && printf '%s\n' clean-all | xargs make` read the default goal and allowed the `rm -rf ~` in `project/Makefile`, and `echo clean-all | xargs make test` runs both targets. `cd project && ls | xargs wc -l` stays allowed.
- A task runner that may run in a directory past the sixteen a line's `cd`s are followed through is refused as `may run in an untracked directory`, where the directory was dropped and the runner read only in the rest, and a `cd` into a directory without the search bit no longer counts as entering it. After `cd project`, eighteen `cd`s into mode-000 directories before `make clean-all` read only those directories and allowed the `rm -rf ~` in `project/Makefile`.
- A task runner the line enters with `cd` is judged on what its target runs. `cd ~/proj && make clean-all`, `bash -lc 'cd ~/proj && npm run nuke'` and `pushd ~/proj && make clean-all` read the Makefile or `package.json` in the directory the line enters, and `popd` goes back. The file used to be read only in the checker's own working directory, so these lines were allowed whenever it ran anywhere else. `bun run` reads `package.json` scripts as `npm run` does; a bare `bun build` or `bun test` is bun's own tool and is not read. `make test` and `npm run build` stay allowed, and a directory the line does not name (`cd "$DIR"`, `cd -`) or a missing file leaves the verdict as before.
- A task runner's file is read in every directory the line may run it in. A `cd` sent to the background with `&` or run as a pipeline stage moves only its own subshell, so `cd safe & make clean-all` reads the Makefile where the line starts. An assignment in front of `cd` no longer hides it (`FOO=1 cd project && make clean-all`), and a script handed to a shell or `eval` starts where the line has moved to (`cd project && bash -lc 'make clean-all'`). The line goes on past a `cd` that fails at `;` or `||`, so `cd missing; make clean-all` reads the Makefile both where the `cd` goes and where it starts, and is refused if either recipe is. Each of these lines was allowed. `cd project && make test` stays allowed, and `cd safe && make clean-all` reads only `safe`.
- A value is known only from a plain assignment. `export`, `read`, `for`, `eval` and the other binders do not prove it, an `IFS` assignment turns variable suffixes off, and `$0` is the script only for a marked `sh FILE` or `./FILE`. An `rm` does not clear a file it names.
- A variable `read`, `mapfile` or `readarray` fills from stdin earlier on the line is refused as `stdin-variable-script` where a later command runs it as a script or as its command word: `read x; sh -c "$x"`, `read -r c; eval "$c"`, `read f; source "$f"`, `read c; $c`. These were allowed, as the script was the `$x` the line shows. Passing such a variable as an argument (`read x; echo "$x"`) stays allowed.
- A word that only names `PWD` (`echo PWD`, `grep PWD`, `env PWD=/x cmd`) no longer stops `$PWD` being read as the directory the line is in. Only an assignment in this shell, or a command that writes the name it takes (`read PWD`, `printf -v PWD`, `unset PWD`, `((PWD=1))`), does.
- A write in a loop body, in a substitution of the same command, or by
  the command that runs the script (`sh x.sh >> x.sh`) now counts for a
  script the line runs, whatever the order the line shows them in, so
  `for i in 1 2; do sh ok.sh; cp evil.sh ok.sh; done` is refused.
- Address rules folded only the gmail pair and one fastmail shape. Provider aliases are now a table of families, each with its domains, its subaddress separators and its local-part folding, and `+` is a separator on gmail and fastmail even when `subaddress` leaves it out. Proton's four domains are one mailbox, and so are Apple's three, each with `+`. Microsoft's domains stay separate and cut on `+`. A Yahoo rule for a disposable `<base>-<keyword>` address covers the base and every keyword on it. An `alias` line in the config adds a family.
- An EXIT trap that changes directory was treated as moving every
  command after it, so `make` following `trap 'cd /' EXIT` was refused
  as untracked. The trap runs when the shell exits. Its action is still
  judged. A trap on any other signal still moves the commands after it.
- An `env -S` string that still holds a `$` once the values the line shows are read in (`env -S "$X"`, `env -S "git ${SUB:-push} -f"`) is refused as `env-split-string-unshown`, since what it runs may be any command. A more specific refusal from inside the string still names itself.
- An `env -u BASH_ENV`, `env --unset=BASH_ENV` or `env -i` in front of a shell starts it without the exported startup file, so that shell is no longer refused for the file's text: `export BASH_ENV=evil.sh; env -u BASH_ENV bash -c 'echo ok'` is allowed. An assignment `env -i` makes after it is still read.
- An `eval`, `source` or `.` that runs in this shell, or a command word the line does not show (`c=cd; $c evil`), leaves the directory, the stack, `HOME`, `CDPATH` and `PWD` untracked, since what it runs may move the shell or set them. `eval cd evil; make clean-all` and `source env.sh && make clean-all` are refused.
- An `rm` in `if`, after `||` or `&&`, in the background, or after `rm` was defined as a function or an alias was still recorded. The file it named then counted as removed, so a later source of what the line had written was not judged. A removal counts only when that `rm` runs at the top level of the line.
- An `xargs` or `parallel` whose input lands where the command reads a script is refused as `xargs-script-unshown`: through a replace string (`printf 'rm -rf ~/Documents' | xargs -I{} sh -c '{}'`, `parallel sh -c {} ::: ...`) or as the words xargs appends when the command ends where its script would be (`xargs sh -c`, `xargs bash`, `xargs python3 -c`, `xargs eval`). The script was read as the `{}` the line shows, and allowed. Input that lands in positional arguments (`xargs -n1 sh -c 'echo "$1"' _`) stays allowed.
- An address at `@[ ... ]` was accepted as a domain, so a recipient or a reply path in that shape was not the denied name and was not refused. A domain literal is not a name this check can compare, and the header is refused.
- An address rule also denies by skeleton: the local part after NFKC and case folding, with `.`, `_`, `-`, `+` and `=` removed. A recipient whose skeleton starts with the rule's, at that domain or one in its family, is refused, so `johndoe@proton.me` now covers `john.doe@pm.me`, `john_doe@protonmail.com` and `john-doe@proton.me`. This over-blocks on purpose.
  The Yahoo and Microsoft families are patterns (`yahoo.*`, `ymail.*`, `outlook.*`, `hotmail.*`, `live.*`, `msn.*`) that cover every country suffix, so `yahoo.com.br` and `outlook.co.uk` get their family too. An `alias` line may use the same `<label>.*` form.
  A `domain` or `deny-domain` rule on a domain of a shared family covers the whole family: `domain gmail.com` refuses `googlemail.com`, `domain pm.me` refuses the other Proton domains, and `domain icloud.com` refuses `me.com` and `mac.com`.
  `shop@user.fastmail.com` is `user+shop@fastmail.com`, as Fastmail delivers it, instead of `user@fastmail.com`: a rule for either spelling covers the other, and a subdomain rule no longer denies every tag on the user. The subdomain fold also runs on the domains a `shared` family adds and is folded again, so `dots` reaches a dotted user label.
  A punycode subdomain label is decoded to Unicode before it becomes the local part, so `x@bücher.fastmail.com` matches a rule for `bücher@fastmail.com`.
  An `alias` line that names one domain or one flag twice refuses the config.
- An address rule covered only a `+` tag, so qmail and Postfix `-` or `=` extensions, a dotted gmail local part, googlemail.com, and a fastmail user subdomain were still delivered. Separators come from `subaddress` (default `+-=`). The gmail pair is one domain with dots ignored, and `local@user.fastmail.com` is that user at fastmail.com.
- An address rule matched the mailbox and not a local+tag subaddress, so Reply-To of evil+x was allowed while evil itself was refused. Most providers deliver the tag to that mailbox. The rule covers the subaddress.
- An address rule whose local-part skeleton is empty refuses the deny file. The error names the line and not the address. A deny file that does not load refuses every send, so a rule of only transparent characters cannot match every local part at that domain.
  Skeleton case folding runs twice, so capital sharp s folds to ss. A rule and a recipient written with Turkish I, Greek sigma, ß, a fullwidth letter or another NFKC compatibility form meet in either direction.
- An address rule whose skeleton is shorter than three characters no longer refuses the deny file. It still matches that mailbox, a subaddress and the same skeleton, including a Fastmail tag of one character. The prefix match, which would treat jo as john, is not used for it. An empty skeleton still refuses the file, and the error still names the line.
- An apostrophe in a comment inside a subshell was read as a quote,
  so the subshell ran on to the next one. configure's
  `if ( # -L didn't work. )` then hid the assignments that show
  `$ac_clean_files` is scratch, and its exit `rm` was refused.
- An arithmetic command or expansion that names `HOME` or `CDPATH` (`((HOME=5))`, `$((HOME=5))`) leaves that variable untracked, since it evaluates in the shell that runs the line and may assign it, so a runner after `cd ~` is refused.
- An array element assignment whose subscript holds `=` (`a[b=c]=1`) is split at the `=` after the matching `]`, as bash splits it, so `a[b=c]=1 git push --force origin main` is refused and `a[b=c]=1 cd evil && make clean-all` follows the `cd`.
- An assignment after a control keyword no longer hides the `cd` behind it: `if FOO=1 cd project; then make clean-all; fi` and `{ FOO=1 cd project && make clean-all; }` read the Makefile where the line started and allowed the `rm -rf ~` in `project/Makefile`, where the shell runs make.
- An assignment to an array element, `NAME[i]=value` or `NAME[i]+=value`, in front of a command is read as an assignment, so `a[0]=1 cd evil && make clean-all` follows the `cd` and `a[0]=1 git push --force origin main` is refused. One to `HOME[0]` or `CDPATH[0]` leaves that variable untracked.
- An encoded-word was decoded before the address was read, so a decoded parenthesis became a comment and the mailbox inside it was never compared. The mailbox is the raw unfolded address. A display name may still be decoded, and only for display. An encoded addr-spec is a refusal.
- Arithmetic that only reads `HOME` or `CDPATH` (`echo $((HOME))`, `(( HOME == 1 ))`) leaves the value the line set, so `cd ~` after it is followed. An assignment operator after the name, past any subscript, or `++` or `--` next to it (`((HOME=5))`, `((HOME++))`, `((HOME <<= 1))`) still leaves it untracked.
- Bash expands `{push,-f}` before the command runs, and the judge was still looking at the braces. A brace word is the command it expands to. `make -C`, `source` and `cd` do not follow a directory written with braces.
- Configure's `$as_me.lineno` and `conf$$.file` were refused as
  scripts the line had written. One is a `sed` of the script being
  judged and is sourced in that run; the other is created in the
  tracked directory and removed there. `$$` is only digits, so the
  second is not some other path. A bare `$file` still taints a later
  script.
- Each file a `sed -i` (or `--in-place`) edits counts as a file the line writes, so `sed -i 's/echo ok/git push -f/' ok.sh; . ok.sh` is refused as `script-written-on-line` rather than judged by the text ok.sh held before the edit. A `sed` that only prints stays a reader.
- Every deny-file-invalid and pack-law-invalid error names the line. An unknown key, a missing value and a pack-law line that is not deny-domain only said deny-file or pack-law, so the line had to be found by hand. The detail is still not the value.
- From was compared after NFKC, ignorable stripping and case folding, so a zero-width character or a fullwidth spelling matched the identity while the header that was sent named a different mailbox. From now has to equal the identity after ASCII case folding only, and a spelling those passes would change is a refusal.
- Pack-law domains were judged only on To, Cc and Bcc. A reply, a receipt or a follow-up could still name that domain, and the other side's mailer would use it. The same domain is a refusal on every header this check watches.
- Postfix opens a quoted local part and routes on @, % and ! after it strips a local domain, including when a backslash escapes the character. The quoted form was accepted, so that route was never judged. A quoted local part that holds any of the three is a refusal.
- Postfix rewrites an unquoted percent-hack or bang-path local part when the domain is local, then relays to that address. The characters were accepted, so the rewritten domain was never judged. An unquoted local part that holds either is a refusal.
- Raw newline and carriage-return characters in shell script strings are
  now treated as command separators. This closes bypasses such as
  `bash -lc $'true\nrm -rf ~'`, which now splits and checks both commands.
- Redirections before a `cd` or `pushd` target are now ignored when the
  tracker resolves the entered directory. This closes forms like
  `cd 2>/dev/null project && make clean-all` and
  `cd > /dev/null project && make clean-all`.
- Sender, Errors-To and Return-Path were checked against the deny file only, so the message could name an operator other than the identity. When one of those headers is present it has to be the identity, under the same rule as From. An empty Return-Path is not that address.
- Sendmail -t delivers to Apparently-To, and a MUA follows Delivery-Receipt-To, Mail-Followup-To and Mail-Reply-To. Apparently-To is a refusal on its own. The other three are deny-file identities, the same way Reply-To is.
- The `&` of a redirection (`2>&1`, `>&2`, `<&3`, `&>log`) inside a `-c` script stays in its word instead of reading as a list sent to the background, so `sh -c 'pushd project >/dev/null 2>&1 && make clean-all'` reads `project/Makefile` again and is refused for its `rm -rf ~`; it was read where the line started and allowed. A lone `&` still sends its list to the background.
- The `time` keyword, with or without `-p`, no longer hides a `cd` after it, so `time cd evil && make clean-all` reads `evil/Makefile` and refuses the `rm -rf ~` in it. `/usr/bin/time` is still read as a program that runs the `cd` in a child.
- The all-numeric check ran before IDNA, so a dotted quad written with U+3002 or U+FF61 was read as an address and still allowed. Hex labels, leading-zero labels, and the shorter forms inet_aton accepts were names too. The check reads the IDNA form and refuses those shapes.
- The autoconf marker is the leading comment, which 2.71 writes on line 3. It names temps in the current directory only. `core`, `a.out`, `b.out` and `config.status` are not recursive deletes.
- The brace cap counted every word on the line, so an ordinary command of a few hundred paths was refused as an expansion the line does not show. The cap is how wide one brace may grow.
- The command string `mapfile` or `readarray` runs with `-C` is now
  judged, and one that takes the lines it reads as code (`mapfile -C eval
  < cmds.txt`) is refused as `xargs-script-unshown`.
- The file a shell runs as its script (`bash evil.sh`, `env -C dir sh run.sh`, `cd dir && bash run.sh`) is judged as a sourced file is, in the directory the line has reached. `bash evil.sh` was allowed whatever the file held, since only a `-c` script was read. A file that is not there runs nothing and stays allowed.
- The pack's pass had no directory, so a relative scratch name was treated as a symlink and left unchanged. `rm -rf conftest*` was then refused after the host had allowed it. That pass uses the directory the host checked.
- The skeleton is NFD, combining marks removed, case folded twice, combining marks removed again, then NFC. Dropping only a combining dot that survives NFKC left a mark that had already composed with the letter before it, so abc followed by U+0301 and x was not denied by abc. The same composition left Lithuanian i + U+0307 + U+0300 different from ì. Both are one skeleton now. The second removal drops the dot that case folding İ produces.
- The target of a `cp`, `mv` or `ln` counts as a file the line writes, so a script copied, moved or linked into place and then sourced or run on the same line is refused as `script-written-on-line`: `cp evil.sh ok.sh; source ok.sh`, `mv evil.sh ok.sh; ./ok.sh`, `ln -sf evil.sh ok.sh; . ok.sh`. A `-t` or `--target-directory` directory covers every script under it.
- The word after an `xargs -i` is the command it runs: GNU xargs takes the replace string of `-i` only in the same word (`-i{}`). It was read as the value, so `xargs -i git push -f` was judged as `push -f` and allowed.
- The words "Generated by GNU Autoconf" counted on any comment line, so a script could mark itself as a generated configure and remove `a.out`. The marker counts only on the first two lines, and it is not a pass.
- U+0085, U+2028 and U+2029 passed the header control check, which looks at bytes. A reader that splits lines on them, as Python's str.splitlines does, would see a new header. Those characters in the header block are a refusal.
- With `HOME` unset or empty, a `cd` path `$HOME/x` now enters `/x`, as
  bash expands it, and so does `~/x` with `HOME` empty, while `cd $HOME`,
  or `cd ~` with `HOME` empty, stays. Such a path was read as one the line
  does not show, so `unset HOME; cd $HOME/abs/proj && make test` and
  `export HOME=; cd ~ && make test` were refused.
- With `HOME` unset, `~` is the home in the user's passwd entry, as bash expands it, so `unset HOME; cd ~/x && make clean-all` reads `~/x/Makefile` and refuses the `rm -rf ~` in it again. The `~` was read as naming no directory, and the runner was judged where the line started.
- With `shopt -s lastpipe` on the line, a `HOME` or `CDPATH` the last stage of a pipeline writes (`echo ../lib | read CDPATH`) is left untracked, since bash then runs that stage in the current shell, so a runner after the `cd` is refused.
- With `shopt -s lastpipe` on the line, a `cd`, `pushd` or `popd` in the last stage of a pipeline (`true | cd evil && make clean-all`) leaves the directory untracked, and a `dirs` there leaves the stack untracked, since bash may run that stage in the current shell, so a runner after it is refused.
- `#` after any `)` was a comment. In `a$(true)#` that `)` closes the substitution and the word continues, so the rest of the line, including a later command, was skipped. `#` starts a comment there only when the `)` closes a subshell or a case pattern.
- `$'...'` ANSI-C quoted words now decode in shell tokenization, so command
  words and `cd` targets are read as the shell runs them. This closes
  bypasses such as `cd $'project' && make clean-all`.
- `$PWD` or `${PWD}` in a `HOME` or `CDPATH` the line assigns is the one directory the line is in, when the line shows that and does not set `PWD`, so `export HOME="$PWD/.home"; cd ~ && make test` is allowed again. Every `$` in the value used to leave the variable untracked, which refused the runner after the `cd ~`.
- `$as_echo` after configure assigns it to `printf`, `print` or `sh -c`
  was an unseen command, so the directory was dropped. The word keeps
  the directory when every branch's value is a command that does not
  move the shell. `cd`, an `if` with no `else`, and `eval` of a script
  the line does not show still drop it. An absolute `SHELL` from the
  environment is that program.
- `. "./$x"` and `. "$x"` dropped the directory without reading the file. The path is the value the script assigns, and that file is judged. A substitution, a glob or a value the line does not show is refused.
- `>conftest.$ac_ext` was a write to a path the line does not show, so
  every later script looked written by it. The `$` is the extension
  configure substitutes, and `conftest*` is the same scratch glob. A
  literal file such as `conftest.in` is still judged when a later
  command runs it, and a `$` in any other name still may name a script.
- `>|`, the redirection that overwrites a file under `noclobber`, stays one word instead of a `>` and a pipe, so `cd >| /dev/null evil && make clean-all` follows the `cd` and refuses the `rm -rf ~` in `evil/Makefile`. The split made the `cd` a pipeline stage, which moves nothing.
- `ENV=/dev/null; (unset ENV) && unset ENV; sh` was refused as an
  unshown startup file. One side of the `&&` still holds `/dev/null`
  and the other has unset it, which sources nothing. A shown value
  stays that value. Two different values are still not one file, and a
  branch that may leave a real file in place is still judged.
- `MAKEFLAGS`, `MFLAGS` and `GNUMAKEFLAGS` were ignored, in the
  environment and on the line, so `-f`, `-C` and `--include-dir` there
  did not choose the makefile make reads. They are parsed as make's own
  options. A flag string that does not parse refuses the line.
- `NAME+=value` appends to what an earlier assignment on the line put in NAME when a later `$NAME` command word is resolved, so `g=git; g+=" push"; $g --force origin main` is refused as a force push. The append was recorded as a separate variable and `$g` read as plain `git`.
- `ash`, `hush` and `mksh` are shells, so `busybox ash evil.sh`, `busybox hush -c 'git push -f'` and `toybox sh -c ...` are judged by the script they run. busybox ran its applet, but only `sh` among its shells was known, and `busybox ash -c 'git push -f'` was allowed.
- `cd -` and `pushd -` enter `OLDPWD`, which each `cd`, `pushd` and `popd` on the line moves, so `cd - && make clean-all` reads the Makefile the shell goes back to; it read the one where the line was and allowed the `rm -rf ~` in `$OLDPWD/Makefile`. Without `OLDPWD` in the environment, and inside a recipe, a runner after `cd -` is refused as `may run in an untracked directory`.
- `confdefs` was scratch with no generated header, and a trailing `/` was stripped before the name was checked. GNU `rm` follows a symlink written that way, so `rm -rf confdefs/` deletes the target. A trailing slash is not scratch, `confdefs` needs the header, and a symlink in the path is refused.
- `dd of=`, `install` and `perl -i` now count as writing their file, so a
  script one of them writes and the same line then runs is refused.
- `dirs` stops reading options at `--`, so `dirs -- -c` no longer drops the stack the line built and a `popd` after it is followed back to where the `pushd` left.
- `env -C DIR` and `env --chdir=DIR` read a task runner's file in `DIR` for the one command they run, so `env -C project make clean-all` reads `project/Makefile` and is refused where it was allowed. `env -C project true && make clean-all` still reads the Makefile where the line is.
- `env -S STRING` splits STRING into words the way GNU env does and reads them in the option's place, then the words after it. `env -S -v git push --force origin main` and `env -S '' git push --force origin main` were allowed because only the string was judged, and `env -S '-C evil' make clean-all` and `env -iS '-C evil make clean-all'` read no Makefile, though env runs make in `evil`.
- `env` flags are read as GNU `env` reads them: short flags cluster and the first that takes a value takes the rest of the word or the next word, and a long flag may be cut to any prefix that names only it. `env -iC project make clean-all` and `env --chd project make clean-all` took `project` for the command, so no Makefile was read and the `rm -rf ~` in `project/Makefile`, where env runs make, was allowed; `env -iS 'git push -f'` and `env --sp='git push -f'` hid the force push.
- `eval $ac_prev=\$ac_option` assigns the option to a name the case
  just set (`prefix`, `bindir`, or empty). That was an unseen command,
  so the directory was lost for the rest of the script. A value that
  is `cd`, or a name the line does not show, still is.
- `eval enable_$ac_useropt=no` assigns to a name built from a value the
  line does not show, such as one `expr` or `sed` printed. That was an
  unseen command, so `sh configure` lost the directory for the rest of
  the script. An `eval` of anything other than lone `NAME=value` words,
  or of a value with a substitution, still does.
- `eval enable_$ac_useropt=no` kept the directory for any value of the
  expansion. `x;cd evil;y` makes that eval run `cd`. The directory now
  stays only when the expansion is proven to be name characters.
- `find -exec` runs its payload, and a wrapper runs the command after
  it. `find . -exec git push -f ';'` was allowed because only an `-exec`
  of `rm`, `shred` or `unlink` was refused, and `parallel` was not a
  wrapper. The payload is judged as a command. A command word the line
  does not show is unknown.
- `hostname`, `print`, `emulate` and `setopt` were unknown commands, so
  each one made a later script look written by the line. They write no
  file. A command the guard does not know, under another name, may still
  write anything where it runs.
- `include`, `-include` and `sinclude` were dropped, so a recipe that
  lives in an included makefile was never judged. Includes are read
  relative to the directory make runs in. A cycle, a nest past the
  dependency bound, a missing required include, or a file that cannot
  be read refuses the line.
- `lastpipe` is taken to be on only where `shopt -s` or `set -o` names it, alone, behind `builtin` or `command`, or in an `eval`, or where a `shopt` or `set` word is one the line does not show. A word that only names it (`echo lastpipe | read HOME`) no longer leaves `HOME` or `CDPATH` untracked.
- `make -C "$d"`, `make -C $(echo bld)` and `make -C bl*` found no makefile and were allowed. The directory is not one the line spells out, so the recipes there were never judged. A directory that is empty, or holds `$`, a backtick or a glob, is refused.
- `make -C build` read the makefile in `build`, then judged a recipe
  such as `$(MAKE) -f CMakeFiles/Makefile2` from the directory make was
  started in. That file lives under `build`. The recipe is judged
  there, and a dangerous line in it is still refused.
- `popd -n` drops the entry under the top of the directory stack and `popd +N` or `popd -N` the entry it names, all without moving, and only a `popd` that drops the top enters the entry under it. Every `popd` used to enter that entry, so `pushd safe && pushd .. && popd +1 && make clean-all` read `safe/Makefile` and allowed the `rm -rf ~` in the Makefile where the shell stays and runs make, and `pushd safe && popd -n && make clean-all`, which stays in `safe`, was refused.
- `popd` reads no option or index past `--`, as bash does, so `pushd evil && pushd ../safe && popd -- +1 && make clean-all`, where the bare `popd` returns to `evil` and runs the `rm -rf ~` in its Makefile, is refused again. The `+1` after `--` was taken as an index, which left the line in `safe`.
- `pushd -n DIR` puts `DIR` on the directory stack without entering it, and `pushd +N`, `pushd -N` and a bare `pushd` enter the directory they bring to the top, so `pushd -n safe && make clean-all` reads the Makefile where the line is and `pushd project && pushd other && pushd +1 && make clean-all` reads `project/Makefile`. Both were allowed. A `pushd` into a directory the line does not name still takes its place on the stack, and an index past a `pushd` that may have failed reads every directory on the stack.
- `rm -rf "$tmp"` was refused whenever `tmp` was not a literal path
  under `/tmp`, so a script that had just set `tmp` from `mktemp` or
  from `${TMPDIR-/tmp}/name.$$` could not remove that directory. The
  name is scratch when every assignment in the same script is, and a
  later assignment to a real path poisons it. A variable the script
  never sets stays refused.
- `rm -rf conftest* confdefs.h` is configure deleting the header it
  is about to write again. `confdefs.h` is scratch in the build
  directory, like `conftest*`. `/`, a home directory, and `..` stay
  refused. `a.out` still needs the generated-configure header.
- `rm -rf conftest*`, `conftest.*` and `autom4te.cache`, the scratch an
  autoconf `configure` makes and removes, are now allowed like build
  output, so reading a `configure` script refuses fewer of its lines.
- `rm -rf conftst$IFS..`, `libconftest.dylib$IFS$x`, `conf$$$IFS..` and a backtick after `conftest` were scratch. The suffix split into another operand. A suffix is scratch only when it is literal, or one variable the script assigns to a single path piece.
- `source <(cat x.sh)` and `. <(cat x.sh)` were allowed. A process
  substitution, `/dev/stdin`, `/dev/fd/*` or `/proc/self/fd/*` is not a
  file the guard can open, so that script is unshown.
- `time` after `command` or `builtin` is read as the time program rather than the keyword, as bash reads it, so the `cd` in `command time cd evil; make clean-all` moves only the program's child and the `make` after it is read where the line was.
- `tmp=`(umask 077 && mktemp -d "./confXXXXXX")`` hides `mktemp`
  inside one word, so `rm -rf "$tmp"` was not the directory just made.
  The group is read on its own. It is a subshell, not a file the line
  runs. A temp created outside `/tmp` stays refused.
- `unset -f BASH_ENV` (or `ENV`) takes out a function of that name and leaves an exported startup file in place, so the next `bash -c` is still judged against it. It was taken to drop the file, and `export BASH_ENV=evil.sh; unset -f BASH_ENV; bash -c 'echo ok'` was allowed.
- check-mail reads the message on stdin and does not see recipients passed to sendmail -t. The caller must pass no recipient arguments, or pass them to `check-mail --argv` so each one is judged as a recipient.
- libtool removes `conftst*` after renaming a conftest object, and
  `libconftest.dylib*` after the Apple single-module probe. Those are
  scratch in the build directory, the same as `conftest*`. A parent
  directory or `/` is still refused, and without the configure header
  the names are not a pass.
- phronesis v0.2.5 refuses `rm -rf "$tmp"` after `mktemp`, and
  `rm -rf conftest*`, because its recursive-delete rule has no binding
  for a scratch variable and no configure scratch name. The host table
  already allowed those operands. The line the pack judges names each
  of them under `/tmp`, and every other word is unchanged, so a secret
  beside that `rm` is still refused.

### Documentation

- The reference omitted reason codes check-mail already returns, including an unparsed recipient, an unreadable deny file or pack-law file, and an identity that is not one mailbox. Every code the check can print is listed.

### Miscellaneous

- A small Autoconf 2.71 tree generated by autoreconf is judged as a whole, and the verdict on that tree is the denial the check prints.
- The test workflow runs on a push to any branch, so a work branch
  whose name has no date still gets the host and phronesis jobs before
  it is merged. Pull requests are unchanged.
- `( c[d] ../[e]vil )` is a subshell whose words look like a case pattern. It does not enter that directory, so `make` stays in the directory the line started in.


## 0.4.6 (2026-10-20)

### Fixes

- The C shim builds with installed schemas that represent `List(Text)` as a bare pointer as well as schemas that use a typed pointer list. Both forms encode the same argument-list message.
- The Cap'n runtime is capnp 0.27. capnp 0.20.6 exposes unsound `constant::Reader::get` and `StructSchema::new` (RUSTSEC-2025-0143). The checked-in schema code is regenerated with capnpc 0.27.0.

### Miscellaneous

- ljos-policyd links phronesis 0.2.5 or later. The shell secret check matches a vendor prefix only at a token boundary, so `git commit -m 'fix task-creation'`, `cat disk-usage.rs` and `git checkout risk-notes` are allowed. A `curl -H` header that carries an `sk-proj-` bearer key is still `shell-secret-in-argv`.

## 0.4.5 (2026-10-20)

### Fixes

- The table let seven destructive lines through. A download piped into `python3`, `perl`, `ruby` or `node`, or into a shell through a later stage such as `tee`, now reads as `curl-pipe-shell`, as does `source <(curl ...)`, `. <(curl ...)`, `eval "$(curl ...)"` and a file that `curl -o` or `wget` saves and a later command on the line runs. `chmod` with a leading-zero or setgid mode (`04755`, `2755`, `g+s`) and `install -m 4755` read as `chmod-setuid`. A `git push --force-with-lease` onto `main`, `master` or `develop`, or one that names no branch (no refspec, `HEAD`, a wildcard, `--all`), now reads as `git-force-push`, which ljos turns into a question for the person. A lease push onto any other branch stays allowed, as do `curl URL | python3 -m json.tool`, `curl -o FILE URL`, `chmod 0755` and `git push -u origin BRANCH`.

### Documentation

- The README sample of `ljos-policyd version` prints 0.4.4, the current release.
- The docs site no longer loads sphinx-design, which no page used. custom.css states the insets of the header, the copy-page buttons and the edit link as plain lengths, with no change on screen. `.impeccable/config.json` records the detector ignores for the vendored theme stylesheet, command flags in code, and the house paper colour, each with its reason.
- The reference names the phronesis 0.2.3 limits: a word up to 128 KiB, up to 32768 words, and a Cap'n command body of 512 KiB. Past a limit the answer is `field-too-long` and the host's reason.

### Miscellaneous

- A pull request into develop or main that touches the docs now exports the org sources, builds the site with Sphinx `-n -W`, and runs impeccable 4.5.2 on the built pages against `.impeccable/config.json`. Any finding fails the run. A pull request never publishes the site.
- Each release archive gets a GitHub build attestation from the release workflow, so `gh attestation verify` and the ljos installer can check that this repository built it. Releases before this one have none, and the installer counts them as not published. The release notes line now says what the program does in plain words.
- ljos-policyd links phronesis 0.2.4 or later. Built against 0.2.3, the phronesis law matched `+s` anywhere in a chmod word, so `chmod 644 README+s.md` was refused as a setuid mode and `denies_a_setuid_or_setgid_mode` failed; 0.2.4 reads `+s` only as a mode clause.

## 0.4.4 (2026-10-18)

### Features

- A phronesis refusal reads as the code's name, then the pack's own text (`path-outside-workspace: path outside workspace`). A pack that wrote no text still names its code instead of the bare word `phronesis`.

### Fixes

- Concurrent checks that share a state directory no longer unset the embedded pack. Each check used to delete `pack-<hash>` and rename its own copy into place, so the one that lost the race loaded nothing and answered `deny` with an empty reason (`deny\tphronesis`) for a harmless line such as `git add slug.py test_slug.py`. The pack is now written to a private directory and renamed into place while a lock is held, a pack of the same content hash that is already there is left as it is, and a seat that still cannot load its pack answers `deny\tpack-unavailable`. Checks in one workspace retry a torn read of the shared seat slot instead of answering `bind-failed`.
- A long argument is judged on what it says. A word of 512 bytes or more was refused before the pack read it, so `echo` of a long program was denied with no reason of its own. Release and test builds link phronesis v0.2.3, which keeps each word up to 128 KiB and up to 32768 words. Past those limits, or a command body over 512 KiB, the line is `field-too-long` and the host's reason, as in `field-too-long: argv word exceeds 131072 bytes`.

## 0.4.3 (2026-10-17)

### Fixes

- The crate version reads 0.4.3, so `ljos-policyd --version` and the binstall archive name match the release tag; the v0.4.2 archives still called themselves 0.4.1.

## 0.4.2 (2026-10-14)

### Miscellaneous

- Release binaries link phronesis v0.2.2, whose generated schema C builds under `-Werror` on current macOS clang. The Intel macOS cross file names a C++ compiler, which c-capnproto's meson build now asks for. A manual run of the release workflow builds every target on a branch and publishes nothing; only a `v*` tag publishes.

## 0.4.1 (2026-10-13)

- A phronesis build embeds the compiled images phronesis installs beside its packs (`shell.jimage`, `seat.jimage`) and unpacks them with the sources. phronesis then loads the law from the image and skips the Janet boot image and compiler, so an allowed line takes about 2.3 ms instead of 7.3 ms. With a phronesis that ships no images, the build embeds only the sources and phronesis compiles them as before.
- A line that runs a task runner is judged on what the target runs. `make <target>` reads the Makefile in the working directory (or the one `-C` and `-f` name) and follows the target's prerequisites up to eight levels; `npm run`, `pnpm`, `yarn` and a bare `npm <script>` read the `scripts` of `package.json`, with its `pre` and `post` scripts; `just` and `cargo make` read their recipe files. Each recipe line is judged by the table and phronesis, so `make clean-all` whose recipe runs `rm -rf ~` and `npm run nuke` whose script runs `rm -rf ~/` are refused, and `make test` and `npm run build` still run. A missing or unreadable file leaves the verdict as before. Files are read in-process and cached by mtime and size; nothing is spawned.
- More ways to delete a tree are refused. `rm-rf-outside-tmp` covers a recursive `rm` without `-f` and the trash commands (`rtrash -r`, `trash`, `trash-put`, `gtrash`, `rmtrash`, `gio trash`) given the root, a home directory or a system tree; `rtrash -r /etc` and `trash-put ~` were allowed. `mv-to-dev-null` refuses `mv` into `/dev/null`, and `rsync-delete-root-tree` refuses an `rsync` with a `--delete` flag into the root, a home directory or a system tree. A recursive `setfacl` that strips every entry (`-b`, `-k`) or gives everyone write meets `recursive-chmod-chown` wherever it starts outside `/tmp`, as a sweeping `chmod` does. The command a `docker run`, `podman run` or `nerdctl run` passes the container is judged with each path under a bind mount read as the host path it reaches, so `docker run --rm -v $HOME:/h alpine rm -rf /h/projects` is refused and `docker run --rm alpine rm -rf /app/build` still runs.
- `find-delete-outside-tmp` allows a cleanup of files a tool writes again inside the tree, such as `find . -name '*.pyc' -delete` and `find . -name .DS_Store -delete`. Every starting point is `.` or a plain relative path outside `.git`, and every `-name`, `-iname` or `-path` test names bytecode, objects, patch leftovers, editor swap files or folder metadata from the list in the source. `find . -delete`, `find . -name '*.rs' -delete`, a home, absolute or `..` start, an `-o`, `!` or `-not` in the expression, and a line whose `cd` can leave the tree are still refused.
- `rm-rf-outside-tmp` allows a recursive delete of a top-level scratch directory named as a plain relative path, `tmp`, `.tmp` or `temp`, or a path under one, such as `rm -rf ./tmp/test-output`. `rm -rf ./src`, `src/tmp`, `tmp/../src` and `tmp/.git` are still refused.
- Both need phronesis 0.2.1 or later in a phronesis build, whose default pack makes the same two allowances; phronesis 0.2.0 still refuses these lines after the table allows them.

## 0.4.0 (2026-10-11)

- A phronesis build links phronesis 0.2 and the Cap'n Proto C runtime statically, with no runtime path, and embeds phronesis's default pack. The binary runs on a host with no phronesis install. `build.rs` finds the library under `lib`, `lib64` or `lib/<multiarch>`, and the `pkg-config` route compiles the ShellCheck shim as the `PHRONESIS_DIR` route does.
- phronesis judges every command the table reads inside a line (past wrappers, inside `sh -c` scripts and substitutions), not only the outer line. Its refusal prints the pack's reason after the tab; every phronesis refusal used to read `banned-runner`.
- phronesis state lives under one directory per workspace, so a check in a second workspace is judged like one in the first. With one shared directory phronesis kept the first workspace and refused every line outside it.
- `LJOS_POLICYD_PACK=seat` loads phronesis's seat pack, which adds uv-only Python and the package-manager refusals. The default pack no longer has them.
- The release workflow builds phronesis from source on all four targets, so the release binaries report `(phronesis)`. CI tests a phronesis build beside the table-only one.
- `raw-disk` covers the other ways to wipe a disk: `wipefs -a`, `sgdisk`, `sfdisk`, `fdisk`, `parted`, `blkdiscard`, `mkswap` and `shred` given a block device, `cryptsetup luksFormat`, `badblocks -w`, and a `>` redirection into a block device. Each tool's listing flags stay allowed. `mkfs` on an image file and `dd of=/dev/null` are no longer refused; only a block device is a disk.
- `recursive-chmod-chown` refuses a recursive `chmod`, `chown`, `chgrp` or `setfacl` that starts at `/`, a home directory or a system tree, and a recursive `chmod` that removes every permission or gives everyone write. `chmod -R 777 /` and `chown -R nobody ~` were allowed before.
- `decoded-pipe-shell` refuses a decoder's output handed to a shell: `base64 -d`, `xxd -r`, `openssl base64 -d`, `zcat`, `rev` and the other decoders piped into `sh` or `bash`, or run inside a shell's `$(...)`, `<(...)` or backticks. `echo ... | base64 -d | sh` was allowed before; the table cannot read what such a script runs.
- A function definition's body is judged: `f(){ git push -f; }; f` and `function f { rm -rf ~/x; }` were allowed before.
- More git calls that lose work are refused: `git-push-delete` for `push --delete`, `push -d` and an empty-source refspec such as `:main` or `:refs/tags/v1.0`, `git-branch-force-delete` for `branch -D`, `git-reflog-expire` for `reflog expire --expire=now` and `reflog delete`, `git-history-rewrite` for `filter-branch` and `filter-repo`, `git-update-ref-delete` and `git-worktree-force-remove`. `branch -d`, `reflog expire` with a date and `worktree remove` without `--force` stay allowed, and so does `stash drop`, as before.
- A `-c` on the git line no longer hides what runs. `git -c alias.p='push -f' p` is judged as `git push -f`, an alias that starts with `!` is judged as a shell line, and so is the value of a key git runs as a command, such as `core.sshCommand`, `core.pager` or `credential.helper`.
- `find -exec rm`, `-execdir rm`, `-ok rm`, and `shred` or `unlink` in their place, meet the same starting-point rule as `find -delete`. `busybox` and `toybox` run the applet after them, so `busybox rm -rf ~/x` meets the `rm` rule.
- `rm-rf-outside-tmp` allows a recursive delete of a build output directory named as a plain relative path: `node_modules`, `target`, `dist`, `build`, `.venv`, `__pycache__`, `.next` and the other tool caches listed in the source, or a path under one. A path with `..`, `~`, `$`, a glob, an absolute start or a `.` part is still refused, and so is the whole line when a `cd` or `pushd` on it can leave the tree. `rm -rf node_modules` and `rm -rf target/` were refused before.

## 0.3.0 (2026-10-10)

- `git push --force-with-lease`, in any form, and `--force-if-includes` are allowed. The remote refuses them when it holds commits the pusher has not fetched, so they are the safe way to rewrite a branch. Adding `--force`, `-f` or a `+` refspec is still refused.
- New refusals for git calls that drop uncommitted work: `git-reset-hard`, `git-clean-force` (`-f`, `-fd`, `-fdx`), `git-stash-clear`, and `git-discard-worktree` for `checkout -- .`, `checkout .`, `restore .` and `restore` with no path. `find-delete-outside-tmp` refuses `find -delete` outside `/tmp`.
- An inline program is read: the strings `python -c`, `node -e`, `perl -e` and `ruby -e` code hands to `os.system`, `subprocess.*`, `execSync` or `system` are judged as shell lines, and a recursive tree delete outside `/tmp` (`shutil.rmtree`, `rmSync` with `recursive`, `rm_rf`) is `rm-rf-outside-tmp`.
- A variable command word does not hide git: `g=git; $g push -f` reads `$g` from the assignment, and `$GIT push -f` with no assignment meets the git rules.
- A test runs the 24 lines of the launch comparison through the table.
- A script the table reads also runs the commands inside its `$(...)`, backticks, `<(...)`, `>(...)` and `( ... )` subshells, nested to four levels, and the table judges each. `eval ARGS` is read as a script, and the command after `if`, `then`, `do`, `{`, `!` and `coproc` is the one judged. A substitution is one word of its command, so a `;` inside it no longer cuts the script. `sh -c 'echo $(git push -f)'` was allowed before. Single quotes and an escaped `$` stay text.
- `cargo binstall ljos-policyd` builds from source on a target with no release tarball, such as Windows or musl Linux. The `compile` strategy was off, so binstall failed there. cargo-quickinstall stays off.
- The table judges every command a line runs through a wrapper or a shell. `env`, `nice`, `nohup`, `time`, `exec`, `command`, `timeout`, `xargs`, `setsid`, `stdbuf`, `ionice` and leading `NAME=value` words are taken off, with their flags, and a shell's `-c` script (`sh -c`, `bash -lc`, `sh -c -- SCRIPT`, `bash -o pipefail -c`) is read as its own line. So is the string `env -S`, `flock FILE -c` and `watch` hand to a shell. `env git push -f` and `sh -c "git push -f"` were allowed before, and so was every hook that asks this binary.

## 0.2.6 (2026-10-10)

- `git-force-push` refuses every push that can overwrite the remote: a `+` refspec
  (`git push origin +main`), `--force-with-lease=REF`, `-f` inside a flag
  cluster such as `-fu`, and `--mirror`. Only the bare words `--force`, `-f`
  and `--force-with-lease` were refused before.
- `rm-rf-outside-tmp` reads a `..` in an operand as outside `/tmp`, so
  `rm -rf /tmp/../home/u` is refused.
- The explanation says why a model cannot mediate. An unmatched command
  is an allow. Fail-closed is `POLICYD_REQUIRED`, and it covers a
  missing binary.

## 0.2.5 (2026-10-04)

- A phronesis build runs the built-in table first and keeps its refusals,
  so it refuses `rm -rf` outside `/tmp`, setuid `chmod` and raw-disk
  writes as the table build does; phronesis adds its own refusals after.
- `ljos-policyd version` names the backend: `phronesis` or `host table`.
- The README says what is refused, in what order, and how to tell which
  backend a binary uses.

## 0.2.4 (2026-10-04)

- The recursive-delete rule judges each `rm` or `rtrash` on a hooked line
  by its own operands. Redirections, separators and later commands no
  longer count as delete targets, and a second delete after `;`, `&&`,
  `||` or `|` is judged too.
- Everything in 0.2.3, which was published without the line above and is
  yanked.

## 0.2.3 (2026-10-04, yanked)

- `curl-pipe-shell` refuses a download handed to a shell: a fetching stage
  piped into a shell stage, or a shell running a download through `$( )`,
  `<( )`, backticks or `-c`. A line that names a download tool and a shell
  without that (`git fetch`, then `bash build.sh`; a pattern `curl|shell`)
  is no longer refused.
- `PHRONESIS_DIR` / `pkg-config phronesis` enables `phronesis_check_shell`
  as the check. Missing library still compiles (host argv table).
- A seated check binds the host slot to the process cwd and loads the
  Janet pack from `$PHRONESIS_PREFIX/share/phronesis/policy/shell.janet`.

## 0.2.2 (2026-09-15)

- README names the `capnp` verb.

## 0.2.1 (2026-09-15)

- Usage names `check|exec|capnp|version`. A missing or unknown verb
  no longer pretends the binary is check and exec only.

## 0.2.0 (2026-09-15)

- Cap'n `PolicyDecision` / `Decision` / `checkShell(argv)` as the typed
  API, derived from phronesis (Ali Akber Saifee / indynull, HaoZeke;
  MIT). Seat, model, and audio planes stay out.
- `ljos-policyd capnp -- argv` writes a packed PolicyDecision.
- 0.1.1 argv classes (privilege, remote-exec, setuid, raw disk, force
  with lease) are the phronesis shell-danger table, same authors.


## 0.1.1 (2026-09-15)

- Privilege runners include `su`, `pkexec`, `run0`.
- Remote-exec covers wget and fetch as well as curl.
- `chmod` setuid and `dd`/`mkfs` to raw disks are deny.
- `git push --force-with-lease` is deny.
- `python -c` stays allow: this hook sits on a general agent shell.

## 0.1.0

First public release.
