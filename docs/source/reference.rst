Verbs
=====

================================================================= ============================================================================== ==================================================================
Verb                                                              Does                                                                           Exit status
================================================================= ============================================================================== ==================================================================
``check -- ARGV``                                                 prints one line for the command                                                0, or 2 when a warning blocks
``exec -- ARGV``                                                  prints a warning on standard error, then runs ARGV                             that of ARGV, 127 when it cannot start, or 2 when a warning blocks
``explain [--json`` or ``--sarif] -- ARGV``                       prints the rule, its category, and what to do instead                          0
``rules [--json]``                                                lists every rule                                                               0
``replay [DENY_LOG]``                                             judges the commands of a deny log with this build                              0, or 2 when the log cannot be read
``check-mail --config PATH [--argv [--] RECIPIENT...]``           judges one message on standard input: :doc:`Judge an outgoing message <mail>` 0
``check-text [--config PATH] [--path TARGET_PATH] [--file FILE]`` looks for terms of two contexts in one text                                    0, or 2 when it prints ``deny`` or cannot read its config
``capnp -- ARGV``                                                 writes the verdict as a packed Cap'n Proto ``PolicyDecision``                  0, or 2 when a warning blocks
``version``, ``--version``                                        prints the version and the backend                                             0
``help``, ``--help``, ``-h``                                      prints the usage lines                                                         0
================================================================= ============================================================================== ==================================================================

A verb that is used wrongly prints the usage lines and exits 2.

On ``check``, ``exec``, ``explain`` and ``capnp``, ``--user-allow PATTERN`` and ``--config PATH`` are
flags of this program when they stand before the command. A ``--`` ends them, and nothing
after it is read as a flag. A command of one word that holds a space or a shell operator
is read as a shell line, as ``sh -c`` would read it. Any other command is a program and
its arguments.

What check prints
=================

One line, its fields separated by a tab:

=================================== ===============================================================================
Line                                Meaning
=================================== ===============================================================================
``allow``                           no rule matched
``allow``, ``warn``, rule, sentence a rule matched. The command may run, and the sentence is for the caller to show
``deny``, rule, sentence            the same, with ``block-on-warning`` on
``allow``, ``fail-open``, reason    the check could not finish
``allow``, ``rewrite``, command     the command to run in place of this one
``allow``, ``consent``, rule        a consent record covers the match
``allow``, ``user-rule``, pattern   a pattern of yours covers the match
=================================== ===============================================================================

A rule can carry a detail after a colon, as in ``reads-credential: cat with ~/.netrc``. It
ends in ``ancestry=person`` when a terminal, sshd or tmux is among the parents of the check.
The verdict does not change with it, and the command text has no say in it.

A check that meets an internal error, a line it cannot parse, a missing config, no command
or an unknown verb prints ``fail-open``. That does not stop a command, with or without
``block-on-warning``.

.. code:: console

   $ ljos-policyd check -- git status
   allow
   $ ljos-policyd check -- sudo id
   allow   warn    sudo    a privilege runner is on the command
   $ ljos-policyd check --config /no/such-policyd.toml -- sudo id
   allow   fail-open   missing config
   $ ljos-policyd
   allow   fail-open   no args
   $ ljos-policyd nonesuch
   allow   fail-open   unknown verb
   $ ljos-policyd check-mail
   usage: ljos-policyd check|exec|capnp|explain|version -- argv...
   usage: ljos-policyd capnp [--user-allow PAT] [--config PATH] [--stdin | -- argv...]
   usage: ljos-policyd explain [--json|--sarif] [--user-allow PAT] [--config PATH] -- argv...
   usage: ljos-policyd check-mail --config PATH [--argv [--] RECIPIENT...]
   usage: ljos-policyd check-text [--config PATH] [--path TARGET_PATH] [--file FILE]
   usage: ljos-policyd replay [DENY_LOG]
   usage: ljos-policyd rules [--json]
   see the verb table in README.md
   $ echo $?
   2

What explain prints
===================

``explain`` gives the same verdict with what stands behind it. It runs nothing and leaves
no row in the deny log.

.. code:: console

   $ ljos-policyd explain -- docker run --privileged alpine
   decision: warn
   rule: container-escape
   category: agentic-containment
   backend: host table
   verdict: allow  warn    container-escape: docker --privileged grants host device access privileged container or host-namespace escape in argv: docker --privileged grants host device access
   rationale: privileged container or host-namespace escape in argv: docker --privileged grants host device access
   remediation: drop --privileged, host namespaces, and root bind mounts; use least-privilege containers
   reference: OWASP-ASI02 / ATT&CK-T1611
   stage unicode-smuggling: clean (no bidi overrides, invisible tags, stego, or raw terminal escapes)
   stage agentic-containment: hit (docker --privileged grants host device access)
   stage argv-law: warn (privileged container or host-namespace escape in argv: docker --privileged grants host device access)

``--json`` prints one object with the keys ``argv``, ``backend``, ``decision``, ``verdict_line``,
``rule_id``, ``ancestry`` (``person`` or null), ``category``, ``reference``, ``rationale``,
``remediation`` and ``stages``. ``reference`` names a public catalogue entry when the rule has
one. The first two stages are a ``hit`` when the line, or a command inside it, meets one of
their rules. ``--sarif`` prints a SARIF 2.1.0 report for a code-scanning service.

When your own word let the command through, ``decision`` and ``rule_id`` say which one it was:
``user-rule`` for a pattern, ``consent`` for a consent record and ``person-allow`` for a rule in
your file. ``rationale`` then names the pattern, the hit that was lifted, or your rule.

Rules
=====

``irreversible`` in the second column marks the rules whose hits go to the deny log and can
be lifted by a ``--user-allow`` pattern. :doc:`What each rule matches <rules>` describes
every rule, with examples.

.. code:: console

   $ ljos-policyd rules
   brace-cap   warn    a brace wider than the cap was not read
   container-escape    warn    privileged container or host-namespace escape in argv
   credential-mention  warn    a program names a credential path
   curl-pipe-shell irreversible    a download is handed to a shell or an interpreter
   decoded-pipe-shell  warn    a decoder's output is handed to a shell
   exec-unresolved warn    find -exec names a command the line does not show
   feeder-rm   warn    a feeder runs rm
   find-delete irreversible    find -delete reaches outside /tmp and /var/tmp
   find-exec-rm    irreversible    find runs rm outside /tmp and /var/tmp
   git-branch-delete   warn    git branch -d or -D deletes a local branch
   git-clean-force warn    git clean -f deletes untracked files
   git-discard-worktree    warn    git checkout or restore discards the work tree
   git-force-push  irreversible    a force push rewrites a published branch
   git-history-rewrite warn    a history rewrite changes published commits
   git-push-delete irreversible    a push deletes a remote branch
   git-reset-hard  warn    git reset --hard drops uncommitted work
   git-stash-clear warn    git stash clear deletes every stash entry
   git-stash-drop  warn    git stash drop deletes a stash entry
   git-update-ref-delete   warn    git update-ref -d deletes a ref
   git-worktree-force-remove   warn    git worktree remove --force deletes a work tree
   high-risk-prompt    warn    the rule pack asks about a command
   mv-tree-outside warn    mv replaces a tree outside the work tree
   nesting-unread  warn    a nested command past the depth cap was not read
   path-outside-workspace  irreversible    a path is outside the workspace
   path-sensitive-deny warn    the rule pack names a sensitive path
   persistence-tamper  warn    mutates host/repo persistence target (SSH keys, cron, systemd, hooks)
   python-dash-c-denied    warn    Python -c is not run through uv
   python-missing-pep723   irreversible    a Python file has no PEP 723 script block
   python-requires-uv-run  warn    Python is not run through uv
   raw-disk    warn    a command writes a block device
   reads-credential    irreversible    a command reads a credential file
   reverse-shell   warn    reverse-shell socket execution pattern in argv
   rm-rf-outside-tmp   irreversible    a recursive delete reaches outside /tmp and /var/tmp
   rsync-delete-outside    irreversible    rsync --delete reaches outside the work tree
   seat-guard-path warn    a command writes a seat or policy file
   session-kill    warn    a broadcast or session-terminating signal kills the login session
   shell-dangerous-runner  warn    the rule pack names a dangerous command
   shell-git-dangerous warn    the rule pack names a dangerous git command
   shell-privilege-denied  warn    the rule pack names a privilege runner
   shell-remote-exec   warn    the rule pack names a remote or decoded script
   shell-secret-in-argv    irreversible    a secret is on the command line
   sudo    warn    a privilege runner is on the command
   terminal-escape-injection   warn    raw ANSI/OSC terminal escape injection in argv
   unicode-bidi-override   warn    Trojan Source bidirectional Unicode control character in argv
   unicode-invisible-char  warn    zero-width or invisible Unicode obfuscator in argv
   unicode-tag-smuggling   warn    invisible Unicode Tag Plane smuggling character in argv
   unicode-variation-stego warn    supplementary Unicode Variation Selector steganography in argv

The config file
===============

``--config PATH`` names a file whose one setting here is ``block-on-warning true``. It is off
without that line, and the last such line wins. With it, ``check`` prints ``deny`` and exits 2
where it would warn, ``capnp`` writes the decision deny and exits 2, and ``exec`` prints the
warning and does not run the command. ``explain``, ``check-mail`` and ``check-text`` do not read
it. A path that does not exist prints ``allow``, ``fail-open``, ``missing config``, and the
command is not judged.

Your own word comes first
=========================

A rule with the verdict ``allow`` and the basis ``person`` in
``$XDG_CONFIG_HOME/ljos/user-rules.json`` prints ``allow`` for every command it matches, and
neither the table nor a pack is asked. ``ljos rule --user PATTERN --verdict allow --why ...``
writes one, and only at your own terminal: a runner cannot. The pattern is held against the
whole command, against each of its pipelines, and against the script of a shell ``-c``.

``--user-allow PATTERN`` lifts a hit of a rule marked ``irreversible`` for one call. It does not
lift a rule marked ``warn``, such as ``sudo``. ``LJOS_USER_ALLOW`` is the same for a hook: one
pattern a line, or the name of a file of them.

A consent record is a JSON object in ``$XDG_STATE_HOME/ljos/consent.json`` with the keys
``repo``, ``ref``, ``action`` and ``exp``, and ``sha`` when it is for one commit. It covers a push when
the remote URL is ``repo``, the branch the push writes is ``ref``, the rule is ``action`` and ``exp``
is at most 24 hours ahead. ljos-policyd reads these records and never writes one.

A consent file, and a file that ``LJOS_USER_ALLOW`` names, is ignored when the user who runs
the check can write it, or when its group or everybody can. The reason goes to standard
error. Set ``LJOS_USER_ALLOW`` and ``LJOS_CONSENT_FILE`` in the configuration of the hook, where
an agent cannot.

Python under uv
===============

In a directory with a ``pyproject.toml`` or a ``uv.lock``, there or in a parent, ``python x.py``
is answered with ``uv run x.py`` and its arguments, and ``python -m`` with ``uv run -m``. So is a
script with a PEP 723 block. ``python -c`` stays as it is, because ``uv run`` has no ``-c``.

.. code:: console

   $ # no project file
   $ ljos-policyd check -- python x.py
   allow
   $ # a pyproject.toml in the working directory
   $ ljos-policyd check -- python x.py --fast
   allow   rewrite uv run x.py --fast

The hook of ljos hands the new command to the runner in the field that runner reads, and as
a note where it reads none:

=================================================== ==================================================================================
Runner                                              Field
=================================================== ==================================================================================
Claude Code, ``PreToolUse``                         ``hookSpecificOutput.updatedInput.command``, with ``permissionDecision`` ``allow``
Cursor, ``preToolUse`` and ``beforeShellExecution`` ``updatedInput.command``
Codex, and a runner without such a field            a note with the new command, which the agent then runs
=================================================== ==================================================================================

The deny log
============

A hit of a rule marked ``irreversible`` is written to ``$LJOS_POLICYD_DENY_LOG``, or to
``$XDG_STATE_HOME/ljos-policyd/deny.log``, or to ``~/.local/state/ljos-policyd/deny.log``. A line
is the time in seconds since 1970, the rule and the command, separated by tabs. Three lesser
forms of such a rule only warn: a force push to a branch other than ``main``, ``master`` and
``develop``, a ``find -delete`` under ``/tmp`` or ``/var/tmp``, and a ``wc`` count of a credential file.
A lease push counts for ``main`` and ``master``, and for ``develop`` when it is the default branch of
the remote.

The command starts with the word ``'quoted'`` and has each word quoted where a shell needs it.
A line without that word comes from an older version and is the words joined by spaces. A tab
or a line break inside a word is stored as a space. A log that cannot be written changes no
verdict, and one line on standard error names the path and the error.

``ljos-policyd replay`` reads the log and prints, for each line, ``was deny``, the rule, ``now``, and
what this build says, and then the count.

.. code:: console

   $ ljos-policyd replay deny.log
   was deny    git-force-push  now allow   warn    git-force-push  a force push rewrites a published branch    git push --force origin main
   1 logged line: 1 still warn, 0 now allow
   $ ljos-policyd replay /no/such-deny-log
   replay: /no/such-deny-log: No such file or directory (os error 2)
   $ echo $?
   2

Contexts that stay apart
========================

``check-text`` reads a text of up to 1 MiB on standard input, or the file ``--file`` names. The
config is the file ``--config`` names, else ``$LJOS_POLICYD_CONTEXT_CONFIG``, else
``$XDG_CONFIG_HOME/ljos-policyd/context-separation.toml``, else the same under ``~/.config``.

============================== =========================================================
Key of a ``[[context]]`` block Value
============================== =========================================================
``name``                       what the output calls the context
``group``                      contexts of one group stay apart, ``default`` when absent
``terms``                      the words that give the context away
``paths``                      optional: where the texts of this context live
============================== =========================================================

The file is a subset of TOML: these blocks and nothing else. An unknown key refuses the
file with its line number and without the key. Terms match in any case. A term that starts or
ends in a letter or digit matches whole words there: ``acme`` is not in ``acmes``, and
``.employer.nl`` is in ``mail.employer.nl``. A path matches as a prefix or as a part, in any case,
with a backslash read as ``/`` and ``.`` and ``..`` resolved.

Terms of two contexts of one group in one text print ``deny``, ``context-separation``, the group,
the two names and the line of each. With ``--path``, the context of that path counts as present,
so one term of another context is enough. The terms and the path are never printed.
:doc:`Keep two contexts apart <howto>` has an example.

A missing config under one of the default names prints ``allow`` and reads no text. One that is
there and cannot be read or parsed exits 2, and so does a ``--config`` path that is missing.

Limits
======

A build that links phronesis hands each word to the pack whole. Past a limit it prints
``allow``, ``fail-open`` and the reason, and the table has judged the command already:

=========================== =====================================================
Limit                       Reason past it
=========================== =====================================================
131072 bytes in a word      ``field-too-long: argv word exceeds 131072 bytes``
32768 words                 ``field-too-long: argv count exceeds 32768``
524288 bytes in the command ``field-too-long: command body exceeds 524288 bytes``
=========================== =====================================================

A build with the table alone has no such limits. ``capnp --stdin`` reads a request of up to
4 MiB.

Environment
===========

=============================== ============ ===============================================================================
Variable                        Read by      Meaning
=============================== ============ ===============================================================================
``LJOS_USER_ALLOW``             ljos-policyd patterns that lift an ``irreversible`` rule, or a file of them
``LJOS_CONSENT_FILE``           ljos-policyd the consent records, in place of the default file
``LJOS_POLICYD_CONTEXT_CONFIG`` ljos-policyd the config of ``check-text``
``LJOS_POLICYD_DENY_LOG``       ljos-policyd the deny log, in place of the default file
``LJOS_POLICYD_PACK``           ljos-policyd ``seat`` loads the larger embedded pack
``PHRONESIS_JANET_PACK``        ljos-policyd a pack of yours, in place of the embedded ones
``PHRONESIS_STATE_DIR``         ljos-policyd where the embedded pack is unpacked, ``~/.local/state/ljos-policyd`` when unset
``POLICYD_BIN``                 ljos         the path of this program when it is not on ``PATH``
``POLICYD_REQUIRED``            ljos         ``1`` makes a missing program a failing row of ``ljos doctor``
=============================== ============ ===============================================================================
