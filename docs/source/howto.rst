Check a command from a hook
===========================

A hook calls the program and shows what it prints. The command comes after ``--``, one
argument a word, or as one word that holds the whole shell line.

.. code:: console

   $ ljos-policyd check -- git push origin main
   allow
   $ ljos-policyd check -- git push --force origin main
   allow   warn    git-force-push  a force push rewrites a published branch
   $ echo $?
   0

The exit status is 0 either way, so a hook that only looks at the status never stops a
command. The fourth field is a sentence for the person or the agent who reads it.

Make a warning block
====================

.. code:: console

   $ echo 'block-on-warning true' > policyd.conf
   $ ljos-policyd check --config policyd.conf -- git push --force origin main
   deny    git-force-push  a force push rewrites a published branch
   $ echo $?
   2

The setting is off without that line. With it, ``check`` prints ``deny`` and exits 2, which
hooks of coding agents read as a refusal, and ``exec`` prints the warning and does not run
the command. A check that cannot finish still allows.

Run a command only after the check
==================================

.. code:: console

   $ ljos-policyd exec -- echo ran
   ran

``exec`` prints a warning on standard error when a rule matches, and then becomes the named
program, so the exit status is the program's own.

See why a rule matched
======================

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

``--json`` prints the same as one object, and ``--sarif`` as a report for a code-scanning
service.

Allow a command of yours
========================

.. code:: console

   $ ljos-policyd check -- rm -rf /srv/cache
   allow   warn    rm-rf-outside-tmp   a recursive delete reaches outside /tmp and /var/tmp
   $ ljos-policyd check --user-allow 'rm -rf /srv/cache*' -- rm -rf /srv/cache
   allow   user-rule   rm -rf /srv/cache*
   $ ljos-policyd check --user-allow 'sudo *' -- sudo id
   allow   warn    sudo    a privilege runner is on the command

The pattern lifts a delete, a push or a read that cannot be undone. A plain warning, such as
the one for ``sudo``, stays. For a rule that holds in every session, write
``ljos rule --user PATTERN --verdict allow --why "..."`` at your own terminal: the check then
prints ``allow`` for the commands it matches and asks nothing else. A runner cannot write one.

Keep two contexts apart
=======================

A person who works for two employers does not want one of them named in the notes of the
other. Say which words belong to which, and check a text before it is saved:

.. code:: console

   $ cat contexts.toml
   [[context]]
   name = "north-studio"
   group = "employers"
   terms = ["Acme Corp", "acme.example"]
   paths = ["Software/North/"]

   [[context]]
   name = "south-labs"
   group = "employers"
   terms = ["Globex"]
   paths = ["Software/South/"]
   $ cat mixed.txt
   Acme Corp sent the plan.
   Globex answers on Monday.
   $ ljos-policyd check-text --config contexts.toml --file mixed.txt
   deny    context-separation  group=employers contexts=north-studio,south-labs lines=1,2
   $ echo $?
   2
   $ ljos-policyd check-text --config contexts.toml --file south.txt
   allow
   $ ljos-policyd check-text --config contexts.toml --file south.txt --path Software/North/plan.org
   deny    context-separation  group=employers path=north-studio intrudes=south-labs line=1
   $ echo $?
   2

``--path`` says where the text will live, so a text that names only the other side is found as
well. The words themselves are never printed. A commit hook can call this for every staged
file.

Judge the commands of a deny log again
======================================

.. code:: console

   $ ljos-policyd replay deny.log
   was deny    git-force-push  now allow   warn    git-force-push  a force push rewrites a published branch    git push --force origin main
   1 logged line: 1 still warn, 0 now allow
   $ ljos-policyd replay /no/such-deny-log
   replay: /no/such-deny-log: No such file or directory (os error 2)
   $ echo $?
   2

Run it after an update, to see which commands of the past weeks the new rules treat
differently. Without a name it reads the default log.

Read the verdict from a program
===============================

.. code:: console

   $ ljos-policyd capnp -- true | wc -c
   48

``capnp`` writes a packed Cap'n Proto ``PolicyDecision``, the message of the phronesis schema. A
Rust program links the crate and calls ``ljos_policyd::verdict`` in its own process.

Point ljos at the program
=========================

``ljos`` looks at ``POLICYD_BIN`` and then on ``PATH``, and ``ljos doctor`` says what it found. A
missing program is a report, and commands still run. ``POLICYD_REQUIRED=1`` makes the report a
failure of the doctor and still stops no command.
