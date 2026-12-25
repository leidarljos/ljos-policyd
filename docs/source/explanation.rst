Why a program and not a question to a model
===========================================

A model that is asked "may this run?" sometimes says yes to the wrong command. An agent that
can talk its way past the check is the case the check is for, and indirect prompt injection
shows that instructions carried in data change what a model permits (Greshake et al.,
doi:10.48550/arXiv.2302.12173). So the answer comes from the words of the command and a fixed
table. The same words get the same answer, on every machine and without a network.

Why a match only warns
======================

`Saltzer and Schroeder (1975) <https://doi.org/10.1109/PROC.1975.9939>`__ would deny when a case is uncertain. This check does not. It says what
it saw and leaves the choice to whoever runs the command, because it helps against mistakes
and is no boundary. The person who wants a stop writes one line, ``block-on-warning true``, and
a check that cannot finish lets the command run even then.

What it guards against
======================

It catches honest mistakes: a secret on the command line, a destructive command, a rewrite of
published history, a write to the agent's own hooks or policy. It is no sandbox against a
program that hides what it does. It checks a literal path in a redirection, in ``tee``, ``cp``,
``install`` or ``mv``, and in an ``open`` or ``write`` call of an inline program. A name built by
concatenation, by ``Path.home()`` or by an interpreter it does not read is outside its sight,
and so is everything a recipe or a build script runs.

Two tables: the one inside, and phronesis
=========================================

Every build has the table that :doc:`What each rule matches <rules>` describes. A build that finds
`phronesis <https://github.com/leidarljos/phronesis>`__ 0.2.5 or later, through ``PHRONESIS_DIR`` or ``pkg-config``, runs that library's
rule pack as well, on the command and on each command found inside it. The table goes first,
and its answer stands: the pack is asked about a command the table lets pass, so it can add a
warning and cannot take one away. The programs of a release are built this way, and
``ljos doctor`` warns about one that is not.

.. code:: console

   $ # a release
   $ ljos-policyd version
   ljos-policyd 0.10.1 (phronesis)
   $ # a source build without the library
   $ ljos-policyd version
   ljos-policyd 0.10.1 (host table)

The library and its default pack are part of the program, which needs no phronesis on the
machine and keeps no path of the one that built it. On first use it writes the pack under
``$PHRONESIS_STATE_DIR`` and loads it from there. The default pack knows the classes of the table,
and also a secret written into the command, as a token in a URL or a header.
``LJOS_POLICYD_PACK=seat`` loads a larger one, which asks for uv where Python runs and warns about
``pip``, ``npm``, ``yarn``, ``pnpm``, ``bun`` and ``poetry``. ``PHRONESIS_JANET_PACK`` names a pack of yours
in place of both.

The dangerous classes, the ``PolicyDecision`` message and the ``checkShell(argv)`` call come from the
phronesis project (Ali Akber Saifee / indynull, HaoZeke; MIT).

Why this is a crate of its own
==============================

It answers one question, "may this command line run?", and records nothing but a log of hits.
What a person said lives in packset, what a piece of work produced in deedar, who works on what
in claimdag. ``ljos policy`` prints this verdict together with the rules of a seat. Mixing the
answer into a memory store is how a hook starts writing to one.
