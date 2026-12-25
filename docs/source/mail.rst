``check-mail`` reads one RFC 5322 message on standard input and prints one JSON
object. The verdict is ``allow``. Every condition of this page that the message meets
is a reason, with a code and a detail, and the caller decides what to do about it.
Below, a header that is refused is one that gives such a reason. An empty list is
not a grant to send, and the body of the message is not read.

Set it up
=========

The config has one key a line, and a relative path is read from the directory of
the config file.

.. code:: text

   identity mailseat@example.test
   deny-file deny.txt
   pack-law law.txt
   subaddress +-=

============== ==================================================================================================================================
Key            Value
============== ==================================================================================================================================
``identity``   the one address ``From`` has to be
``deny-file``  the file of addresses and domains nothing may be sent to
``pack-law``   a second file of denied domains, one ``deny-domain`` a line
``subaddress`` optional: the characters between a mailbox and a tag, ``+-=`` when the line is absent. ``.``, ``@``, ``%`` and ``!`` cannot be one
``alias``      optional, any number of lines: a family of domains, described below
============== ==================================================================================================================================

With ``domain blocked.test`` in the deny file:

.. code:: console

   $ ljos-policyd check-mail --config mail.conf < message.eml
   {"verdict":"allow","reasons":[]}
   $ ljos-policyd check-mail --config mail.conf < blocked.eml
   {"verdict":"allow","reasons":[{"code":"recipient-domain-denied","detail":"to blocked.test"}]}

``sendmail -t recipient`` adds a recipient that is not in the headers, and a check of
the message does not see it. Pass no recipient arguments to the mail program, or pass
the same ones to the check: ``check-mail --config PATH --argv [--] RECIPIENT...``. An
argument is judged as a header recipient is. ``--config`` comes before ``--argv``.

The sender
==========

``From`` has to be ``identity``, after ASCII case folding and nothing else. The mailbox is
the address in angle brackets, read from the raw header after a folded line is joined.
An encoded word in the display name is decoded for display alone, and an encoded
address is refused. So are a missing or second ``From``, one that does not parse, a
group, and an address that NFKC or the removal of an invisible character would change.

``Sender``, ``Errors-To`` and ``Return-Path`` are held to the same rule when they are there.
An empty ``Return-Path`` is fine. Any ``Resent-*`` header is refused, and so is any
``Apparently-To``.

Every other address
===================

``To``, ``Cc`` and ``Bcc`` are refused when the mailbox is an ``address`` line of the deny
file, or when its domain, or a parent of that domain, is named by the deny file or by
the pack-law file. A group in one of them still contributes its mailboxes.
``Reply-To``, ``Sender``, ``Return-Path``, ``Errors-To``, ``Disposition-Notification-To``,
``Return-Receipt-To``, ``Delivery-Receipt-To``, ``Mail-Followup-To`` and ``Mail-Reply-To`` are
held against the same lines.

How an address meets a deny line
================================

An ``address`` line is one mailbox and not its domain. It covers these spellings:

- the mailbox itself, and the mailbox with a subaddress separator and anything after it
- every address whose skeleton starts with the skeleton of the line, at the domain of
  the line or at one of its alias family
- what the family of its provider makes one mailbox

The skeleton is the local part after NFD, without combining marks, with the case folded
twice, without combining marks once more, after NFC, and without ``.``, ``_``, ``-``, ``+`` and
``=``. The second fold turns a capital sharp s into ss. The second removal drops the dot
that folding İ leaves, so İ and i are one skeleton, and a mark cannot join the letter
before it and escape the comparison: ``abc``, U+0301, ``x`` is denied by ``abc``. An enclosing
mark goes with the combining marks. A decimal digit of any script is the ASCII digit of
the same value, and ASCII ``0`` is not ``o``.

This refuses too much on purpose. A line for ``john`` also refuses ``johnny`` and
``jo.hn-x``, so a provider that ignores a character no family lists cannot deliver to a
denied mailbox. A skeleton under three characters is not used as a prefix: ``jo`` denies
``jo`` and ``jo+tag`` and not ``john``.

A ``domain`` line covers the domain and everything under it: ``domain example.test`` covers
``a.example.test``, and a star is not how to say so. It is compared after NFKC and IDNA,
so a full-width spelling and the punycode form are the domain itself. Case is folded as
in the skeleton, so ß is ss, and ı and İ are i. An invisible character is removed first.
A look-alike that these passes leave alone is another domain.

Providers with several names
============================

A family says which domains and spellings a provider delivers to one mailbox. It applies
to the line and to the recipient, and it adds its separators to ``subaddress`` on its
domains.

=============================================================== ======================= ========= ======================================================================================================
Domains                                                         One mailbox across them Separator Also
=============================================================== ======================= ========= ======================================================================================================
``gmail.com``, ``googlemail.com``                               yes                     ``+``     dots in the local part are ignored
``fastmail.com``                                                one domain              ``+``     ``<local>@<user>.fastmail.com`` is ``<user>+<local>@fastmail.com``
``proton.me``, ``protonmail.com``, ``protonmail.ch``, ``pm.me`` yes                     ``+``     
``icloud.com``, ``me.com``, ``mac.com``                         yes                     ``+``     
``outlook.*``, ``hotmail.*``, ``live.*``, ``msn.*``             no                      ``+``     
``yahoo.*``, ``ymail.*``, ``rocketmail.com``                    no                      ``-``     a line is also cut at its first separator, so one disposable address covers its base and every keyword
=============================================================== ======================= ========= ======================================================================================================

At Fastmail every label in front of the domain is the user, and a hyphen there is part
of the name. A punycode label is decoded and folded as a local part, so
``x@xn--bcher-kva.fastmail.com`` is ``bücher+x@fastmail.com``. A decoded label with a joiner
in it is not used, and the punycode form stays.

The skeleton prefix crosses a family whose domains are separate mailboxes as well: a line
for ``john@outlook.com`` also denies ``john@hotmail.com``, ``john@live.com``, ``john@msn.com``
and ``john@outlook.de``. A ``domain`` or ``deny-domain`` line on a domain of a family that is
one mailbox covers all its domains, so ``domain gmail.com`` also refuses ``googlemail.com``.

An ``alias`` line adds a family: ``alias DOMAIN[,DOMAIN...] SEPARATORS [FLAG...]``. A domain
may be ``LABEL.*``, every domain whose first label is that one. The flags are:

``shared``
   the domains, and the same subdomain of each, are one mailbox
``dots``
   dots in the local part are ignored
``subdomain``
   ``<local>@<user>.<domain>`` is the user, the first separator of the line
   and the local part, at the domain
``cut``
   the line is also cut at its first separator

An ``alias`` line cannot remove a built-in family. One that does not parse, or that names a
domain or a flag twice, refuses the config.

What is no address
==================

Refused in every header that is held against the deny file, because no line could name it:

- a domain literal, ``@[ ... ]``
- a domain that is no hostname after IDNA: an underscore, ``!`` or ``+`` in it, a label that
  starts or ends with a hyphen, a label over 63 characters, a name over 253
- an all-numeric domain, judged after IDNA: a dotted quad, a shorter form that ``inet_aton``
  accepts, a hex label, a label with a leading zero, also with U+3002 or U+FF61 as the dot
- a source route, ``<@host:mailbox>``
- ``@``, ``%`` or ``!`` in a local part, quoted or escaped or not, and a character that NFKC
  turns into ASCII punctuation, such as a full-width ``@`` or ``+``
- a default ignorable code point, a noncharacter, an unassigned or private-use code point,
  a format or control character, a space separator, or a spacing mark on an ASCII letter
- a label of a domain, or a local part, that mixes Latin with Cyrillic or Greek
  (``mixed-script``)

A zero-width space and a braille blank are removed before the comparison. A joiner, a
variation selector, a keycap and a tag flag are format characters here, so a name in
Devanagari, Persian or Sinhala that uses a joiner is ``recipient-unparsed``, and so is an
emoji made of several. Plain Devanagari, Arabic, Chinese, Japanese, Korean and Thai, a
single emoji and one with a skin tone are addresses. A local part wholly in Cyrillic or
Greek is another mailbox than the Latin one it looks like.

The two files
=============

The deny file has ``address``, ``domain``, ``handle``, ``term`` and ``pair`` lines. This check reads
the first two, and other checks may share the file for the rest. The pack-law file has
``deny-domain`` lines, and a line that would allow a domain refuses the file.

A line that could never match refuses its file, and then every send is refused: a value
that is no hostname (a star, a colon, a slash, an at-sign, a space), a domain that no
recipient can have, an ``address`` whose local part this check would refuse or whose
skeleton is empty. The detail is the number of the line, and never its value.

A message over 1 MiB is refused, and so are a control character, U+0085, U+2028 or U+2029
in the header block, a header line over 998 octets, a header block that mixes CRLF with a
bare LF, and a config that cannot be read.

Reasons
=======

======================================== ================================================================================================================================
Code                                     When
======================================== ================================================================================================================================
``from-missing``                         no From
``duplicate-from``                       more than one From
``from-not-identity``                    From is not the configured identity
``from-unparsed``                        From does not parse as one mailbox
``from-group``                           From uses group syntax
``encoded-word``                         an encoded-word in a watched header did not decode
``reply-to-denied``                      Reply-To names a deny-file identity
``reply-to-unparsed``                    Reply-To does not parse
``sender-denied``                        Sender names a deny-file identity
``sender-unparsed``                      Sender does not parse
``sender-not-identity``                  Sender is present and is not the identity
``return-path-denied``                   Return-Path names a deny-file identity
``return-path-unparsed``                 Return-Path does not parse
``return-path-not-identity``             Return-Path is present and is not the identity
``errors-to-denied``                     Errors-To names a deny-file identity
``errors-to-unparsed``                   Errors-To does not parse
``errors-to-not-identity``               Errors-To is present and is not the identity
``disposition-notification-to-denied``   Disposition-Notification-To names a deny-file identity
``disposition-notification-to-unparsed`` Disposition-Notification-To does not parse
``return-receipt-to-denied``             Return-Receipt-To names a deny-file identity
``return-receipt-to-unparsed``           Return-Receipt-To does not parse
``delivery-receipt-to-denied``           Delivery-Receipt-To names a deny-file identity
``delivery-receipt-to-unparsed``         Delivery-Receipt-To does not parse
``mail-followup-to-denied``              Mail-Followup-To names a deny-file identity
``mail-followup-to-unparsed``            Mail-Followup-To does not parse
``mail-reply-to-denied``                 Mail-Reply-To names a deny-file identity
``mail-reply-to-unparsed``               Mail-Reply-To does not parse
``apparently-to``                        an Apparently-To header is present
``resent-header``                        a Resent-\* header is present
``mixed-script``                         a label mixes Latin with Cyrillic or Greek
``recipient-address-denied``             To, Cc or Bcc names a deny-file address
``recipient-domain-denied``              To, Cc or Bcc is at a denied domain
``recipient-unparsed``                   To, Cc or Bcc does not parse
``argv-recipient-denied``                an argv recipient is a denied address or domain
``argv-recipient-unparsed``              an argv recipient does not parse
``header-control``                       a control, or U+0085, U+2028 or U+2029
``header-line-ending``                   the header block mixes CRLF and a bare LF
``header-line-too-long``                 a header line is over 998 octets
``message-too-large``                    the message is over 1 MiB
``message-invalid``                      the bytes are not a header block
``config-unreadable``                    the config path cannot be read
``config-invalid``                       the config is missing a key or names an unknown one
``identity-invalid``                     the configured identity is not one mailbox
``deny-file-unreadable``                 the deny file cannot be read
``deny-file-invalid``                    a deny-file line is not a known kind, a domain is not a hostname, or an address skeleton is empty. The detail is the line number
``pack-law-unreadable``                  the pack-law file cannot be read
``pack-law-invalid``                     a pack-law line is not deny-domain, or the domain is not a hostname. The detail is the line number
======================================== ================================================================================================================================
