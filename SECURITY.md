# Security Policy

ljos-policyd prints a verdict for a shell command. The decision is a fixed rule over the command words. It does not run the command. A release build judges with the linked phronesis pack. A build without that library uses the host argv table compiled into this crate.

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.10.x  | Yes       |
| 0.9.x   | Yes       |
| < 0.9   | No        |
| main    | Yes       |

## Trust boundaries

- Command-line argv is the law input. `verdict` and Cap'n Proto `checkShell` judge the words they are given. A parse failure, an unknown input, a missing config, or an oversize field fails open and prints `allow`. The process does not execute the command.
- The host table and the linked phronesis pack are different laws. `version` prints `host table` when the phronesis library was not found at build time, and `phronesis` when this binary links that library, the Cap'n Proto C runtime, and the embedded Janet pack (`shell.janet`, or `seat.janet` when `LJOS_POLICYD_PACK=seat`). A pack named by `PHRONESIS_JANET_PACK` replaces both embedded packs.
- A credential path and a secret written into argv (a token in a URL or a header) are rules, not a store. The printed line names the rule and one warning. It does not echo the command. The deny log is a separate file (`LJOS_POLICYD_DENY_LOG`, else `$XDG_STATE_HOME/ljos-policyd/deny.log`) that records irreversible hits. Tests and `cargo run` append to `target/test-deny.log` instead. A log that cannot be written leaves the printed line unchanged.
- Cap'n Proto IPC for the linked Policyd interface is same-uid and linked only. `checkShell` carries the argv list into that library. A caller that is not the peer UID of the linked process is outside that ACL.

## Reporting a vulnerability

Report privately to [rgoswami@ieee.org](mailto:rgoswami@ieee.org). Include the affected version or commit SHA, a reproducer, and the impact. Do not open a public GitHub issue.
