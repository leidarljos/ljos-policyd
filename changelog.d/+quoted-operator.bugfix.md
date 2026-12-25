A quoted `>` or `<` at the start of a word is text.
`echo '> /etc/cron.d/x'`, `rg '<~/.ssh/id_rsa' docs` and a quoted line in a `gh` here-document no longer print a warning for a file nothing opens.
The warning stays when a shell, `eval`, a remote host, an interpreter or a script on the same line may read that text again.
A quoted `'<<EOF'` opens no here-document and a quoted `'>'` takes no `&` after it, so the command that follows is judged.
