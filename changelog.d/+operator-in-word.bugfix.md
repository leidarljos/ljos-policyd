A bare `>` or `<` ends the word in front of it, as in the shell.
`echo x>/etc/cron.d/x`, `git push --force>/dev/null`, `python3<<'EOF'` and the lines after `cat <<'EOF'>notes.txt` are judged.
The text of `cat<<'EOF'` and `git commit -F -<<'EOF'` is data.
