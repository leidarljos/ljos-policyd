The text that a `python3 -c` or `python3 - <<'EOF'` program holds is data when the program can run nothing it says and no other command of the line can.
A string, a docstring, a comment or a test table that spells `os.system("rm -rf /")` no longer prints a warning.
A list that `subprocess.run([...])` gets is judged as the words of a command, so a commit message or a search pattern in it is text.
A command in a raw, triple-quoted, joined or `f` string, in a tuple, in `args=` or in `shlex.split(...)` is judged.
Two Python here-documents of a line that close with the same word are both judged.
