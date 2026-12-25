A command after a here-document is judged where the shell goes on.
A here-string, a comment, a body that quotes `<<'EOF'`, and an open quote in a `$(cat <<'EOF' ...)` commit message no longer hide the lines that follow.
A here-document piped into a shell keeps its warning when the pipe has no space around it, is written `|&`, ends the line, or is a `>(sh)`.
A here-document with the empty delimiter `<<''` ends at the first empty line, so the commands after it are judged.
