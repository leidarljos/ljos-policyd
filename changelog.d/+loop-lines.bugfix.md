A here-document for a loop, a branch or a group is judged when a command in it runs what it reads, as in `while read -r l; do $l; done <<'EOF'` and `{ sh; } <<'EOF'`.
What `cat`, `tee` or `git commit -F -` reads is data behind `then` and `do` too.
