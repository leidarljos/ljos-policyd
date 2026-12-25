The text of a patch is data for `apply_patch` and `git am`, as it is for `patch` and `git apply`.
A line such as `-rm -rf /` or `> /etc/cron.d/x` in it no longer prints a warning.
The body of a `gh` or `glab` request, issue or release is data too.
A file that an `apply_patch` text names in a header line counts as written, so a patch to a hook file or a cron file prints a warning.
