`shred` behind `find -exec` is `find-exec-rm`, and behind `xargs` or `parallel` it is `feeder-rm`, as `rm` and `unlink` are. Both printed a plain `allow`.
