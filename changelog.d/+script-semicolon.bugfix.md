A script argument that ends in `;` is judged.
`bash -c 'rm -rf /;'` inside another script, and the same text for `eval`, `trap`, `env -S`, `watch` or a here-string, printed a plain `allow`.
