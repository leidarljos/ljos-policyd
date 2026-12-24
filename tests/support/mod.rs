use std::path::Path;
use std::process::Command;

/// Only the copy process opens the destination for writing. A concurrent
/// test can fork without inheriting a writer that blocks exec with ETXTBSY.
pub fn copy_shell(source: &Path, destination: &Path) {
    let status = Command::new("cp")
        .arg("--")
        .arg(source)
        .arg(destination)
        .status()
        .expect("copy the shell for the parent walk");
    assert!(
        status.success(),
        "copying {}: {status}",
        destination.display()
    );
}
