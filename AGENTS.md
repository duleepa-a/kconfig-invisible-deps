# Research repository workflow

This directory is its own Git repository. Run research Git operations from
`research/` (or use `git -C research` from the parent Cozart checkout). Do not
commit research changes into the parent Cozart repository.

The user requests meaningful commits for future work:

- Commit completed, authorized changes as logical units after appropriate
  validation, without asking again for routine local commit approval.
- Use descriptive commit messages that explain the change's purpose. Separate
  independent fixes, tooling, experimental results, and documentation when useful.
- Inspect the working tree and staged diff before committing. Stage explicit
  paths; do not include unrelated work or rewrite existing history.
- Report the commits and validation performed. Identify any work left uncommitted.
- Creating local commits does not authorize pushing to a remote.

For experiments, retain commands, inputs, tool versions, checksums, and evidence
limits. Preserve frozen result bytes with a scoped `-text` Git attribute before
staging them, so Windows line-ending conversion cannot invalidate checksums.
Keep reproducible duplicate exports and Python caches out of version control.
