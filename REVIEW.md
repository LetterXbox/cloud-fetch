# Reviewing cloud-fetch

Apply the [Code Review Rules](AGENTS.md#code-review-rules) to the changed paths.
Trace failures through cancellation, retries and cleanup as well as successful runs.

## What counts as a failure

- Secret bytes reach VM disk, logs or child process arguments.
- SSH or rsync can accept an unverified host key, including after a VM restart.
- A symlink or traversal escapes a pull or checkpoint root, or cleanup deletes unpulled data.
- A VM escapes reaping, cleanup targets another controller’s VM, or a run bypasses its budget guard.
- A private project ID, hostname, LAN address or personal path enters the public history.

## Reporting findings

Lead with impact. Cite `file:line`, give a concrete trigger and describe the smallest safe fix or regression test.
Group systemic issues by root cause and cite the other affected sites.
Skip lockfiles and lints covered by CI. Limit `Nit` findings to five per review.
