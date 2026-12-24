# EvidenceSeal

A defensive digital-forensics portfolio project: create repeatable SHA-256 and SHA-512 content manifests of an authorized evidence directory and compare later snapshots to flag changes.

## Quick start

Requires Python 3.10+; no third-party packages. Run from this folder.

```text
python evidence_seal.py create sample/evidence sample/new-manifest.json
python evidence_seal.py verify sample/evidence sample/new-manifest.json
python -m unittest -v
```

The `create` command deliberately refuses to overwrite existing manifests. The repository includes a generated sample manifest; either use a different filename for a fresh run or simply run `verify` first.

## Workflow and output

1. Mount an authorized, static working copy read-only where possible.
2. Create the JSON manifest **outside** that directory. Its paths are relative to the evidence root, sorted deterministically. Both content digests and byte length are recorded.
3. Save the manifest in a separate trusted location. For formal work, use an independent, established chain-of-custody process and signed or otherwise tamper-protected records.
4. Run verification against the same or another copy. The JSON report includes unchanged count and separate lists for modified, missing and newly present files. Files cannot be verified if skipped.

Exit codes: **0** = manifest created or included files match; **1** = differences detected; **2** = invalid, unsafe, inaccessible or incomplete input. Read errors abort rather than silently claiming success.

Safety: no network, no dependency downloads, no evidence file writes, no manifest overwrite, and no traversal of symbolic links, Windows reparse-point entries or special files (they are reported as skipped). It rejects unsafe manifest paths, duplicate JSON keys, malformed digests and writes inside the source root. Large files are streamed in 1 MiB chunks.

## Scope and limitations

This is a learning and triage utility, not a certified forensic acquisition tool, write blocker, disk imager or chain-of-custody system. It hashes regular file contents, not metadata, filenames outside the root, empty directories, timestamps, permissions, alternate data streams, deleted data, disk slack or filesystem structures. Reading can update access times. Skipped objects are listed by path and type; their targets and content aren't checked.

**MATCH means only the included file contents and skipped-path classifications agree with the supplied manifest.** It does not establish who created the file, when or how it was acquired, or whether the original manifest was authentic. Both files and manifests could be changed by an attacker. For legal evidence, obtain an authorized write-blocked acquisition and preserve the originals using established procedures.

Use the tool only on authorized, static copies. File-identity/size/timestamp checks detect ordinary changes during each individual read; directory metadata checks detect ordinary entry changes during traversal. Symlinks/reparse points are rejected. A file can still change after it is hashed, and an interrupted or failed manifest write can leave an incomplete output file (discard it and retry under a new filename). This does not make scanning atomic or protect against a hostile live filesystem swapping directory components; avoid mutable or adversarial live directories. Windows behavior is designed for portability but requires testing on an actual Windows host. Unreadable files and unsupported filenames (e.g. literal colon/backslash on Unix) cause an error rather than an ambiguous manifest.

## Portfolio exercise

Make a disposable copy of the synthetic `sample/evidence` directory, create a separate manifest, then edit one file, delete one fixture and add a third. Verify the copy and inspect the three change lists. Explain the limitations above in an interview rather than suggesting that hashes alone prove chain of custody.
