# Reverse-Engineering and Repository Inspection Toolkit

This guide helps contributors understand Bloomforce before changing it. It separates tools that visualize a repository from tools that inspect its actual code and Git history.

## Start locally: private by default

The repository includes a local, read-only mapper. It uses Git's tracked-file list and Python's abstract syntax tree parser. It does not import or execute project modules, make network requests, or upload source code.

```bash
python -m pip install -e .
bloomforce-map
```

The command creates `.bloomforce-map/repo-map.md` and `.bloomforce-map/repo-map.json`. The Markdown report includes file-type counts and a Mermaid Python import graph. The JSON contains the complete tracked-file inventory and statically inferred Python import edges.

You can choose another repository and output directory:

```bash
bloomforce-map --root /path/to/repository --output /path/to/report
```

The mapper is intentionally modest. It does not infer runtime calls, dynamic imports, network flows, permissions, or hidden behavior. It is not a security audit. Inspect the source and tests before accepting an interpretation.

## Git's own reverse-engineering commands

Run these from the repository root:

```bash
git status --short --branch
git log --oneline --decorate --graph --all -30
git show --stat --oneline HEAD
git show <commit>
git diff <base>...<branch> --stat
git blame path/to/file
git grep -n "permission\|subprocess\|network\|token" -- .
git log --follow -- path/to/file
git bisect start
```

Use `git bisect` only when you have a reproducible test that distinguishes good from bad revisions. It performs a binary search through history; it does not explain intent by itself.

## Visual and semantic tools

| Tool | Best use | Important limitation |
|---|---|---|
| [GitDiagram](https://gitdiagram.com/) | Fast interactive architecture overview with links back to repository files; can export Mermaid | AI-generated map is a starting hypothesis. Verify every important relationship in source. |
| [Gitingest](https://gitingest.com/) | Create a text digest of a repository for codebase Q&A or model-assisted review | A digest can include source and configuration contents. Do not send secrets, private data, credentials, or proprietary code to an external service without authorization. |
| [DeepWiki](https://deepwiki.com/) | Ask questions and navigate generated repository documentation | Generated explanations can be incomplete or stale; confirm against current code. |
| [GitHub Mermaid](https://docs.github.com/en/get-started/writing-on-github/working-with-advanced-formatting/creating-diagrams) | Version diagrams in Markdown, pull requests, and repository docs | Diagrams are documentation, not automatically verified runtime topology. |
| GitHub Dependency Graph | Inspect declared package dependencies and known vulnerability paths | It covers supported manifests and submitted dependency data, not every runtime dependency or behavior. |
| GitHub Insights / Network Graph | Explore repository activity, forks, branches, and contributor history | Activity graphs do not establish code correctness or trustworthiness. |

For public repositories, GitDiagram's quick URL pattern is to replace `github.com` with `gitdiagram.com`; Gitingest uses `gitingest.com`. Use the official sites rather than unofficial browser extensions or lookalike services.

For private repositories, prefer the local mapper and Git commands. If an external tool is considered, review its current permissions, data handling, retention, and terms first. Never paste a personal access token into a prompt, issue, chat, or shared document.

## Repository diagrams

GitHub renders Mermaid directly in Markdown. The maintained diagrams in this repository are:

- [System architecture](diagrams/SYSTEM_ARCHITECTURE.mmd)
- [Encounter lifecycle](diagrams/ENCOUNTER_LIFECYCLE.mmd)
- [Git review and release flow](diagrams/GIT_REVIEW_FLOW.mmd)

These are version-controlled source diagrams. Edit the Mermaid text in a pull request so changes remain reviewable.

## A safe reverse-engineering sequence

1. Read the README and threat model.
2. Run the test suite before changing anything.
3. Generate the local map and inspect the file inventory.
4. Trace each important import or call into its implementation and tests.
5. Use Git history to understand when and why the code changed.
6. Compare diagrams with actual code and runtime configuration.
7. Write down assumptions, unknowns, and evidence separately.
8. Make one small change, add a focused test, and open a pull request.
9. Re-run the full CI pipeline and review the diff before merge.

## Reproducibility and evidence

Record the branch, commit SHA, Python version, command, and test result when sharing an analysis. Generated maps should be treated as derived artifacts. Regenerate them after meaningful source changes rather than trusting an old diagram.

**Reverse engineering means reconstructing what the code demonstrably does, not guessing what its authors intended.**
