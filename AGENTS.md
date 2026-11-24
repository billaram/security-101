# Project agent memory

This file is the project's committed home for project-intrinsic agent knowledge: build, test, release, architecture, and sharp-edge notes that should travel with the code.

- Content conventions (page shape, ethics, ClinicLite example app) are in `README.md`; follow them for every page.
- `npm run build` is the check: `starlight-links-validator` fails the build on any broken internal link *or* `#anchor`, including glossary anchors.
- Bold text is reserved for glossary links (`[**term**](/start-here/glossary/#slug)`). The slug is the GitHub slug of the `### Term` heading in `src/content/docs/start-here/glossary.md`, so renaming a glossary heading breaks every link to it.
- `grep -rniE "lorem|TODO|TBD" src/content` must stay empty; it matches substrings, so avoid words like "todos".
- Diagrams are ASCII in ```text blocks; there is no Mermaid plugin. Code-block languages must be ones Expressive Code bundles (e.g. `rego` is not), or the build warns.

## Maintaining this file

Keep this file for knowledge useful to almost every future agent session in this project.
Do not repeat what the codebase already shows; point to the authoritative file or command instead.
Prefer rewriting or pruning existing entries over appending new ones.
When updating this file, preserve this bar for all agents and keep entries concise.
