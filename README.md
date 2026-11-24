# Security 101

A learning site for people who build software and know nothing about security yet. It starts at "what does secure even mean?" and goes all the way to securing a healthcare app layer by layer: identity, web and API security, data, cloud and Kubernetes, detection and response, offensive testing, AI/LLM features, healthcare compliance and standards.

Every page follows the same shape: why it matters, how it works, a worked example (vulnerable code first, then the fix), common mistakes, a safe exercise, key terms and links to authoritative sources. The running example is a fictional telehealth app called **ClinicLite**.

Built with [Astro](https://astro.build) and [Starlight](https://starlight.astro.build).

## Run it

Requires Node.js 22 or newer and npm.

```sh
npm install      # install pinned dependencies
npm run dev      # serve locally at http://localhost:4321
npm run build    # build the static site into dist/
npm run preview  # serve the built dist/ locally
```

`npm run build` runs [`starlight-links-validator`](https://github.com/HiDeoo/starlight-links-validator): the build fails if any internal link or `#anchor` does not resolve. Search (Pagefind) is generated during the build, so it only works in `npm run build` + `npm run preview`, not in `npm run dev`.

## Layout

```text
astro.config.mjs          Starlight config: title, sidebar levels, plugins
src/content/docs/         All pages, one folder per level
  start-here/             Level 0 (welcome, mindset, glossary)
  foundations/            Level 1
  ...                     Levels 2-14
  capstone/               Level 15
src/styles/custom.css     Accent colour and small style tweaks
```

The sidebar is generated from the folders. Each folder is one level, and pages inside a level are ordered by `sidebar.order` in their frontmatter.

## Add a page

1. Create `src/content/docs/<level-folder>/<slug>.md` (or `.mdx` if you want Starlight components such as `<Aside>` or `<Tabs>`).
2. Add frontmatter:

   ```yaml
   ---
   title: My new page
   description: One sentence that appears in search results.
   sidebar:
     order: 8
   ---
   ```

3. Follow the page shape: **Why it matters**, **How it works**, **A worked example**, **Common mistakes**, **Try it yourself**, **Key terms**, **Go deeper**.
4. Bold a term only when it links to the glossary, for example `[**threat model**](/start-here/glossary/#threat-model)`, and add the term to `src/content/docs/start-here/glossary.md` if it is new.
5. Link to other pages with absolute paths and a trailing slash, such as `/web/xss/`.
6. Run `npm run build` to check that every link resolves.

## Ground rules for content

- Offensive techniques are only for systems you own or are authorized to test. Every offensive page says so.
- Mark vulnerable code with a `# VULNERABLE` / `// VULNERABLE` comment and a caution aside.
- Use the fictional ClinicLite app for examples; never real companies, systems or vulnerability reports.
- When describing laws or standards, state the version and year.
