# How the manual is built

`MANUAL.md` is the spine of the manual: its parts, a short introduction to
each, the four diagrams, and one hidden `<!-- include: PATH -->` line per
document. On GitHub it reads as a table of contents. `task manual:pdf` turns
it into `MANUAL.pdf`, the whole manual sized for a tablet (7.5 by 10 inches).

```bash
task manual:pdf
```

## What it does

`scripts/build-manual` assembles one Markdown file, and pandoc typesets it
with xelatex:

- **Each document comes in as it stands.** Nothing is copied into MANUAL.md,
  so the manual can't drift from the docs it holds. Two names are special:
  `brochure` is the newest `docs/fleet-brochure-*.md`, and `release-notes` is
  the newest release's section of `CHANGELOG.md`.
- **Headings move down a level,** so a document's title is a chapter under
  its part.
- **Every heading gets an id prefixed by its file,** since titles like "The
  steps" repeat across documents. A link between two documents in the manual
  becomes a link inside the PDF. A link to anything else (source code, a
  folder, a document left out) keeps its text and loses its target.
- **A table with a cell too long for a page becomes a list.** LANES.md's
  table is one: LaTeX can't break one table row across pages.
- **Diagrams are SVG** in `docs/diagrams/`, so GitHub shows them too. For the
  PDF they are converted with `rsvg-convert` (`brew install librsvg`) or,
  without it, headless Chrome.
- **A part's page holds its title and its one-line introduction**, centred.
  The spine's link lists, its table of contents on GitHub, are left out of
  the PDF, which has its own clickable one.
- **Mermaid becomes a drawing.** Pandoc can't draw Mermaid, so each Mermaid
  block in an included document has a line above it naming an SVG of the
  same diagram: `<!-- manual-image: docs/diagrams/NAME.svg | caption -->`.
  GitHub draws the Mermaid and hides the line; the manual shows the SVG.
  Change one, change the other.

## Keeping it complete

`scripts/build-manual --check`, which runs in `task test`, fails when
MANUAL.md names a file that doesn't exist, or when a top-level or `docs/`
document is in neither MANUAL.md nor the script's `NOT_IN_THE_MANUAL` list
(which says why each one is left out). It also fails for a Mermaid block
with no `manual-image` line, or one naming an SVG that doesn't exist. So a new document is a decision:
add an include line to MANUAL.md, or say why not.

## What it needs

- `pandoc` 3.8 or later, and `xelatex` (BasicTeX on a Mac, then
  `sudo tlmgr install fvextra etoolbox soul`). Without `soul`, struck-through
  text is shown unmarked, and the build says so.
- The fonts Helvetica Neue and Menlo, which macOS has. Elsewhere, set
  `MANUAL_MAINFONT` and `MANUAL_MONOFONT`.
- `rsvg-convert` or Chrome, for the diagrams.

The PDF is generated and gitignored, like the cheat sheet's.
