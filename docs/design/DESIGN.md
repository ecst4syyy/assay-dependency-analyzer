# Assay design system

Open `docs/design/preview.html` (serve the repo root, e.g.
`python -m http.server` and visit `/docs/design/preview.html`) to see every
component with demo data, in light and dark.

## Principles

1. **Explain, don't just judge.** Every result card lists each signal and its
   weight, plus a total. A verdict without its reasons is never shown.
2. **Never colour alone.** Verdict badges carry an icon (✓ ! ✕ ?) and a text
   label as well as a colour, so they read correctly with colour blindness and
   in greyscale print.
3. **Quiet by default, loud when it matters.** Neutral surfaces and one accent
   colour; red, amber and green are reserved for verdicts.
4. **Works under a strict CSP.** No inline `style=""`, no inline `<script>`, no
   web fonts or CDNs. Everything is in `app/static/`.
5. **Works without JavaScript.** JS only enhances: theme toggle, tabs, copy
   button, drag-and-drop, client-side filtering.

## Tokens

All tokens are CSS custom properties on `:root` in `app/static/css/app.css`,
redefined for dark mode twice:
- under `@media (prefers-color-scheme: dark)`, skipped when the user picked
  light;
- under `:root[data-theme="dark"]` for an explicit choice.

Components use only the semantic names below, never hex values.

| Group | Tokens |
|---|---|
| Surfaces | `--bg`, `--surface`, `--surface-2`, `--surface-3`, `--border`, `--border-strong` |
| Text | `--text`, `--text-muted`, `--text-subtle` |
| Accent | `--accent`, `--accent-hover`, `--accent-soft`, `--on-accent`, `--ring` |
| Verdicts | `--safe`, `--caution`, `--danger`, `--unknown`, each with a `-soft` background |
| Type | `--font-sans` and `--font-mono` (system stacks); `--text-xs` … `--text-3xl` |
| Space | `--space-1` (4px) … `--space-8` (72px) |
| Shape | `--radius-sm` 6px, `--radius` 10px, `--radius-lg` 16px, `--radius-full` |

**Contrast:** each strong verdict colour reaches at least 4.5:1 against
white and against its own `-soft` background in light mode. The dark-mode
verdict colours are lighter tints chosen for the same contrast on the dark
surfaces.

**Typography:** system font stacks, so there's no download and no
third-party request. Package names, versions, scores and signal codes use the
monospace stack, so look-alike names (`reqeusts` vs `requests`) are easier to
compare.

## Charts and meters without inline styles

The CSP blocks `style="width: 40%"`. Bars are SVGs instead, and an SVG `width`
attribute isn't a style, so it's allowed:

```html
<svg class="meter" viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true">
  <rect width="40" height="6"/>
</svg>
```

The `viewBox` is 0–100 wide, so `width` is simply a percentage. The verdict bar
on the results page and the dashboard bar chart work the same way. Templates
compute the numbers server-side.

## Components

| Component | Class | Notes |
|---|---|---|
| Header | `.site-header` | Sticky, blurred. Nav scrolls sideways on phones |
| Theme toggle | `.theme-toggle[data-theme-toggle]` | Saves to localStorage; `theme.js` in `<head>` prevents a flash |
| Buttons | `.button`, `--secondary`, `--ghost`, `--danger`, `--lg`, `--sm` | Bare `<button>` gets the primary style |
| Verdict badge | `.badge.badge-{safe,caution,danger,unknown}` | Icon comes from CSS `content` with empty alt text |
| Chip | `.chip`, `.kev-flag` | Neutral labels: ecosystem, CVSS, EPSS |
| Trust card | `.trust-card[data-verdict]` | Head, optional summary, `.suggestion`, `.meta`, `<details>` with `.signals` and `.advisories` |
| Signal row | `.signal`, `.weight-{pos,neg,zero}`, `.signal--total` | Weight, sentence, code |
| Scan summary | `.scan-summary`, `.verdict-bar` | SVG segments |
| Clean install command | `.codeblock` + `.copy-button[data-copy-target]` | Copy button is hidden until JS runs |
| Filters | `.toolbar[data-result-filters]`, `.filter-chips` | Radios, so they work as a form without JS |
| Tabs | `[data-tabs]`, `.tablist`, `[role=tab]` | Arrow-key navigation |
| Upload | `.dropzone` | A `<label>` around the file input, so clicking works without JS |
| Dashboard | `.stats`, `.stat`, `.barchart` | |
| Tables | `.table-wrap` + `table`, `.num` | Scrolls sideways on small screens |
| Feedback | `.flash-{success,error,info}`, `.disclaimer`, `.field-error`, `.empty` | |

## Accessibility checklist

- A skip link to `#main`, landmarks, and `aria-current` on the active nav item.
- A visible focus ring (`--ring`) on every interactive element.
- Invalid fields get `aria-invalid="true"` (from the form macro) and a red border plus text.
- Filter results are announced through a polite live region.
- `prefers-reduced-motion` turns off transitions.
- Print styles hide navigation and expand the signal lists.
