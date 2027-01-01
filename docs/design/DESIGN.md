# Assay design

Minimal on purpose. To see every page with sample data, run
`flask seed-demo`, start the app and log in with the details it prints.

## Principles

1. **One job per page.** Scan, results, history. If something doesn't help
   with that job, it isn't there.
2. **Colour means something.** The interface is black, white and grey. Green,
   amber and red appear only on verdicts and messages.
3. **Explain, don't just judge.** A result shows its main reason before it is
   opened, and every signal with its weight once it is.
4. **Never colour alone.** Verdicts are always written out as a word.
5. **No dead ends.** Navigation links only to pages that exist.
6. **Works under the strict CSP and without JavaScript.** Scripts only add the
   tabs, filters, theme button and "show password".

## Navigation

| Visitor | Header |
|---|---|
| Logged out | Log in, Create account |
| Logged in | New scan, History, Log out |

The logo goes to the start page, which is *New scan* once logged in. Allow-list,
Learn and Admin get links when those pages are built: Allow-list and Admin in
the header, Learn in the footer.

## Tokens

All in `:root` in `app/static/css/app.css`. Each colour is written once with
`light-dark(light, dark)`, so a theme can't be half-updated.

| Group | Tokens |
|---|---|
| Neutrals | `--bg`, `--surface`, `--border`, `--control`, `--text`, `--muted` |
| Verdicts | `--safe`, `--caution`, `--danger`, `--unknown`, each with a `-soft` background |
| Type | `--font`, `--mono`, `--small` (base is 16px) |
| Space | `--gap-1` 8px, `--gap-2` 16px, `--gap-3` 24px, `--gap-4` 48px |
| Shape | `--radius` 6px, `--target` 44px minimum control height |

Text reaches at least 4.5:1 on its background and control borders 3:1, in both
themes. Package names use the monospace font, so `reqeusts` and `requests` are
easier to tell apart.

## Building blocks

| Block | Where |
|---|---|
| Form field with label, hint and error | `field()` in `templates/macros/forms.html` |
| Verdict badge, package result | `badge()` and `finding_row()` in `templates/macros/results.html` |
| Buttons | `.button` for the one main action, a plain link for anything else |
| Row of actions | `.actions` |
| Secondary text | `.muted`, `.small` |

## Accessibility

- Skip link, landmarks, and `aria-current` on the current page.
- A visible focus outline on everything that can be focused.
- Errors sit under their field, are linked with `aria-describedby`, and the
  first invalid field gets focus.
- Arrow keys move between tabs. Results are native `<details>` elements.
- `prefers-reduced-motion` turns transitions off.
