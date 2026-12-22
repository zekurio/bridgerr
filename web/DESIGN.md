# How bridgerr looks and talks

bridgerr is the front door to the apps on somebody's home server. Family and friends open it, find
the app they want, and leave. The person who runs the server opens it to see who needs help. So it
looks like the home screen of a phone, not like an operations console.

## The idea

**An account is a tile.** A white tile is an app you have an account in. A dashed outline is an app
you could have one in. Setting up an account drops the white plate onto the dashed place. The same
tile, small, is the status everywhere else: in lists, in the people grid, in the audit log.

| State | Tile | Label |
| --- | --- | --- |
| `active` | solid | the name you have there, or "Connected" |
| `unlinked` | dashed outline | "Set up", or "Not set up" |
| `suspended` | faded, with pause bars at text size | "Suspended" |
| `out_of_sync` | solid; half filled at text size | "Out of sync" |
| `error` | red ring; red with an exclamation mark at text size | "Needs attention" |
| app without a working adapter | grey icon | "Unavailable" |
| no account, and an admin's hold | dashed outline | "On hold" |

The shapes differ, so a state never depends on colour.

**The title says what matters.** When something failed, the title of the page is that:
"Gullwire needs attention". Otherwise it is whose page it is: "Milo's apps".

**The bridge is the logo**, two r's facing each other across a river, and nothing else. Its leaves
lift while bridgerr starts or hands you over to the identity provider.

## Colour

Blush page, white sheets, oxblood ink. Dark mode turns it round: an oxblood page, blush ink.

- `--bg` the page, `--surface` a sheet on it, `--sunken` something set into a sheet.
- `--ink`, `--ink-2`, `--ink-3` for text. The primary button is ink too.
- `--ghost` for what isn't there: dashed outlines, link underlines.
- `--danger` only for what failed and for what deletes. `--butter` only for "read this first".

There is no third hue, and no green for "fine". What works is quiet. The values are in
`src/styles/tokens.css`. Inside a sheet, `--bg` and `--btn` change their values, so a component asks
for "the background" and gets the right one in both places.

## Type

Familjen Grotesk for everything, Spline Sans Mono for ids, paths and code. Both are bundled. Titles
are large, tight and one weight. Hierarchy comes from size and from `--ink-2`, not from capitals or
labels above headings.

## Layout

- Pages are at most 84rem wide and start at the left edge. The header has no line under it.
- A sheet holds one part of a page. Don't put sheets in sheets; use a thin `--line` or space.
- Corners shrink with the thing: sheet 2.25rem, button and field about 1rem, chip 0.5rem. App icons
  are always 27% round.
- One shadow exists, for things that float: menus and dialogs.
- Below 60rem the chosen app opens in a drawer, and admin sheets run almost to the edges.
- Rows of actions explain themselves: a label, and one line that says what happens.
- A failure shows up where the person was working: in the form, which stays open with what they
  typed, or in the panel of the app. A toast is for success, and for news about an app that isn't
  on screen. Toasts come from the bottom, and from the top where a drawer covers the bottom.
- A one-time password stays on the server until somebody presses "I saved it", so a lost answer or a
  closed tab loses nothing. When an answer gets lost and a new password turns up, the operation
  worked: close its form, and don't tell anybody to try again.
- Accounts that will be deleted stand on butter above everything else on the People page, with names
  and dates, as long as somebody can still prevent it. The person sees the date in the app's panel.
- The panel is as tall as its content. Only the page scrolls.

## Motion

Only as an answer to something: a tile lands, a panel changes, a drawer opens. Everything stops
under `prefers-reduced-motion`.

## Words

- Say "app" to people and "service" to administrators, who write `services:` in a file.
- Keep copy terse. Cut subtitles, throat-clearing, and filler that restates the heading or controls.
- "Set up", "Open", "Try again", "Check now", "Delete account". A button keeps its verb in the
  toast: "Pagemoth account ready".
- An error says what failed and what to do. It doesn't apologise.
- Sentence case. No exclamation marks, no em dashes, no "successfully".
- The interface is English, so dates are too, whatever language the browser is set to.

## Floor

Keyboard first, one visible focus ring, 44px targets, 4.5:1 for text and 3:1 for outlines of
controls, nothing scrolls sideways at 320px, and every live change is announced.

When something with the focus disappears, `rescueFocus()` in `src/lib/focus.ts` moves the focus to
the name of the chosen app, or to the page's content if no app is open.

Text at twice the size works on a phone too. `src/styles/large-text.css` puts what stood side by
side one below the other, and `people.css` does the same for its pages. To see it, set the font
size in the browser: a bigger `html` font size doesn't trigger media queries.

Windows high contrast drops backgrounds and shadows. `src/styles/contrast.css` gives everything
that relies on one of them an outline instead, and `people.css` does it for the people pages. A
new state needs a line there too.
