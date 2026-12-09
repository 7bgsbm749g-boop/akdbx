# Field rules and pin reasons

Every fill route asks the same two questions about a field before the broker
reads a secret: does this field take this detail, and can the user see it?
`src/akdbx/field_rules.py` holds one JavaScript copy of both rules. The
password, card, identity and code pin scripts run it on the CDP route, the fill
extension embeds the same scripts, and the toolbar popup uses it too, so a
field shape that one route takes is taken by the others.

## Which check applies to which kind

| Check | Username | Password | Card | Identity | Code |
| --- | --- | --- | --- | --- | --- |
| Element type (`field-kind`) | `text` or `email` input | `password` input | `text`, `tel` or `password` input; a `<select>` or a custom dropdown for an expiry month or year | `text` input (`email`, `tel` for those details), `<select>` for a country or region, `<textarea>` for a street address | `text`, `tel`, `number`, `password` input (code); `text`, `url` (webhook URL) |
| Autocomplete token names the detail (`token-conflict`) | `username` | `current-password` or `new-password` (or the named purpose) | `[section-*] [billing] cc-*` | `[section-*] [shipping\|billing] [home\|work\|mobile\|fax\|pager] field` | any value |
| No token or only `on` (`token-missing`) | needs a named purpose | needs a named purpose | needs a named purpose | needs a named purpose | taken |
| `autocomplete=off` (`token-off`) | needs a named purpose and its own flag | same | same | same | taken |
| Shown: enabled, not hidden, in view (`field-disabled`, `field-hidden`, `field-offscreen`) | yes | yes | yes | yes | yes |
| Not covered at its centre (`field-covered`) | yes | yes | yes | yes | yes |
| Has the keyboard focus (`field-focus`) | with the password pin | yes | no | yes | yes |

The token grammar is the HTML `autocomplete` grammar: an optional section, an
optional address group, an optional contact kind for a phone or email, then
the detail. A named purpose is the agent's statement, after it checked the
page, that the field takes this detail (`--field-purpose`); in the popup it is
the user's choice. A purpose never overrides a token that names another
detail.

Each route keeps its own stricter checks after these: the style guard
(transforms, clips, filters on every ancestor), the frame chain and the hit
test of every frame element. A refusal by one of those stays generic.

## Reasons

A pin that refuses before any secret is read names its cause with one code from
`src/akdbx/reasons.py`, in the response's `reason` field. Each code describes
page or frame state that the agent can already see; no code depends on a saved
value. A refusal after the broker has read an entry (a value that does not fit,
the delivery, a fill-time check) stays generic.

`--explain` on `pin-password-target` runs every check, arms nothing and lists
each failed check in order. For card, identity and code pins the broker reads
the first reason after the pin script refused, with the same rules on the same
page; `akdbx capture-page-shape` (below) lists every reason for any kind and
arms nothing. Named reasons come from the CDP route. A pin through the fill
extension still refuses with a generic message: capture the shape through CDP
to see the reason.

## Page shapes

When a rule refuses a field that it should take, the fix is a change to the
general rule with the field's structure as its test, never a branch for one
site. `akdbx capture-page-shape` takes the same page, frame, selector, kind and
field arguments as the pin and records, through the CDP route:

- the field, its ancestors and the other controls of its form: the tag, an
  allowlist of attributes (`id`, `name`, `type`, `autocomplete`, `role`,
  `data-testid`, `maxlength`, `pattern`, `inputmode`, `hidden`, `disabled`,
  `readonly`, `inert`, `tabindex`, `aria-*`), the computed styles that the
  guards read, and the geometry;
- the hit test at the field's centre, the focus, and whether the field is in
  the top frame;
- the reasons that a pin of that kind gives on this page.

It never reads a value, reads no vault data and works while the vault is
locked. An attribute value that looks like an email address or a long number
is replaced with `[redacted]`. Names, ids and labels can still carry page text,
so a person reads every shape before it becomes a fixture: keep the raw capture
in the evidence store, remove anything personal, and commit only the reviewed
copy under `tests/page_shapes/` with a `request` and the expected `reasons`.
`tests/page_shape_render.py` builds a page from a shape, and the fixture test
checks that each fixture has no values and that the rebuilt page gives the
same first reason.
