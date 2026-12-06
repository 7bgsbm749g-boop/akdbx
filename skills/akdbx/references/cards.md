# Card storage and field-bound delivery (0.14.2)

For card field operations on Android, see [Android pins and commands](android.md#additional-android-operations-0501).

Before using CDP, verify [client isolation](target-fill.md#operator-configuration).

Require CLI/broker card protocol 1: `cards_supported: true`, integer
`card_protocol: 1`, `card_delivery: "cdp-card-element-v1"`. `card_browser_configured`
must be true for filling. The CLI checks protocol capabilities before dispatch.
An edited checkout does not update the running broker. Do not restart or
reconfigure a shared browser or broker to work around a refused fill.

## Save or update

For an authorized save, run `create-card --title LABEL --group EXISTING_GROUP`.
For an authorized update, use `search-cards`, then `update-card HANDLE --title
EXACT_TITLE --group EXACT_GROUP`. Give the returned private URL to the user.
The user enters name, card number, two-digit expiry month, four-digit year and
optional security code directly into that page. Do not observe the form or put
card values in tool arguments, chat, files or screenshots.

The page prefills the title and group. The user can change the title. On a new
card, the user can choose another existing group (the KeePass folder the entry
is saved in; the page calls it the vault folder) from a list; the page does not create groups. An update keeps the
card's group. The page and the broker check the card number (Luhn checksum and
length for the detected brand), the expiry (01 to 12, not in the past) and the
security-code length; the broker refuses a bad form even if the page is
bypassed, and keeps the form open for correction. Do not tell the user a card
number is valid or invalid yourself; the page shows that.

The fields are protected custom strings in the encrypted KDBX entry, identified
by `akdbx.card=v1`. Existing cards in other clients need these explicit field
conventions; do not guess from arbitrary notes or extract the vault to import
them. `write-status WRITE_HANDLE` confirms `state: saved` and reports the final
non-secret `title` and `group` the user chose (0.28.1 and later); use those, not the values you
prepared, for later `search-cards` and `update-card`. `cancel-write`
cancels a pending page. A save page expires after five minutes; a vault revision
change invalidates it. A save receipt confirms vault persistence only.

From 0.51.0, `create-card` and `update-card` take `--valid-minutes N` (a whole
number from 1 to 30) when `akdbx status` shows `save_page_lifetime_protocol: 1`:
the page then stays valid for N minutes instead of five. Use it when the user
cannot enter the card at once, for example when the user asked for it or a page
already expired unsaved. The receipt reports `expires_in` (seconds) and
`expires_at` (UTC), and the page shows the expiry time in the viewer's time
zone; tell the user the expiry time with the link. The page is still single
use, still needs its token, and still becomes invalid when the vault changes
or locks. Opening the page does not keep the vault open, so N cannot be longer
than the broker's `lock_timeout_seconds`, and the default page is cut to it.
The CLI refuses a value outside 1 to 30 or longer than the lock timeout before
sending; the broker refuses one too.

Before giving the user a private save page, register an event-driven
notification so the authorized task can resume without asking the user to
report completion: `subscribe-write` (0.53.0+,
[write-result notifications](write-notifications.md), the same for every save
page) or `subscribe-card-save` ([card-save notification](card-save-notifications.md),
for older brokers; it still works). Require the advertised notification
protocol; installing a CLI alone does not update a running broker. Do not poll
`write-status`, create a polling schedule or give the subscription a waiting TTL.

### Fix the cardholder name (0.61.5)

To correct only the name on a saved card (for example a typo), do not open an
update page: run `search-cards`, then

```bash
akdbx edit-card HANDLE --title EXACT_TITLE --group EXACT_GROUP --name "NEW NAME"
```

with the fresh handle and the card's exact `title` and `group` from that
search. Check `card_edit_protocol: 1` in `akdbx status`; the CLI refuses an
older broker before it sends the request. The name is printed on the card, so
it is not a secret and may be an argument. The broker:

- changes only `akdbx.card.name` and keeps it a protected string; it never
  returns or changes the number, expiry or security code (it reads them only
  to check that the save kept them), and the command accepts no other card
  field. A card from another client without the optional security-code field
  keeps it absent; a card field that is not a protected string refuses;
- uses the private page's name rules: at most 128 characters, no control or
  format characters, not blank. The same name as now refuses;
- spends the handle on every request, also on a refusal, and refuses a wrong
  title or group, a login or identity entry, a locked vault, a vault that needs
  recovery, unavailable private writes and a future-dated entry (synchronize
  the clock);
- saves the previous version to the entry's KDBX History, sets a new
  modification time and verifies every card field before it replaces the vault.

The receipt is `{"ok": true, "state": "saved", "title": ..., "group": ...,
"name_changed": true}`. No receipt, error or log repeats the old or new name.

## Choose a card and destination

`search-cards QUERY` returns title, group, brand, last four digits and a
single-use, five-minute handle. Choose from these safe labels; resolve ambiguity
with the user instead of trying multiple cards. Login search excludes cards.

Verify the actual merchant, full HTTPS checkout URL, intended frame URL and
payment field through the browser's DOM tools. Get page/frame IDs and a unique
CSS selector without reading any filled values. Do not infer these identifiers
from an X11 window ID. Bring the actual field into view. Main frames and
same-origin iframes with matching `autocomplete="cc-…"` fields use the default
route. For Adyen, Computop or Stripe card iframes, and Amazon's own card
frame, use the explicit processor routes below. In Firefox, choose `--route extension` and use the document ID
from `list-password-frames`. The extension checks the actual processor URL.
The native hit tests and Chrome out-of-process iframe checks described below
apply to the CDP route. The extension uses the DOM checks only. Neither route
refuses a click-through cover over a field from 0.61.4 ([Firefox covers](../../../docs/firefox.md#covers),
[visibility checks](../../../README.md#visibility-checks-what-they-stop)).
Other cross-origin frames, shadow DOM and unannotated fields must be refused,
except a main-frame or same-origin field whose purpose you verified (see
[Field without an autocomplete hint](#field-without-an-autocomplete-hint-0540)).

```bash
akdbx pin-card-target --page-id PAGE_ID --frame-id FRAME_ID \
  --top-url https://merchant.example/checkout \
  --frame-url https://merchant.example/checkout \
  --selector '#card-number' --field cc-number
akdbx fill-card SEARCH_HANDLE --target CARD_TARGET --field cc-number
```

If the checkout or frame URL contains a private token, do not put it on the
command line and do not ask the user. Write it to a mode-0600 file without
printing it, pass `--top-url-file FILE` or `--frame-url-file FILE` in place of
the plain flag, and delete the file after the pin. See
[exact URL with a private token](target-fill.md#exact-url-with-a-private-token).

### Field without an autocomplete hint (0.54.0)

Some merchants build the card form themselves, in the main frame, with no
`cc-…` autocomplete tokens: plain inputs for the number and security code, and
expiry month and year as dropdown buttons that open a list. Require
`card_field_purpose_protocol: 1` from `akdbx status`. First verify from the
page itself that the field takes this detail: its label, `aria-label`,
placeholder, `id`, `name` and the form around it. Then add
`--field-purpose FIELD` with the same value as `--field`:

```bash
akdbx pin-card-target --page-id PAGE_ID --frame-id FRAME_ID \
  --top-url EXACT_HTTPS_URL --frame-url EXACT_HTTPS_URL \
  --selector '#pidlInput_accountToken' --field cc-number --field-purpose cc-number
akdbx fill-card SEARCH_HANDLE --target CARD_TARGET --field cc-number
```

- `--field-purpose` takes `cc-number`, `cc-csc`, `cc-exp-month`,
  `cc-exp-year` or `cc-name`. A combined `cc-exp` field still needs its
  autocomplete token.
- With the purpose, the broker also accepts an input or select with no
  autocomplete attribute, an empty one, or only `on`. `autocomplete="off"`
  needs `--allow-autocomplete-off` as well (only together with
  `--field-purpose`).
- A token for another detail still refuses, for example `cc-csc` when you pin
  `cc-number`, and so does a token with a prefix the card grammar refuses
  (`shipping cc-number`). A purpose that differs from `--field`, or one given
  with `--processor`, refuses before the request is sent.
- Every other guard stays: exact URL, main frame or same-origin frame, unique
  selector, visible and uncovered field, input type `text`, `tel` or
  `password`, 30-second single-use pin, and no value in any output. A hint that
  changes after the pin refuses the fill. Never add or rewrite page
  attributes to make a field eligible.

#### Expiry month or year in a dropdown button

An expiry month or year that is a custom ARIA dropdown (not an `<input>` or
`<select>`) pins with `--field-purpose cc-exp-month` or
`--field-purpose cc-exp-year`. The pinned element must be one of:

- a `<button type="button">` with `aria-haspopup="listbox"` (and no role, or
  `role="combobox"`);
- an element with `role="combobox"` (and no `aria-haspopup`,
  `aria-haspopup="listbox"`, or, from 0.54.1, `aria-haspopup="true"` when the
  list it owns is not anything but a `role="listbox"`, as on Microsoft's card
  form; fill extension 0.18.1 on the extension route).

It must name exactly one list through `aria-controls` or `aria-owns` (both
only when they name the same id), must not be inside a link, button, label or
summary, and must not be `aria-disabled`. Any other button refuses at the pin.

```bash
akdbx pin-card-target --page-id PAGE_ID --frame-id FRAME_ID \
  --top-url EXACT_HTTPS_URL --frame-url EXACT_HTTPS_URL \
  --selector '#pidlInput_expiryYear' --field cc-exp-year --field-purpose cc-exp-year
akdbx fill-card SEARCH_HANDLE --target CARD_TARGET --field cc-exp-year --format YYYY
```

The broker itself opens the dropdown with a DOM click, waits up to about
0.6 seconds for the list (an element with `role="listbox"` and the named id,
in the same document), and chooses the one enabled `role="option"` whose
visible text names the saved month (`MM` or `M`, for example `09` or `9`) or
year (`YYYY` or `YY`, for example `2031` or `31`). The year matches both forms
whichever `--format` you give. An option's `data-value` or `value` counts only
for a month, and only when its visible text is that month's English name or
three-letter abbreviation (`September` or `Sep` with `data-value="9"`): a list
that counts its values from 0 then refuses instead of choosing another month. It then confirms that
the button (or the label inside it) shows the choice, or that the option has
`aria-selected="true"`. No key is sent and no value is typed; the receipt is
the usual `ok` and field only.

- No matching option, more than one (for example both `9` and `09`), a
  disabled match, a list that does not appear, or an option that is a link,
  form control or submit button: the fill refuses with `card fill not
  started`. The broker closes the dropdown again if it opened it, and the
  selection stays as it was.
- A choice the page does not show within about 0.6 seconds is `uncertain`: do
  not retry automatically. Inspect the non-secret state of the dropdown
  (its visible text) instead.
- Month names alone (`September` with no value attribute, or in another
  language) do not match. Report such a form as missing support.
- The page's own handlers see the click, as they would for the user.

The CDP route supports both forms. The extension route applies the same DOM
checks and needs fill extension 0.18.0 or newer (`extension_browsers` in
`status` shows `version_status: "current"`); the broker refuses a card purpose
pin to an older extension.

### Adyen processor frames

Require broker 0.14.0 or newer, integer `card_processor_frames_protocol: 1`
and `adyen` in `card_processors`. A new CLI refuses an older broker before
sending the processor pin. Base card protocol and receipts remain compatible.
Use `--processor adyen` only after independently verifying the merchant's
checkout and the actual processor field. The broker accepts only HTTPS
`checkoutshopper-live.adyen.com` production secured-field endpoints. It proves
that Chrome's out-of-process iframe belongs to the selected merchant tab,
through same-origin merchant ancestors. Missing browser ancestry metadata,
other processor origins, transformed/hidden/covered frames, CSS filters/masks
and ambiguous ownership refuse. This option does not allow arbitrary cross-origin frames.
Keep the full browser URL, including any `#/…` route; the broker joins CDP's
separate URL-fragment metadata and verifies the complete URL.

```bash
akdbx pin-card-target --page-id MERCHANT_PAGE_ID --frame-id ADYEN_FRAME_ID \
  --top-url EXACT_MERCHANT_HTTPS_URL --frame-url EXACT_ADYEN_HTTPS_URL \
  --selector 'input[autocomplete="cc-number"]' --field cc-number --processor adyen
akdbx fill-card SEARCH_HANDLE --target CARD_TARGET --field cc-number
```

### Computop hosted card forms

Require broker 0.14.2 or newer, integer `card_processor_frames_protocol: 1`,
and `computop` in `card_processors`. After verifying the actual merchant and
payment purpose, use `--processor computop` only for the production HTTPS
`www.computop-paygate.com/payssl.aspx` OOPIF, with no query or fragment.
The normal same-origin merchant ancestor, retained owner/input, visibility,
native hit-test, deadline and single-use guards apply before and after dispatch.
For a POST-loaded blank iframe, the broker also retains the unique merchant
POST form with the exact processor action and matching iframe target name.
Changes to that form or its action/method/target refuse delivery.

This page uses `autocomplete=off`. Only these exact input id AND name pairs
are supported, each visible editable type=text in a form: `creditCardHolder`
for cc-name, `_KKnr` for cc-number, `expiry_date` for cc-exp, and `cccvc` for
cc-csc. Other fields and off hints on other routes still refuse. Do not edit
attributes. Use a unique selector and fresh search handle/pin for each field,
with the exact observed page/frame IDs and complete URLs. Verify the visible
expiry label is MM/YY, then use `--format MM/YY`; four-digit years refuse.
No card value is returned, typed as keys, or placed on the clipboard. Submit
through the merchant's normal controls only within the user's authorization,
and verify the actual merchant acceptance, never just the fill receipt.

Pins have a maximum lifetime of 30 seconds; merchant verification uses part of
that lifetime. The fill deadline starts with the later fill request, so slow
verification does not consume its four-second dispatch budget. A pin that
expires during verification is refused instead of issued. Fill promptly.

### Stripe Payment Element

Require broker 0.18.1 or newer, integer `card_processor_frames_protocol: 1`
and `stripe` in `card_processors`. Use `--processor stripe` after verifying
the merchant and payment form. This route accepts the HTTPS
`js.stripe.com/v3/elements-inner-accessory-target-<hash>.html` iframe used by
Cloudflare. For the classic `elements-inner-card-<hash>.html` iframe, see
[Stripe Card Element](#stripe-card-element). Keep the complete observed frame URL, including its fragment.
Only the inputs with these exact IDs, names and autocomplete tokens are supported:

| Input ID | Name | Field |
| --- | --- | --- |
| `payment-numberInput` | `number` | `cc-number` |
| `payment-expiryInput` | `expiry` | `cc-exp` |
| `payment-cvcInput` | `cvc` | `cc-csc` |

Cloudflare dialogs that translate the iframe in two dimensions require 0.18.3
or newer. The broker checks the translated position and rejects covered inputs.

Use `--format MM/YY` for the expiry field. Pin the exact iframe and one unique
input for each fill, using a fresh card search handle each time.

### Stripe Card Element

Require broker 0.24.0 or newer with `stripe_card_element: true` in `status`,
as well as the Payment Element requirements above. Use the same
`--processor stripe`. The Card Element is pin-route only: use
`pin-card-target --processor stripe` (CDP or extension route). The extension
popup (user-click route) never offers or fills a card in this frame.

A new CLI refuses an older broker (no `stripe_card_element: true`) before it
sends the pin. On the extension route `--frame-url` is optional, so without it
the CLI cannot tell the two Stripe frames apart: against an older broker it
then refuses every `--processor stripe` pin and asks for the exact frame URL.
Give `--frame-url` with the complete observed Stripe frame URL.
The broker tells the two Stripe frames apart by the exact frame path only:
`elements-inner-accessory-target-<hash>.html` is the Payment Element and
`elements-inner-card-<hash>.html` is the classic Card Element. Each path accepts
only its own inputs, never the inputs of the other frame.

This route accepts the HTTPS
`js.stripe.com/v3/elements-inner-card-<32 hex>.html` iframe (title "Secure card
payment input frame"), with no query. Keep the complete observed frame URL,
including its `#__shared_params__…` fragment. Its inputs have no ID. Only a
visible editable type=text input with no `id` attribute, a name that is unique
in the frame, and the matching autocomplete token is supported:

| Name | Autocomplete | Field |
| --- | --- | --- |
| `cardnumber` | `cc-number` | `cc-number` |
| `exp-date` | `cc-exp` | `cc-exp` |
| `cvc` | `cc-csc` | `cc-csc` |

The frame also holds decoy inputs (`name="hidden" autocomplete="fake"`). The
broker refuses them, and every other input. Use a selector such as
`input[name="cardnumber"]`. Use `--format MM/YY` for `exp-date`; other formats
refuse. All the processor frame checks below apply.

```bash
akdbx pin-card-target --page-id MERCHANT_PAGE_ID --frame-id STRIPE_FRAME_ID \
  --top-url EXACT_MERCHANT_HTTPS_URL --frame-url EXACT_STRIPE_CARD_FRAME_URL \
  --selector 'input[name="exp-date"]' --field cc-exp --processor stripe
akdbx fill-card SEARCH_HANDLE --target CARD_TARGET --field cc-exp --format MM/YY
```

### Amazon card frame

Require broker 0.61.4 or newer on the CDP route (0.61.1 refuses the live
checkout's POSTed frame, and 0.61.2 and 0.61.3 refuse its click-through input
outlines), or 0.61.2 or newer with fill extension 0.24.1 or newer on the
extension route. Also require integer `card_processor_frames_protocol: 1` and
`amazon` in `card_processors`. A new CLI refuses, before it sends the pin, a
broker that does not list `amazon`. Brokers 0.61.1 to 0.61.3 list it, so the
CLI sends the pin, and on the CDP route the broker then refuses the live form
(0.61.1 also on the extension route): check `akdbx status` for the version. On an Amazon checkout ("Add new payment method", then "Add a
credit or debit card"), the card inputs are in an HTTPS
`apx-security.amazon.<domain>` iframe. Use `--processor amazon` after you
verify the checkout and the card form. The merchant route refuses that frame:
its origin is not the top page's origin.

The broker accepts the frame only when all of these are true:

- The top page is `https://www.amazon.<domain>/…` and the frame is
  `https://apx-security.amazon.<domain>/…` with the same `<domain>`, from a
  fixed list of Amazon storefronts (`amazon.com`, `amazon.co.uk`, `amazon.de`,
  `amazon.fr`, `amazon.it`, `amazon.es`, `amazon.ca`, `amazon.co.jp` and the
  others in `card_processor.AMAZON_DOMAINS`). Port 443 only, no user name.
- The frame is a direct child of the top page's main frame. A frame inside
  another frame refuses.
- The tab has exactly one frame with that exact frame URL, at any depth (the
  extension route: exactly one iframe of the top page that passes the owner
  rule below). Two refuse.
- The merchant `<iframe>` owner passes one of two rules, as for Computop:
  - Its `src` is the exact frame URL.
  - It has no `src` (or `about:blank`) and a `name`, and the top page has
    exactly one `<form method="post">` whose `target` is that name and whose
    `action` is the exact frame URL. The live amazon.co.uk checkout loads the
    card frame this way (frame URL `…/add-pm-page/start?isFormRequest=true`).
    The broker retains that form: a changed method, target or action, a second
    such form, a removed form, a form moved to another parent, or a changed
    iframe name, `src`, `srcdoc` or `sandbox` refuses the fill.
- Chrome usually draws this frame in the top page's own process (the two hosts
  are one site); the CDP route accepts this and an out-of-process frame.

Keep the exact top URL and frame URL, query included. Only these inputs are
supported. Each binds by its exact `data-testid` and `autocomplete` pair; each
of the two values must be unique in the frame:

| `data-testid` | `autocomplete` | Field |
| --- | --- | --- |
| `card-text-input` | `cc-number` | `cc-number` |
| `date-expiration-text-input` | `cc-exp` | `cc-exp` |
| `cvv-text-input` | `cc-csc` | `cc-csc` |
| `input-text-input` | `name` | `cc-name` |

The form requires the name on card. Its input has the generic `name` token
(not `cc-name`) and a generic `data-testid`, so the broker accepts it only as
a type=text input with the same form owner as the unique, editable-type
card-number input above (both may be outside a `<form>`: the observed Amazon
frame does not show which). A second `name` input, a second card-number input,
or a changed binding refuses.
The label text is not checked, so other storefront languages work.

Use `--format MM/YY` for the expiry ("Expiration (MM/YY)"); other formats
refuse. Spaces that the page adds to the card number are accepted. A translated
pop-over is accepted; rotated, scaled or covered frames refuse. Amazon draws
each input's outline as two click-through divs over the input
(`outline-outer`, `outline-inner`, `pointer-events: none`). 0.61.2 and 0.61.3
refused every live field on the CDP route for this reason; from 0.61.4 the hit
test skips click-through layers, so these fields fill. The broker never
clicks "Add and continue". The user-click extension popup never fills this
frame; use `pin-card-target` (CDP route, or `--route extension` with fill
extension 0.24.1 or newer). All the processor frame checks below apply.

```bash
akdbx pin-card-target --page-id PAGE_ID --frame-id APX_FRAME_ID \
  --top-url-file TOP_URL_FILE --frame-url-file FRAME_URL_FILE \
  --selector 'input[data-testid="card-text-input"]' --field cc-number --processor amazon
akdbx fill-card SEARCH_HANDLE --target CARD_TARGET --field cc-number
```

### Processor frame checks

The broker retains the actual input and the merchant's iframe owner in separate
isolated worlds. It checks the processor input in the write's JavaScript task,
and checks the exact merchant URLs, browser ancestry, retained iframe identity
and browser-native hit testing before and after dispatch. The native hit tests
skip click-through layers (`pointer-events:none`, from 0.61.4) and require the
retained input and iframe-owner nodes. A cover that takes pointer events, even a
transparent one, refuses.
Mask-box images and other unsupported CSS effects are refused. From 0.36.3 the
extension route (Firefox needs fill extension 0.11.1+) accepts an ancestor `clip-path: inset(...)` that holds the whole
input ([clipped drawer or modal](identities.md#field-inside-a-clipped-drawer-or-modal-0363));
the CDP route, other clip shapes and an inset on the merchant's iframe owner
still refuse. Cross-process parent and child
checks are separate operations; an interrupted or changed post-dispatch guard
returns an uncertain receipt, never proof that nothing was written. Do not
retry it automatically. No submit, keyboard, clipboard or agent-visible card
value is used. Use a fresh search handle and pin for every field.

Allowed field types: `cc-name`, `cc-number`, `cc-exp-month`, `cc-exp-year`,
`cc-exp`, `cc-csc`. Processor routes never take `--field-purpose`. For `cc-exp`, explicitly select `--format MM/YY` or
`--format MM/YYYY`; for `cc-exp-year`, select `--format YY` or `--format YYYY`
from the observed form. Do not guess the expiry format. Each field requires a
fresh search handle and fresh 30-second pin. The broker fills the retained DOM
element directly, regardless of keyboard focus. It sends no Tab or submit.

Never substitute `fill --mode password`, `pin-target`, X11 typing, clipboard or
agent-visible JavaScript values if the card transport is unavailable. Report
the unsupported field/frame or missing browser configuration instead. The
operator configures the existing browser's private local CDP connection through
`serve --card-browser-profile USER_DATA_DIR` or `AKDBX_CARD_BROWSER_PROFILE`,
or with one Chrome per agent desktop through `serve --browser-profile-root ROOT`;
this is deployment configuration, not an agent-selected endpoint or new profile.
With a root, `pin-card-target` names the desktop's slot with `--browser-slot SLOT`
(default `$AGENT_DESKTOP_SLOT`; see [agent desktop slots](target-fill.md#agent-desktop-slots)).
Before the WebSocket handshake, the broker checks the connected peer's reciprocal
established TCP tuple in bounded kernel metadata. Linux and macOS require the
socket owner UID. Windows requires the broker user, desktop session and integrity level and
rechecks the tuple while holding the owner process handle. Missing or ambiguous proof
refuses the connection. The verified socket is retained and redirects are refused.
Chrome's debugging port is a browser-control interface. Loopback alone does not
isolate it from other local users. The operator must provide host access controls
for trusted clients; profile ownership checks do not authenticate CDP clients.

## Verify without reading secrets

Only `ok`, the filled field type and transport enter a success receipt. Verify
non-secret UI validation or form progression; do not read the filled card value
back or capture it unmasked. A fill receipt does not prove merchant acceptance.
Refusals consume authorizations. After an uncertain response or connection
loss, stop and inspect non-secret form state; do not retry automatically.
Complete only the authorized task. Card fill alone never authorizes payment.

## Extension route (0.21.0)

`pin-card-target --route extension` pins the field through the paired akdbx
browser extension instead of a debugging port. `--frame-url` is optional on
this route; the broker uses the browser's own document URL (but see
[Stripe Card Element](#stripe-card-element) for an older broker). The merchant-frame
and processor rules are the same, and receipts carry `card_delivery:
"extension-dom-v1"`. Read [the extension route](extension.md).
