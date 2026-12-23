# Shown-once secrets and service sinks (0.20.0)

`pin-password-target --mode read` pins one focused element that
shows a secret, with the same exact HTTPS URL, page, frame and same-site frame
checks as password fills. `capture-secret` makes the broker read that element
itself, over its CDP connection or (0.32.0+, `--route extension`) through the
paired extension, sealed in both directions, and save it as a protected custom field of a
new or explicitly selected entry, through the verified encrypted save. The
pin refuses hidden, duplicated, editable, empty, spaced or multi-line targets,
and capture refuses if the element, focus, frame or URL changed. From 0.102.8
(fill extension 0.32.6) a pin takes a one-line value that its box cuts off at
the end, and reads all of it (CDP and extension; an Android pin still refuses
it). It refuses such a box when the text that touches the cut is not the end of
the value, because the page then shares one key between two boxes. Text drawn by
CSS (`::after`) cannot be compared. A value that holds `…` or `•` refuses: it is a
preview, not the key. Pins accept
focus only, because X11 Chromium publishes selected text to PRIMARY.
`deliver-secret --sink NAME` writes such a field only to an operator-defined
`KEY=VALUE` file sink (`serve --secret-sinks PATH`), atomically and with an
optional fixed restart command. Files of another account go through a
root-owned, socket-activated helper with its own root-owned allowlist; see
[docs/secret-sinks.md](secret-sinks.md). Status advertises
`secret_capture_protocol: 1`, `secret_sink_protocol: 1` and `secret_sinks`, and
from 0.32.0 `extension_capture_protocol: 1`.
Responses are receipts only.
