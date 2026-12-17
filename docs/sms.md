# Phone verification texts (0.40.0)

akdbx can receive the verification texts that sites send to a phone number and
fill the code into the challenge field. The agent sees only a masked preview
(every digit and link replaced), the sender and the code length; never the
code, the text or the webhook token.

A **source** is one phone number that forwards its texts to the broker's HTTPS
origin (the akdbx relay, or another origin the phone or provider can reach):

- `shortcut` (**recommended**): the user's own iPhone number. An iOS Shortcuts
  automation (Message trigger that runs without confirmation, **Get Contents of URL**) posts
  each verification text as JSON `{"text": ..., "from": ...}`. It works with
  every site, because it is a real carrier number.
- `twilio`: a Twilio virtual number whose "A message comes in" webhook posts
  to akdbx (form fields `Body` and `From`; akdbx answers with empty TwiML).
  Google, many banks, WhatsApp and some other sites reject VoIP numbers, so a
  virtual number does not always work.
  A free Twilio trial has more limits: it receives texts only from its
  verified phone numbers (not from site short codes), and a "Limited trial"
  has a shared trial number set up under **Try out SMS > Receive an SMS >
  Custom** instead of Active numbers. Use a paid number for real sites.
- `webhook`: any other service that can POST JSON or a form.

```bash
akdbx sms-add-source iphone --kind shortcut            # private setup page for the phone
akdbx sms-add-source twilio-us --kind twilio --target PIN   # type the URL into a pinned console field
akdbx sms-sources                                      # names, kinds, last text; never tokens
akdbx sms-wait --recent 120 --timeout 120              # masked previews of received codes
akdbx pin-code-target --page-id P --frame-id F --top-url URL --frame-url URL --selector '#code' [--route extension]
akdbx fill-sms-code MESSAGE_ID --target PIN            # fills the code; returns no code
akdbx sms-remove-source iphone
akdbx subscribe-sms --source iphone --recent 120 --webhook-url-file FILE  # one-shot event for the next code
```

`subscribe-sms` registers a one-shot HTTPS webhook, like `subscribe-unlock`:
the broker posts `akdbx.sms-received` with only the source and the message id
when the next text with a code arrives, so an agent can end its turn and
resume on the text. The setup page also ends with a live test: it waits for a
test text and shows **Code received** when the code arrives, or why AKDBX dropped
the text. From 0.53.0, `subscribe-sms --source NAME --any-text` wakes on the
next text that source forwards, with or without a code, so an agent can
resume when the user finishes a setup or test page
(`sms_notifications_any_text: true`). Its event adds the text's `result`
(`code`, `no-code-word`, `no-code`, `several-codes` or `empty`) and has a
message id only when a code was kept.

Each source has its own random 256-bit token in its webhook URL
(`/sms/in/TOKEN`). The broker saves only its SHA-256 hash, in a private mode
0600 file (`serve --sms-sources`; by default beside `--notification-state`, or
in the per-user state folder). A request needs the exact Host of the origin
and no `Origin` header, so a web page cannot post texts. Each source accepts
at most 20 texts a minute.

The broker keeps a text only if it holds exactly one verification code (a
verification word and one 4 to 8 digit group, or 3+3 / 4+4 split digits). It
keeps that code and the masked preview in memory for 10 minutes, and drops
every other text at once. Each code fills once; a fill that never started
returns it to the inbox. `pin-code-target` pins one focused, visible, enabled
`text`, `tel`, `number` or `password` input on an exact HTTPS page (the
card transport's same-origin, hit-tested DOM guards). It uses the CDP route
or, with `--route extension` (fill extension 0.13.0+, `extension_code_protocol: 1`),
the paired browser extension, which applies the same checks on Linux,
Windows and macOS. For six
one-digit boxes, `fill-sms-code` also takes a `pin-target` token (on Linux, an X11 or XWayland window; on Windows, an HWND) with
`--target-url`, or `--target-url-file` for a challenge URL that holds a token.
For a native app, use `pin-native-target --mode code` and the same
`fill-sms-code` command. Status lists supported SMS destinations in
`sms_fill_routes`. Only a 0.49.x macOS broker reports an empty list: it can
receive texts but has no supported desktop fill route. An Android `--mode sms` pin is a separate
destination: check `android_fill_modes` and `android_devices_configured`.
The iPhone setup page makes two Shortcuts automations, one for texts with the
word `code` and one for texts with `OTP` (iOS matches one word per
automation), and tests each one. A text with neither word (for example a
Spanish `código` text or one that says only `PIN`) is not forwarded. See
[the SMS workflow](https://github.com/7bgsbm749g-boop/akdbx/blob/main/skills/akdbx/references/sms.md).
