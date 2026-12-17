# AKDBX Remote

> **Preview** · Remote requires a broker release that includes the separate Remote app. If your release has only the password manager, remote assistance is unavailable.

AKDBX Remote lets an agent on another computer request a tap or a scroll on
an Android 14 or later phone or emulator. You choose one app and approve
each action on the Android device. Both machines need network access to
the same AKDBX broker. You can leave USB and wireless debugging off.

For saved logins, passkeys and authenticator codes, use
[AKDBX for Android](android-provider.md). You can use the password manager
without installing Remote or enabling accessibility.

## Before you start

- Remote is a separate application. Verify the signature and checksum of
  `akdbx-android-remote-VERSION.apk` before installing it. The provider and
  Remote use the [same release signing certificate](android-provider.md).
- Android gives an accessibility service broad permission to read and
  interact with other apps. Enable this only on a device you control and
  with a broker you trust. Remote uses the visible controls of the selected
  app to check a request locally. It sends the broker a result, without
  screenshots, field contents or a list of controls.
- The agent needs the exact public label of the button you want to tap.
  You can tell it the label, such as **Next**. Never give it a password,
  code or private text to use as a label. Use an ordinary app with
  non-sensitive content. Stop before signing in, granting permissions,
  making a payment or confirming an account change.

## Pair a device

1. Open **AKDBX Remote**. Enter the public HTTPS address of the broker.
   Keep the private unlock link on the computer. Select **Get device code**.
2. On the computer that runs the broker, replace `CODE` with the 32 digits
   and letters shown on the device. Run `akdbx android remote-pair CODE`.
3. Open the private link yourself within ten minutes. Check that the code
   matches and the page says **remote assistance only**. Approve the request.
   This also unlocks a locked broker. Remote gets no password or passkey rights.
4. On Android, select **Open accessibility settings** and enable **AKDBX Remote**.
   Check the system warning before you continue. If Android blocks access, check
   [Android's guidance on restricted settings](https://support.google.com/android/answer/12623953).
   Leave the service off if you cannot verify the app or your device policy
   prevents its use.
5. Return to Remote, select **Choose an app** and select a user-installed app
   within five minutes of approval. Remote opens it and shows a bar with a
   **Stop** button. The agent can now request an action.

## Request a single action

On the broker computer, use the same device code for each command.
Start with the status check. Wait for `online` to be true and `busy` to be
false before you send a request.

```sh
akdbx android remote CODE status
akdbx android remote CODE tap "Next"
```

Check the app and the proposed action in the bar. Select **Allow once** or
**Decline**. If you cannot see the intended control, decline. A tap requires
one visible, enabled, clickable control with that exact text. Icons, editable
fields and duplicate matches do not work. A scroll requires one area that
supports the requested vertical direction. Use `akdbx android remote CODE scroll down` or replace `down`
with `up`.

The initial receipt says `pending`. Use its `id` in
`akdbx android remote CODE status ID` to check the result.

| State | Meaning |
| --- | --- |
| `pending` | The device has not confirmed the request. |
| `approved` | The user approved the request. The result has not arrived yet. |
| `performed` | Android accepted the action. Check its effect on the device. |
| `declined` | The user refused the request. |
| `unavailable` | The control was missing, ambiguous, changed or could not perform the action. |
| `expired` | The request expired before approval. |
| `uncertain` | Approval arrived but the result did not arrive in time. |

A request expires after 30 seconds. If the result is uncertain or the
connection drops, check the device before you try again. An action can
complete before the broker receives the result.

After assistance stops, you can check an action by ID for one more minute.
An unfinished approval becomes `uncertain`. A request still waiting for
approval becomes `expired`. Locking or restarting the broker clears receipts.

## Stop assistance

Select **Stop** on the device. You can also revoke the pairing from the
computer with `akdbx android unpair CODE`. A broker lock or restart revokes
the pairing. A session ends when you leave the selected app, lock the
device, lose contact with the broker or reach five minutes. Each session
accepts up to 30 requests. Start a new pairing for another session.

Remote switches its accessibility service off when a session ends. If you
leave setup before starting a session, you can switch it off in Android
accessibility settings. You can uninstall Remote without changing your
password manager.
