"""Shared private portal presentation. No remote assets or secret-reading scripts."""
from __future__ import annotations

import base64
import hashlib
import html
import json

from .cards import CSC_LENGTHS, LENGTHS, MESSAGES


STYLE = r"""
:root {
  font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  color: #fff; background: #030303; color-scheme: dark;
  font-synthesis: none; -webkit-font-smoothing: antialiased;
  --ease: cubic-bezier(.22, 1, .36, 1);
}
* { box-sizing: border-box; }
body { margin: 0; min-width: 280px; }
button, input, select, textarea { font: inherit; }
button { -webkit-tap-highlight-color: transparent; touch-action: manipulation; }
::selection { background: #ffffff30; color: #fff; }
.atmosphere { position: fixed; inset: 0; overflow: hidden; pointer-events: none; isolation: isolate; }
.grain { position: absolute; inset: 0; width: 100%; height: 100%; opacity: .13; }
.light { position: absolute; border-radius: 50%; filter: blur(60px); }
.light-one { width: 700px; height: 700px; left: calc(50% - 620px); top: -330px; background: radial-gradient(ellipse, #ffffff24 0%, #ffffff0a 40%, transparent 68%); }
.light-two { width: 720px; height: 900px; right: calc(50% - 690px); bottom: -470px; background: radial-gradient(ellipse, #ffffff1c, transparent 68%); }
.light-line { position: absolute; width: 1px; height: 85vh; top: -200px; left: calc(50% - 110px); transform: rotate(38deg); background: linear-gradient(transparent, #ffffff12 45%, transparent); box-shadow: 0 0 80px 18px #ffffff04; }
main {
  position: relative; z-index: 1; width: min(100%, 484px); min-height: 100svh;
  margin: auto; padding: 60px 24px 32px;
  padding-top: max(60px, env(safe-area-inset-top));
  padding-bottom: calc(32px + env(safe-area-inset-bottom));
  display: flex; flex-direction: column; justify-content: center;
}
.sheet {
  position: relative; width: 100%; padding: 24px; border-radius: 26px;
  border: 1px solid #ffffff18; border-top-color: #ffffff32;
  background: linear-gradient(145deg, #ffffff0a, #ffffff01 38%, #ffffff04), #080808a8;
  -webkit-backdrop-filter: blur(30px); backdrop-filter: blur(30px);
  box-shadow: 0 36px 80px #0008, 0 4px 16px #0007, inset 0 1px 0 #ffffff07;
}
.sheet::before { content: ""; position: absolute; height: 1px; top: -1px; left: 18%; right: 18%; background: linear-gradient(90deg, transparent, #ffffff36, transparent); }
.portal-broker { margin: 0 0 8px; padding: 2px 0; overflow: hidden; color: #ffffff8c; font-size: 11px; line-height: 1.5; letter-spacing: .12px; overflow-wrap: anywhere; }
h1 { margin: 0 0 18px; font-size: 18px; line-height: 1.4; font-weight: 450; letter-spacing: -.4px; overflow-wrap: anywhere; }
p { color: #ffffffb3; font-size: 13px; line-height: 1.65; margin: 0 0 18px; overflow-wrap: anywhere; }
p:last-child { margin-bottom: 0; }
strong { color: #fff; font-weight: 500; }
form { display: grid; grid-template-columns: minmax(0, 1fr); gap: 12px; }
.sheet > form + p { margin-top: 18px; }
.field, label:has(> input[type=file]), label:has(> #manual) {
  position: relative; min-width: 0; padding: 13px 16px 12px;
  border: 1px solid #ffffff1a; border-top-color: #ffffff20; border-radius: 14px;
  background: linear-gradient(135deg, #ffffff04, transparent 55%), #00000038;
  box-shadow: inset 0 1px 0 #ffffff03;
}
label { display: block; color: #ffffffb3; font-size: 11px; line-height: 1.5; letter-spacing: .12px; overflow-wrap: anywhere; }
.field label { margin-bottom: 5px; }
.field:focus-within, label:has(> input:focus-visible) { border-color: #ffffff5c; background-color: #ffffff04; box-shadow: 0 0 0 3px #ffffff04, inset 0 1px 0 #ffffff06; }
.field:focus-within label { color: #fff; }
/* Details about the vault entry, not the account: calmer than the fields the user came to type. */
.field-set { display: grid; grid-template-columns: minmax(0, 1fr); gap: 8px; padding-bottom: 14px; margin-bottom: 2px; border-bottom: 1px solid #ffffff12; }
.field-quiet { padding: 9px 14px; border-radius: 12px; border-color: #ffffff12; background: #ffffff03; box-shadow: none; }
.field-quiet label { margin-bottom: 2px; color: #ffffff8c; }
.field-quiet input:not([type=checkbox]), .field-quiet select { color: #ffffffd9; }
/* The list fills the whole box (the label sits on it and takes no tap), so a tap anywhere opens it. */
.field-quiet:has(select) { padding: 0; }
.field-quiet:has(select) label { position: absolute; top: 9px; left: 14px; right: 14px; margin: 0; pointer-events: none; }
.field-quiet select { display: block; padding: 27px 14px 9px; }
input:not([type=checkbox]):not([type=radio]):not([type=file]):not([type=hidden]), select, textarea {
  width: 100%; min-width: 0; padding: 0; border: 0; outline: 0; border-radius: 0;
  background: transparent; color: #fff; font-size: 16px; line-height: 1.5; letter-spacing: -.2px;
}
/* Windows and Linux draw the open list with system colours; white option text
   on a white list hides every option except the highlighted one. */
select { color-scheme: dark; }
select option { background-color: #161616; color: #fff; }
input::placeholder, textarea::placeholder { color: #ffffff80; opacity: 1; }
input:disabled, select:disabled, textarea:disabled { opacity: .5; }
input:-webkit-autofill { -webkit-text-fill-color: #fff; -webkit-box-shadow: 0 0 0 1000px #111 inset; caret-color: #fff; border-radius: 3px; }
input[type=file] { display: block; width: 100%; min-width: 0; margin-top: 8px; color: #ffffffa6; font-size: 12px; }
input[type=file]::file-selector-button { font: inherit; color: #fff; background: #ffffff08; border: 1px solid #ffffff24; border-radius: 6px; padding: 6px 9px; margin-right: 10px; }
label:has(> #manual) input { display: block; margin-top: 5px; }
label:has(> input[type=checkbox]), label:has(> input[type=radio]) {
  display: flex; align-items: flex-start; gap: 10px; color: #ffffffb3; font-size: 12px; line-height: 1.6; padding: 4px 1px; cursor: pointer;
}
input[type=checkbox], input[type=radio] { flex-shrink: 0; width: 17px; height: 17px; margin: 1px 0 0; accent-color: #fff; cursor: pointer; }
.secret-control { position: relative; padding-right: 40px; }
button.password-toggle {
  position: absolute; right: -8px; top: 50%; transform: translateY(-50%);
  width: 40px; height: 40px; min-height: 40px; padding: 10px; border: 0; border-radius: 8px;
  background: transparent; color: #ffffffb3; box-shadow: none; justify-content: center;
}
button.password-toggle:active { transform: translateY(-50%); }
button.password-toggle::before, button.password-toggle::after { display: none; }
button.password-toggle:hover { color: #fff; background: #ffffff10; }
.password-toggle svg { width: 20px; height: 20px; fill: none; stroke: currentColor; stroke-width: 1.5; }
.password-toggle .eye-slash { display: none; }
.password-toggle[aria-pressed=true] .eye-slash { display: block; }
input:focus-visible, a:focus-visible { outline: 1px solid #fff; outline-offset: 4px; }
.field input:focus-visible { outline: 0; }
button {
  position: relative; overflow: hidden; width: 100%; display: flex; justify-content: space-between; align-items: center; gap: 12px;
  color: #fff; padding: 16px 18px; min-height: 56px; border-radius: 13px; font-size: 13px; font-weight: 500; letter-spacing: -.1px; cursor: pointer;
  border: 1px solid #ffffff32; border-top-color: #ffffff52;
  background: linear-gradient(165deg, #ffffff16, #ffffff06 52%, #ffffff0a), #08080880;
  box-shadow: inset 0 1px 0 #ffffff07, 0 6px 16px #0005;
}
button::before { content: ""; position: absolute; inset: 0; background: linear-gradient(110deg, transparent 20%, #ffffff0c 46%, transparent 70%); transform: translateX(-110%); pointer-events: none; }
button::after { content: ""; flex-shrink: 0; width: 8px; height: 8px; border-top: 1px solid currentColor; border-right: 1px solid currentColor; transform: rotate(45deg); }
button:hover { border-color: #ffffff63; background-color: #ffffff05; box-shadow: 0 0 30px #ffffff05, inset 0 1px 0 #ffffff16; }
button:active { transform: scale(.985); }
button:focus-visible { outline: 1px solid #fff; outline-offset: 4px; }
button[type=button] { border-color: #ffffff20; background: #ffffff03; box-shadow: none; color: #ffffffb3; }
button:disabled { cursor: default; opacity: .4; }
.portal-submit { isolation: isolate; }
.portal-submit .button-label { position: relative; z-index: 1; }
.portal-submit.is-pending, .portal-submit.is-pending:active {
  transform: translateY(1px); opacity: 1; cursor: wait; border-color: #ffffff70;
  background-color: #ffffff12; box-shadow: inset 0 3px 9px #000a, inset 0 1px 0 #ffffff08;
}
.portal-submit.is-pending::before, .portal-submit.is-pending::after { display: none; }
.portal-submit.is-error { opacity: 1; cursor: default; box-shadow: none; border-style: dashed; border-color: #ffffff52; background: #ffffff03; }
.portal-submit.is-error::after, .portal-submit.is-error::before { display: none; }
.portal-progress { position: absolute; inset: 0; pointer-events: none; background: #ffffff0b; }
.portal-progress::before {
  content: ""; position: absolute; inset: 0; width: 40%;
  background: linear-gradient(90deg, transparent, #ffffff38, transparent);
}
[hidden] { display: none !important; }
.setup-steps { padding-left: 22px; margin: 0 0 18px; }
.setup-steps li + li { margin-top: 14px; }
.wizard-count { margin: 0 0 8px !important; color: #fff; font-size: 20px; font-weight: 500; letter-spacing: -.4px; line-height: 1.3; }
.wizard-count.is-label { margin-bottom: 10px !important; font-size: 14px; letter-spacing: -.1px; }
.wizard.is-wizard .setup-steps { list-style: none; padding: 0; margin: 0; }
.wizard.is-wizard .setup-steps li { color: #ffffffd9; font-size: 16px; line-height: 1.6; }
.wizard.is-wizard .setup-steps li + li { margin-top: 0; }
.wizard.is-wizard .copy-field { margin-top: 18px; }
.variant-field { margin-top: 0; }
/* The step heading already names the list; the label stays for screen readers. */
.wizard.is-wizard .variant-field label { position: absolute; width: 1px; height: 1px; margin: 0; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
.variant-field .field-hint { margin: 6px 0 0; }
.wizard-nav { display: flex; gap: 10px; margin-top: 22px; }
.wizard-nav button { flex: 1; min-height: 52px; }
.wizard-nav button.wizard-back { flex-direction: row-reverse; justify-content: flex-end; }
.wizard-nav button.wizard-back::after { transform: rotate(-135deg); }
.wizard-nav button.wizard-next, .wizard-done button.wizard-next {
  color: #fff; border-color: #ffffff32; border-top-color: #ffffff52;
  background: linear-gradient(165deg, #ffffff16, #ffffff06 52%, #ffffff0a), #08080880;
  box-shadow: inset 0 1px 0 #ffffff07, 0 6px 16px #0005;
}
.wizard-nav button.wizard-skip { flex-direction: row; }
.sms-test {
  display: flex; align-items: flex-start; gap: 12px; margin-top: 18px; padding: 14px 16px;
  border: 1px solid #ffffff1a; border-radius: 14px; background: #00000038;
}
.sms-test[hidden] { display: none; }
.sms-test-dot { flex-shrink: 0; width: 8px; height: 8px; margin-top: 7px; border-radius: 50%; background: #fff; }
.sms-test-text { margin: 0 !important; color: #ffffffd9; font-size: 14px; line-height: 1.55; white-space: pre-line; }
.sms-test.is-warning { border-color: #ffffff3d; }
.sms-test.is-warning .sms-test-dot { background: transparent; border: 1px solid #fff; }
.is-wizard .sms-test[hidden] + .sms-help { display: none; }
.sms-help { margin-top: 12px; font-size: 14px; line-height: 1.55; color: #ffffffd9; }
.sms-help summary { padding: 10px 0; cursor: pointer; color: #fff; }
.sms-help ol { margin: 0; padding-left: 20px; }
.sms-help li + li { margin-top: 10px; }
.wizard.is-done > :not(.wizard-done) { display: none !important; }
.wizard-done { padding: 6px 0 2px; text-align: center; }
.done-mark { width: 64px; height: 64px; fill: none; stroke: #fff; stroke-width: 1.4; stroke-linecap: round; stroke-linejoin: round; }
.wizard.is-skipped .done-mark { display: none; }
.wizard.is-passed .done-mark circle, .wizard.is-passed .done-mark path { stroke-dasharray: 1; stroke-dashoffset: 1; animation: copy-draw .8s cubic-bezier(.65, 0, .35, 1) .1s forwards; }
.wizard-done-title { margin: 14px 0 8px; font-size: 22px; font-weight: 500; letter-spacing: -.4px; outline: 0; }
.wizard-done-text { margin: 0 0 22px !important; font-size: 15px; }
.wizard-done.is-closed .wizard-done-text { margin-bottom: 0 !important; }
.wizard.is-skipped .wizard-done-title, .wizard-done.is-closed .wizard-done-title { margin-top: 0; }
.wizard-done.is-closing .done-mark, .wizard-done.is-closing button.wizard-next { opacity: 0; transition: opacity .2s ease; }
.wizard-done.is-closed .done-mark { display: none; }
.wizard-done-close { margin: 16px 0 0 !important; color: #ffffff8c; font-size: 14px; }
.wizard-done button.wizard-next { min-height: 52px; }
@media (prefers-reduced-motion: no-preference) {
  .sms-test:not(.is-warning) .sms-test-dot { animation: test-pulse 1.4s ease-in-out infinite; }
  @keyframes test-pulse { 50% { opacity: .25; transform: scale(.7); } }
  .wizard-done-close:not([hidden]) { animation: done-fade .35s ease .2s both; }
  @keyframes done-fade { from { opacity: 0; } }
}
@media (prefers-reduced-motion: reduce) {
  .wizard.is-passed .done-mark circle, .wizard.is-passed .done-mark path { animation: none; stroke-dashoffset: 0; }
}
/* A pairing code to compare with the phone or extension; the permission lists keep every space of a group name. */
.pairing-code { margin: 0 0 20px !important; padding: 14px 12px; border: 1px solid #ffffff1f; border-radius: 14px; background: #00000038;
  color: #fff; font: 500 26px/1.2 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; letter-spacing: 3px; text-align: center; overflow-wrap: anywhere; }
.pairing-code.is-long { font-size: 15px; letter-spacing: 1px; line-height: 1.6; }
.permission-heading { margin: 0 0 6px !important; color: #ffffff8c; font-size: 11px; line-height: 1.5; letter-spacing: .12px; }
.permission-list { list-style: none; margin: 0 0 18px; padding: 0; }
.permission-list li { position: relative; padding-left: 20px; color: #ffffffd9; font-size: 14px; line-height: 1.6; white-space: pre-wrap; overflow-wrap: anywhere; }
.permission-list li + li { margin-top: 4px; }
.permission-list li::before { content: "\2713"; position: absolute; left: 1px; top: 0; color: #ffffff8c; font-size: 12px; }
.setup-note { margin: 10px 0 0 !important; color: #ffffff8c; font-size: 12px; line-height: 1.55; }
.unlock-keys { min-width: 0; }
.unlock-keys-body { display: grid; grid-template-columns: minmax(0, 1fr); gap: 12px; min-width: 0; margin-top: 12px; }
.unlock-keys > summary { cursor: pointer; color: #ffffffb3; font-size: 13px; line-height: 1.5; padding: 2px 0; }
.unlock-keys > summary:focus-visible { outline: 2px solid #ffffff5c; outline-offset: 3px; border-radius: 4px; }
.unlock-keys[open] > summary { color: #fff; }
.unlock-keys-body > .setup-note { margin: 0 !important; }
.hardware-route { display: grid; gap: 6px; margin-top: 10px; }
.field.unlock-hardware .hardware-route label { font-size: 13px; color: #ffffffcc; align-items: center; }
.quick-or { margin: 14px 0 12px !important; }
.quick-setup { display: grid; gap: 10px; margin-top: 18px; }
.quick-setup > p { margin: 0 !important; }
.quick-done { color: #fff; }
button.quick-forget { background: none; border: 0; padding: 4px 0; color: #ffffffa6; font-size: 12px; text-align: left;
  text-decoration: underline; min-height: 0; box-shadow: none; }
button.quick-forget::before, button.quick-forget::after { display: none; }
.quick-heading, .quick-key { display: flex; justify-content: space-between; align-items: center;
  gap: 4px 12px; flex-wrap: wrap; font-size: 13px; }
.quick-heading { margin-top: 6px; }
.quick-key { padding-top: 10px; border-top: 1px solid #ffffff20; }
.quick-key strong { font-weight: 500; font-variant-numeric: tabular-nums; }
.quick-key small { display: block; color: #ffffffa6; margin-top: 3px; font-size: 12px; }
.quick-heading button, .quick-key button { width: auto; min-height: 32px; }
.quick-key.matched { border-color: #fff; }
.quick-key span { display: block; margin-top: 4px; font-weight: 600; }
.field.unlock-hardware label { display: flex; align-items: center; gap: 10px; margin: 0; color: #fff; font-size: 14px; }
.unlock-keys .copy-field .copy-text { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }
button.copy-field {
  display: block; text-align: left; min-height: 0; padding: 13px 16px 12px; border: 1px solid #ffffff1a;
  border-top-color: #ffffff20; border-radius: 14px; background: linear-gradient(135deg, #ffffff04, transparent 55%), #00000038;
  box-shadow: inset 0 1px 0 #ffffff03; font-weight: 400; -webkit-user-select: none; user-select: none;
  -webkit-tap-highlight-color: transparent;
}
button.copy-field::before, button.copy-field::after { display: none; }
button.copy-field:active { transform: none; border-color: #ffffff5c; }
.copy-field .copy-label { display: block; margin-bottom: 5px; color: #ffffffb3; font-size: 11px; line-height: 1.5; }
.copy-field .copy-text { -webkit-user-select: text; user-select: text; display: block; color: #fff; font-size: 15px; line-height: 1.5; overflow-wrap: anywhere; }
.copy-done {
  position: absolute; inset: 0; display: none; align-items: center; justify-content: center; gap: 9px;
  border-radius: inherit; background: #0b0b0b; color: #fff; font-size: 17px; font-weight: 500; letter-spacing: -.2px;
}
.copy-done svg { flex-shrink: 0; width: 1.25em; height: 1.25em; fill: none; stroke: #fff; stroke-width: 2; stroke-linecap: round; stroke-linejoin: round; }
.copy-done circle, .copy-done path { stroke-dasharray: 1; stroke-dashoffset: 1; }
.copy-field.is-copied { border-color: #ffffff52; }
.copy-field.is-copied .copy-label, .copy-field.is-copied .copy-text { visibility: hidden; }
/* Drawn once: showing the box again on a later step does not replay it. */
.copy-field.is-drawn .copy-done, .copy-field.is-drawn .copy-done circle, .copy-field.is-drawn .copy-done path { animation: none; stroke-dashoffset: 0; }
.copy-field.is-copied .copy-done { display: flex; animation: copy-fade .18s ease-out; }
.copy-field.is-copied .copy-done circle, .copy-field.is-copied .copy-done path { animation: copy-draw .65s cubic-bezier(.65, 0, .35, 1) .08s forwards; }
@keyframes copy-draw { to { stroke-dashoffset: 0; } }
@keyframes copy-fade { from { opacity: 0; } }
@media (prefers-reduced-motion: reduce) {
  .copy-field.is-copied .copy-done, .copy-field.is-copied .copy-done circle, .copy-field.is-copied .copy-done path { animation: none; stroke-dashoffset: 0; }
}
#portal-title[tabindex="-1"]:focus { outline: 0; }
.portal-status.is-error {
  position: static; width: auto; height: auto; margin: 18px 0 0 !important;
  overflow: visible; clip-path: none; white-space: normal;
}
.portal-status.is-error { border-left: 1px solid #ffffff70; padding-left: 12px; color: #fff; }
.portal-status {
  position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px !important;
  overflow: hidden; clip-path: inset(50%); white-space: nowrap;
}
a { color: #ffffffd9; text-underline-offset: 4px; text-decoration-color: #ffffff52; overflow-wrap: anywhere; }
a:hover { color: #fff; text-decoration-color: #fff; }
dl { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 6px 14px; margin: 0 0 20px; padding: 0 0 18px; border-bottom: 1px solid #ffffff18; font-size: 12px; line-height: 1.6; }
dt { color: #ffffffa6; text-transform: capitalize; }
dd { color: #fff; margin: 0; overflow-wrap: anywhere; }
.error { color: #fff; border-left: 1px solid #ffffff70; padding-left: 12px; }
#message:empty { display: none; }
.field-hint, .field-error { margin: 6px 0 0; font-size: 12px; line-height: 1.5; }
.field-hint { color: #ffffffa6; }
.field-error { color: #fff; }
.field-error::before { content: "! "; }
.field:has([aria-invalid=true]) { border-color: #ffffff8c; border-style: dashed; }
/* Phones: a blurred layer under a drifting, blurred light flickers and drops out in mobile browsers while the
   keyboard or the password list opens. Keep the look, drop the effects that need a live blur on a touch screen. */
@media (hover: none) and (pointer: coarse) {
  .sheet { -webkit-backdrop-filter: none; backdrop-filter: none; background: linear-gradient(145deg, #ffffff0a, #ffffff01 38%, #ffffff04), #0a0a0af2; }
  .light { filter: none; animation: none !important; }
}
@media (min-width: 700px) { main { padding-top: 80px; padding-bottom: 56px; } .sheet { padding: 30px; } }
@media (max-width: 360px) { main { padding-left: 16px; padding-right: 16px; } .sheet { padding: 20px; } .field { padding-left: 13px; padding-right: 13px; } dl { grid-template-columns: minmax(0, 1fr); gap: 2px; } dd { margin-bottom: 6px; } }
@media (prefers-reduced-motion: no-preference) {
  /* Every drift step redraws the page and the live blur of the sheet. The keyframes follow ease-in-out, and steps()
     moves both lights together five times a second: each step is too small to see, and the page rests in between. */
  .light-one { animation: drift-one 24s steps(20) infinite alternate; }
  .light-two { animation: drift-two 30s steps(25) infinite alternate; }
  .sheet { animation: enter .8s var(--ease) both; }
  .field { animation: reveal .7s var(--ease) both; }
  .field:nth-of-type(1) { animation-delay: .08s; } .field:nth-of-type(2) { animation-delay: .12s; }
  .field:nth-of-type(3) { animation-delay: .16s; } .field:nth-of-type(4) { animation-delay: .20s; }
  .field:nth-of-type(5) { animation-delay: .24s; }
  .field, label, button, a { transition: border-color .3s, color .3s, background-color .3s, box-shadow .3s, transform .35s var(--ease), opacity .25s; }
  /* Call-to-action buttons share the unlock button's shimmer. */
  button:not([type=button])::before, button.wizard-next::before { animation: glint 9s ease-in-out 2s infinite; }
  .portal-submit.is-pending { animation: unlock-press .16s ease-out; }
  .portal-submit.is-pending .portal-progress::before { animation: unlock-loading 1.3s ease-in-out infinite; }
  @keyframes unlock-press { from { transform: translateY(0); } to { transform: translateY(1px); } }
  @keyframes unlock-loading { from { transform: translateX(-100%); } to { transform: translateX(350%); } }
  @keyframes enter { from { opacity: 0; transform: translateY(16px) scale(.985); } to { opacity: 1; transform: none; } }
  @keyframes reveal { from { opacity: 0; transform: translateY(9px); } to { opacity: 1; transform: none; } }
  @keyframes drift-one {
    from { transform: translate3d(-50px, 0, 0); opacity: 0.7; } 16.667% { transform: translate3d(-41.6px, 7.9px, 0); opacity: 0.717; } 33.333% { transform: translate3d(-15.2px, 32.4px, 0); opacity: 0.77; }
    50% { transform: translate3d(25px, 70px, 0); opacity: 0.85; } 66.667% { transform: translate3d(65.2px, 107.6px, 0); opacity: 0.93; }
    83.333% { transform: translate3d(91.6px, 132.1px, 0); opacity: 0.983; } to { transform: translate3d(100px, 140px, 0); opacity: 1; }
  }
  @keyframes drift-two {
    from { transform: translate3d(0, 20px, 0); } 16.667% { transform: translate3d(-5.6px, 10.5px, 0); } 33.333% { transform: translate3d(-23.2px, -19.4px, 0); }
    50% { transform: translate3d(-50px, -65px, 0); } 66.667% { transform: translate3d(-76.8px, -110.6px, 0); }
    83.333% { transform: translate3d(-94.4px, -140.5px, 0); } to { transform: translate3d(-100px, -150px, 0); }
  }
  @keyframes glint { 0%, 70%, 100% { transform: translateX(-110%); } 87% { transform: translateX(110%); } }
}
"""


CARD_CHECK = r"""function cardBrand(n) {
    if (/^3[47]/.test(n)) return "amex";
    if (n[0] === "4") return "visa";
    const two = Number(n.slice(0, 2)), four = Number(n.slice(0, 4));
    if (n.length >= 2 && two >= 51 && two <= 55 || n.length >= 4 && four >= 2221 && four <= 2720) return "mastercard";
    return "other";
  }
  function luhn(n) {
    let sum = 0;
    for (let i = 0; i < n.length; i++) {
      let d = Number(n[n.length - 1 - i]);
      if (i % 2) { d *= 2; if (d > 9) d -= 9; }
      sum += d;
    }
    return sum % 10 === 0;
  }
  // The same rules and messages as cards.problems() in the broker.
  function checkCard(card, today) {
    const M = __MESSAGES__, LENGTHS = __LENGTHS__, CSC = __CSC__;
    const errors = {};
    const number = card.number.replace(/[ -]/g, "");
    const digits = /^[0-9]+$/.test(number);
    const brand = digits ? cardBrand(number) : null;
    if (/\p{C}/u.test(card.name + card.number + card.month + card.year + card.csc)) errors.name = M.unsupported;
    else if (!card.name.trim()) errors.name = M.name;
    if (!number) errors.number = M.number_empty;
    else if (!digits) errors.number = M.number_digits;
    else if (!LENGTHS[brand].includes(number.length)) errors.number = M["number_" + brand];
    else if (!luhn(number)) errors.number = M.number_checksum;
    const month = /^(0[1-9]|1[0-2])$/.test(card.month), year = /^20[0-9]{2}$/.test(card.year);
    if (!month) errors.month = M.month;
    if (!year) errors.year = M.year;
    if (month && year && (Number(card.year) < today[0] || Number(card.year) === today[0] && Number(card.month) < today[1])) errors.month = M.expiry;
    if (card.csc && !(/^[0-9]+$/.test(card.csc) && CSC[brand || "other"].includes(card.csc.length))) errors.csc = M["csc_" + (brand || "other")];
    return {brand, errors};
  }""".replace("__MESSAGES__", json.dumps(MESSAGES, sort_keys=True)).replace(
    "__LENGTHS__", json.dumps({k: list(v) for k, v in LENGTHS.items()}, sort_keys=True)).replace(
    "__CSC__", json.dumps({k: list(v) for k, v in CSC_LENGTHS.items()}, sort_keys=True))


SCRIPT = r""""use strict";
(() => {
  """ + CARD_CHECK + r"""
  const CARD_FIELDS = ["name", "number", "month", "year", "csc"];
  const BRAND_NAMES = {visa: "Visa", mastercard: "Mastercard", amex: "American Express", other: "another brand"};
  // Final button state for each failed save result from the broker. A saved
  // page shows the broker's result page instead.
  const SAVE_RESULTS = {expired: "Page expired", stale: "Vault changed", cancelled: "Cancelled", failed: "Not confirmed"};
  // The whole box of a field takes the tap, not only its input: a tap on the padding must not blur the
  // input that is focused (it closes the keyboard and the password list). Listeners sit on each box
  // because iOS sends no click to a document listener for a plain div.
  const TAKES_OWN_TAP = "input, select, textarea, button, a";
  document.querySelectorAll(".field").forEach(box => {
    const control = () => box.querySelector("input:not([type=hidden]):not([type=checkbox]):not([type=radio]):not([type=file]), textarea");
    box.addEventListener("mousedown", event => {
      if (!event.target.closest(TAKES_OWN_TAP) && control() === document.activeElement) event.preventDefault();
    });
    box.addEventListener("click", event => {
      const input = control();
      if (input && !event.target.closest(TAKES_OWN_TAP) && event.target.tagName !== "LABEL") input.focus();
    });
  });
  function concealPasswords() {
    document.querySelectorAll("[data-password-toggle]").forEach(button => {
      const input = document.getElementById(button.getAttribute("aria-controls"));
      input.type = "password";
      button.setAttribute("aria-pressed", "false");
    });
  }
  document.addEventListener("click", event => {
    const button = event.target.closest("[data-password-toggle]");
    if (!button) return;
    const input = document.getElementById(button.getAttribute("aria-controls"));
    const visible = input.type === "password";
    input.type = visible ? "text" : "password";
    button.setAttribute("aria-pressed", String(visible));
  });
  // A wizard shows one step of its visible step list at a time: a step
  // count, the step and the URL box on its steps. A page with a version list
  // starts on a step 0 that shows the introduction and that list.
  // Without this script every step stays visible.
  function showStep(wizard, index) {
    const steps = Array.from(wizard.querySelectorAll("ol.setup-steps:not([hidden]) > li"));
    const first = wizard.querySelector("[data-variant-select]") ? -1 : 0;
    const last = steps.length - 1;
    index = Math.max(first, Math.min(index, last));
    wizard.setAttribute("data-step", String(index));
    steps.forEach((step, i) => { step.hidden = i !== index; });
    document.querySelectorAll("[data-wizard-first]").forEach(part => { part.hidden = index !== first; });
    // The page title shows on the first screen only; the step heading replaces it.
    const title = document.getElementById("portal-title");
    if (title) title.hidden = index !== first;
    wizard.querySelectorAll("[data-wizard-url]").forEach(part => { part.hidden = index < 0 || !steps[index].hasAttribute("data-url"); });
    const count = wizard.querySelector(".wizard-count");
    count.hidden = steps.length === 1;
    count.textContent = index < 0 ? "Choose your iOS version" : "Step " + (index + 1) + " of " + steps.length;
    count.classList.toggle("is-label", index < 0);
    wizard.querySelector("[data-wizard-back]").hidden = index === first;
    // A test step waits for its test text and offers to skip the test. A
    // page can have several (one per Shortcuts automation).
    const testing = index >= 0 && steps[index].hasAttribute("data-test");
    const next = wizard.querySelector("[data-wizard-next]");
    // Skip test is the one way past a test that has not passed.
    next.hidden = index === last || testing;
    next.querySelector("span").textContent = index < 0 ? "Start" : "Next";
    wizard.querySelector("[data-wizard-skip]").hidden = !testing;
    const panel = wizard.querySelector("[data-wizard-test]");
    if (panel) {
      panel.hidden = !testing;
      if (testing) {
        steps[index].removeAttribute("data-passed");
        watchTest(wizard, panel, steps[index], index === last);
      } else testRun += 1;
    }
  }
  // Only fixed guidance and the page's own sample can reach the live region.
  const TEST_RESULTS = {
    "no-code-word": "The text had no verification word.",
    "no-code": "The text had no clear code of 4 to 8 digits.",
    "several-codes": "The text had more than one possible code.",
    "other-automation": "A code arrived with different filter words.",
    "expired": "This page has expired. Ask your agent for a new one."
  };
  const SHORTCUT_RESULTS = {
    "empty": "A request arrived without message text. Play can run without Shortcut Input. Check the text variable and receive the sample from another phone.",
    "no-code-word": "The text had no verification word. Check that the text field uses the blue Message or Shortcut Input variable. Receive the sample again.",
    "missing-text": "A request arrived without a valid text field. Set the JSON field text to the Message or Shortcut Input variable.",
    "invalid-request": "The request reached akdbx but was incomplete, timed out or had an invalid body. Try again. If this repeats, check that Get Contents of URL uses POST and a JSON body.",
    "too-long": "The text was too long. Send only the message content in the text field.",
    "limited": "Too many requests reached akdbx. Wait a minute before you send another sample."
  };
  let testRun = 0;
  async function watchTest(wizard, panel, step, final) {
    const run = ++testRun;
    const shortcut = panel.hasAttribute("data-shortcut");
    const test = shortcut ? "&test=" + (step.dataset.words || "any") : "";
    const label = panel.querySelector(".sms-test-text");
    const show = (message, warning = true) => {
      panel.classList.toggle("is-warning", warning);
      if (label.textContent !== message) label.textContent = message;
    };
    // A setup page may have been open for a long time. Establish the baseline
    // before showing each sample. A test-only page starts at its initial GET.
    let count = step.dataset.words ? null : Number(panel.dataset.count);
    let warning = "";
    step.hidden = count === null;
    show(step.hidden ? "Preparing the test…" : "Waiting for your test text…", false);
    while (run === testRun) {
      let reply = null;
      try {
        const response = await fetch(panel.dataset.wait + "&after=" + (count ?? "now") + test,
          {credentials: "same-origin", cache: "no-store", redirect: "error", signal: AbortSignal.timeout?.(20000)});
        if (response.status === 404) reply = {result: "expired"};
        else if (response.ok) reply = await response.json();
      } catch {
        reply = null;
      }
      if (run !== testRun) return;
      if (reply?.result === "expired") {
        show(TEST_RESULTS.expired);
        return;
      }
      if (reply?.ok !== true || !Number.isSafeInteger(reply.count) || reply.count < 0) {
        // The phone may pause the page in the background; try again soon.
        show("This page cannot check delivery right now. Retrying…");
        await new Promise(resume => setTimeout(resume, 1500));
        continue;
      }
      if (count === null) {
        count = reply.count;
        panel.dataset.count = String(count);
        step.hidden = false;
      } else if (reply.count > count) {
        count = reply.count;
        panel.dataset.count = String(count);
        if (shortcut ? reply.matched === true : reply.result === "code") {
          step.setAttribute("data-passed", "");
          // The next automation's steps follow a test that is not the last.
          if (final) finish(wizard);
          else showStep(wizard, Number(wizard.getAttribute("data-step")) + 1);
          return;
        }
        const tip = shortcut && SHORTCUT_RESULTS[reply.result];
        const reason = TEST_RESULTS[reply.result === "code" ? "other-automation" : reply.result];
        if (typeof tip === "string") warning = tip;
        else if (typeof reason === "string") warning = reason + " Try “" + step.dataset.test + "”.";
        else warning = "The request contained no usable message text.";
      } else if (shortcut) {
        // A complete 8-second wait with no request is different from a lost connection.
        const idle = warning ? warning + "\n\nNo newer request yet." : "No new request yet.";
        show(idle + " Check that the saved Message automation is on and matches the incoming text. Still listening…");
        continue;
      }
      show(warning || "Waiting for your test text…", !!warning);
    }
  }
  function finish(wizard) {
    testRun += 1;
    const tests = Array.from(wizard.querySelectorAll("ol.setup-steps:not([hidden]) > [data-test]"));
    const missing = tests.filter(step => !step.hasAttribute("data-passed"));
    const passed = missing.length === 0;
    const done = wizard.querySelector(".wizard-done");
    wizard.classList.add("is-done", passed ? "is-passed" : "is-skipped");
    done.hidden = false;
    const title = done.querySelector(".wizard-done-title");
    title.textContent = passed ? "Code received" : tests.length > 1 ? "Tests incomplete" : "Test skipped";
    const text = done.querySelector(".wizard-done-text");
    text.textContent = text.getAttribute(passed ? "data-passed" : "data-skipped");
    if (tests.length > 1) {
      if (passed) text.textContent = "A code arrived for each filter.";
      else if (missing.length === 1) {
        const filter = missing[0].dataset.words === "otp" ? "OTP" : "code";
        text.textContent = "One test passed. The “" + filter + "” filter still needs a test.";
      }
    }
    title.focus();
    window.scrollTo({top: 0});
  }
  document.addEventListener("click", event => {
    const skip = event.target.closest("[data-wizard-skip]");
    if (skip) {
      // Skipping a test that is not the last goes on to the next automation.
      const wizard = skip.closest("[data-wizard]");
      const steps = wizard.querySelectorAll("ol.setup-steps:not([hidden]) > li");
      const index = Number(wizard.getAttribute("data-step"));
      if (index < steps.length - 1) showStep(wizard, index + 1); else finish(wizard);
    }
    const close = event.target.closest("[data-wizard-close]");
    if (!close) return;
    window.close();
    // A page the user opened from a link cannot close itself: fade out the
    // tick and the button, then ease the card to its new height.
    setTimeout(() => {
      const done = close.closest(".wizard-done");
      const sheet = done.closest(".sheet");
      const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
      const swap = () => {
        const start = sheet.offsetHeight;
        done.classList.add("is-closed");
        close.hidden = true;
        done.querySelector(".wizard-done-close").hidden = false;
        if (calm) return;
        const end = sheet.offsetHeight;
        sheet.style.height = start + "px";
        void sheet.offsetHeight;
        sheet.style.transition = "height .45s cubic-bezier(.65, 0, .35, 1)";
        sheet.style.height = end + "px";
        const reset = event => {
          if (event.target !== sheet || event.propertyName !== "height") return;
          sheet.removeEventListener("transitionend", reset);
          sheet.style.height = sheet.style.transition = "";
        };
        sheet.addEventListener("transitionend", reset);
      };
      if (calm) return swap();
      done.classList.add("is-closing");
      setTimeout(swap, 200);
    }, 300);
  });
  // A save page's expiry, written in UTC, in the viewer's own time zone.
  document.querySelectorAll("time[data-local-time]").forEach(node => {
    const when = new Date(node.getAttribute("datetime"));
    if (!Number.isNaN(when.getTime())) {
      node.textContent = when.toLocaleTimeString([], {hour: "2-digit", minute: "2-digit", timeZoneName: "short"});
    }
  });
  document.querySelectorAll("[data-wizard]").forEach(wizard => {
    wizard.classList.add("is-wizard");
    wizard.querySelector(".wizard-count").hidden = false;
    wizard.querySelector(".wizard-nav").hidden = false;
    showStep(wizard, -1);
  });
  document.addEventListener("click", event => {
    const button = event.target.closest("[data-wizard-next], [data-wizard-back]");
    if (!button) return;
    const wizard = button.closest("[data-wizard]");
    const step = Number(wizard.getAttribute("data-step"));
    showStep(wizard, button.hasAttribute("data-wizard-next") ? step + 1 : step - 1);
    window.scrollTo({top: 0});
  });
  // A version list shows only the step list of the chosen option. It reads
  // the option's data-show attribute, never an input.
  document.addEventListener("change", event => {
    const list = event.target.closest("[data-variant-select]");
    if (!list) return;
    const chosen = list.selectedOptions[0]?.getAttribute("data-show");
    document.querySelectorAll('[data-variant-group="' + list.getAttribute("data-variant-select") + '"]')
      .forEach(steps => { steps.hidden = steps.getAttribute("data-variant") !== chosen; });
    document.querySelectorAll("[data-wizard]").forEach(wizard => showStep(wizard, -1));
  });
  // A copy box carries its text in data-copy (the SMS webhook URL on its
  // private setup page). No input is read.
  document.addEventListener("click", async event => {
    const box = event.target.closest("[data-copy]");
    if (!box) return;
    const label = box.querySelector(".copy-label");
    let copied = false;
    try {
      await navigator.clipboard.writeText(box.getAttribute("data-copy"));
      copied = true;
    } catch {
      const range = document.createRange();
      range.selectNodeContents(box.querySelector(".copy-text"));
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      try { copied = document.execCommand("copy"); } catch { copied = false; }
    }
    if (copied) {
      // The copied cover stays; another tap copies again and replays it.
      box.classList.remove("is-copied", "is-drawn");
      void box.offsetWidth;
      box.classList.add("is-copied");
      clearTimeout(box.drawTimer);
      box.drawTimer = setTimeout(() => box.classList.add("is-drawn"), 900);
      label.textContent = box.getAttribute("data-copied-text") || "Link copied to clipboard";
    } else {
      label.textContent = box.getAttribute("data-copy-failed-text") || "Copy failed. Press and hold the link, then tap Copy.";
    }
  });
  function setBusy(form, busy, active = form.querySelector(".portal-submit[type=submit]")) {
    if (busy) form.setAttribute("aria-busy", "true");
    else form.removeAttribute("aria-busy");
    for (const button of form.querySelectorAll(".portal-submit")) {
      const pending = busy && button === active;
      button.disabled = busy;
      button.classList.toggle("is-pending", pending);
      button.querySelector(".button-label").textContent = button.dataset[pending ? "busyLabel" : "idleLabel"];
      button.querySelector(".portal-progress").hidden = !pending;
    }
  }
  function setStatus(status, text, kind) {
    status.classList.remove("is-error", "is-shown");
    if (kind) status.classList.add(kind);
    status.textContent = text;
  }
  // The broker stopped the request before any work: nothing changed (page_results).
  class NothingDone extends Error {}
  const NOTHING_SAVED = "Nothing was saved: the request stopped before the save started. Try again.";
  const NOTHING_CHANGED = "Nothing was changed. The request was interrupted. Try again.";
  // A whole page from the broker; a cut reply or a proxy's error page is not one.
  async function brokerPage(response) {
    if (!response.headers.get("Content-Type")?.startsWith("text/html")) throw new Error();
    const page = new DOMParser().parseFromString(await response.text(), "text/html");
    if (!page.querySelector("main > .sheet #portal-title")) throw new Error();
    return page;
  }
  // A lost reply: ask the broker for the reply it kept for this request, with
  // this page's own URL and token. The broker holds each ask while the request
  // still runs. Asks are tried again until a minute passes without an answer;
  // no ask and no pause runs past that minute (0.69.0).
  async function askAgain(action, id) {
    for (let since = performance.now(); ;) {
      const left = 60000 - (performance.now() - since);
      if (left <= 0) throw new Error();
      let answer = null;
      try {
        // The broker holds an ask for at most 10 seconds; an ask that stalls on the way ends.
        const response = await fetch(action, {headers: {"X-Akdbx-Result": id},
          signal: AbortSignal.timeout?.(Math.min(20000, Math.ceil(left))),
          credentials: "same-origin", cache: "no-store", redirect: "error"});
        answer = response.headers.get("X-Akdbx-Result");
        if (answer === "done") return await brokerPage(response);
      } catch {
        answer = null;
      }
      if (answer === "none") throw new NothingDone();
      if (answer === "unknown") throw new Error();
      if (answer === "working") since = performance.now();
      const pause = Math.min(answer === "working" ? 250 : 2000, 60000 - (performance.now() - since));
      if (pause <= 0) throw new Error();
      await new Promise(resume => setTimeout(resume, pause));
    }
  }
  // One same-origin POST with a new random request ID; a reply lost on the way is asked for again.
  async function request(action, body) {
    const id = Array.from(crypto.getRandomValues(new Uint8Array(16)), byte => byte.toString(16).padStart(2, "0")).join("");
    try {
      return await brokerPage(await fetch(action, {
        method: "POST", body, headers: {"X-Akdbx-Request": id}, credentials: "same-origin", cache: "no-store",
        redirect: "error"
      }));
    } catch {
      return await askAgain(action, id);
    }
  }
  async function post(form) {
    // Standard form encoding is used only for the authorized same-origin POST.
    // A form with a key file field posts multipart, so the file bytes stay exact.
    const data = new FormData(form);
    return await request(form.action, form.enctype === "multipart/form-data" ? data : new URLSearchParams(data));
  }
  function today() {
    const now = new Date();
    return [now.getFullYear(), now.getMonth() + 1];
  }
  function cardFields(form) {
    // The only place card values are read: local checks before the POST.
    // They are never shown, copied to status text, logged or stored.
    const card = {};
    CARD_FIELDS.forEach(name => { card[name] = form.elements.namedItem(name).value; });
    return card;
  }
  function showCardErrors(form, errors, onlyMarked) {
    CARD_FIELDS.forEach(name => {
      const input = form.elements.namedItem(name), note = document.getElementById(name + "-error");
      if (onlyMarked && input.getAttribute("aria-invalid") !== "true") return;
      const message = errors[name] || "";
      note.textContent = message;
      note.hidden = !message;
      if (message) input.setAttribute("aria-invalid", "true");
      else input.removeAttribute("aria-invalid");
    });
  }
  document.addEventListener("input", event => {
    const form = event.target.closest("[data-card-form]");
    if (!form) return;
    const result = checkCard(cardFields(form), today());
    const digits = form.elements.namedItem("number").value.replace(/[ -]/g, "").length;
    document.getElementById("card-brand").textContent =
      result.brand && digits >= 4 ? "Detected brand: " + BRAND_NAMES[result.brand] + "." : "";
    showCardErrors(form, result.errors, true);
  });
  async function save(form) {
    const status = document.getElementById("save-status");
    const card = form.matches("[data-card-form]");
    if (card) {
      const errors = checkCard(cardFields(form), today()).errors;
      showCardErrors(form, errors, false);
      const first = CARD_FIELDS.find(name => errors[name]);
      if (first) {
        setStatus(status, "Check the marked card details.", "is-error");
        form.elements.namedItem(first).focus();
        return;
      }
    }
    // Keep the destination that is sent, even if the user edits it while saving.
    const chosen = ["title", "group"].map(name => form.elements.namedItem(name)).filter(Boolean)
      .map(control => [control, control.value]);
    setBusy(form, true);
    setStatus(status, "Saving. Please wait.", "");
    let result = "", message = "", title = "", sheet = null, nothing = false;
    try {
      const page = await post(form);
      const note = page.querySelector("[data-save-result]");
      if (!note) throw new Error();
      result = note.getAttribute("data-save-result");
      sheet = page.querySelector("main > .sheet");
      message = Array.from(note.querySelectorAll("p"), line => line.textContent).join(" ");
      title = page.querySelector("#portal-title")?.textContent || "";
    } catch (error) {
      result = "";
      nothing = error instanceof NothingDone;
    }
    setBusy(form, false);
    concealPasswords();
    if (result === "rejected") {
      setStatus(status, message, "is-error");
      return;
    }
    const final = SAVE_RESULTS[result];
    if (result === "saved" && sheet) {
      // A saved page ends on the broker's small result page, the same page
      // that a reopened card link shows. The form and its values go away.
      form.reset();
      document.querySelector("main > .sheet").replaceWith(sheet);
      document.title = "AKDBX: " + title;
      const heading = sheet.querySelector("#portal-title");
      heading.setAttribute("tabindex", "-1");
      heading.focus();
      window.scrollTo({top: 0});
      return;
    }
    if (!final) {
      // Not confirmed only when the broker itself cannot say what happened.
      setStatus(status, nothing ? NOTHING_SAVED :
        "Save result not confirmed. Ask for the save status before you try again.", "is-error");
      return;
    }
    // A final result: clear the entered values and stop further submissions.
    // The non-secret title and group keep what was sent.
    form.reset();
    chosen.forEach(([control, text]) => { control.value = text; });
    if (card) {
      showCardErrors(form, {}, false);
      document.getElementById("card-brand").textContent = "";
    }
    form.querySelectorAll("input, select, button").forEach(control => { control.disabled = true; });
    const button = form.querySelector(".portal-submit");
    button.classList.add("is-error");
    button.querySelector(".button-label").textContent = final;
    // The heading and tab title show the result page's Success or Failure.
    if (title) {
      document.getElementById("portal-title").textContent = title;
      document.title = "AKDBX: " + title;
    }
    setStatus(status, message, "is-error");
  }
  // A key file or a hardware key may replace the master password (a vault with none).
  document.addEventListener("change", event => {
    const form = event.target.closest("[data-unlock-form]");
    const password = form && form.querySelector("#password");
    if (!password) return;
    const file = form.querySelector("input[type=file]"), key = form.querySelector("[data-hardware-key]");
    password.required = !(file && file.files.length || key && key.checked);
  });
  const HARDWARE_ERRORS = {
    "no-extension": "The extension did not answer. Open this page on the computer with the hardware key, " +
      "in a browser with the akdbx extension.",
    "no-key": "No hardware key was found on this computer. Plug it in and try again.",
    "timeout": "The hardware key was not touched in time. Try again, and touch the key when it flashes.",
    "denied": "Hardware key access was denied for this page. Allow it in the extension window to continue.",
    "unavailable": "The extension cannot reach the broker on this computer. Start the broker here and try again.",
    "failed": "The hardware key did not answer. Try again."
  };
  // The akdbx extension on this computer asks the hardware key. The page sends
  // only the vault's challenge, which is not secret; the responses come back
  // for this one unlock request and are never stored.
  function askExtension(challenge, identity, proof) {
    return new Promise(resolve => {
      const id = crypto.randomUUID();
      let timer;
      const done = reply => {
        window.removeEventListener("message", listen);
        clearTimeout(timer);
        resolve(reply);
      };
      const listen = event => {
        const data = event.data;
        if (event.source !== window || event.origin !== location.origin || !data || typeof data !== "object" ||
            data.akdbx_hardware_id !== id) return;
        if (data.akdbx_hardware === "ack") {
          // Longer than a consent window (2 min) and a touch together.
          clearTimeout(timer);
          timer = setTimeout(() => done({error: "timeout"}), 150000);
        } else if (data.akdbx_hardware === "result") {
          done(data);
        }
      };
      window.addEventListener("message", listen);
      timer = setTimeout(() => done({error: "no-extension"}), 5000);
      window.postMessage({akdbx_hardware: "request", akdbx_hardware_id: id, challenge, identity, proof}, location.origin);
    });
  }
  async function hardwareResponses(form, status) {
    form.querySelectorAll("[data-hardware-response]").forEach(input => input.remove());
    const key = form.querySelector("[data-hardware-key]");
    if (!key || !key.checked) return true;
    // The broker's own key never replaces the master password: with an empty
    // password and no key file, the key must come from this computer.
    const password = form.querySelector("#password"), required = password.required;
    const file = form.querySelector("input[type=file]");
    password.required = true;  // Ask the browser whether the field is empty; its text is never read.
    const empty = !password.checkValidity() && !(file && file.files.length);
    password.required = required;
    const chosen = form.querySelector("input[name=hardware_route]:checked");
    const route = chosen ? chosen.getAttribute("data-route") : key.getAttribute("data-hardware-route");
    if (route !== "extension" && !empty) {
      setStatus(status, key.getAttribute("data-touch-text"), "");
      return true;
    }
    // The page's signature for the extension lasts an hour; an older page asks for a reload first.
    let issued = null;
    try {
      issued = JSON.parse(key.getAttribute("data-hardware-proof") || "null")?.statement?.issued ?? null;
    } catch {
      issued = null;
    }
    if (Number.isSafeInteger(issued) && Date.now() / 1000 - issued > 50 * 60) {
      setStatus(status, "This page is more than 50 minutes old. Reload it, then try again.", "is-error");
      return false;
    }
    setStatus(status, "Touch your hardware key when it flashes.", "");
    const reply = await askExtension(key.getAttribute("data-hardware-challenge"),
      key.getAttribute("data-hardware-identity"), key.getAttribute("data-hardware-proof"));
    const responses = Array.isArray(reply.responses) ?
      reply.responses.filter(item => typeof item === "string" && /^[0-9a-f]{40}$/.test(item)).slice(0, 4) : [];
    if (!responses.length) {
      setStatus(status, HARDWARE_ERRORS[reply.error] || HARDWARE_ERRORS.failed, "is-error");
      return false;
    }
    for (const response of responses) {
      const input = document.createElement("input");
      input.type = "hidden";
      input.name = "response";
      input.defaultValue = response;
      input.setAttribute("data-hardware-response", "");
      form.append(input);
    }
    setStatus(status, form.getAttribute("data-wait-text") || "Unlocking the vault. Please wait.", "");
    return true;
  }
  // Security-key quick unlock (WebAuthn PRF): the key's secret for the saved salt unlocks the
  // keys that the broker saved for it. Only credential IDs and salts come from the page.
  const toB64u = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const fromB64u = text => Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
  const PUBLIC_KEY = window.PublicKeyCredential && navigator.credentials;
  // The broker's one-time challenge makes the key sign for this exact page; the broker checks it.
  async function prfSecret(rp, saved, challenge) {
    const evalByCredential = {};
    for (const item of saved) evalByCredential[item.id] = {first: fromB64u(item.salt)};
    const assertion = await navigator.credentials.get({publicKey: {
      challenge: challenge ? fromB64u(challenge) : crypto.getRandomValues(new Uint8Array(32)), rpId: rp,
      timeout: 120000, allowCredentials: saved.map(item => ({type: "public-key", id: fromB64u(item.id)})),
      userVerification: "preferred", extensions: {prf: {evalByCredential}}}});
    const first = assertion && assertion.getClientExtensionResults().prf?.results?.first;
    return first ? {credential: toB64u(assertion.rawId), secret: toB64u(first),
      client: toB64u(assertion.response.clientDataJSON), auth: toB64u(assertion.response.authenticatorData),
      signature: toB64u(assertion.response.signature)} : null;
  }
  async function quickAssertion(form, status) {
    const button = form.querySelector("[data-quick-credentials]");
    if (!PUBLIC_KEY) {
      setStatus(status, "This browser cannot use a security key here. Use another option on this page.", "is-error");
      return false;
    }
    setStatus(status, "Touch your security key, or confirm the passkey.", "");
    let answer = null;
    try {
      answer = await prfSecret(button.getAttribute("data-rp"), JSON.parse(button.getAttribute("data-quick-credentials")),
        button.getAttribute("data-challenge"));
    } catch {
      setStatus(status, "The security key did not answer. Try again or use another option on this page.", "is-error");
      return false;
    }
    if (!answer) {
      setStatus(status, "This key or browser cannot provide the required secret. Use another option on this page.", "is-error");
      return false;
    }
    // Send only the assertion and the explicit choices. Never include autofilled credentials or a key file.
    const fields = new URLSearchParams({quick_credential: answer.credential, quick_prf: answer.secret,
      quick_client: answer.client, quick_auth: answer.auth, quick_signature: answer.signature});
    if (form.querySelector("[name=confirmed]:checked")) fields.set("confirmed", "yes");
    if (form.querySelector("[name=decision]")) fields.set("decision", "approve");
    if (form.querySelector("[name=send]:checked")) fields.set("send", "yes");
    setStatus(status, form.dataset.waitText || "Unlocking the vault. Please wait.", "");
    return fields;
  }
  // The security key setup posts with its one-time token in the address too, which binds the
  // reply that the broker keeps for a page that loses it (0.69.0).
  async function quickRequest(token, fields) {
    const page = await request("/quick-unlock?token=" + encodeURIComponent(token), fields);
    document.querySelector("main > .sheet").replaceWith(page.querySelector("main > .sheet"));
    document.title = page.title;
  }
  const QUICK_UNCONFIRMED = "Could not confirm the setup. Unlock with the master password again to see the " +
    "security keys set up here.";
  // All changes on this sheet share one setup token. Only the next sheet gets a fresh one.
  function quickBusy(control, busy) {
    for (const item of control.closest(".quick-setup").querySelectorAll("button, input")) item.disabled = busy;
  }
  // Identify a registration locally. No PRF secret, broker request or change to the setup.
  document.addEventListener("click", async event => {
    const button = event.target.closest("[data-quick-identify]");
    if (!button || button.disabled) return;
    const rows = Array.from(document.querySelectorAll(".quick-key"));
    const status = document.getElementById("quick-status");
    quickBusy(button, true);
    for (const row of rows) {
      row.classList.remove("matched");
      row.querySelector("span").hidden = true;
    }
    try {
      setStatus(status, "Touch your security key, or confirm the passkey.", "");
      const assertion = await navigator.credentials.get({publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)), timeout: 120000,
        allowCredentials: rows.map(row => ({type: "public-key", id: fromB64u(row.dataset.credential)})),
        userVerification: "preferred"}});
      const match = rows.find(row => row.dataset.credential === toB64u(assertion.rawId));
      if (!match) throw new Error();
      match.classList.add("matched");
      match.querySelector("span").hidden = false;
      setStatus(status, match.querySelector("strong").textContent + " answered.", "");
    } catch {
      setStatus(status, "Could not identify a key. No keys changed.", "is-error");
    } finally {
      quickBusy(button, false);
    }
  });
  document.addEventListener("click", async event => {
    const button = event.target.closest("[data-quick-setup], [data-quick-forget]");
    if (!button || button.disabled) return;
    const row = button.closest(".quick-key");
    if (button.matches("[data-quick-forget]")) {
      const question = row ? "Remove " + row.querySelector("strong").textContent + " for this vault here" :
        button.textContent;
      const scope = row ? "\nOther registrations on the same device will still work." : "";
      if (!window.confirm(question + "?" + scope)) return;
    }
    const status = document.getElementById("quick-status");
    const token = button.getAttribute("data-token");
    const fields = new URLSearchParams({token});
    let sent = false;
    quickBusy(button, true);
    try {
      if (button.dataset.quickForget === "one") {
        fields.set("action", "forget-one");
        fields.set("credential", row.dataset.credential);
      } else if (button.matches("[data-quick-forget]")) {
        fields.set("action", button.getAttribute("data-quick-forget") === "all" ? "forget-all" : "forget");
      } else {
        if (!PUBLIC_KEY) throw new Error("This browser cannot set up a security key.");
        fields.set("action", "setup");
        setStatus(status, "Touch your security key, or confirm the passkey.", "");
        const rp = button.getAttribute("data-rp"), salt = button.getAttribute("data-salt");
        const created = await navigator.credentials.create({publicKey: {
          rp: {id: rp, name: "akdbx"}, challenge: crypto.getRandomValues(new Uint8Array(32)), timeout: 120000,
          user: {id: crypto.getRandomValues(new Uint8Array(16)), name: "akdbx", displayName: button.getAttribute("data-name")},
          pubKeyCredParams: [{type: "public-key", alg: -7}, {type: "public-key", alg: -8}, {type: "public-key", alg: -257}],
          authenticatorSelection: {userVerification: "preferred", residentKey: "discouraged"},
          extensions: {prf: {eval: {first: fromB64u(salt)}}}}}).catch(() => null);
        const result = created && created.getClientExtensionResults().prf;
        if (!created) throw new Error("The security key did not answer. Try again.");
        if (!result || result.enabled === false) {
          throw new Error("This key or browser cannot do a quick unlock (it has no PRF support).");
        }
        // Some browsers give the secret only on the first sign-in: ask the key once more.
        let answer = result.results?.first ? {credential: toB64u(created.rawId), secret: toB64u(result.results.first)} : null;
        if (!answer) {
          setStatus(status, "Touch the security key once more.", "");
          answer = await prfSecret(rp, [{id: toB64u(created.rawId), salt}]).catch(() => null);
        }
        if (!answer) throw new Error("The security key gave no secret. Try again.");
        // The broker checks each later unlock's signature with this public key.
        const key = created.response.getPublicKey?.(), alg = created.response.getPublicKeyAlgorithm?.();
        if (!key) throw new Error("This browser cannot set up a security key here (no public key).");
        fields.set("credential", answer.credential);
        fields.set("prf", answer.secret);
        fields.set("public_key", toB64u(key));
        fields.set("alg", String(alg));
      }
      sent = true;
      await quickRequest(token, fields);
    } catch (error) {
      // After the request: only the broker's own answer says whether anything changed.
      const unknown = sent && !(error instanceof NothingDone);
      setStatus(status, unknown ? QUICK_UNCONFIRMED : error instanceof NothingDone ? NOTHING_CHANGED :
        error && error.message ? error.message : "The security key setup failed. Try again.", "is-error");
      quickBusy(button, unknown);  // The broker may have used the one-time token.
    }
  });
  // Fill approvals (fill_approvals): the approval passkey is made after the master password page, and
  // each approval page asks it to sign the broker's one-time challenge. The broker checks both.
  document.addEventListener("click", async event => {
    const button = event.target.closest("[data-approver-setup], [data-fill-approve]");
    if (!button || button.disabled) return;
    const status = document.getElementById("approval-status");
    const token = button.getAttribute("data-token"), rp = button.getAttribute("data-rp");
    const fields = new URLSearchParams({token});
    let sent = false;
    button.disabled = true;
    try {
      if (!PUBLIC_KEY) throw new Error("This browser cannot use a passkey here.");
      setStatus(status, "Confirm with your passkey or security key.", "");
      if (button.matches("[data-approver-setup]")) {
        const created = await navigator.credentials.create({publicKey: {
          rp: {id: rp, name: "akdbx"}, challenge: crypto.getRandomValues(new Uint8Array(32)), timeout: 120000,
          user: {id: crypto.getRandomValues(new Uint8Array(16)), name: "akdbx approvals",
                 displayName: "akdbx fill approvals"},
          pubKeyCredParams: [{type: "public-key", alg: -7}, {type: "public-key", alg: -8}, {type: "public-key", alg: -257}],
          authenticatorSelection: {userVerification: "required", residentKey: "discouraged"}}}).catch(() => null);
        const key = created && created.response.getPublicKey?.();
        if (!key) throw new Error("No passkey was made, or this browser cannot give its public key. Try again.");
        fields.set("credential", toB64u(created.rawId));
        fields.set("public_key", toB64u(key));
        fields.set("alg", String(created.response.getPublicKeyAlgorithm()));
      } else {
        const assertion = await navigator.credentials.get({publicKey: {
          challenge: fromB64u(button.getAttribute("data-challenge")), rpId: rp, timeout: 120000,
          allowCredentials: JSON.parse(button.getAttribute("data-credentials"))
            .map(id => ({type: "public-key", id: fromB64u(id)})),
          userVerification: "required"}}).catch(() => null);
        if (!assertion) throw new Error("The passkey did not answer. Try again.");
        fields.set("credential", toB64u(assertion.rawId));
        fields.set("client", toB64u(assertion.response.clientDataJSON));
        fields.set("auth", toB64u(assertion.response.authenticatorData));
        fields.set("signature", toB64u(assertion.response.signature));
      }
      sent = true;
      const page = await request(button.getAttribute("data-action") + "?token=" + encodeURIComponent(token), fields);
      document.querySelector("main > .sheet").replaceWith(page.querySelector("main > .sheet"));
      document.title = page.title;
    } catch (error) {
      // After the request: only the broker's own answer says whether anything changed.
      const unknown = sent && !(error instanceof NothingDone);
      setStatus(status, unknown ? "Could not confirm the result. Ask the agent for a new link to check it." :
        error instanceof NothingDone ? NOTHING_CHANGED :
        error && error.message ? error.message : "The passkey step failed. Try again.", "is-error");
      button.disabled = unknown;
    }
  });
  // The box under the security key setup saves whether later unlocks show it.
  document.addEventListener("change", async event => {
    const box = event.target.closest("[data-quick-offer]");
    if (!box || box.disabled) return;
    const token = box.getAttribute("data-token");
    const fields = new URLSearchParams({token, action: box.checked ? "hide" : "show"});
    quickBusy(box, true);
    try {
      await quickRequest(token, fields);
    } catch (error) {
      const status = document.getElementById("quick-status");
      if (error instanceof NothingDone) {
        // The broker did nothing with it: the box shows the saved choice again and works.
        box.checked = !box.checked;
        quickBusy(box, false);
        setStatus(status, NOTHING_CHANGED, "is-error");
        return;
      }
      // No answer: the broker may have saved the choice and used the token, so the box stays as set.
      setStatus(status, "Could not confirm this choice. The page after your next master-password unlock shows " +
        "whether it was saved.", "is-error");
    }
  });
  document.addEventListener("click", event => {
    const button = event.target.closest("button[type=button][data-quick-credentials]");
    if (!button || button.form.getAttribute("aria-busy") === "true") return;
    const confirmed = button.form.querySelector("[name=confirmed]");
    if (confirmed && !confirmed.reportValidity()) return;
    concealPasswords();
    unlock(button.form, button);
  });
  async function unlock(form, button) {
    form.closest(".sheet").querySelector("[role=alert]")?.remove();
    setBusy(form, true, button);
    const quick = button || form.matches("[data-quick-form]");
    const choices = form.querySelectorAll("[name=confirmed], [name=send]");
    if (quick) choices.forEach(input => { input.disabled = true; });
    const status = document.getElementById("unlock-status");
    // The pairing page reuses this form and names its own status lines.
    setStatus(status, form.getAttribute("data-wait-text") || "Unlocking the vault. Please wait.", "");
    let keep = false;
    try {
      // A hardware key or security key that gave no answer keeps the form as it is.
      const answer = await (quick ? quickAssertion(form, status) : hardwareResponses(form, status));
      if (!answer) {
        keep = true;
        return;
      }
      const page = quick ? await request(form.action, answer) : await post(form);
      const sheet = page.querySelector("main > .sheet");
      if (!sheet || !sheet.querySelector("#portal-title")) throw new Error();
      // The same-origin server provides the real success or error page. Scripts
      // stay outside the sheet; only the already escaped presentation is moved.
      document.querySelector("main > .sheet").replaceWith(sheet);
      document.title = page.title;
      const focus = sheet.querySelector("[role=alert]") || sheet.querySelector("#portal-title");
      focus.setAttribute("tabindex", "-1");
      focus.focus();
    } catch (error) {
      // Not confirmed only when the broker itself cannot say what happened.
      setStatus(status, error instanceof NothingDone ? NOTHING_CHANGED : form.getAttribute("data-unconfirmed-text") ||
        "Unlock result not confirmed. Check its status before trying again.", "is-error");
    } finally {
      form.querySelectorAll("[data-hardware-response]").forEach(input => input.remove());
      if (quick) choices.forEach(input => { input.disabled = false; });
      if (!keep) form.reset();
      setBusy(form, false);
    }
  }
  document.addEventListener("submit", event => {
    const form = event.target;
    concealPasswords();
    const saving = form.matches("[data-save-form]");
    if (!saving && !form.matches("[data-unlock-form]")) return;
    event.preventDefault();
    if (form.getAttribute("aria-busy") === "true") return;
    (saving ? save : unlock)(form);
  });
  window.addEventListener("pageshow", () => {
    // A history restore must never resume a previous attempt or infer success.
    concealPasswords();
    document.querySelectorAll("[data-unlock-form]").forEach(form => {
      setBusy(form, false);
      setStatus(document.getElementById("unlock-status"), "", "");
    });
    document.querySelectorAll("[data-save-form][aria-busy=true]").forEach(form => {
      setBusy(form, false);
      setStatus(document.getElementById("save-status"), "", "");
    });
  });
})();
"""
SCRIPT_HASH = "'sha256-" + base64.b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode() + "'"


def content_security_policy(*, import_page: bool = False) -> str:
    # Only this exact presentation script is allowed on normal portals. The QR
    # importer additionally uses its existing same-origin vendored scripts.
    scripts = ("'self' " if import_page else "") + SCRIPT_HASH
    policy = ("default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; connect-src 'self'; "
              "frame-ancestors 'none'; base-uri 'none'; script-src " + scripts)
    if import_page:
        policy += "; img-src 'self' blob:"
    return policy


def field(label: str, name: str, *, kind: str = "password",
          autocomplete: str = "off", maxlength: int | None = None,
          required: bool = True, autofocus: bool = False,
          submitted: bool = True, value: str | None = None,
          inputmode: str | None = None, note: str = "",
          describedby: str | None = None, quiet: bool = False) -> str:
    """Keep labels associated with inputs without changing submitted field names.

    ``value`` prefills non-secret text only. ``note`` is already escaped markup
    placed under the control; ``describedby`` names the ids that describe it.
    """
    escaped = html.escape(name, quote=True)
    attrs = f' id="{escaped}"'
    if submitted:
        attrs += f' name="{escaped}"'
    attrs += (f' type="{html.escape(kind, quote=True)}"'
              f' autocomplete="{html.escape(autocomplete, quote=True)}"')
    if maxlength is not None:
        attrs += f' maxlength="{maxlength}"'
    if value is not None:
        if kind == "password":
            raise ValueError("password fields are never prefilled")
        attrs += f' value="{html.escape(value, quote=True)}"'
    if inputmode is not None:
        attrs += f' inputmode="{html.escape(inputmode, quote=True)}"'
    if describedby is not None:
        attrs += f' aria-describedby="{html.escape(describedby, quote=True)}"'
    if required:
        attrs += ' required'
    if autofocus:
        attrs += ' autofocus'
    control = f'<input{attrs}>'
    if kind == "password":
        # The accessible toggle name stays stable; pressed means visible.
        toggle_name = html.escape('Show ' + label.lower(), quote=True)
        control = (f'<div class="secret-control">{control}'
                   f'<button type="button" class="password-toggle" data-password-toggle'
                   f' aria-controls="{escaped}" aria-label="{toggle_name}" aria-pressed="false">'
                   '<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">'
                   '<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z"/>'
                   '<circle cx="12" cy="12" r="3"/>'
                   '<path class="eye-slash" d="m3 3 18 18"/></svg></button></div>')
    return (f'<div class="field{" field-quiet" if quiet else ""}"><label for="{escaped}">{html.escape(label)}</label>'
            f'{control}{note}</div>')


def render(title: str, body: str, broker: str | None = None) -> bytes:
    """Wrap server-generated, already escaped form markup in the shared shell.

    ``broker``: the name of the broker that serves the page (broker_name), shown
    above the title. Only pages that a valid link opened pass it: a page that
    anyone can reach (not found, invalid request) does not name the computer.
    """
    named = (f'<div class="portal-broker">akdbx on <strong><bdi>{html.escape(broker)}</bdi></strong></div>'
             if broker else '')
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="referrer" content="same-origin"><meta name="color-scheme" content="dark">
<title>{html.escape('AKDBX: ' + title)}</title><style>{STYLE}</style></head>
<body><div class="atmosphere" aria-hidden="true"><div class="light light-one"></div>
<div class="light light-two"></div><div class="light-line"></div>
<svg class="grain" xmlns="http://www.w3.org/2000/svg"><filter id="portal-grain">
<feTurbulence type="fractalNoise" baseFrequency=".95" numOctaves="3" stitchTiles="stitch"/>
</filter><rect width="100%" height="100%" filter="url(#portal-grain)" opacity=".16"/></svg></div>
<main><section class="sheet" aria-labelledby="portal-title">{named}<h1 id="portal-title">{html.escape(title)}</h1>
{body}</section></main><script>{SCRIPT}</script></body></html>""".encode("utf-8")
