/* akdbx: WebAuthn answers for an agent's passkey pin (fill extension 0.22.0).
 *
 * Nothing here runs in a web page until the broker arms a passkey pin
 * (`akdbx pin-passkey`) for one exact tab document. Then the service worker
 * injects two functions into that document only:
 *
 * - akdbxWebauthnRelay, into this extension's isolated world. It passes the
 *   page's request to the service worker and the answer back.
 * - akdbxWebauthnPage, into the page's main world. It wraps
 *   navigator.credentials.create() and get(). A call with publicKey options
 *   (not conditional mediation) first asks the service worker; when no pin is
 *   armed for this document and operation, the call goes on to the browser's
 *   own WebAuthn unchanged. An armed pin answers the first matching call only.
 *
 * The service worker checks the sender's tab and top document against the
 * arm, seals the request to the broker, and checks the broker's sealed answer
 * against its own browser facts. The broker builds clientDataJSON from the
 * origin that the browser reports, never from the page, and keeps the private
 * key. Both functions run from scripting.executeScript, so each must be self-contained.
 */
"use strict";

globalThis.akdbxWebauthnRelay = function akdbxWebauthnRelay(nonce) {
  "use strict";
  // One relay per document: a later pin there reuses the first wrapper and its nonce.
  if (typeof globalThis.__akdbxWebauthnNonce === "string") return globalThis.__akdbxWebauthnNonce;
  globalThis.__akdbxWebauthnNonce = nonce;
  const api = globalThis.browser || globalThis.chrome;
  const ask = "akdbx-webauthn-ask-" + nonce, answer = "akdbx-webauthn-answer-" + nonce;
  const reply = message => window.dispatchEvent(new CustomEvent(answer, {detail: JSON.stringify(message)}));
  globalThis.__akdbxWebauthnReset = () => {
    // The page-world install failed and changed nothing: the next pin installs again with a new nonce.
    if (globalThis.__akdbxWebauthnNonce === nonce) delete globalThis.__akdbxWebauthnNonce;
  };
  window.addEventListener(ask, event => {
    let message = null;
    try {
      message = typeof event.detail === "string" && event.detail.length <= 32768 ? JSON.parse(event.detail) : null;
    } catch {
      message = null;
    }
    if (!message || !Number.isSafeInteger(message.id) || typeof message.request !== "string") return;
    const id = message.id;
    // WebAuthn that the document's Permissions-Policy turns off stays with the browser, which refuses it.
    let kind = null;
    try {
      kind = JSON.parse(message.request).kind;
    } catch {
      kind = null;
    }
    const feature = kind === "create" ? "publickey-credentials-create" : "publickey-credentials-get";
    const policy = document.featurePolicy;
    // Only a feature this browser knows: allowsFeature() is false for an unknown name.
    if (policy && typeof policy.features === "function" && policy.features().includes(feature) &&
        !policy.allowsFeature(feature)) {
      reply({id, armed: false});
      return;
    }
    let sent;
    try {
      sent = api.runtime.sendMessage({op: "passkey-request", request: message.request});
    } catch {
      sent = Promise.reject(new Error());  // After an extension reload this relay is orphaned.
    }
    Promise.resolve(sent)
      .then(result => reply(result && typeof result === "object" ? {...result, id} : {id, armed: false}),
        () => reply({id, armed: false}));
  });
  return nonce;
};

globalThis.akdbxWebauthnPage = function akdbxWebauthnPage(nonce) {
  "use strict";
  // Returns "installed", or a fixed reason code that the broker shows: no-webauthn, locked.
  const proto = globalThis.CredentialsContainer && globalThis.CredentialsContainer.prototype;
  const container = globalThis.navigator && globalThis.navigator.credentials;
  if (!proto || !container || !globalThis.PublicKeyCredential || !globalThis.AuthenticatorAttestationResponse ||
      !globalThis.AuthenticatorAssertionResponse) return "no-webauthn";
  const ask = "akdbx-webauthn-ask-" + nonce, answer = "akdbx-webauthn-answer-" + nonce;
  const waiting = new Map();
  let counter = 0;
  const NAMES = new Set(["NotAllowedError", "InvalidStateError", "NotSupportedError", "SecurityError", "AbortError"]);

  function b64(bytes) {
    let text = "";
    for (let i = 0; i < bytes.length; i += 0x8000) text += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function buffer(text) {
    const plain = atob(text.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((text.length + 3) % 4));
    const bytes = new Uint8Array(plain.length);
    for (let i = 0; i < plain.length; i++) bytes[i] = plain.charCodeAt(i);
    return bytes.buffer;
  }

  // Every BufferSource becomes {"$b64": base64url}, so the broker never takes a string for bytes.
  function encode(value, depth) {
    if (depth > 8) throw new TypeError();
    if (value instanceof ArrayBuffer) return {$b64: b64(new Uint8Array(value))};
    if (ArrayBuffer.isView(value)) return {$b64: b64(new Uint8Array(value.buffer, value.byteOffset, value.byteLength))};
    if (Array.isArray(value)) return value.map(item => encode(item, depth + 1));
    if (value && typeof value === "object") {
      const out = {};
      for (const key of Object.keys(value)) out[key] = encode(value[key], depth + 1);
      return out;
    }
    return typeof value === "function" || typeof value === "symbol" || typeof value === "bigint" ? undefined : value;
  }

  function define(target, values) {
    for (const key of Object.keys(values)) {
      Object.defineProperty(target, key, {value: values[key], enumerable: true, configurable: true});
    }
    return target;
  }

  // A PublicKeyCredential as the page would get it from the browser, with toJSON (WebAuthn Level 3).
  function credential(kind, data) {
    const r = data.response;
    const clientDataJSON = buffer(r.clientDataJSON), authenticatorData = buffer(r.authenticatorData);
    let response, json;
    if (kind === "create") {
      const attestationObject = buffer(r.attestationObject), publicKey = buffer(r.publicKey);
      const transports = r.transports.slice(), algorithm = r.publicKeyAlgorithm;
      response = define(Object.create(AuthenticatorAttestationResponse.prototype), {
        clientDataJSON, attestationObject,
        getTransports: function getTransports() { return transports.slice(); },
        getAuthenticatorData: function getAuthenticatorData() { return authenticatorData.slice(0); },
        getPublicKey: function getPublicKey() { return publicKey.slice(0); },
        getPublicKeyAlgorithm: function getPublicKeyAlgorithm() { return algorithm; },
      });
      json = {clientDataJSON: r.clientDataJSON, authenticatorData: r.authenticatorData, transports,
        publicKey: r.publicKey, publicKeyAlgorithm: algorithm, attestationObject: r.attestationObject};
    } else {
      response = define(Object.create(AuthenticatorAssertionResponse.prototype), {
        clientDataJSON, authenticatorData, signature: buffer(r.signature),
        userHandle: typeof r.userHandle === "string" && r.userHandle ? buffer(r.userHandle) : null,
      });
      json = {clientDataJSON: r.clientDataJSON, authenticatorData: r.authenticatorData, signature: r.signature};
      if (typeof r.userHandle === "string" && r.userHandle) json.userHandle = r.userHandle;
    }
    const extensions = JSON.stringify(data.clientExtensionResults || {});
    return define(Object.create(PublicKeyCredential.prototype), {
      id: data.id, rawId: buffer(data.rawId), type: "public-key", authenticatorAttachment: data.authenticatorAttachment,
      response,
      getClientExtensionResults: function getClientExtensionResults() { return JSON.parse(extensions); },
      toJSON: function toJSON() {
        return {id: data.id, rawId: data.rawId, type: "public-key", authenticatorAttachment: data.authenticatorAttachment,
          clientExtensionResults: JSON.parse(extensions), response: {...json}};
      },
    });
  }

  window.addEventListener(answer, event => {
    let message = null;
    try {
      message = typeof event.detail === "string" ? JSON.parse(event.detail) : null;
    } catch {
      message = null;
    }
    const finish = message && waiting.get(message.id);
    if (finish) finish(message);
  });

  function route(container, original, kind, options, args) {
    if (!options || typeof options !== "object" || !options.publicKey || options.mediation === "conditional") {
      return Reflect.apply(original, container, args);
    }
    let request;
    try {
      request = JSON.stringify({kind, options: encode(options.publicKey, 0)});
    } catch {
      return Reflect.apply(original, container, args);
    }
    if (request.length > 24576) return Reflect.apply(original, container, args);
    const signal = options.signal;
    const aborted = () => (signal && signal.reason !== undefined ? signal.reason
      : new DOMException("The operation was aborted.", "AbortError"));
    if (signal && signal.aborted) return Promise.reject(aborted());
    return new Promise((resolve, reject) => {
      const id = ++counter;
      const done = () => {
        waiting.delete(id);
        clearTimeout(timer);
        if (signal) signal.removeEventListener("abort", onAbort);
      };
      const onAbort = () => {
        done();
        reject(aborted());
      };
      const timer = setTimeout(() => {
        done();
        reject(new DOMException("The operation either timed out or was not allowed.", "NotAllowedError"));
      }, 90000);
      if (signal) signal.addEventListener("abort", onAbort, {once: true});
      waiting.set(id, message => {
        done();
        if (message.armed === false) {
          // No pin for this document and operation: the browser's own WebAuthn answers.
          resolve(Reflect.apply(original, container, args));
        } else if (message.ok === true && message.credential && typeof message.credential === "object") {
          try {
            resolve(credential(kind, message.credential));
          } catch {
            reject(new DOMException("The operation either timed out or was not allowed.", "NotAllowedError"));
          }
        } else if (message.error === "TypeError") {
          reject(new TypeError("Invalid WebAuthn options."));
        } else {
          const name = NAMES.has(message.error) ? message.error : "NotAllowedError";
          reject(new DOMException("The operation either timed out or was not allowed.", name));
        }
      });
      window.dispatchEvent(new CustomEvent(ask, {detail: JSON.stringify({id, request})}));
    });
  }

  // All or nothing: on any failure the page keeps its own functions, so a later pin can install again.
  const undo = [];
  try {
    for (const name of ["create", "get"]) {
      // The function the page calls now: its own on navigator.credentials, or the prototype's.
      const own = Object.getOwnPropertyDescriptor(container, name);
      const shared = Object.getOwnPropertyDescriptor(proto, name);
      const current = own || shared;
      const original = current && (typeof current.value === "function" ? current.value
        : typeof current.get === "function" ? current.get.call(container) : null);
      if (typeof original !== "function") return "no-webauthn";
      // No declared parameter: length 0, as the browser's own method.
      const replacement = {[name]() { return route(this, original, name, arguments[0], arguments); }}[name];
      const value = {value: replacement, writable: true, enumerable: true, configurable: true};
      let done = false;
      if (!own && shared && shared.configurable) {
        try {
          Object.defineProperty(proto, name, {...shared, value: replacement});
          undo.push(() => Object.defineProperty(proto, name, shared));
          done = true;
        } catch {
          done = false;
        }
      }
      if (!done) {
        // A page that locked the prototype or set its own function: wrap this one container instead.
        if (own && !own.configurable) return "locked";
        Object.defineProperty(container, name, value);
        undo.push(() => (own ? Object.defineProperty(container, name, own) : delete container[name]));
      }
    }
    undo.length = 0;
    return "installed";
  } catch {
    return "locked";
  } finally {
    for (const step of undo.reverse()) {
      try {
        step();
      } catch {
        // Best effort: the wrapper only asks the extension and then calls the page's own function.
      }
    }
  }
};
