const HOST_NAME = "com.privatevault.autofill";

let port = null;
const pending = [];

function ensurePort() {
  if (port) return port;
  port = chrome.runtime.connectNative(HOST_NAME);
  port.onMessage.addListener((msg) => {
    const next = pending.shift();
    if (next) next.resolve(msg);
  });
  port.onDisconnect.addListener(() => {
    const err = chrome.runtime.lastError?.message || "Native host disconnected";
    while (pending.length > 0) {
      pending.shift().reject(new Error(err));
    }
    port = null;
  });
  return port;
}

function sendNative(request) {
  return new Promise((resolve, reject) => {
    try {
      const p = ensurePort();
      pending.push({ resolve, reject });
      p.postMessage(request);
    } catch (e) {
      reject(e);
    }
  });
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (!msg || !msg.op) return false;
  sendNative(msg)
    .then((resp) => sendResponse(resp))
    .catch((err) => sendResponse({ ok: false, error: String(err.message || err) }));
  return true;
});
