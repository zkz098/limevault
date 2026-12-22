function setInputValue(el, value) {
  if (!el || value == null) return false;
  const proto = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value");
  if (proto && proto.set) {
    proto.set.call(el, value);
  } else {
    el.value = value;
  }
  el.dispatchEvent(new Event("input", { bubbles: true }));
  el.dispatchEvent(new Event("change", { bubbles: true }));
  return true;
}

function isVisible(el) {
  if (!el || el.disabled || el.readOnly) return false;
  const style = window.getComputedStyle(el);
  if (style.display === "none" || style.visibility === "hidden" || parseFloat(style.opacity) === 0) {
    return false;
  }
  const rect = el.getBoundingClientRect();
  return rect.width > 0 && rect.height > 0;
}

const OTP_ATTR_RE = /\b(totp|otp|2fa|mfa|one[-_ ]?time)\b|auth.*code|verif.*code/i;

function findLoginFields() {
  const allVisible = Array.from(document.querySelectorAll("input")).filter(isVisible);
  const password = allVisible.find((i) => i.type === "password") || null;
  const inputs = password?.form
    ? Array.from(password.form.querySelectorAll("input")).filter(isVisible)
    : allVisible;
  const otp =
    inputs.find(
      (i) =>
        i.autocomplete === "one-time-code" ||
        OTP_ATTR_RE.test(`${i.name} ${i.id} ${i.placeholder}`)
    ) || null;
  let username = null;
  if (password) {
    const idx = inputs.indexOf(password);
    for (let i = idx - 1; i >= 0; i--) {
      const cand = inputs[i];
      if (["text", "email", "tel", ""].includes(cand.type) && cand !== otp) {
        username = cand;
        break;
      }
    }
  } else {
    username =
      inputs.find(
        (i) =>
          i.type === "email" ||
          i.autocomplete === "username" ||
          /(user|email|login|account)/i.test(`${i.name} ${i.id} ${i.placeholder}`)
      ) || null;
  }
  return { username, password, otp };
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg?.type !== "PV_FILL") return false;
  if (!msg.expectedOrigin || window.location.origin !== msg.expectedOrigin) {
    sendResponse({ ok: false, filled: 0 });
    return true;
  }
  const { username, password, otp } = findLoginFields();
  let filled = 0;
  if (username && msg.username) {
    setInputValue(username, msg.username);
    filled++;
  }
  if (password && msg.password) {
    setInputValue(password, msg.password);
    filled++;
  }
  if (otp && msg.totp_code) {
    setInputValue(otp, msg.totp_code);
    filled++;
  }
  sendResponse({ ok: filled > 0, filled });
  return true;
});
