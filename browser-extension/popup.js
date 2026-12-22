const $ = (id) => document.getElementById(id);

function setStatus(msg) {
  $("status").textContent = msg || "";
}

async function activeTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab;
}

async function sendHost(req) {
  return chrome.runtime.sendMessage(req);
}

async function refreshMatches() {
  const tab = await activeTab();
  if (!tab?.url) return;
  const resp = await sendHost({ op: "match", origin: tab.url });
  if (!resp?.ok) {
    setStatus(resp?.error || "Unable to query vault");
    return;
  }
  const container = $("matches");
  container.innerHTML = "";
  const items = resp.items || [];
  if (items.length === 0) {
    setStatus("No matching credentials for this site.");
    return;
  }
  setStatus(`Found ${items.length} credential(s).`);
  for (const item of items) {
    const row = document.createElement("div");
    row.className = "row";
    const left = document.createElement("div");
    const title = document.createElement("div");
    title.textContent = item.title;
    const meta = document.createElement("div");
    meta.className = "meta";
    meta.textContent = item.username;
    left.appendChild(title);
    left.appendChild(meta);
    if (item.totp_code) {
      const totp = document.createElement("div");
      totp.className = "totp";
      totp.textContent = `MFA: ${item.totp_code} (${item.totp_remaining}s)`;
      left.appendChild(totp);
    }
    const expectedOrigin = new URL(tab.url).origin;
    const btn = document.createElement("button");
    btn.textContent = "Fill";
    btn.onclick = async () => {
      const curTab = await activeTab();
      let curOrigin = "";
      try {
        curOrigin = curTab?.url ? new URL(curTab.url).origin : "";
      } catch (_) {}
      if (!curTab || curTab.id !== tab.id || curOrigin !== expectedOrigin) {
        setStatus("Active tab origin changed; refresh popup before filling.");
        return;
      }
      const res = await chrome.tabs.sendMessage(curTab.id, {
        type: "PV_FILL",
        expectedOrigin,
        username: item.username,
        password: item.password,
        totp_code: item.totp_code,
      });
      setStatus(res?.ok ? `Filled ${res.filled} field(s).` : "No fillable login fields found.");
    };
    row.appendChild(left);
    row.appendChild(btn);
    container.appendChild(row);
  }
}

async function init() {
  const saved = await chrome.storage.local.get(["vaultDir"]);
  if (saved.vaultDir) $("vault-dir").value = saved.vaultDir;
  const st = await sendHost({ op: "status" });
  if (st?.ok && st.unlocked) {
    $("unlock-box").style.display = "none";
    $("unlocked-box").style.display = "block";
    await refreshMatches();
  } else if (!st?.ok) {
    setStatus(st?.error || "Native host not registered. Run `limevault-cli autofill register`.");
  }
}

$("btn-unlock").onclick = async () => {
  const vault_dir = $("vault-dir").value.trim();
  const password = $("vault-pw").value;
  await chrome.storage.local.set({ vaultDir: vault_dir });
  const res = await sendHost({ op: "unlock", vault_dir, password });
  if (res?.ok) {
    $("vault-pw").value = "";
    $("unlock-box").style.display = "none";
    $("unlocked-box").style.display = "block";
    await refreshMatches();
  } else {
    setStatus(res?.error || "Unlock failed");
  }
};

$("btn-lock").onclick = async () => {
  await sendHost({ op: "lock" });
  $("unlocked-box").style.display = "none";
  $("unlock-box").style.display = "block";
  setStatus("Vault locked.");
};

$("btn-refresh").onclick = refreshMatches;
init();
