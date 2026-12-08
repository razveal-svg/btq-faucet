function rotr(x, n) {
  return (x >>> n) | (x << (32 - n));
}

function sha256(bytes) {
  const k = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);
  const bitLen = bytes.length * 8;
  const padLen = (56 - ((bytes.length + 1) % 64) + 64) % 64;
  const total = bytes.length + 1 + padLen + 8;
  const buffer = new ArrayBuffer(total);
  const viewBytes = new Uint8Array(buffer);
  viewBytes.set(bytes);
  viewBytes[bytes.length] = 0x80;
  const view = new DataView(buffer);
  view.setUint32(total - 8, Math.floor(bitLen / 4294967296));
  view.setUint32(total - 4, bitLen >>> 0);

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let offset = 0; offset < viewBytes.length; offset += 64) {
    for (let t = 0; t < 16; t += 1) w[t] = view.getUint32(offset + t * 4);
    for (let t = 16; t < 64; t += 1) {
      const s0 = rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >>> 3);
      const s1 = rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >>> 10);
      w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let t = 0; t < 64; t += 1) {
      const s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + s1 + ch + k[t] + w[t]) >>> 0;
      const s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (s0 + maj) >>> 0;
      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }
    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  [h0, h1, h2, h3, h4, h5, h6, h7].forEach((value, index) => outView.setUint32(index * 4, value));
  return out;
}

function leadingZeroBits(digest) {
  let count = 0;
  for (const byte of digest) {
    if (byte === 0) {
      count += 8;
      continue;
    }
    let value = byte;
    while ((value & 0x80) === 0) {
      count += 1;
      value = (value << 1) & 0xff;
    }
    break;
  }
  return count;
}

function trimAmount(text) {
  if (!text || text.indexOf(".") === -1) return text;
  return text.replace(/0+$/, "").replace(/\.$/, "");
}

function sats(text) {
  const parts = String(text).split(".");
  const whole = parts[0] || "0";
  const frac = parts[1] || "";
  return BigInt(whole) * 100000000n + BigInt((frac + "00000000").slice(0, 8));
}

async function solvePow(token, bits) {
  const encoder = new TextEncoder();
  const prefix = encoder.encode(token + ":");
  const ceiling = 1 << Math.min(bits + 4, 24);
  for (let i = 0; i < ceiling; i += 1) {
    const nonce = String(i);
    const tail = encoder.encode(nonce);
    const buffer = new Uint8Array(prefix.length + tail.length);
    buffer.set(prefix);
    buffer.set(tail, prefix.length);
    if (leadingZeroBits(sha256(buffer)) >= bits) return nonce;
    if (i > 0 && i % 2000 === 0) {
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
  }
  throw new Error("The work check did not finish. Submit the form again.");
}

function setResult(kind, node) {
  const result = document.getElementById("result");
  result.className = kind;
  result.replaceChildren(node);
}

function showError(message) {
  const text = document.createElement("span");
  text.textContent = message;
  setResult("bad", text);
}

async function loadStatus() {
  const response = await fetch("/api/status", { headers: { Accept: "application/json" } });
  if (!response.ok) throw new Error("status");
  const status = await response.json();
  const hours = Math.max(1, Math.round(status.address_cooldown_seconds / 3600));
  const drip = trimAmount(status.drip);
  document.getElementById("lead").textContent =
    "Paste a " + status.hrp + " address. The window sends " + drip +
    " BTQ so you can pay fees on the test network. An address can request coins again after " +
    hours + (hours === 1 ? " hour." : " hours.");
  const button = document.getElementById("send");
  button.textContent = "Send " + drip + " BTQ";
  const stock = document.getElementById("stock");
  if (!status.online || status.balance == null) {
    stock.textContent = status.detail || "The faucet cannot reach the testnet node.";
    status.payable = false;
    button.disabled = true;
    return status;
  }
  const reserve = status.reserve || "0.00000000";
  const short = sats(status.balance) < sats(status.drip) + sats(reserve);
  stock.textContent = short
    ? "Wallet holds " + trimAmount(status.balance) + " BTQ, which is short of a drip."
    : "Wallet holds " + trimAmount(status.balance) + " BTQ";
  status.payable = !short;
  button.disabled = short;
  return status;
}

function txNode(status, txid) {
  if (status.explorer && status.explorer.indexOf("https://") === 0 && /^[0-9a-f]{64}$/.test(txid)) {
    const link = document.createElement("a");
    link.href = status.explorer.replace(/\/$/, "") + "/tx/" + txid;
    link.rel = "noreferrer";
    link.textContent = txid;
    return link;
  }
  const text = document.createElement("span");
  text.textContent = txid;
  return text;
}

async function onSubmit(event) {
  event.preventDefault();
  const button = document.getElementById("send");
  const address = document.getElementById("address").value.trim();
  const password = document.getElementById("faucet-password").value;
  if (!address) {
    showError("Paste a testnet address first.");
    return;
  }
  const idleLabel = button.textContent;
  button.disabled = true;
  try {
    let token = "";
    let nonce = "";
    if (!password) {
      button.textContent = "Checking the work...";
      const challengeResponse = await fetch("/api/challenge?address=" + encodeURIComponent(address), {
        headers: { Accept: "application/json" }
      });
      const challenge = await challengeResponse.json();
      if (!challengeResponse.ok) {
        showError(challenge.error || "The faucet did not offer a work check.");
        return;
      }
      nonce = await solvePow(challenge.token, challenge.bits);
      token = challenge.token;
    }
    button.textContent = "Sending...";
    const response = await fetch("/api/claim", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({
        address: address,
        amount: window.faucetStatus ? window.faucetStatus.drip : "",
        password: password,
        token: token,
        nonce: nonce
      })
    });
    const payload = await response.json();
    if (!response.ok) {
      showError(payload.error || "The faucet did not send coins.");
      return;
    }
    const line = document.createElement("span");
    line.textContent = "Sent " + trimAmount(payload.amount) + " BTQ. ";
    const wrap = document.createElement("span");
    wrap.appendChild(line);
    wrap.appendChild(txNode(window.faucetStatus || {}, payload.txid));
    setResult("ok", wrap);
    document.getElementById("address").value = "";
    try {
      window.faucetStatus = await loadStatus();
    } catch (ignored) {
      if (window.faucetStatus) window.faucetStatus.payable = true;
    }
  } catch (error) {
    showError(error && error.message ? error.message : "The faucet did not respond.");
  } finally {
    const payable = Boolean(window.faucetStatus && window.faucetStatus.payable);
    button.disabled = !payable;
    if (window.faucetStatus && window.faucetStatus.drip) {
      button.textContent = "Send " + trimAmount(window.faucetStatus.drip) + " BTQ";
    } else {
      button.textContent = idleLabel;
    }
  }
}

if (typeof document !== "undefined") {
  document.addEventListener("DOMContentLoaded", () => {
    loadStatus().then((status) => {
      window.faucetStatus = status;
    }).catch(() => {
      document.getElementById("stock").textContent = "The faucet did not respond.";
      document.getElementById("send").disabled = true;
    });
    document.getElementById("claim").addEventListener("submit", onSubmit);
  });
}
