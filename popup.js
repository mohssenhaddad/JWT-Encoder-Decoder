const $ = (id) => document.getElementById(id);

function base64UrlEncode(bytes) {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlDecode(str) {
  str = str.replace(/-/g, "+").replace(/_/g, "/");
  while (str.length % 4) str += "=";
  const binary = atob(str);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

function textEncode(value) {
  return new TextEncoder().encode(value);
}

function textDecode(bytes) {
  return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
}

function parseJwt(token) {
  const parts = token.trim().split(".");
  if (parts.length !== 3) throw new Error("A JWT must contain exactly three dot-separated parts.");

  const header = JSON.parse(textDecode(base64UrlDecode(parts[0])));
  const payload = JSON.parse(textDecode(base64UrlDecode(parts[1])));

  return {
    header,
    payload,
    signature: parts[2],
    signingInput: `${parts[0]}.${parts[1]}`
  };
}

function pretty(value) {
  return JSON.stringify(value, null, 2);
}

function setStatus(id, message, type = "") {
  const el = $(id);
  el.textContent = message;
  el.className = `status ${type}`;
}

async function hmacSign(algorithm, secret, data) {
  const hashMap = {
    HS256: "SHA-256",
    HS384: "SHA-384",
    HS512: "SHA-512"
  };
  const hash = hashMap[algorithm];
  if (!hash) throw new Error("Unsupported algorithm.");

  const key = await crypto.subtle.importKey(
    "raw",
    textEncode(secret),
    { name: "HMAC", hash },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign("HMAC", key, textEncode(data));
  return base64UrlEncode(new Uint8Array(signature));
}

async function encodeJwt() {
  setStatus("encodeStatus", "");

  try {
    const algorithm = $("algorithm").value;
    const secret = $("secret").value;

    if (!secret) throw new Error("Enter a signing secret.");

    const header = JSON.parse($("encodeHeader").value);
    const payload = JSON.parse($("encodePayload").value);

    header.alg = algorithm;

    const headerPart = base64UrlEncode(textEncode(JSON.stringify(header)));
    const payloadPart = base64UrlEncode(textEncode(JSON.stringify(payload)));
    const signingInput = `${headerPart}.${payloadPart}`;
    const signature = await hmacSign(algorithm, secret, signingInput);

    $("encodedToken").value = `${signingInput}.${signature}`;
    setStatus("encodeStatus", "JWT generated successfully.", "success");
  } catch (error) {
    $("encodedToken").value = "";
    setStatus("encodeStatus", error.message || "Encoding failed.", "error");
  }
}

function decodeJwt() {
  setStatus("decodeStatus", "");

  try {
    const result = parseJwt($("decodeToken").value);

    $("decodedHeader").textContent = pretty(result.header);
    $("decodedPayload").textContent = pretty(result.payload);
    $("decodedSignature").textContent = result.signature;

    setStatus(
      "decodeStatus",
      `Decoded successfully • ${result.header.alg || "unknown algorithm"} • Signature is not verified`,
      "success"
    );
  } catch (error) {
    $("decodedHeader").textContent = "{}";
    $("decodedPayload").textContent = "{}";
    $("decodedSignature").textContent = "";
    setStatus("decodeStatus", error.message || "Invalid JWT.", "error");
  }
}

async function copyElement(id, button) {
  const el = $(id);
  const value = "value" in el ? el.value : el.textContent;

  try {
    await navigator.clipboard.writeText(value);
    const old = button.textContent;
    button.textContent = "Copied";
    setTimeout(() => button.textContent = old, 900);
  } catch {
    button.textContent = "Failed";
    setTimeout(() => button.textContent = "Copy", 900);
  }
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

function jsonTreeHtml(value, key = null, depth = 0) {
  const isObject = value !== null && typeof value === "object";
  const keyHtml = key === null ? "" :
    `<span class="key">${escapeHtml(String(key))}</span><span class="colon">:</span> `;

  if (!isObject) {
    let type = typeof value;
    let rendered;

    if (value === null) {
      type = "null";
      rendered = "null";
    } else if (type === "string") {
      rendered = `"${escapeHtml(value)}"`;
    } else {
      rendered = escapeHtml(String(value));
    }

    return `<div class="node leaf">${keyHtml}<span class="value ${type}">${rendered}</span></div>`;
  }

  const entries = Array.isArray(value)
    ? value.map((item, index) => [index, item])
    : Object.entries(value);

  const label = Array.isArray(value) ? `Array [${entries.length}]` : `Object {${entries.length}}`;
  const children = entries.map(([childKey, childValue]) =>
    jsonTreeHtml(childValue, childKey, depth + 1)
  ).join("");

  return `
    <details class="node branch" ${depth < 2 ? "open" : ""}>
      <summary>${keyHtml}<span class="type">${label}</span></summary>
      <div class="children">${children || '<div class="empty">Empty</div>'}</div>
    </details>`;
}

function buildPayloadTreeDocument(payload) {
  const tree = jsonTreeHtml(payload);

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>JWT Payload — JSON Tree</title>
<style>
*{box-sizing:border-box}
body{
  margin:0;
  padding:32px;
  background:#0b1020;
  color:#eef3ff;
  font:14px/1.55 Inter,Segoe UI,Arial,sans-serif
}
.container{max-width:1100px;margin:0 auto}
.header{
  margin-bottom:22px;
  padding-bottom:16px;
  border-bottom:1px solid #293552
}
h1{margin:0 0 5px;font-size:24px}
.meta{color:#91a0bd;font-size:12px}
.tree{
  background:#11182b;
  border:1px solid #293552;
  border-radius:10px;
  padding:18px;
  overflow:auto
}
.node{margin:2px 0}
summary{
  cursor:pointer;
  list-style:none;
  padding:3px 5px;
  border-radius:5px
}
summary::-webkit-details-marker{display:none}
summary:hover{background:#172038}
summary:before{
  content:"▸";
  display:inline-block;
  width:18px;
  color:#6ea8fe
}
details[open]>summary:before{content:"▾"}
.leaf{padding:3px 5px 3px 23px}
.children{
  margin-left:18px;
  padding-left:12px;
  border-left:1px solid #293552
}
.key{color:#6ea8fe}
.colon{color:#687895}
.type{color:#91a0bd}
.value.string{color:#52d69a}
.value.number{color:#f3c969}
.value.boolean{color:#d59cff}
.value.null{color:#ff8d9a}
.empty{color:#687895;font-style:italic;padding:4px 5px}
.footer{
  margin-top:16px;
  color:#687895;
  font-size:11px
}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <h1>JWT Payload — JSON Tree</h1>
    <div class="meta">Generated locally in your browser • ${new Date().toLocaleString()}</div>
  </div>
  <div class="tree">${tree}</div>
  <div class="footer">This file contains the decoded JWT payload only. No network request was made.</div>
</div>
</body>
</html>`;
}

function downloadPayloadTree() {
  try {
    const payloadText = $("decodedPayload").textContent.trim();

    if (!payloadText || payloadText === "{}") {
      throw new Error("Decode a JWT first so the Payload is available.");
    }

    const payload = JSON.parse(payloadText);
    const documentHtml = buildPayloadTreeDocument(payload);
    const blob = new Blob([documentHtml], { type: "text/html;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");

    anchor.href = url;
    anchor.download = "jwt-payload-json-tree.html";
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();

    setTimeout(() => URL.revokeObjectURL(url), 1000);

    const button = $("downloadPayloadTree");
    const old = button.textContent;
    button.textContent = "Downloaded";
    setTimeout(() => button.textContent = old, 1200);
  } catch (error) {
    setStatus("decodeStatus", error.message || "Could not generate JSON Tree.", "error");
  }
}

function clearDecode() {
  $("decodeToken").value = "";
  $("decodedHeader").textContent = "{}";
  $("decodedPayload").textContent = "{}";
  $("decodedSignature").textContent = "";
  setStatus("decodeStatus", "");
}

function clearEncode() {
  $("secret").value = "";
  $("encodePayload").value = `{
  "sub": "1234567890",
  "name": "John Doe",
  "iat": 1516239022
}`;
  $("encodedToken").value = "";
  setStatus("encodeStatus", "");
}

document.querySelectorAll(".tab").forEach(tab => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach(t => t.classList.remove("active"));
    document.querySelectorAll(".panel").forEach(p => p.classList.remove("active"));
    tab.classList.add("active");
    $(tab.dataset.tab).classList.add("active");
  });
});

$("decodeBtn").addEventListener("click", decodeJwt);
$("downloadPayloadTree").addEventListener("click", downloadPayloadTree);
$("encodeBtn").addEventListener("click", encodeJwt);
$("clearDecodeBtn").addEventListener("click", clearDecode);
$("clearEncodeBtn").addEventListener("click", clearEncode);

$("algorithm").addEventListener("change", () => {
  try {
    const header = JSON.parse($("encodeHeader").value);
    header.alg = $("algorithm").value;
    $("encodeHeader").value = JSON.stringify(header, null, 2);
  } catch {}
});

document.querySelectorAll(".copy").forEach(btn => {
  btn.addEventListener("click", () => copyElement(btn.dataset.copy, btn));
});

$("decodeToken").addEventListener("paste", () => setTimeout(decodeJwt, 0));
