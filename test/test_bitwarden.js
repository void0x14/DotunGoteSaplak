"use strict";
const assert = require("assert");
const crypto = require("crypto");
const fs = require("fs");
const http = require("http");
const os = require("os");
const path = require("path");
const {
  BitwardenClient,
  normalizeServerUrls,
  safeOriginFromUri,
  deriveMasterKeyPbkdf2,
  deriveMasterPasswordHash,
  stretchKey,
  encryptString,
} = require("../client/bitwarden.js");

function encryptRawBuf(buf, encKey, macKey) {
  const iv = crypto.randomBytes(16);
  const enc = crypto.createCipheriv("aes-256-cbc", encKey, iv);
  const ct = Buffer.concat([enc.update(buf), enc.final()]);
  const h = crypto.createHmac("sha256", macKey);
  h.update(iv);
  h.update(ct);
  return `2.${iv.toString("base64")}|${ct.toString("base64")}|${h.digest().toString("base64")}`;
}

function createMockBitwardenServer(opts = {}) {
  const email = opts.email || "test@example.local";
  const password = opts.password || "Correct-Horse-Battery-99!";
  const kdfIterations = opts.kdfIterations || 10000;
  const masterKey = deriveMasterKeyPbkdf2(password, email, kdfIterations);
  const expectedHash = deriveMasterPasswordHash(masterKey, password);
  const stretched = stretchKey(masterKey);
  const userKey = crypto.randomBytes(64);
  const uEnc = userKey.subarray(0, 32);
  const uMac = userKey.subarray(32, 64);
  const protectedKey = encryptRawBuf(userKey, stretched.encKey, stretched.macKey);
  const token = "mock_tok_" + crypto.randomBytes(8).toString("hex");

  const state = {
    kdf: opts.kdf ?? 0,
    corruptJson: false,
    ciphers: [
      {
        id: "11111111-1111-4111-8111-111111111111",
        type: 1,
        organizationId: null,
        deletedDate: null,
        creationDate: "2026-12-01T10:00:00Z",
        name: encryptString("GitHub", uEnc, uMac),
        login: {
          username: encryptString("alice@example.local", uEnc, uMac),
          password: encryptString("gh-secret-pass-123", uEnc, uMac),
          totp: encryptString("JBSWY3DPEHPK3PXP", uEnc, uMac),
          uris: [
            { uri: encryptString("androidapp://com.github.android", uEnc, uMac) },
            { uri: encryptString("https://github.com/login", uEnc, uMac) },
          ],
        },
      },
      {
        id: "22222222-2222-4222-8222-222222222222",
        type: 1,
        organizationId: null,
        deletedDate: null,
        creationDate: "2026-12-02T12:00:00Z",
        name: encryptString("Example Corp", uEnc, uMac),
        login: {
          username: encryptString("bob", uEnc, uMac),
          password: encryptString("bob-pw-456", uEnc, uMac),
          totp: null,
          uris: [{ uri: encryptString("https://app.example.org/signin", uEnc, uMac) }],
        },
      },
      {
        // Tampered HMAC — must be skipped fail-closed!
        id: "33333333-3333-4333-8333-333333333333",
        type: 1,
        organizationId: null,
        deletedDate: null,
        creationDate: "2026-12-03T12:00:00Z",
        name: encryptString("Tampered", uEnc, uMac),
        login: {
          username: encryptString("eve", uEnc, uMac),
          password: encryptString("evil", uEnc, uMac).slice(0, -4) + "AAAA",
          uris: [{ uri: encryptString("https://tampered.example.com", uEnc, uMac) }],
        },
      },
      {
        // Non-URL URI — must be skipped so ChatGPT Zod o.url() never fails!
        id: "44444444-4444-4444-8444-444444444444",
        type: 1,
        organizationId: null,
        deletedDate: null,
        creationDate: "2026-12-04T12:00:00Z",
        name: encryptString("AndroidOnly", uEnc, uMac),
        login: {
          username: encryptString("mob", uEnc, uMac),
          password: encryptString("mob-pw", uEnc, uMac),
          uris: [{ uri: encryptString("androidapp://com.example.app", uEnc, uMac) }],
        },
      },
      {
        // Secure note (type 2) — must be ignored cleanly
        id: "55555555-5555-4555-8555-555555555555",
        type: 2,
        name: encryptString("My Note", uEnc, uMac),
      },
      {
        // Deleted item — must be ignored
        id: "66666666-6666-4666-8666-666666666666",
        type: 1,
        deletedDate: "2026-12-10T00:00:00Z",
        name: encryptString("Deleted", uEnc, uMac),
        login: {
          username: encryptString("del", uEnc, uMac),
          password: encryptString("del", uEnc, uMac),
          uris: [{ uri: encryptString("https://deleted.example.com", uEnc, uMac) }],
        },
      },
    ],
  };

  function readBody(req) {
    return new Promise((resolve) => {
      let b = "";
      req.on("data", (c) => { b += c; });
      req.on("end", () => resolve(b));
    });
  }

  const server = http.createServer(async (req, res) => {
    const body = await readBody(req);
    if (state.corruptJson) {
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end("{broken json");
    }
    if (req.method === "POST" && req.url === "/identity/accounts/prelogin") {
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ kdf: state.kdf, kdfIterations }));
    }
    if (req.method === "POST" && req.url === "/identity/connect/token") {
      const form = new URLSearchParams(body);
      if (form.get("username") !== email || form.get("password") !== expectedHash) {
        res.writeHead(400, { "Content-Type": "application/json" });
        return res.end(JSON.stringify({ error: "invalid_grant", error_description: "invalid_username_or_password" }));
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ access_token: token, token_type: "Bearer", Key: protectedKey }));
    }
    if (req.headers.authorization !== `Bearer ${token}`) {
      res.writeHead(401, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ error: "unauthorized" }));
    }
    if (req.method === "GET" && req.url === "/api/sync") {
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ profile: { key: protectedKey }, ciphers: state.ciphers }));
    }
    if (req.method === "POST" && req.url === "/api/ciphers") {
      const item = JSON.parse(body);
      item.id = "aaaaaaaa-aaaa-4aaa-8aaa-" + crypto.randomBytes(6).toString("hex");
      item.creationDate = new Date().toISOString();
      state.ciphers.push(item);
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify(item));
    }
    if (req.method === "DELETE" && req.url.startsWith("/api/ciphers/")) {
      const id = req.url.split("/").pop();
      state.ciphers = state.ciphers.filter((c) => c.id !== id);
      res.writeHead(204);
      return res.end();
    }
    res.writeHead(404);
    res.end();
  });

  return { server, state, email, password };
}

(async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "dot-bw-test-"));
  const cfgPath = path.join(tmpDir, "config.json");
  const mock = createMockBitwardenServer();
  await new Promise((r) => mock.server.listen(0, "127.0.0.1", r));
  const port = mock.server.address().port;
  const serverUrl = `http://127.0.0.1:${port}`;

  try {
    // 1. URL policy tests
    assert.throws(() => normalizeServerUrls("http://evil.example.com"), /https_required/);
    assert.throws(() => normalizeServerUrls("https://user:pass@vault.bitwarden.com"), /url_credentials_forbidden/);
    assert.strictEqual(normalizeServerUrls("https://vault.bitwarden.com").apiUrl, "https://api.bitwarden.com");
    assert.strictEqual(normalizeServerUrls("https://vault.bitwarden.eu").identityUrl, "https://identity.bitwarden.eu");
    assert.strictEqual(normalizeServerUrls(serverUrl).apiUrl, `${serverUrl}/api`);
    assert.strictEqual(safeOriginFromUri("androidapp://com.foo"), null);
    assert.strictEqual(safeOriginFromUri("javascript:alert(1)"), null);
    assert.strictEqual(safeOriginFromUri("https://github.com/login?x=1"), "https://github.com");
    assert.strictEqual(safeOriginFromUri("example.com:8443/app"), "https://example.com:8443");
    assert.strictEqual(safeOriginFromUri("localhost:8080/login"), "https://localhost:8080");
    assert.strictEqual(safeOriginFromUri("garbage"), null);
    console.log("PASS 1/9: URL & origin validation");

    const bw = new BitwardenClient({ configFile: cfgPath });
    // 2. Wrong password rejected cleanly
    const bad = await bw.unlock({ serverUrl, email: mock.email, masterPassword: "wrong-password" });
    assert.strictEqual(bad.ok, false);
    assert.strictEqual(bw.getStatus().locked, true);
    console.log("PASS 2/9: wrong password fails closed");

    // 3. Argon2id returns clean explicit code without throwing
    mock.state.kdf = 1;
    const a2 = await bw.unlock({ serverUrl, email: mock.email, masterPassword: mock.password });
    assert.strictEqual(a2.ok, false);
    assert.strictEqual(a2.code, "argon2_requires_bw_cli");
    mock.state.kdf = 0;
    console.log("PASS 3/9: Argon2id handled gracefully");

    // 4. Malformed JSON handled cleanly
    mock.state.corruptJson = true;
    const cj = await bw.unlock({ serverUrl, email: mock.email, masterPassword: mock.password });
    assert.strictEqual(cj.ok, false);
    mock.state.corruptJson = false;
    console.log("PASS 4/9: malformed JSON handled gracefully");

    // 5. Happy path unlock + sync + tampered/invalid/deleted filtering
    const ok = await bw.unlock({ serverUrl, email: mock.email, masterPassword: mock.password });
    assert.strictEqual(ok.ok, true);
    assert.strictEqual(ok.status.state, "unlocked");
    assert.strictEqual(ok.status.itemCount, 2); // Only GitHub + Example Corp (skipped tampered, android-only, note, deleted!)
    const saved = bw.listSavedCredentials();
    assert.strictEqual(saved.items.length, 2);
    assert.strictEqual(saved.next_cursor, null);
    assert.strictEqual(saved.items[0].origin, "https://github.com");
    assert.strictEqual(saved.items[0].account_label, "alice@example.local");
    assert.ok(Number.isInteger(saved.items[0].created_at));
    console.log("PASS 5/9: unlock/sync + tampered/deleted/androidapp filtered");

    // 6. Config file never contains password or token
    const rawCfg = fs.readFileSync(cfgPath, "utf8");
    assert.ok(!rawCfg.includes(mock.password));
    assert.ok(!rawCfg.includes("gh-secret-pass-123"));
    assert.ok(!rawCfg.includes("mock_tok_"));
    const mode = fs.statSync(cfgPath).mode & 0o777;
    assert.strictEqual(mode, 0o600);
    console.log("PASS 6/9: config mode 0600 & zero secrets on disk");

    // 7. Search & reveal
    const sr = bw.listSummary("github");
    assert.strictEqual(sr.items.length, 1);
    assert.ok(!("password" in sr.items[0]));
    const rev = bw.reveal(sr.items[0].credential_id);
    assert.strictEqual(rev.ok, true);
    assert.strictEqual(rev.password, "gh-secret-pass-123");
    assert.strictEqual(rev.totp, "JBSWY3DPEHPK3PXP");
    assert.strictEqual(bw.reveal("bw:../../etc/passwd").ok, false);
    console.log("PASS 7/9: search hides password, reveal returns exact secret, path traversal blocked");

    // 8. Create & delete roundtrip
    const cr = await bw.createItem({ name: "TestSite", origin: "https://test.local/app", username: "u1", password: "p1!" });
    assert.strictEqual(cr.ok, true);
    assert.strictEqual(bw.getStatus().itemCount, 3);
    const del = await bw.deleteItem(cr.id);
    assert.strictEqual(del.ok, true);
    assert.strictEqual(bw.getStatus().itemCount, 2);
    console.log("PASS 8/9: encrypted create + delete roundtrip");

    // 9. Lock wipes keys & dead server doesn't throw
    bw.lock();
    assert.strictEqual(bw.getStatus().locked, true);
    assert.strictEqual(bw.userEncKey, null);
    assert.strictEqual(bw.userMacKey, null);
    assert.strictEqual(bw.accessToken, null);
    assert.strictEqual(bw.listSavedCredentials().items.length, 0);
    assert.strictEqual(bw.reveal("bw:11111111-1111-4111-8111-111111111111").ok, false);
    const dead = await bw.unlock({ serverUrl: "http://127.0.0.1:1", email: mock.email, masterPassword: mock.password });
    assert.strictEqual(dead.ok, false);
    const disc = bw.disconnect();
    assert.strictEqual(disc.ok, true);
    assert.strictEqual(disc.status.state, "disconnected");
    assert.strictEqual(disc.status.serverUrl, "https://vault.bitwarden.com");
    assert.strictEqual(disc.status.email, "");
    assert.strictEqual(disc.status.lastSyncAt, null);
    console.log("PASS 9/9: lock wipes memory, dead server fails isolated, disconnect resets serverUrl/lastSyncAt");

    console.log("ALL_BITWARDEN_TESTS_PASSED=9/9");
  } finally {
    mock.server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
})().catch((e) => {
  console.error("TEST_FAILED:", e);
  process.exit(1);
});
