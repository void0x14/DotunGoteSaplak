"use strict";
const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { execFile } = require("child_process");

const CONFIG_DIR = path.join(os.homedir(), ".config", "dot-bitwarden");
const CONFIG_FILE = path.join(CONFIG_DIR, "config.json");
const REQUEST_TIMEOUT_MS = 8000;
const MAX_RESPONSE_BYTES = 10 * 1024 * 1024;
const AUTO_LOCK_MS = 30 * 60 * 1000;
const SAFE_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;

const DEFAULT_CONFIG = {
  enabled: false,
  defaultManager: "chatgpt",
  mode: "auto", // "auto" | "api" | "cli"
  serverUrl: "https://vault.bitwarden.com",
  email: "",
  bwPath: "",
  deviceId: "",
  autoLockMs: AUTO_LOCK_MS,
};

function wipeBuf(buf) {
  try {
    if (Buffer.isBuffer(buf)) buf.fill(0);
  } catch {}
}

function isLoopbackHost(hostname) {
  const h = String(hostname || "").toLowerCase();
  return h === "127.0.0.1" || h === "localhost" || h === "::1" || h === "[::1]";
}

function normalizeServerUrls(rawUrl) {
  const s = String(rawUrl || "https://vault.bitwarden.com").trim().replace(/\/+$/, "");
  let u;
  try {
    u = new URL(s);
  } catch {
    throw new Error("invalid_server_url");
  }
  if (u.username || u.password) throw new Error("url_credentials_forbidden");
  if (u.protocol !== "https:" && !(u.protocol === "http:" && isLoopbackHost(u.hostname))) {
    throw new Error("https_required");
  }
  const host = u.hostname.toLowerCase();
  if (host === "vault.bitwarden.com" || host === "bitwarden.com") {
    return {
      serverUrl: "https://vault.bitwarden.com",
      identityUrl: "https://identity.bitwarden.com",
      apiUrl: "https://api.bitwarden.com",
    };
  }
  if (host === "vault.bitwarden.eu" || host === "bitwarden.eu") {
    return {
      serverUrl: "https://vault.bitwarden.eu",
      identityUrl: "https://identity.bitwarden.eu",
      apiUrl: "https://api.bitwarden.eu",
    };
  }
  const base = u.origin + u.pathname.replace(/\/+$/, "");
  return {
    serverUrl: base,
    identityUrl: `${base}/identity`,
    apiUrl: `${base}/api`,
  };
}

function safeOriginFromUri(uri) {
  if (!uri || typeof uri !== "string") return null;
  const trimmed = uri.trim();
  if (!trimmed || trimmed.length > 2048 || /\s/.test(trimmed)) return null;
  if (trimmed.includes("://") && !/^https?:\/\//i.test(trimmed)) return null;
  if (/^(javascript|data|vbscript|mailto|tel|file|ftp|blob|about|chrome):/i.test(trimmed)) return null;
  try {
    const u = new URL(/^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`);
    if (u.protocol !== "https:" && u.protocol !== "http:") return null;
    if (!u.hostname || (!u.hostname.includes(".") && !isLoopbackHost(u.hostname))) return null;
    return u.origin;
  } catch {
    return null;
  }
}

function hkdfExpandSha256(prk, infoStr, length) {
  const info = Buffer.from(infoStr, "utf8");
  const blocks = [];
  let prev = Buffer.alloc(0);
  let total = 0;
  let counter = 1;
  while (total < length) {
    const h = crypto.createHmac("sha256", prk);
    h.update(prev);
    h.update(info);
    h.update(Buffer.from([counter]));
    prev = h.digest();
    blocks.push(prev);
    total += prev.length;
    counter++;
  }
  return Buffer.concat(blocks).subarray(0, length);
}

function stretchKey(masterKey) {
  return {
    encKey: hkdfExpandSha256(masterKey, "enc", 32),
    macKey: hkdfExpandSha256(masterKey, "mac", 32),
  };
}

function deriveMasterKeyPbkdf2(password, email, iterations) {
  if (!Number.isInteger(iterations) || iterations < 1000 || iterations > 10_000_000) {
    throw new Error("invalid_kdf_iterations");
  }
  const pwBuf = Buffer.from(String(password), "utf8");
  const saltBuf = Buffer.from(String(email).trim().toLowerCase(), "utf8");
  try {
    return crypto.pbkdf2Sync(pwBuf, saltBuf, iterations, 32, "sha256");
  } finally {
    wipeBuf(pwBuf);
  }
}

function deriveMasterPasswordHash(masterKey, password) {
  const pwBuf = Buffer.from(String(password), "utf8");
  try {
    return crypto.pbkdf2Sync(masterKey, pwBuf, 1, 32, "sha256").toString("base64");
  } finally {
    wipeBuf(pwBuf);
  }
}

function decryptToBuffer(cipherStr, encKey, macKey) {
  if (!cipherStr || typeof cipherStr !== "string") return null;
  const dotIdx = cipherStr.indexOf(".");
  if (dotIdx === -1) return null;
  const encType = cipherStr.slice(0, dotIdx);
  const parts = cipherStr.slice(dotIdx + 1).split("|");
  if (encType === "2") {
    if (parts.length !== 3) return null;
    const iv = Buffer.from(parts[0], "base64");
    const ct = Buffer.from(parts[1], "base64");
    const mac = Buffer.from(parts[2], "base64");
    if (iv.length !== 16 || mac.length !== 32 || !macKey) return null;
    const h = crypto.createHmac("sha256", macKey);
    h.update(iv);
    h.update(ct);
    const expected = h.digest();
    if (expected.length !== mac.length || !crypto.timingSafeEqual(expected, mac)) {
      return null;
    }
    try {
      const dec = crypto.createDecipheriv("aes-256-cbc", encKey, iv);
      return Buffer.concat([dec.update(ct), dec.final()]);
    } catch {
      return null;
    }
  }
  if (encType === "0") {
    if (parts.length < 2) return null;
    const iv = Buffer.from(parts[0], "base64");
    const ct = Buffer.from(parts[1], "base64");
    if (iv.length !== 16) return null;
    try {
      const dec = crypto.createDecipheriv("aes-256-cbc", encKey, iv);
      return Buffer.concat([dec.update(ct), dec.final()]);
    } catch {
      return null;
    }
  }
  return null;
}

function decryptString(cipherStr, encKey, macKey) {
  if (!cipherStr) return "";
  const buf = decryptToBuffer(cipherStr, encKey, macKey);
  if (!buf) return null;
  try {
    return buf.toString("utf8");
  } finally {
    wipeBuf(buf);
  }
}

function encryptString(plainText, encKey, macKey) {
  const iv = crypto.randomBytes(16);
  const enc = crypto.createCipheriv("aes-256-cbc", encKey, iv);
  const ct = Buffer.concat([enc.update(Buffer.from(String(plainText ?? ""), "utf8")), enc.final()]);
  const h = crypto.createHmac("sha256", macKey);
  h.update(iv);
  h.update(ct);
  const mac = h.digest();
  return `2.${iv.toString("base64")}|${ct.toString("base64")}|${mac.toString("base64")}`;
}

async function fetchJsonWithTimeout(url, opts = {}, timeoutMs = REQUEST_TIMEOUT_MS) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...opts, signal: ctrl.signal, redirect: "manual" });
    const text = await res.text();
    if (text.length > MAX_RESPONSE_BYTES) {
      throw new Error("response_too_large");
    }
    let json = null;
    if (text) {
      try {
        json = JSON.parse(text);
      } catch {
        json = null;
      }
    }
    return { status: res.status, ok: res.ok, json, text };
  } catch (e) {
    if (e && e.name === "AbortError") throw new Error("request_timeout");
    throw e;
  } finally {
    clearTimeout(timer);
  }
}

function findBwBinary(customPath) {
  const candidates = [];
  if (customPath && typeof customPath === "string") candidates.push(customPath);
  candidates.push(path.join(os.homedir(), ".local", "bin", "bw"), "/usr/local/bin/bw", "/usr/bin/bw");
  for (const c of candidates) {
    try {
      if (c && fs.existsSync(c)) {
        fs.accessSync(c, fs.constants.X_OK);
        return c;
      }
    } catch {}
  }
  return null;
}

function runBwCli(bwBin, args, envExtra = {}, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    execFile(bwBin, args, {
      timeout: timeoutMs,
      maxBuffer: MAX_RESPONSE_BYTES,
      env: { ...process.env, ...envExtra },
    }, (err, stdout, stderr) => {
      if (err) {
        return reject(new Error(String(stderr || err.message || "bw_cli_failed").slice(0, 180)));
      }
      resolve(String(stdout || ""));
    });
  });
}

function parseUnixSeconds(isoOrNum) {
  if (typeof isoOrNum === "number" && Number.isFinite(isoOrNum)) {
    return isoOrNum > 1e12 ? Math.floor(isoOrNum / 1000) : Math.floor(isoOrNum);
  }
  if (typeof isoOrNum === "string") {
    const ms = Date.parse(isoOrNum);
    if (Number.isFinite(ms)) return Math.floor(ms / 1000);
  }
  return Math.floor(Date.now() / 1000);
}

class BitwardenClient {
  constructor(opts = {}) {
    this.configFile = opts.configFile || CONFIG_FILE;
    this.configDir = path.dirname(this.configFile);
    this.config = this._loadConfig();
    this.locked = true;
    this.activeBackend = null; // "api" | "cli" | null
    this.userEncKey = null;
    this.userMacKey = null;
    this.accessToken = null;
    this.cliSession = null;
    this.bwBin = findBwBinary(this.config.bwPath);
    this.lastSyncAt = null;
    this.lastError = "";
    this.items = []; // decrypted in RAM only while unlocked
    this.lockTimer = null;
  }

  _loadConfig() {
    try {
      if (fs.existsSync(this.configFile)) {
        const raw = JSON.parse(fs.readFileSync(this.configFile, "utf8"));
        const cfg = { ...DEFAULT_CONFIG };
        if (typeof raw.enabled === "boolean") cfg.enabled = raw.enabled;
        if (["chatgpt", "onepassword", "bitwarden"].includes(raw.defaultManager)) {
          cfg.defaultManager = raw.defaultManager;
        }
        if (["auto", "api", "cli"].includes(raw.mode)) cfg.mode = raw.mode;
        if (typeof raw.serverUrl === "string" && raw.serverUrl.trim()) {
          cfg.serverUrl = normalizeServerUrls(raw.serverUrl).serverUrl;
        }
        if (typeof raw.email === "string") cfg.email = raw.email.trim().slice(0, 254);
        if (typeof raw.bwPath === "string") cfg.bwPath = raw.bwPath.trim().slice(0, 512);
        if (typeof raw.deviceId === "string" && SAFE_ID_RE.test(raw.deviceId)) {
          cfg.deviceId = raw.deviceId;
        } else {
          cfg.deviceId = crypto.randomUUID();
        }
        if (Number.isFinite(raw.autoLockMs) && raw.autoLockMs >= 60_000 && raw.autoLockMs <= 24 * 3600_000) {
          cfg.autoLockMs = Math.floor(raw.autoLockMs);
        }
        return cfg;
      }
    } catch {}
    return { ...DEFAULT_CONFIG, deviceId: crypto.randomUUID() };
  }

  _saveConfig() {
    try {
      fs.mkdirSync(this.configDir, { recursive: true, mode: 0o700 });
      const safe = {
        enabled: Boolean(this.config.enabled),
        defaultManager: this.config.defaultManager,
        mode: this.config.mode,
        serverUrl: this.config.serverUrl,
        email: this.config.email,
        bwPath: this.config.bwPath,
        deviceId: this.config.deviceId,
        autoLockMs: this.config.autoLockMs,
      };
      const tmp = `${this.configFile}.tmp.${process.pid}`;
      fs.writeFileSync(tmp, JSON.stringify(safe, null, 2) + "\n", { mode: 0o600 });
      fs.renameSync(tmp, this.configFile);
      try { fs.chmodSync(this.configFile, 0o600); } catch {}
    } catch (e) {
      this.lastError = "config_save_failed";
    }
  }

  _resetLockTimer() {
    if (this.lockTimer) {
      clearTimeout(this.lockTimer);
      this.lockTimer = null;
    }
    if (!this.locked) {
      this.lockTimer = setTimeout(() => {
        try { this.lock(); } catch {}
      }, this.config.autoLockMs || AUTO_LOCK_MS);
      this.lockTimer.unref?.();
    }
  }

  getStatus() {
    this.bwBin = findBwBinary(this.config.bwPath);
    const state = this.locked
      ? (this.config.enabled && this.config.email ? "locked" : "disconnected")
      : "unlocked";
    return {
      ok: true,
      enabled: Boolean(this.config.enabled),
      state,
      locked: Boolean(this.locked),
      defaultManager: this.config.defaultManager,
      mode: this.config.mode,
      activeBackend: this.activeBackend,
      serverUrl: this.config.serverUrl,
      email: this.config.email,
      bwCliAvailable: Boolean(this.bwBin),
      itemCount: this.locked ? 0 : this.items.length,
      lastSyncAt: this.lastSyncAt,
      lastError: this.lastError,
    };
  }

  setDefaultManager(mgr) {
    if (!["chatgpt", "onepassword", "bitwarden"].includes(mgr)) {
      return { ok: false, error: "invalid_manager" };
    }
    this.config.defaultManager = mgr;
    if (mgr === "bitwarden") this.config.enabled = true;
    this._saveConfig();
    return { ok: true, defaultManager: mgr, status: this.getStatus() };
  }

  getDefaultManager() {
    return this.config.defaultManager;
  }

  saveConfig(patch = {}) {
    try {
      if (patch.serverUrl !== undefined) {
        this.config.serverUrl = normalizeServerUrls(patch.serverUrl).serverUrl;
      }
      if (patch.email !== undefined) {
        this.config.email = String(patch.email || "").trim().slice(0, 254);
      }
      if (patch.mode !== undefined && ["auto", "api", "cli"].includes(patch.mode)) {
        this.config.mode = patch.mode;
      }
      if (patch.bwPath !== undefined) {
        this.config.bwPath = String(patch.bwPath || "").trim().slice(0, 512);
      }
      if (typeof patch.enabled === "boolean") {
        this.config.enabled = patch.enabled;
      }
      if (patch.defaultManager !== undefined && ["chatgpt", "onepassword", "bitwarden"].includes(patch.defaultManager)) {
        this.config.defaultManager = patch.defaultManager;
      }
      this._saveConfig();
      return { ok: true, status: this.getStatus() };
    } catch (e) {
      return { ok: false, error: String(e?.message || "invalid_config") };
    }
  }

  lock() {
    if (this.lockTimer) {
      clearTimeout(this.lockTimer);
      this.lockTimer = null;
    }
    wipeBuf(this.userEncKey);
    wipeBuf(this.userMacKey);
    this.userEncKey = null;
    this.userMacKey = null;
    this.accessToken = null;
    this.cliSession = null;
    this.activeBackend = null;
    this.items = [];
    this.locked = true;
    this.lastError = "";
    return { ok: true, status: this.getStatus() };
  }

  disconnect() {
    this.lock();
    this.config.enabled = false;
    this.config.defaultManager = this.config.defaultManager === "bitwarden" ? "chatgpt" : this.config.defaultManager;
    this.config.serverUrl = DEFAULT_CONFIG.serverUrl;
    this.config.email = "";
    this.lastSyncAt = null;
    this._saveConfig();
    return { ok: true, status: this.getStatus() };
  }

  async unlock(opts = {}) {
    let masterKey = null;
    let stretched = null;
    try {
      const serverUrl = opts.serverUrl !== undefined ? String(opts.serverUrl) : this.config.serverUrl;
      const email = opts.email !== undefined ? String(opts.email).trim().toLowerCase() : this.config.email.trim().toLowerCase();
      const masterPassword = typeof opts.masterPassword === "string" ? opts.masterPassword : "";
      const mode = opts.mode || this.config.mode || "auto";
      const urls = normalizeServerUrls(serverUrl);

      if (!email || !email.includes("@")) {
        return { ok: false, code: "invalid_email", error: "Gecerli bir e-posta girin." };
      }
      if (!masterPassword) {
        return { ok: false, code: "missing_password", error: "Ana parola gerekli." };
      }

      this.lock();
      this.config.serverUrl = urls.serverUrl;
      this.config.email = email;
      this.config.enabled = true;
      if (opts.mode && ["auto", "api", "cli"].includes(opts.mode)) this.config.mode = opts.mode;

      this.bwBin = findBwBinary(this.config.bwPath);
      if (mode === "cli" && this.bwBin) {
        return await this._unlockCli(masterPassword);
      }

      // 1. Prelogin (KDF info)
      const pre = await fetchJsonWithTimeout(`${urls.identityUrl}/accounts/prelogin`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ email }),
      });
      if (!pre.ok || !pre.json || typeof pre.json !== "object") {
        this.lastError = `prelogin_http_${pre.status}`;
        this._saveConfig();
        return { ok: false, code: this.lastError, error: `Prelogin basarisiz (HTTP ${pre.status}).` };
      }

      const kdf = pre.json.kdf ?? pre.json.Kdf ?? 0;
      const kdfIterations = pre.json.kdfIterations ?? pre.json.KdfIterations ?? 600000;

      if (kdf === 1) {
        if (mode === "auto" && this.bwBin) {
          return await this._unlockCli(masterPassword);
        }
        this.lastError = "argon2_requires_bw_cli";
        this._saveConfig();
        return {
          ok: false,
          code: "argon2_requires_bw_cli",
          error: "Bu hesap Argon2id kullaniyor. Resmi bw CLI kurup CLI modunda acin.",
        };
      }
      if (kdf !== 0) {
        this.lastError = "unsupported_kdf";
        return { ok: false, code: "unsupported_kdf", error: `Desteklenmeyen KDF: ${kdf}` };
      }

      // 2. Derive master key & login hash
      masterKey = deriveMasterKeyPbkdf2(masterPassword, email, Number(kdfIterations));
      const pwHash = deriveMasterPasswordHash(masterKey, masterPassword);
      stretched = stretchKey(masterKey);

      const form = new URLSearchParams();
      if (opts.clientId && opts.clientSecret) {
        form.set("grant_type", "client_credentials");
        form.set("client_id", String(opts.clientId));
        form.set("client_secret", String(opts.clientSecret));
        form.set("scope", "api");
      } else {
        form.set("grant_type", "password");
        form.set("username", email);
        form.set("password", pwHash);
        form.set("scope", "api offline_access");
        form.set("client_id", "web");
      }
      form.set("deviceType", "8");
      form.set("deviceIdentifier", this.config.deviceId || crypto.randomUUID());
      form.set("deviceName", "DotunGoteSaplak");
      if (opts.twoFactorToken) {
        form.set("twoFactorToken", String(opts.twoFactorToken));
        form.set("twoFactorProvider", String(opts.twoFactorProvider ?? "0"));
        form.set("twoFactorRemember", "0");
      }

      const tok = await fetchJsonWithTimeout(`${urls.identityUrl}/connect/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
        body: form.toString(),
      });

      if (!tok.ok || !tok.json || typeof tok.json.access_token !== "string") {
        const desc = String(tok.json?.ErrorModel?.Message || tok.json?.error_description || tok.json?.error || "");
        if (tok.json?.TwoFactorProviders || /two.?factor|2fa/i.test(desc)) {
          this.lastError = "two_factor_required";
          this._saveConfig();
          return { ok: false, code: "two_factor_required", error: "2FA dogrulamasi gerekli (kod veya bw CLI)." };
        }
        this.lastError = `auth_failed_${tok.status}`;
        this._saveConfig();
        return { ok: false, code: this.lastError, error: "Giris basarisiz (parola veya sunucu bilgilerini kontrol edin)." };
      }

      const accessToken = tok.json.access_token;
      const encKeyRaw = tok.json.Key || tok.json.key || "";

      // 3. Decrypt user symmetric key from profile/token & sync vault
      this.accessToken = accessToken;
      if (encKeyRaw) {
        const userKey = decryptToBuffer(encKeyRaw, stretched.encKey, stretched.macKey);
        if (!userKey || userKey.length !== 64) {
          this.lock();
          this.lastError = "key_decrypt_failed";
          this._saveConfig();
          return { ok: false, code: "key_decrypt_failed", error: "Kasa anahtari dogrulanamadi (yanlis parola veya bozuk MAC)." };
        }
        this.userEncKey = Buffer.from(userKey.subarray(0, 32));
        this.userMacKey = Buffer.from(userKey.subarray(32, 64));
        wipeBuf(userKey);
      }

      this.activeBackend = "api";
      this._stretchedFallback = encKeyRaw ? null : { encKey: Buffer.from(stretched.encKey), macKey: Buffer.from(stretched.macKey) };
      this._saveConfig();

      const syncRes = await this.sync();
      if (!syncRes.ok) {
        this.lock();
        this.lastError = syncRes.code || "sync_failed";
        return syncRes;
      }

      this.locked = false;
      this.lastError = "";
      this._resetLockTimer();
      return { ok: true, status: this.getStatus() };
    } catch (e) {
      this.lock();
      const code = String(e?.message || "unlock_failed").slice(0, 80);
      this.lastError = code;
      return { ok: false, code, error: `Bitwarden baglanti hatasi: ${code}` };
    } finally {
      wipeBuf(masterKey);
      if (stretched) {
        wipeBuf(stretched.encKey);
        wipeBuf(stretched.macKey);
      }
      if (this._stretchedFallback) {
        wipeBuf(this._stretchedFallback.encKey);
        wipeBuf(this._stretchedFallback.macKey);
        this._stretchedFallback = null;
      }
    }
  }

  async _unlockCli(masterPassword) {
    try {
      const session = (await runBwCli(this.bwBin, ["unlock", "--raw", "--passwordenv", "DOT_BW_MPW"], {
        DOT_BW_MPW: masterPassword,
      })).trim();
      if (!session) {
        this.lastError = "cli_unlock_empty";
        return { ok: false, code: "cli_unlock_empty", error: "bw CLI oturum anahtari donmedi." };
      }
      this.cliSession = session;
      this.activeBackend = "cli";
      this.locked = false;
      this._saveConfig();
      const syncRes = await this.sync();
      if (!syncRes.ok) {
        this.lock();
        return syncRes;
      }
      this._resetLockTimer();
      return { ok: true, status: this.getStatus() };
    } catch (e) {
      this.lock();
      this.lastError = "cli_unlock_failed";
      return { ok: false, code: "cli_unlock_failed", error: "bw CLI kilit acma basarisiz." };
    }
  }

  async sync() {
    try {
      if (this.activeBackend === "cli" && this.bwBin && this.cliSession) {
        await runBwCli(this.bwBin, ["sync", "--session", this.cliSession]);
        const raw = await runBwCli(this.bwBin, ["list", "items", "--session", this.cliSession]);
        const list = JSON.parse(raw || "[]");
        const parsed = [];
        for (const c of Array.isArray(list) ? list : []) {
          if (!c || c.type !== 1 || c.deletedDate || !c.id) continue;
          const uris = Array.isArray(c.login?.uris) ? c.login.uris : [];
          const firstValid = uris.map((u) => safeOriginFromUri(u?.uri)).find(Boolean) || null;
          if (!firstValid) continue;
          parsed.push({
            id: String(c.id),
            name: String(c.name || firstValid),
            origin: firstValid,
            username: String(c.login?.username || ""),
            password: String(c.login?.password || ""),
            totp: c.login?.totp ? String(c.login.totp) : null,
            created_at: parseUnixSeconds(c.creationDate || c.revisionDate),
          });
        }
        this.items = parsed;
        this.lastSyncAt = Date.now();
        this.lastError = "";
        this._resetLockTimer();
        return { ok: true, count: parsed.length };
      }

      if (!this.accessToken) {
        return { ok: false, code: "not_authenticated", error: "Kasa kilitli." };
      }
      const urls = normalizeServerUrls(this.config.serverUrl);
      const res = await fetchJsonWithTimeout(`${urls.apiUrl}/sync`, {
        method: "GET",
        headers: { Authorization: `Bearer ${this.accessToken}`, Accept: "application/json" },
      });
      if (!res.ok || !res.json || typeof res.json !== "object") {
        this.lastError = `sync_http_${res.status}`;
        return { ok: false, code: this.lastError, error: `Senkronizasyon basarisiz (HTTP ${res.status}).` };
      }

      if (!this.userEncKey || !this.userMacKey) {
        const profKey = res.json.profile?.key || res.json.Profile?.Key || "";
        if (profKey && this._stretchedFallback) {
          const uk = decryptToBuffer(profKey, this._stretchedFallback.encKey, this._stretchedFallback.macKey);
          if (!uk || uk.length !== 64) {
            return { ok: false, code: "key_decrypt_failed", error: "Profil anahtari cozulemedi." };
          }
          this.userEncKey = Buffer.from(uk.subarray(0, 32));
          this.userMacKey = Buffer.from(uk.subarray(32, 64));
          wipeBuf(uk);
        } else {
          return { ok: false, code: "missing_user_key", error: "Kullanici anahtari eksik." };
        }
      }

      const ciphers = res.json.ciphers || res.json.Ciphers || [];
      if (!Array.isArray(ciphers)) {
        return { ok: false, code: "bad_sync_payload", error: "Gecersiz sync yaniti." };
      }

      const parsed = [];
      for (const c of ciphers) {
        try {
          if (!c) continue;
          const type = c.type ?? c.Type;
          const deleted = c.deletedDate ?? c.DeletedDate;
          const orgId = c.organizationId ?? c.OrganizationId;
          const id = c.id ?? c.Id;
          if (type !== 1 || deleted || orgId || !id || !SAFE_ID_RE.test(String(id))) continue;

          let encK = this.userEncKey;
          let macK = this.userMacKey;
          let itemKeyBuf = null;
          const rawItemKey = c.key ?? c.Key;
          if (rawItemKey) {
            itemKeyBuf = decryptToBuffer(rawItemKey, this.userEncKey, this.userMacKey);
            if (!itemKeyBuf || itemKeyBuf.length !== 64) {
              wipeBuf(itemKeyBuf);
              continue; // fail-closed on tampered item key
            }
            encK = itemKeyBuf.subarray(0, 32);
            macK = itemKeyBuf.subarray(32, 64);
          }

          try {
            const login = c.login || c.Login || {};
            const uris = login.uris || login.Uris || [];
            let validOrigin = null;
            for (const u of Array.isArray(uris) ? uris : []) {
              const rawUri = decryptString(u?.uri ?? u?.Uri, encK, macK);
              const origin = safeOriginFromUri(rawUri);
              if (origin) {
                validOrigin = origin;
                break;
              }
            }
            if (!validOrigin) continue;

            const name = decryptString(c.name ?? c.Name, encK, macK);
            const username = decryptString(login.username ?? login.Username, encK, macK);
            const password = decryptString(login.password ?? login.Password, encK, macK);
            const totp = decryptString(login.totp ?? login.Totp, encK, macK);
            // If any encrypted field failed HMAC/MAC check, skip item safely
            if (name === null || username === null || password === null) continue;

            parsed.push({
              id: String(id),
              name: name || validOrigin,
              origin: validOrigin,
              username: username || "",
              password: password || "",
              totp: totp || null,
              created_at: parseUnixSeconds(c.creationDate ?? c.CreationDate ?? c.revisionDate ?? c.RevisionDate),
            });
          } finally {
            wipeBuf(itemKeyBuf);
          }
        } catch {
          // Single malformed item never breaks the vault or host app
        }
      }

      this.items = parsed;
      this.locked = false;
      this.lastSyncAt = Date.now();
      this.lastError = "";
      this._resetLockTimer();
      return { ok: true, count: parsed.length };
    } catch (e) {
      const code = String(e?.message || "sync_failed").slice(0, 80);
      this.lastError = code;
      return { ok: false, code, error: `Sync hatasi: ${code}` };
    }
  }

  listSavedCredentials() {
    if (this.locked || !this.config.enabled) {
      return { items: [], next_cursor: null };
    }
    this._resetLockTimer();
    const items = [];
    for (const it of this.items) {
      if (!it || !it.origin || !it.id) continue;
      items.push({
        credential_id: `bw:${it.id}`,
        origin: it.origin,
        account_label: it.username || it.name || "account",
        created_at: it.created_at,
      });
    }
    return { items, next_cursor: null };
  }

  listSummary(query = "") {
    if (this.locked) return { ok: true, locked: true, items: [] };
    this._resetLockTimer();
    const q = String(query || "").trim().toLowerCase();
    const out = [];
    for (const it of this.items) {
      if (q && !(`${it.name} ${it.origin} ${it.username}`.toLowerCase().includes(q))) continue;
      out.push({
        credential_id: `bw:${it.id}`,
        id: it.id,
        name: it.name,
        origin: it.origin,
        account_label: it.username || "",
        created_at: it.created_at,
      });
    }
    return { ok: true, locked: false, items: out };
  }

  reveal(credentialId) {
    if (this.locked) return { ok: false, code: "locked", error: "Kasa kilitli." };
    const rawId = String(credentialId || "").replace(/^bw:/, "");
    if (!SAFE_ID_RE.test(rawId)) return { ok: false, code: "invalid_id", error: "Gecersiz kayit kimligi." };
    const found = this.items.find((x) => x.id === rawId);
    if (!found) return { ok: false, code: "not_found", error: "Kayit bulunamadi." };
    this._resetLockTimer();
    return {
      ok: true,
      credential_id: `bw:${found.id}`,
      name: found.name,
      origin: found.origin,
      username: found.username,
      password: found.password,
      totp: found.totp,
    };
  }

  async createItem(payload = {}) {
    try {
      if (this.locked) return { ok: false, code: "locked", error: "Kasa kilitli." };
      const origin = safeOriginFromUri(payload.origin);
      if (!origin) return { ok: false, code: "invalid_origin", error: "Gecerli http/https URL girin." };
      const name = String(payload.name || new URL(origin).hostname).trim().slice(0, 200);
      const username = String(payload.username || "").slice(0, 500);
      const password = String(payload.password || "");
      if (!password) return { ok: false, code: "missing_password", error: "Parola bos olamaz." };

      if (this.activeBackend === "cli" && this.bwBin && this.cliSession) {
        const tmpl = {
          type: 1,
          name,
          login: { username, password, uris: [{ match: null, uri: origin }] },
        };
        const b64 = Buffer.from(JSON.stringify(tmpl), "utf8").toString("base64");
        await runBwCli(this.bwBin, ["create", "item", b64, "--session", this.cliSession]);
        await this.sync();
        return { ok: true, status: this.getStatus() };
      }

      if (!this.accessToken || !this.userEncKey || !this.userMacKey) {
        return { ok: false, code: "not_authenticated", error: "Kasa kilitli." };
      }
      const urls = normalizeServerUrls(this.config.serverUrl);
      const body = {
        type: 1,
        organizationId: null,
        folderId: null,
        name: encryptString(name, this.userEncKey, this.userMacKey),
        notes: null,
        favorite: false,
        login: {
          username: encryptString(username, this.userEncKey, this.userMacKey),
          password: encryptString(password, this.userEncKey, this.userMacKey),
          totp: null,
          uris: [{ match: null, uri: encryptString(origin, this.userEncKey, this.userMacKey) }],
        },
      };
      const res = await fetchJsonWithTimeout(`${urls.apiUrl}/ciphers`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${this.accessToken}`,
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify(body),
      });
      if (!res.ok) {
        return { ok: false, code: `create_http_${res.status}`, error: `Kayit eklenemedi (HTTP ${res.status}).` };
      }
      await this.sync();
      return { ok: true, id: res.json?.id ? `bw:${res.json.id}` : null, status: this.getStatus() };
    } catch (e) {
      return { ok: false, code: "create_failed", error: String(e?.message || "create_failed").slice(0, 80) };
    }
  }

  async deleteItem(credentialId) {
    try {
      if (this.locked) return { ok: false, code: "locked", error: "Kasa kilitli." };
      const rawId = String(credentialId || "").replace(/^bw:/, "");
      if (!SAFE_ID_RE.test(rawId)) return { ok: false, code: "invalid_id", error: "Gecersiz kayit kimligi." };

      if (this.activeBackend === "cli" && this.bwBin && this.cliSession) {
        await runBwCli(this.bwBin, ["delete", "item", rawId, "--session", this.cliSession]);
        this.items = this.items.filter((x) => x.id !== rawId);
        return { ok: true, status: "deleted" };
      }

      if (!this.accessToken) return { ok: false, code: "not_authenticated", error: "Kasa kilitli." };
      const urls = normalizeServerUrls(this.config.serverUrl);
      const res = await fetchJsonWithTimeout(`${urls.apiUrl}/ciphers/${encodeURIComponent(rawId)}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${this.accessToken}`, Accept: "application/json" },
      });
      if (!res.ok && res.status !== 204) {
        return { ok: false, code: `delete_http_${res.status}`, error: `Silinemedi (HTTP ${res.status}).` };
      }
      this.items = this.items.filter((x) => x.id !== rawId);
      this._resetLockTimer();
      return { ok: true, status: "deleted" };
    } catch (e) {
      return { ok: false, code: "delete_failed", error: String(e?.message || "delete_failed").slice(0, 80) };
    }
  }

  destroy() {
    this.lock();
  }
}

module.exports = {
  BitwardenClient,
  normalizeServerUrls,
  safeOriginFromUri,
  deriveMasterKeyPbkdf2,
  deriveMasterPasswordHash,
  stretchKey,
  encryptString,
  decryptString,
  decryptToBuffer,
};
