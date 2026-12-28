"use strict";

// Pure renderer script injected by diag_mod.js (uses textContent everywhere -> zero XSS risk).
const RENDERER_BW_UI = `(() => {
  if (window.__dotBwInstalled) return "already";
  if (!window.dotBitwarden || typeof window.dotBitwarden.call !== "function") return "no_bridge";
  window.__dotBwInstalled = true;

  const bwCall = async (op, payload) => {
    try {
      const r = await window.dotBitwarden.call(op, payload);
      return r && typeof r === "object" ? r : { ok: false, error: "invalid_ipc_response" };
    } catch (e) {
      return { ok: false, error: String((e && e.message) || e || "ipc_error") };
    }
  };

  let st = { state: "disconnected", locked: true, defaultManager: "chatgpt", serverUrl: "https://vault.bitwarden.com", email: "", itemCount: 0, lastError: "", bwCliAvailable: false };
  let items = [];
  let formOpen = false;
  let addOpen = false;
  let twoFaOpen = false;
  let busy = false;
  let msg = "";
  let msgIsErr = false;
  let revealed = new Map();
  let confirmDelId = null;
  let searchQuery = "";
  let clipTimer = null;
  let lastSearchInput = null;

  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const k of Object.keys(attrs)) {
        if (k === "style") node.setAttribute("style", attrs[k]);
        else if (k === "text") node.textContent = attrs[k];
        else if (k === "on") {
          for (const ev of Object.keys(attrs.on)) node.addEventListener(ev, attrs.on[ev]);
        } else if (attrs[k] !== undefined && attrs[k] !== null) {
          node.setAttribute(k, String(attrs[k]));
        }
      }
    }
    if (Array.isArray(children)) {
      for (const c of children) if (c) node.appendChild(c);
    }
    return node;
  }

  function makeShieldIcon() {
    const ns = "http://www.w3.org/2000/svg";
    const wrap = el("div", {
      style: "width:32px;height:32px;border-radius:8px;background:#175ddc;display:flex;align-items:center;justify-content:center;flex-shrink:0;",
    });
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("width", "18");
    svg.setAttribute("height", "18");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    const p1 = document.createElementNS(ns, "path");
    p1.setAttribute("d", "M12 2L4 5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5l-8-3zm0 2.18l6 2.25v4.66c0 4.08-2.55 7.91-6 8.95V4.18z");
    p1.setAttribute("fill", "#ffffff");
    svg.appendChild(p1);
    wrap.appendChild(svg);
    return wrap;
  }

  function makeBtn(label, opts = {}) {
    const danger = opts.danger;
    const primary = opts.primary;
    const bg = primary ? "#175ddc" : danger ? "rgba(239,68,68,0.18)" : "rgba(255,255,255,0.06)";
    const border = primary ? "#175ddc" : danger ? "rgba(239,68,68,0.45)" : "rgba(255,255,255,0.12)";
    const color = danger ? "#fca5a5" : "#f4f4f5";
    return el("button", {
      type: "button",
      disabled: opts.disabled ? "" : null,
      text: label,
      style: "font-size:12px;font-weight:500;line-height:1;padding:6px 10px;border-radius:999px;cursor:pointer;white-space:nowrap;color:" + color + ";background:" + bg + ";border:1px solid " + border + ";" + (opts.disabled ? "opacity:0.5;cursor:default;" : ""),
      on: opts.onClick ? { click: (ev) => { ev.stopPropagation(); opts.onClick(ev); } } : {},
    });
  }

  function makeInput(placeholder, type, value) {
    const inp = el("input", {
      type: type || "text",
      placeholder: placeholder || "",
      autocomplete: "off",
      spellcheck: "false",
      style: "width:100%;box-sizing:border-box;font-size:12px;padding:7px 9px;border-radius:8px;background:rgba(0,0,0,0.28);border:1px solid rgba(255,255,255,0.14);color:#f4f4f5;outline:none;",
    });
    if (value) inp.value = value;
    return inp;
  }

  async function refreshState() {
    const r = await bwCall("status");
    if (r.ok) {
      st = r;
      if (!st.locked) {
        const lr = await bwCall("list", { query: searchQuery });
        items = lr.ok && Array.isArray(lr.items) ? lr.items : [];
      } else {
        items = [];
        revealed.clear();
      }
    }
    renderIfOpen();
  }

  function copyWithAutoClear(text) {
    try {
      navigator.clipboard?.writeText(String(text || ""));
      if (clipTimer) clearTimeout(clipTimer);
      clipTimer = setTimeout(() => {
        try { navigator.clipboard?.writeText(""); } catch {}
      }, 20000);
    } catch {}
  }

  function findPasswordsDialog() {
    const dlgs = document.querySelectorAll("[role=dialog]");
    for (const d of dlgs) {
      const t = d.textContent || "";
      if (t.includes("Default password manager") && t.includes("1Password") && t.includes("Saved passwords")) {
        return d;
      }
    }
    return null;
  }

  function findAnchorContainer(dlg) {
    // Walk up from the "1Password" button/card row to the enclosing rounded box that holds Default password manager + 1Password
    const walker = document.createTreeWalker(dlg, NodeFilter.SHOW_TEXT);
    let node;
    while ((node = walker.nextNode())) {
      if ((node.nodeValue || "").trim() === "1Password") {
        let cur = node.parentElement;
        for (let i = 0; i < 8 && cur && cur !== dlg; i++) {
          const txt = cur.textContent || "";
          if (txt.includes("Default password manager") && txt.includes("1Password") && !txt.includes("Saved passwords")) {
            return cur;
          }
          cur = cur.parentElement;
        }
      }
    }
    // Fallback: look for parent of "Default password manager" label block
    const walker2 = document.createTreeWalker(dlg, NodeFilter.SHOW_TEXT);
    while ((node = walker2.nextNode())) {
      if ((node.nodeValue || "").trim() === "Default password manager") {
        let cur = node.parentElement;
        for (let i = 0; i < 6 && cur && cur !== dlg; i++) {
          if (cur.children && cur.children.length >= 2) return cur;
          cur = cur.parentElement;
        }
      }
    }
    return null;
  }

  function buildCard() {
    const card = el("div", {
      id: "dot-bw-card",
      style: "margin-top:8px;padding:10px 0 0;border-top:1px solid rgba(255,255,255,0.09);font-family:inherit;",
    });

    const isUnlocked = st.state === "unlocked" && !st.locked;
    const isLocked = st.state === "locked";
    const statusText = isUnlocked
      ? ("Unlocked · " + st.itemCount)
      : isLocked
      ? "Locked"
      : "Ready";
    const statusColor = isUnlocked ? "#86efac" : isLocked ? "#fde68a" : "#a1a1aa";
    const statusBg = isUnlocked ? "rgba(34,197,94,0.16)" : isLocked ? "rgba(245,158,11,0.16)" : "rgba(255,255,255,0.06)";

    const desc = isUnlocked
      ? (st.serverUrl + (st.email ? " · " + st.email : ""))
      : isLocked
      ? ("Locked · " + (st.email || st.serverUrl))
      : "Bitwarden Cloud or Vaultwarden";

    const actions = el("div", { style: "display:flex;gap:6px;flex-wrap:" + (isUnlocked ? "wrap" : "nowrap") + ";align-items:center;flex-shrink:0;" + (isUnlocked ? "justify-content:flex-end;" : "") });
    if (!isUnlocked) {
      actions.appendChild(makeBtn(isLocked ? "Unlock" : "Set up", {
        primary: true,
        disabled: busy,
        onClick: () => { formOpen = !formOpen; msg = ""; renderIfOpen(); },
      }));
      if (isLocked) {
        actions.appendChild(makeBtn("Disconnect", {
          danger: true,
          disabled: busy,
          onClick: async () => {
            busy = true; msg = "";
            const r = await bwCall("disconnect");
            busy = false;
            formOpen = false;
            if (r.ok && r.status) st = r.status;
            items = [];
            renderIfOpen();
          },
        }));
      }
    } else {
      actions.appendChild(makeBtn(addOpen ? "Close" : "+ Add", {
        disabled: busy,
        onClick: () => { addOpen = !addOpen; msg = ""; renderIfOpen(); },
      }));
      actions.appendChild(makeBtn("Sync", {
        disabled: busy,
        onClick: async () => {
          busy = true; msg = "Syncing..."; msgIsErr = false; renderIfOpen();
          const r = await bwCall("sync");
          busy = false;
          if (!r.ok) { msg = r.error || "Sync failed"; msgIsErr = true; }
          else { msg = "Synced " + (r.count || 0) + " items"; msgIsErr = false; }
          await refreshState();
        },
      }));
      actions.appendChild(makeBtn("Lock", {
        disabled: busy,
        onClick: async () => {
          await bwCall("lock");
          revealed.clear();
          items = [];
          addOpen = false;
          confirmDelId = null;
          msg = "Vault locked";
          msgIsErr = false;
          await refreshState();
        },
      }));
    }
    if (st.defaultManager !== "bitwarden") {
      actions.appendChild(makeBtn("Default", {
        disabled: busy,
        onClick: async () => {
          const r = await bwCall("set_default", { manager: "bitwarden" });
          if (r.ok && r.status) st = r.status;
          msg = "Bitwarden set as default"; msgIsErr = false;
          renderIfOpen();
        },
      }));
    } else if (!isUnlocked) {
      actions.appendChild(makeBtn("Default ✓", {
        disabled: true,
      }));
    }

    const headRow = isUnlocked
      ? el("div", { style: "display:flex;flex-direction:column;gap:8px;" }, [
          el("div", { style: "display:flex;align-items:center;gap:10px;" }, [
            makeShieldIcon(),
            el("div", { style: "flex:1;min-width:0;" }, [
              el("div", { style: "display:flex;align-items:center;gap:6px;flex-wrap:wrap;" }, [
                el("span", { text: "Bitwarden", style: "font-size:13px;font-weight:600;color:#f4f4f5;" }),
                el("span", {
                  text: statusText,
                  style: "font-size:10px;font-weight:600;padding:1px 6px;border-radius:999px;color:" + statusColor + ";background:" + statusBg + ";white-space:nowrap;",
                }),
                st.defaultManager === "bitwarden" ? el("span", {
                  id: "dot-bw-default-badge",
                  text: "Default",
                  style: "font-size:10px;font-weight:600;padding:1px 6px;border-radius:999px;color:#bfdbfe;background:rgba(23,93,220,0.28);border:1px solid rgba(96,165,250,0.45);white-space:nowrap;",
                }) : null,
              ]),
              el("div", { text: desc, style: "font-size:11px;color:#a1a1aa;margin-top:2px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" }),
            ]),
          ]),
          actions,
        ])
      : el("div", { style: "display:flex;align-items:center;gap:10px;" }, [
          makeShieldIcon(),
          el("div", { style: "flex:1;min-width:0;" }, [
            el("div", { style: "display:flex;align-items:center;gap:6px;flex-wrap:wrap;" }, [
              el("span", { text: "Bitwarden", style: "font-size:13px;font-weight:600;color:#f4f4f5;" }),
              el("span", {
                text: statusText,
                style: "font-size:10px;font-weight:600;padding:1px 6px;border-radius:999px;color:" + statusColor + ";background:" + statusBg + ";white-space:nowrap;",
              }),
              st.defaultManager === "bitwarden" ? el("span", {
                id: "dot-bw-default-badge",
                text: "Default",
                style: "font-size:10px;font-weight:600;padding:1px 6px;border-radius:999px;color:#bfdbfe;background:rgba(23,93,220,0.28);border:1px solid rgba(96,165,250,0.45);white-space:nowrap;",
              }) : null,
            ]),
            el("div", { text: desc, style: "font-size:11px;color:#a1a1aa;margin-top:2px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" }),
          ]),
          actions,
        ]);
    card.appendChild(headRow);

    if (msg && msg !== "Unlocked") {
      card.appendChild(el("div", {
        text: msg,
        style: "margin-top:8px;font-size:11px;padding:6px 8px;border-radius:6px;background:" + (msgIsErr ? "rgba(239,68,68,0.14)" : "rgba(34,197,94,0.12)") + ";color:" + (msgIsErr ? "#fca5a5" : "#bbf7d0") + ";",
      }));
    }

    if (formOpen && !isUnlocked) {
      const serverInp = makeInput("https://vault.bitwarden.com (or Vaultwarden)", "url", st.serverUrl || "https://vault.bitwarden.com");
      const emailInp = makeInput("you@example.com", "email", st.email || "");
      const pwInp = makeInput("Master password (RAM only)", "password", "");
      const tfaInp = makeInput("2FA TOTP code (optional)", "text", "");
      const form = el("form", {
        style: "margin-top:10px;display:flex;flex-direction:column;gap:6px;padding:10px;border-radius:10px;background:rgba(0,0,0,0.22);border:1px solid rgba(255,255,255,0.08);",
        on: {
          submit: async (ev) => {
            ev.preventDefault();
            if (busy) return;
            const payload = {
              serverUrl: serverInp.value.trim(),
              email: emailInp.value.trim(),
              masterPassword: pwInp.value,
              twoFactorToken: tfaInp.value.trim() || undefined,
            };
            pwInp.value = "";
            tfaInp.value = "";
            busy = true;
            msg = "Unlocking...";
            msgIsErr = false;
            renderIfOpen();
            const r = await bwCall("unlock", payload);
            payload.masterPassword = "";
            busy = false;
            if (!r.ok) {
              const sr = await bwCall("status");
              if (sr.ok) st = sr;
              msg = r.error || r.code || "Unlock failed";
              msgIsErr = true;
              renderIfOpen();
              return;
            }
            formOpen = false;
            msg = "Unlocked";
            msgIsErr = false;
            await refreshState();
          },
        },
      }, [
        serverInp,
        emailInp,
        pwInp,
        twoFaOpen ? tfaInp : null,
        el("div", { style: "display:flex;gap:6px;align-items:center;justify-content:space-between;margin-top:2px;" }, [
          makeBtn(twoFaOpen ? "Hide 2FA" : "+ 2FA code", { onClick: () => { twoFaOpen = !twoFaOpen; renderIfOpen(); } }),
          el("div", { style: "display:flex;gap:6px;" }, [
            makeBtn("Cancel", { onClick: () => { pwInp.value = ""; formOpen = false; msg = ""; renderIfOpen(); } }),
            el("button", {
              type: "submit",
              text: busy ? "..." : "Unlock",
              disabled: busy ? "" : null,
              style: "font-size:12px;font-weight:500;line-height:1;padding:7px 12px;border-radius:999px;cursor:pointer;color:#fff;background:#175ddc;border:1px solid #175ddc;",
            }),
          ]),
        ]),
      ]);
      card.appendChild(form);
    }

    if (addOpen && isUnlocked) {
      const nameInp = makeInput("Name (e.g. GitHub)", "text", "");
      const urlInp = makeInput("https://example.com", "url", "");
      const userInp = makeInput("Username / email", "text", "");
      const passInp = makeInput("Password", "password", "");
      const addForm = el("form", {
        style: "margin-top:10px;display:flex;flex-direction:column;gap:6px;padding:10px;border-radius:10px;background:rgba(0,0,0,0.22);border:1px solid rgba(255,255,255,0.08);",
        on: {
          submit: async (ev) => {
            ev.preventDefault();
            if (busy) return;
            const payload = {
              name: nameInp.value.trim(),
              origin: urlInp.value.trim(),
              username: userInp.value.trim(),
              password: passInp.value,
            };
            passInp.value = "";
            busy = true;
            const r = await bwCall("create", payload);
            payload.password = "";
            busy = false;
            if (!r.ok) { msg = r.error || "Create failed"; msgIsErr = true; renderIfOpen(); return; }
            addOpen = false;
            msg = "Item saved to Bitwarden"; msgIsErr = false;
            await refreshState();
          },
        },
      }, [
        nameInp, urlInp, userInp, passInp,
        el("div", { style: "display:flex;gap:6px;justify-content:flex-end;" }, [
          makeBtn("Cancel", { onClick: () => { addOpen = false; renderIfOpen(); } }),
          el("button", {
            type: "submit",
            text: "Save",
            style: "font-size:12px;font-weight:500;line-height:1;padding:7px 12px;border-radius:999px;cursor:pointer;color:#fff;background:#175ddc;border:1px solid #175ddc;",
          }),
        ]),
      ]);
      card.appendChild(addForm);
    }

    if (isUnlocked) {
      const listWrap = el("div", {
        id: "dot-bw-list",
        style: "margin-top:10px;max-height:180px;overflow-y:auto;display:flex;flex-direction:column;gap:6px;",
      });
      if (!items.length) {
        listWrap.appendChild(el("div", {
          text: searchQuery ? "No matching Bitwarden logins" : "No login items with valid http/https URL",
          style: "font-size:11px;color:#71717a;padding:6px 2px;",
        }));
      } else {
        for (const it of items) {
          const rev = revealed.get(it.credential_id);
          const row = el("div", {
            style: "padding:7px 9px;border-radius:8px;background:rgba(255,255,255,0.04);border:1px solid rgba(255,255,255,0.08);display:flex;flex-direction:column;gap:4px;",
          }, [
            el("div", { style: "display:flex;align-items:center;justify-content:space-between;gap:8px;" }, [
              el("div", { style: "min-width:0;flex:1;" }, [
                el("div", { text: it.name || it.origin, style: "font-size:12px;font-weight:600;color:#f4f4f5;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" }),
                el("div", { text: (it.account_label ? it.account_label + " · " : "") + it.origin, style: "font-size:11px;color:#a1a1aa;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" }),
              ]),
              el("div", { style: "display:flex;gap:4px;flex-shrink:0;" }, [
                makeBtn(rev ? "Hide" : "Show", {
                  onClick: async () => {
                    if (revealed.has(it.credential_id)) {
                      revealed.delete(it.credential_id);
                      renderIfOpen();
                      return;
                    }
                    const r = await bwCall("reveal", { credentialId: it.credential_id });
                    if (r.ok) {
                      revealed.set(it.credential_id, r);
                    } else {
                      msg = r.error || "Reveal failed"; msgIsErr = true;
                    }
                    renderIfOpen();
                  },
                }),
                makeBtn("Copy", {
                  onClick: async () => {
                    const r = await bwCall("reveal", { credentialId: it.credential_id });
                    if (r.ok) {
                      copyWithAutoClear(r.password);
                      msg = "Password copied (auto-clears in 20s)"; msgIsErr = false;
                    } else {
                      msg = r.error || "Copy failed"; msgIsErr = true;
                    }
                    renderIfOpen();
                  },
                }),
                makeBtn(confirmDelId === it.credential_id ? "Confirm?" : "Del", {
                  danger: confirmDelId === it.credential_id,
                  onClick: async () => {
                    if (confirmDelId !== it.credential_id) {
                      confirmDelId = it.credential_id;
                      renderIfOpen();
                      return;
                    }
                    confirmDelId = null;
                    const r = await bwCall("delete", { credentialId: it.credential_id });
                    if (!r.ok) { msg = r.error || "Delete failed"; msgIsErr = true; }
                    else { msg = "Deleted"; msgIsErr = false; }
                    await refreshState();
                  },
                }),
              ]),
            ]),
            rev ? el("div", {
              text: "User: " + (rev.username || "-") + " | Pass: " + (rev.password || "-"),
              style: "font-size:11px;font-family:monospace;color:#d4d4d8;background:rgba(0,0,0,0.35);padding:4px 6px;border-radius:6px;word-break:break-all;user-select:text;",
            }) : null,
          ]);
          listWrap.appendChild(row);
        }
      }
      card.appendChild(listWrap);
    }

    return card;
  }

  function injectDropdownOption() {
    const menus = document.querySelectorAll("[role=menu], [role=listbox]");
    for (const m of menus) {
      const t = m.textContent || "";
      if (!t.includes("ChatGPT Passwords") || !t.includes("1Password")) continue;
      if (m.querySelector("#dot-bw-menuitem")) continue;
      const sample = m.querySelector("[role=menuitem], [role=menuitemradio], [role=option]");
      const item = el("div", {
        id: "dot-bw-menuitem",
        role: sample ? sample.getAttribute("role") : "menuitem",
        tabindex: "0",
        class: sample ? sample.className : null,
        style: sample ? "cursor:pointer;display:flex;align-items:center;justify-content:space-between;" : "display:flex;align-items:center;justify-content:space-between;gap:8px;padding:8px 12px;font-size:13px;border-radius:8px;cursor:pointer;color:#f4f4f5;",
        on: {
          mouseenter: (ev) => { ev.currentTarget.style.background = "rgba(255,255,255,0.08)"; },
          mouseleave: (ev) => { ev.currentTarget.style.background = "transparent"; },
          click: async (ev) => {
            ev.stopPropagation();
            const r = await bwCall("set_default", { manager: "bitwarden" });
            if (r.ok && r.status) st = r.status;
            document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
            msg = "Bitwarden set as default"; msgIsErr = false;
            renderIfOpen();
          },
        },
      }, [
        el("span", { text: "Bitwarden" }),
        st.defaultManager === "bitwarden" ? el("span", { text: "✓", style: "font-size:13px;color:#93c5fd;" }) : null,
      ]);
      m.appendChild(item);
    }
  }

  function bindSearchBox(dlg) {
    const inp = dlg.querySelector("input[placeholder*='Search passwords']");
    if (inp && inp !== lastSearchInput) {
      lastSearchInput = inp;
      inp.addEventListener("input", () => {
        searchQuery = inp.value || "";
        if (!st.locked) refreshState();
      });
    }
  }

  function renderIfOpen() {
    try {
      const dlg = findPasswordsDialog();
      if (!dlg) {
        if (revealed.size > 0) revealed.clear();
        return;
      }
      bindSearchBox(dlg);
      injectDropdownOption();
      const anchor = findAnchorContainer(dlg);
      if (!anchor) return;
      const old = dlg.querySelector("#dot-bw-card");
      const next = buildCard();
      if (old) old.replaceWith(next);
      else anchor.appendChild(next);
    } catch {}
  }

  let rafPending = false;
  const schedule = () => {
    if (rafPending) return;
    rafPending = true;
    requestAnimationFrame(() => {
      rafPending = false;
      try {
        const dlg = findPasswordsDialog();
        if (dlg) {
          bindSearchBox(dlg);
          injectDropdownOption();
          if (!dlg.querySelector("#dot-bw-card")) {
            refreshState();
          }
        } else if (revealed.size > 0) {
          revealed.clear();
        }
      } catch {}
    });
  };

  try {
    const mo = new MutationObserver(schedule);
    mo.observe(document.documentElement, { childList: true, subtree: true });
  } catch {}
  refreshState();
  return "ok";
})();`;

module.exports = { RENDERER_BW_UI };
