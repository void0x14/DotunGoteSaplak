# DotunGoteSaplak

ChatGPT Desktop (`26.1218.51550`, Linux) + `uacdob Dot` için yerel gözlem, çıkış prompt filtresi, Code Review `gh` birincil köprüsü, otomatik GitHub Release aracı ve sertleştirilmiş kural seti.

## Bileşenler

| Yol | Ne yapar |
| --- | --- |
| `daemon/dot_diagd.zig` | Sıfır heap / sıfır libc, sabit arena Zig ring daemon (`256` slot, `262,144` bit ring, `96–128 KiB` `VmRSS`, `MemoryMax=4M`, Unix `~/.local/state/chatgpt-diag.sock`, proxy `127.0.0.1:18443`) |
| `daemon/dot-diagd.service` | `systemd --user` servis tanımı (`%h/.local/bin/dot-diagd serve`) |
| `client/diag_mod.js` | `app.asar` `.vite/build/browser-mod/diag/index.js` modülü: renderer `fetch`/`XHR`/`PerformanceObserver` + `electron.net.fetch` kancası, `chatgpt-diag-ui.sock` RPC, yerel `gh api graphql` birincil kaynağı (`gh-pr-search`, `searches`, `review-metadata`, `summaries`) ve çıkış gövdesinden `11` yasaklı kısıt kalıbını temizleyen `stripOutboundBody` |
| `bin/dot-auto-release` | POSIX `sh` (`0 B` boşta RAM): Actions artifact ZIP'ini indirir, GitHub `digest` SHA-256 doğrulamasını yapar, idempotent `gh release create` çalıştırır |
| `patches/browser-mod-index-hook.diff` | `browser-mod/index.js` içine eklenen 1 satırlık `initDiag` çağrısı |
| `templates/dot-custom-instructions.md` | Dot bulut `Custom instructions` (1–12) |
| `templates/mcp-server-instructions.txt` | `unified-computer-use` `.mcp.json` `NODE_REPL_TOOL_OVERRIDES.server_instructions` metni |
| `templates/codex-config-snippet.toml` | `~/.codex/config.toml` için temiz `[agents]` + `shell_environment_policy` parçası (API anahtarı içermez) |

## Canlı Doğrulanan Ölçümler

- `dot-diagd`: `VmRSS: 120 kB` (`983,040` bit = `0.117 MiB`), `VmPeak: 624 kB`; `selftest`: `slot_bits=1024 ring_bits=262144 hdr_bits=80 padding_bits=0`.
- `Code Review`: `GH_PRI:7`, `RM_GH_PRI:7`, `SUM_GH_PRI:7` (`7/7` gerçek açık PR, `PR status unavailable` ve `Couldn’t load pull requests` yok).
- Çıkış prompt filtresi: `POST /backend-api/messaging/rooms/.../messages` üzerinde `STRIP_OK:2` (`strip_hits: 2`), yasaklı ifadeler sunucuya gitmeden silindi.
- Sıfır ipuçlu Dot testi: `uacdob Dot`, `6.3 Astra Ultra` alt ajanına **0/11** yasaklı kalıpla görev verdi, yerel `gh` + `dot-auto-release` seçti ve `void0x14/ticketbooth` `dev-d607d1b` sürümünü kendi başına `Latest` yaptı (SHA-256 `05a6a4c7bbbb6fb278b1d51d7eb73466614e47db83e83d3d27007eda416ec8fc`).

## Kurulum

```sh
zig build-exe daemon/dot_diagd.zig -OReleaseFast -mcpu=native -fsingle-threaded -fstrip -femit-bin="$HOME/.local/bin/dot-diagd"
install -m 755 bin/dot-auto-release "$HOME/.local/bin/dot-auto-release"
install -m 644 daemon/dot-diagd.service "$HOME/.config/systemd/user/dot-diagd.service"
systemctl --user daemon-reload && systemctl --user enable --now dot-diagd.service
```

`client/diag_mod.js` dosyasını ChatGPT Desktop `app.asar` içine `.vite/build/browser-mod/diag/index.js` olarak yerleştirin, `patches/browser-mod-index-hook.diff` satırını ekleyin ve ASAR `integrity` SHA-256 bloklarını güncelleyin.

## Bilinen Sınır

OpenAI bulutu içindeki `Dot → 6.3 Astra Ultra` sunucu-sunucu mesajları istemciden geçmez; yerel `stripOutboundBody` yalnız istemciden çıkan `POST`/`PUT`/`PATCH` gövdelerini temizler. Bulut içi görev metni `templates/dot-custom-instructions.md` ve `templates/mcp-server-instructions.txt` ile yönlendirilir.
