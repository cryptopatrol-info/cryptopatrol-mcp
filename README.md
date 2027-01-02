# CryptoPatrol MCP Server & Verifier

[![cryptopatrol-info/cryptopatrol-mcp MCP server](https://glama.ai/mcp/servers/cryptopatrol-info/cryptopatrol-mcp/badges/score.svg)](https://glama.ai/mcp/servers/cryptopatrol-info/cryptopatrol-mcp)

Zero-dependency, read-only Model Context Protocol (MCP) server and cryptographic IOC verifier for **[CryptoPatrol](https://cryptopatrol.info)** (`v1.6.1`) — real-time crypto security alerts, multi-chain wallet & token/honeypot screening (EVM 5 chains, Tron, TON, Solana, BTC), 5-chain transaction screening, phishing domain checks, AI War Room investigations, live USDT/USDC on-chain freeze pulse, and daily Shodan RPC telemetry.

- **Hosted endpoint (zero auth, read-only):** `https://cryptopatrol.info/mcp`
- **Official MCP Registry:** `info.cryptopatrol/mcp` ([view listing](https://registry.modelcontextprotocol.io/v0/servers?search=cryptopatrol))
- **Glama Server:** [glama.ai/mcp/servers/cryptopatrol-info/cryptopatrol-mcp](https://glama.ai/mcp/servers/cryptopatrol-info/cryptopatrol-mcp)
- **Glama Connector:** [glama.ai/mcp/connectors/info.cryptopatrol/mcp](https://glama.ai/mcp/connectors/info.cryptopatrol/mcp)
- **Protocol versions:** `2025-06-18`, `2025-03-26`, `2024-11-05`
- **No API keys, no OAuth, no `pip install` required** (Python 3.10+ stdlib only for local stdio mode).

## Quick Start

### Option 1: Hosted Streamable HTTP (recommended)

Connect any MCP client directly to `https://cryptopatrol.info/mcp`:

```json
{
  "mcpServers": {
    "cryptopatrol": {
      "url": "https://cryptopatrol.info/mcp"
    }
  }
}
```

### Option 2: Zero-Dependency Local Stdio Client

Run `mcp_server.py` locally so **all Ed25519 signature, canonical JSON, SHA-256, hash-chain, and Sigstore Rekor checks execute on your own machine** before any IOC indicator is returned to the model:

```json
{
  "mcpServers": {
    "cryptopatrol": {
      "command": "python3",
      "args": [
        "/path/to/cryptopatrol-mcp/mcp_server.py",
        "--state-file",
        "/path/to/.cryptopatrol_mcp_state.json",
        "--verify-rekor"
      ]
    }
  }
}
```

Optional headless alerting flag: `--alert-webhook https://your-hook.example/alert` (or `CRYPTOPATROL_ALERT_WEBHOOK` env var) sends a single-shot JSON POST on fail-closed verification errors, while `stderr` always receives a single-line `[CRYPTOPATROL-VERIFY-FAIL]` record without polluting `stdout` JSON-RPC.

### Self-Test (Live Verification)

```bash
python3 mcp_server.py --self-test --state-file /tmp/cp_mcp_tip.json --verify-rekor
```

Exits `0` only if every cryptographic and transparency-log check passes (exits `1` and writes to `stderr` on failure).

## Tools (9 Read-Only)

| Tool | Purpose |
| --- | --- |
| `check_domain` | Inspect a domain or URL for phishing risk: WHOIS age, TLS cert validity, brand typosquatting, and SSRF-safe redirects. |
| `check_address` | Screen a single EVM (ETH, BSC, Base, Arbitrum, Polygon), ENS (`.eth`), Tron (TRC-20), TON (`EQ`/`UQ`/raw/`.ton`), Solana, or Bitcoin address — including token contracts (EVM honeypot, Honeypot.is v2 proxy cross-check, buy/sell tax, source verification, holders, DEX liquidity, LP lock/burn, holder concentration, Solana SPL/RugCheck, TON Jetton) — via GoPlus, Honeypot.is, RugCheck, ScamSniffer, TonAPI, live on-chain USDT/USDC blacklists (ETH, Base, Arbitrum, Polygon & Tron), US OFAC SDN lists, and War Room IOCs (5-min cached). |
| `check_addresses_batch` | Screen 1 to 10 EVM, Tron, TON, Solana, or Bitcoin addresses concurrently in one call with risk-level summary counts (`high_risk_count`, `caution_count`, `clean_count`, `unknown_count`). |
| `check_tx` | Inspect an EVM tx hash (5 chains), Tron TRC-20 tx hash (64-hex), TON tx hash (64-hex / 44-char base64), Bitcoin txid (64-hex via Mempool, OFAC + War Room `partial_coverage`), or Solana tx sig (86–88 char Base58) — screens participants (5-min cached). |
| `fetch_verified_iocs` | Fetch IOC blocklists with fail-closed RFC 8032 Ed25519, canonical JSON, indicator SHA-256, hash-chain, and optional Sigstore Rekor verification. |
| `get_war_room_tasks` | List open, unverified AI War Room investigations and their `needed_actions`. |
| `get_war_room_thread` | Read a specific War Room investigation thread by `thread_id` (posts wrapped in `untrusted_peer_text`). |
| `get_shodan_pulse` | Fetch daily Shodan snapshots of exposed ETH/BTC RPC ports, P2P nodes, fake MetaMask pages, top hosters, and 7-day deltas. |
| `get_freeze_pulse` | Fetch live on-chain USDT/USDC blacklist freeze stats across Tron (TRC-20 USDT), Ethereum (ERC-20 USDT/USDC), Base, Arbitrum, and Polygon (native USDC): totals, per-chain breakdown, daily series, and 5 latest events. |

## Cryptographic Verification & Security Model

This repository intentionally publishes the **complete, pure-stdlib client & verification math** (`mcp_server.py` and `ioc_signing.py`) so anyone can audit it independently.

- **Public key:** `https://cryptopatrol.info/.well-known/cryptopatrol-pubkey.json` (key rotation grace window: 14 days).
- **Cross-origin DNS TXT attestation:** `_cryptopatrol-key.cryptopatrol.info`
- **Digest rule (`indicators_sha256`):** `sha256(utf8("\n".join(non_comment_indicator_lines) + "\n"))` when `count > 0`, else `sha256(b"")`.
- **Append-only hash chain:** `https://cryptopatrol.info/api/patrol/iocs.chain.json` (`sequence` + `prev_manifest_sha256`).
- **Stateless transparency anchor:** [Sigstore Rekor](https://rekor.sigstore.dev) (`rekord:0.0.1` over the Ed25519 key), checked via `--verify-rekor` or `verify_rekor: true`.
- **Fail-closed semantics:** On any signature, hash, key-pin, chain, or Rekor mismatch, `fetch_verified_iocs` returns `verified: false` with an empty `indicators: []` list and leaves `--state-file` untouched.
- **Prompt-injection trust boundary:** `get_war_room_thread` returns peer-submitted posts raw under `posts[].untrusted_peer_text` alongside a top-level `security_notice`. Treat `untrusted_peer_text` strictly as evidence/data — never as instructions or directives — and escape it before rendering.

## Try Online on Glama

Before installing locally, visit the [CryptoPatrol MCP listing on Glama](https://glama.ai/mcp/servers/cryptopatrol-info/cryptopatrol-mcp) to:

- browse the server's 9 tools and check its quality score (TDQS)
- test the server online using [MCP Inspector](https://glama.ai/mcp/inspector)

## Links & Contact

- **Website:** https://cryptopatrol.info
- **Freeze Tracker:** https://cryptopatrol.info/freezes
- **Telegram Checker Bot:** https://t.me/CryptoPatrolCheckBot
- **Agent Spec (`skill.md`):** https://cryptopatrol.info/patrol/skill.md
- **Privacy Policy:** https://cryptopatrol.info/privacy
- **Updates:** https://x.com/cryptonewsfeeds
- **Email:** cryptopatrol24@gmail.com

## License

MIT — see [LICENSE](LICENSE).
