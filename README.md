# Anything AI App Emergency Rescue & Migration Kit (v1.0)

> **Diagnostic-First Positioning (Free Dry-Run Diagnostic -> Paid Full Migration Pack):** The free CLI diagnoses lock-in routes and redacts secrets locally. Unlock the **complete automated Cloudflare Pages / Vercel migrator, 100-route archiver & zero-downtime Stripe/DNS playbook ($19)** on [itch.io](https://jintaoauto.itch.io/anything-ai-app-emergency-rescue-kit?utm_source=github&utm_medium=readme&utm_campaign=diagnostic_paywall) or book a **24–48h Done-For-You async migration ($149, zero calls)** on [Contra](https://contra.com/w/w_wa_m1lqs6cs?utm_source=github&utm_medium=readme&utm_campaign=diagnostic_paywall).


> **Dec 11, 2026**: Anything (formerly `create.xyz`) disabled its app editor.
> **Jan 4, 2027**: Hosted `.created.app` subdomains and managed backends go offline.
> **Mar 4, 2027**: Unexported code, databases, assets, and secrets are permanently deleted.

This zero-dependency Python 3.10+ toolkit audits and migrates your Anything AI web apps to **$0/mo Cloudflare Pages** or **Vercel** — without getting locked into $20+/mo Replit plans or breaking live Stripe webhooks and custom DNS.


## Free Dry-Run CLI ($0) vs. Pro Rescue Kit ($19) vs. 24h Async Migration ($149+)

| Deliverable | Free Dry-Run CLI ($0) | Pro Rescue Kit ($19) | 24h Async Migration ($149+) |
| :--- | :---: | :---: | :---: |
| **Local Browser Scanner & ZIP Audit** | Included (Zero upload) | Included | Included |
| **Auto-Scaffold to $0/mo Cloudflare Pages / Vercel** | — | **Full Automated Migrator + 100-Route Archiver** | **Done-For-You End-to-End Migration** |
| **DNS, Custom Domain & Live Stripe Webhook Cutover** | — | **Step-by-Step Zero-Downtime Playbook** | **Executed & Verified Async (Zero Calls)** |
| **Direct Link** | This MIT Repo | [Unlock $19 Pro Kit on itch.io](https://jintaoauto.itch.io/anything-ai-app-emergency-rescue-kit?utm_source=github&utm_medium=readme&utm_campaign=zero_config_sync) | [Book 24h Async Slot on Contra](https://contra.com/w/w_wa_m1lqs6cs?utm_source=github&utm_medium=readme&utm_campaign=zero_config_sync) |

## Quick Start (Free Dry-Run Diagnostic — 60 Seconds)

```bash
# Audit an export ZIP downloaded from https://anything.com/migrate
python cli/anything_dry_run_audit.py --zip samples/sample_anything_export.zip --out ./audit_out

# Or run a safe 5-page dry-run audit on your own live hosted URL
python cli/anything_dry_run_audit.py --url https://your-app.created.app --out ./audit_out
```

## Pro Full Migration & Deploy Scaffolder (`$19` Pro Kit)

```bash
# 1) Migrate an Anything export ZIP -> ready-to-deploy Cloudflare Pages / Vercel bundle
python cli/anything_pro_migrator.py --zip your_anything_export.zip --out ./migrated_bundle --project-name my-app --new-domain app.yourdomain.com

# 2) Or archive up to 100 public routes & static assets from your live .created.app site
python cli/anything_pro_migrator.py --url https://your-app.created.app --out ./live_rescue --max-pages 50 --new-domain app.yourdomain.com

# 3) Deploy straight from the generated bundle (raw .env files are auto-quarantined out of app root)
./migrated_bundle/deploy_cloudflare.ps1   # Windows (or .sh on macOS/Linux)
./migrated_bundle/deploy_vercel.ps1       # For Next.js or Vercel hosting
```

## Free Dry-Run vs Pro Migration Kit ($19) vs 24h Async Rescue ($149+)

| Feature | Free Dry-Run CLI (MIT) | Pro Migration Kit ($19) | 24h Done-For-You (Contra) |
| :--- | :---: | :---: | :---: |
| Audit `.created.app` lock-in refs & API endpoints | Yes | Yes | Yes |
| Redacted `.env` key inventory (zero secret leaks) | Yes | Yes | Yes |
| 100-Route live public frontend + asset archiver | — | **Yes** | **Yes** |
| Auto-rewrite `.created.app` -> `--new-domain` | — | **Yes** | **Yes** |
| Auto-generate `wrangler.toml`, `_redirects`, `vercel.json`, deploy scripts | — | **Yes** | **Yes** |
| Zero-Downtime DNS + Stripe Webhook Cutover Runbook & CSV | — | **Yes** | **Yes** |
| Hands-off async text + Loom migration & verification | — | — | **Yes ($149–$249)** |

- **Download Pro Kit ($19 one-time)**: `https://jintaoauto.itch.io/anything-ai-app-emergency-rescue-kit`
- **Book 24h Async Rescue (0% platform escrow fee, zero calls)**: `https://contra.com/w_wa_m1lqs6cs/work?r=w_wa_m1lqs6cs`
- **Full Anything Alternatives & Monthly Cost Breakdown (Replit vs Lovable vs Bolt vs Cloudflare/Vercel)**: `https://qibalancemeditation.com/articles/anything-ai-app-builder-alternative-migration-cost-guide-20261211/`

## Security & Scope Boundaries

- Designed strictly for **your own exported ZIPs (`anything.com/migrate`) or publicly accessible frontend URLs you own**.
- Enforces strict SSRF protection (blocks loopback, RFC1918 private, link-local `169.254.169.254`, CGNAT `100.64.0.0/10`, non-HTTP schemes, and cross-origin redirects), Zip-Slip protection, Windows reserved device name protection (`CON/PRN/AUX/NUL`), CSV formula neutralization, and secret redaction.
- Never bypasses authentication, paywalls, or private server databases.
