<div align="center">

# Workers & Snippets deploy VLESS + trojan

[中文](README.md) | **English**

Telegram Discussion & Feedback Group: https://t.me/eooceu

High-performance VLESS+trojan proxy service based on Cloudflare Workers

</div>

## Features

- 🚀 High-performance proxy based on Cloudflare Workers
- 🌐 Support vless + trojan
- 🔐 Password-protected homepage access
- 📱 Support for multiple clients (v2rayN, shadowrocket, loon, karing, clash, sing-box, Surge, etc.)
- 🌐 Automatic failover and load balancing
- 📊 Real-time connection testing and status monitoring
- 🎨 Modern responsive interface

## Environment Variables

### Required Variables

| Variable | Description | Default | Example |
|----------|-------------|---------|---------|
| `PASSWORD` | Homepage access password | `123456` | `your_web_password` |

### Optional Variables

| Variable | Description | Default | Example |
|----------|-------------|---------|---------|
| `UUID` / `AUTH` / `uuid` | User UUID | `5dc15e15-f285-4a9d-959b-0e4fbdd77b63` | `your-uuid-here` |
| `PROXYIP` / `proxyip` / `proxyIP` | Proxy server IP list | `13.230.34.30` | `ip1,ip2,ip3` |
| `SUB_PATH` / `subpath` | Subscription path | Current UUID | `sub` |
| `DISABLE_TROJAN` / `CLOSE_TROJAN` | disable trojan, set true disable, false enble | `false` | Default setting enabled|

## Deployment Steps

### Method 1: Via Cloudflare Dashboard

1. **Login to Cloudflare Dashboard**
   - Visit [Cloudflare Dashboard](https://dash.cloudflare.com/)
   - Login to your account

2. **Create Worker**
   - Click "Workers & Pages"
   - Click "Create application"
   - Select "Create Worker"
   - Enter Worker name (avoid keywords like vless, proxy, etc., recommend using default)

3. **Upload Code**
   - Copy `_worker.js` file content to editor
   - Click "Deploy" in the top right corner

4. **Configure Environment Variables**
   - Find "Settings" → "Variables" in Worker settings
   - Add required environment variables and bind custom domain
   - Click "Save"

5. **Access Custom Domain**
   - Enter login password to access homepage and view subscription links

## Surge subscriptions

Copy the **Surge 订阅** link from the subscription page and install the profile from its URL in Surge. The script generates the managed profile locally with a 24-hour update interval. LAN traffic goes directly. The `Cloudflare` group selects a proxy automatically and lets you switch manually.

| Script | Subscription URL |
|--------|------------------|
| `_worker.js` | `https://your.domain/<SUB_PATH>?format=surge` (defaults to the UUID) |
| `snippets.js`, `trojan.js`, `xhttp/xhttp.js` | `https://your.domain/sub/<UUID>?format=surge` (use the custom subscription path for Trojan if set) |

To keep your own rules, change `format=surge` to `format=surge-list` and use the URL as a group's `policy-path`. The standard subscription URL detects Surge and still defaults to Base64 for other clients. Keep subscription URLs private.

[VLESS](https://manual.nssurge.com/policies/vless.html), including XHTTP, requires Surge iOS 6.0+ or Mac 6.12+. Keep [Trojan](https://manual.nssurge.com/policies/trojan.html) enabled on the main Worker for older clients. The separate `shadowsocks.js` uses a WebSocket plugin and has no Surge subscription.

## License

GPL 2.0
