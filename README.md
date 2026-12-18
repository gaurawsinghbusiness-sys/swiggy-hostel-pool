# Swiggy Hostel Pool — Food for Thought 2.0 Prototype

A full-stack Node.js + Express web application connecting **Swiggy Hostel Pool** to the live **Swiggy Food MCP Server** (`https://mcp.swiggy.com/food`) via **OAuth 2.1 + PKCE + Dynamic Client Registration** and **Streamable HTTP JSON-RPC 2.0**.

> **Competition Notice:** Per Swiggy Food for Thought 2.0 rules, keep this repository **Private** and do not publish or showcase it publicly without prior approval from Swiggy.

## Deploy on Render (2 Minutes)
1. Upload all files in this folder to a **Private** GitHub repository.
2. On Render Dashboard, click **+ New -> Web Service** and connect the repository.
3. Settings:
   - **Language:** Node
   - **Region:** Singapore
   - **Build Command:** `npm install`
   - **Start Command:** `npm start`
   - **Instance Type:** Free
4. Click **Deploy Web Service**.

## Connecting Live Swiggy Food MCP
Because Swiggy Builders Club auto-approves `http://localhost` redirect URIs for free prototyping (while public HTTPS domains require manual allowlisting), this server supports **both**:
- **Localhost (`http://localhost:3000`):** Automatic OAuth redirect callback.
- **Cloud / Render (`https://your-app.onrender.com`):** Built-in **Redirect-URL Paste** flow:
  1. Click **Connect Live Swiggy MCP** in the top bar.
  2. Sign in with your Swiggy phone number + OTP in the opened Swiggy tab.
  3. Swiggy redirects to `http://localhost:3000/callback?code=...&state=...` (the browser shows "Site can't be reached" — this is expected on cloud hosting).
  4. Within 120 seconds, copy that full URL from the address bar, paste it into the **Complete Swiggy Login** box in the app, and click **Finish Connection**.
  5. Your access token is stored in an encrypted HTTP-only browser cookie so you stay logged in even if Render spins down between demos.

## Safe Demo Checkout Guard
Live `place_food_order` calls create real orders on Swiggy. By default, final order placement is simulated in **Safe Demo Mode** while all discovery, menu browsing, real cart updates (`update_food_cart`), coupon fetching (`fetch_food_coupons`), coupon application (`apply_food_coupon`), and cart totals (`get_food_cart`) run live against Swiggy Food MCP.
