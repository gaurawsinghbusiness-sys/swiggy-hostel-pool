# Swiggy Hostel Pool — Food for Thought 2.0 (v5.3)

Four-step Swiggy mobile prototype showing a hostel "pool" order: Before vs. After fee math, wired to **Swiggy Food MCP** (`https://mcp.swiggy.com/food`) via OAuth 2.1 + PKCE.

## What is live and what is simulated

| Part | Status |
|---|---|
| Saved address, restaurant search, menu (`get_addresses`, `search_restaurants`, `search_menu`, `get_restaurant_menu`) | Live when connected |
| Cart sync (`update_food_cart`) and coupon lookup (`fetch_food_coupons`) | Live when connected. The coupon response is shown as a count and codes; it does not change the math |
| Pool offers (HOSTEL150, CAMPUS100, TRYNEW), free delivery at ₹399, ₹18 platform fee | **Proposed / assumed**, labelled as such |
| Rider payouts (₹45 solo, ₹6 per extra drop) | **Assumed**, labelled as such |
| Order confirmation | **Simulated**. `place_food_order` is intercepted by the Safe Demo Guard |
| Roommates (Aarav, Riya, Kabir) | Simulated |

Without login the app runs fully in simulated mode.

## Run locally
```
npm install
npm start        # http://localhost:3000
```
Click **Connect Live Swiggy** (Swiggy mobile app closed) to use live data.

## Deploy (Render)
`render.yaml` sets `NODE_ENV=production` and generates `COOKIE_SECRET`. On a deployed URL the OAuth redirect defaults to `http://localhost:3000/callback` unless you set `SWIGGY_REDIRECT_URI`, so live login uses the manual paste flow there.

## Security notes (v5.3)
- `/api/mcp/call` only forwards an allowlist of six read/cart tools.
- No cookie key is stored in the repo; production uses `COOKIE_SECRET` or a random per-boot key.

> Keep this repository **Private** per Food for Thought 2.0 rules.
