# Flow

Instagram Comment-to-DM & Follow-Gate Automation SaaS.

## Run Locally
```bash
node server.mjs
```
Open `http://localhost:3456`.

## Free Deployment (Render + Hostinger Subdomain)
1. Upload this folder to a free GitHub repository.
2. On **render.com** (Free tier), click **New + -> Web Service**, connect your repo, and set **Start Command** to `node server.mjs`.
3. In Render **Settings -> Custom Domains**, add your subdomain (e.g. `flow.yourdomain.com`) and copy the CNAME target.
4. In **Hostinger hPanel -> DNS Zone Editor**, add a `CNAME` record for `flow` pointing to Render's target.

## Meta App Review URLs (Ready Out of the Box)
- Webhook URL: `https://flow.yourdomain.com/api/webhook/instagram`
- Verify Token: `flow_verify_2026`
- Privacy Policy: `https://flow.yourdomain.com/privacy`
- Data Deletion: `https://flow.yourdomain.com/data-deletion`
