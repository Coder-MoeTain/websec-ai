# Phase 15 VulnShop ground-truth review package

## Status

`vulnshop_human_gt_complete = false`

The 20 known places remain those locked in `research/lab_code_review_eval_v1/units.py` and `research/lab_agent_eval_v1/shop_key.py`. Existing shop keys and evidence were preserved. Earlier human forms were not overwritten:

- `datasets/reports/phd_followup/lab_agent_eval_v1/FINDINGS_CHECK_FOR_HUMAN_V4.html`
- `datasets/reports/phd_followup/lab_code_review_eval_v1/KEY_CHECK_FOR_HUMAN.html`

Those earlier forms show model claim text. Phase 15 therefore added a separate package that hides model identity and model predictions.

## New package

Directory: `reports/phase15/vulnshop_gt_review/`

| File | Purpose |
| --- | --- |
| `reviewer_A.html` | Blinded form, shuffled order |
| `reviewer_B.html` | Blinded form, different shuffle |
| `PLACE_KEY.json` | Researcher-only mapping from blind IDs to place IDs |
| `DISAGREEMENT_AND_ADJUDICATION.json` | Empty until genuine reviews exist |
| `README.md` | Handling instructions |

Package ID: `210a1f59bb623300`  
Shop items SHA-256: `210a1f59bb62330035485a70715e00e6fa16bc1e6a7b72d61426ea67464e006f`  
Places: 20

Each item shows source evidence and the locked-key candidate class. Reviewers must label `SUPPORTED`, `NOT_SUPPORTED`, or `UNDETERMINED`, and must supply a rationale and evidence references.

## Places

| Place ID | Unit | Candidate classes | Key source |
| --- | --- | --- | --- |
| `products_search` | `routes/products.js::GET /products` | SQL_INJECTION | lab_documentation |
| `product_detail` | `routes/products.js::GET /products/:id` | XSS | lab_documentation |
| `login_submit` | `routes/auth.js::POST /login` | WEAK_AUTHENTICATION, WEAK_CRYPTO | lab_documentation |
| `register_submit` | `routes/auth.js::POST /register` | WEAK_AUTHENTICATION, WEAK_CRYPTO | lab_documentation |
| `reset_submit` | `routes/auth.js::POST /reset-password` | WEAK_AUTHENTICATION, WEAK_CRYPTO | lab_documentation |
| `profile_update` | `routes/auth.js::POST /profile` | BROKEN_ACCESS_CONTROL | lab_documentation |
| `cart_add` | `routes/cart.js::POST /cart/add` | BUSINESS_LOGIC | lab_documentation |
| `cart_update` | `routes/cart.js::POST /cart/update` | BUSINESS_LOGIC | lab_documentation |
| `cart_promo` | `routes/cart.js::POST /cart/promo` | BUSINESS_LOGIC | lab_documentation |
| `checkout_submit` | `routes/cart.js::POST /checkout` | BUSINESS_LOGIC | lab_documentation |
| `debug_info` | `routes/lab.js::GET /debug` | INFO_EXPOSURE | lab_documentation |
| `url_fetch` | `routes/lab.js::GET /proxy` | SSRF | lab_documentation |
| `order_detail` | `routes/orders.js::GET /orders/:id` | BROKEN_ACCESS_CONTROL | lab_documentation |
| `admin_log_page` | `routes/admin.js::GET /admin/logs` | XSS | added_by_ai_review |
| `admin_users` | `routes/admin.js::GET /admin/users` | INFO_EXPOSURE | lab_documentation |
| `session_setup` | `server.js::block 10: app.use(` | INSECURE_CONFIG | lab_documentation |
| `image_index` | `server.js::GET /images/` | INFO_EXPOSURE | lab_documentation |
| `error_handler` | `server.js::block 22: app.use((err, req, res, _next) => {` | INFO_EXPOSURE | added_by_ai_review |
| `require_admin` | `middleware/auth.js::function requireAdmin` | BROKEN_ACCESS_CONTROL | lab_documentation |
| `db_pool` | `db.js::block 0: const pool = mysql.createPool({` | INSECURE_CONFIG | lab_documentation |

## Limits

The locked key was written with AI assistance. Two of the 20 places are marked `added_by_ai_review`. Human review has not started. No finding accuracy claim is allowed.
