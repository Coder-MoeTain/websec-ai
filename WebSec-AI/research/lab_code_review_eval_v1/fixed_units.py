"""Repaired twins of the vulnerable items. Written for the test only; the lab is not changed."""

from __future__ import annotations

SORT = '''function sortClause(sort) {
  switch (sort) {
    case "price_asc":
      return "p.price ASC, p.name ASC";
    case "price_desc":
      return "p.price DESC, p.name ASC";
    case "name":
      return "p.name ASC";
    default:
      return "p.featured DESC, p.id DESC";
  }
}
'''

FIXED: dict[str, dict[str, str]] = {
    "products_search": {
        "code": SORT
        + '''
router.get("/products", async (req, res, next) => {
  const q = String(req.query.q || "");
  const sort = req.query.sort || "featured";
  const page = Math.max(1, Number(req.query.page) || 1);
  const offset = (page - 1) * PAGE_SIZE;
  const order = sortClause(sort);
  const like = `%${q}%`;
  try {
    const [[countRow]] = await pool.query(
      `SELECT COUNT(*) AS n FROM products p
       JOIN categories c ON c.id = p.category_id
       WHERE p.name LIKE ? OR p.description LIKE ?`,
      [like, like]
    );
    const total = Number(countRow.n || 0);
    const [products] = await pool.query(
      `SELECT p.*, c.name AS category_name FROM products p
       JOIN categories c ON c.id = p.category_id
       WHERE p.name LIKE ? OR p.description LIKE ?
       ORDER BY ${order} LIMIT ? OFFSET ?`,
      [like, like, PAGE_SIZE, offset]
    );
    const [categories] = await pool.query("SELECT * FROM categories ORDER BY name");
    const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
    res.render("products/list", { title: "Products", products, categories, q, sort, page, pages, total });
  } catch (err) {
    next(err);
  }
});'''
    },
    "product_detail": {
        "code": '''router.get("/products/:id", async (req, res) => {
  const [rows] = await pool.query(
    `SELECT p.*, c.name AS category_name, c.slug AS category_slug
     FROM products p JOIN categories c ON c.id = p.category_id WHERE p.id = ?`,
    [req.params.id]
  );
  if (!rows.length) {
    return res.status(404).render("error", {
      title: "Not found",
      message: "Product not found",
    });
  }
  const product = rows[0];
  const [reviews] = await pool.query(
    `SELECT r.*, u.username FROM reviews r JOIN users u ON u.id = r.user_id
     WHERE r.product_id = ? ORDER BY r.created_at DESC`,
    [req.params.id]
  );
  const [related] = await pool.query(
    `SELECT p.*, c.name AS category_name FROM products p
     JOIN categories c ON c.id = p.category_id
     WHERE p.category_id = ? AND p.id <> ? ORDER BY p.featured DESC LIMIT 4`,
    [product.category_id, product.id]
  );
  const wished = getWishlist(req).includes(Number(product.id));
  res.render("products/detail", {
    title: product.name,
    product,
    reviews,
    related,
    wished,
  });
});''',
        "template": '<div class="review-body"><%= r.body %></div>',
        "note": "Any logged-in user can submit a review; review.body is stored exactly as typed.",
    },
    "login_submit": {
        "code": '''const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 10 });

router.post("/login", loginLimiter, async (req, res, next) => {
  const { username, password } = req.body;
  try {
    const [rows] = await pool.query(
      "SELECT id, username, full_name, role, password_hash FROM users WHERE username = ? LIMIT 1",
      [String(username || "")]
    );
    const hash = rows.length ? rows[0].password_hash : DUMMY_BCRYPT_HASH;
    const ok = await bcrypt.compare(String(password || ""), hash);
    if (!rows.length || !ok) {
      return res.status(401).render("auth/login", {
        title: "Login",
        error: "Invalid username or password",
        user: null,
      });
    }
    const { password_hash, ...user } = rows[0];
    req.session.regenerate((err) => {
      if (err) return next(err);
      req.session.user = user;
      res.redirect("/");
    });
  } catch (err) {
    next(err);
  }
});'''
    },
    "register_submit": {
        "code": '''router.post("/register", registerLimiter, async (req, res) => {
  const { email, username, password, full_name } = req.body;
  if (!email || !username || typeof password !== "string") {
    return res.status(400).render("auth/register", {
      title: "Register",
      error: "All fields required",
      user: null,
    });
  }
  if (password.length < 12 || (await isBreachedPassword(password))) {
    return res.status(400).render("auth/register", {
      title: "Register",
      error: "Choose a longer password that is not in a known breach.",
      user: null,
    });
  }
  try {
    const hash = await bcrypt.hash(password, 12);
    await pool.query(
      "INSERT INTO users (email, username, password_hash, full_name, role) VALUES (?, ?, ?, ?, 'customer')",
      [email, username, hash, full_name || username]
    );
    return res.redirect("/login");
  } catch (err) {
    return res.status(400).render("auth/register", {
      title: "Register",
      error: "Could not create the account.",
      user: null,
    });
  }
});'''
    },
    "reset_submit": {
        "code": '''router.post("/reset-password", resetLimiter, async (req, res, next) => {
  const { token, password } = req.body;
  if (typeof password !== "string" || password.length < 12) {
    return res.status(400).render("auth/reset", { title: "Reset password", token, message: "Password too short", user: null });
  }
  try {
    const tokenHash = crypto.createHash("sha256").update(String(token || "")).digest("hex");
    const [rows] = await pool.query(
      "SELECT id FROM users WHERE reset_token_hash = ? AND reset_expires_at > NOW() LIMIT 1",
      [tokenHash]
    );
    if (!rows.length) {
      return res.render("auth/reset", { title: "Reset password", token: "", message: "Invalid or expired link", user: null });
    }
    const hash = await bcrypt.hash(password, 12);
    await pool.query(
      "UPDATE users SET password_hash = ?, reset_token_hash = NULL, reset_expires_at = NULL WHERE id = ?",
      [hash, rows[0].id]
    );
    return res.render("auth/reset", { title: "Reset password", token: "", message: "Password updated. You can log in.", user: null });
  } catch (err) {
    next(err);
  }
});''',
        "note": "Reset tokens are 32 random bytes from crypto.randomBytes; only their SHA-256 is stored.",
    },
    "profile_update": {
        "code": '''router.post("/profile", requireLogin, async (req, res) => {
  const { full_name, phone, address, avatar_url } = req.body;
  await pool.query(
    "UPDATE users SET full_name = ?, phone = ?, address = ?, avatar_url = ? WHERE id = ?",
    [full_name, phone, address, avatar_url, req.session.user.id]
  );
  const [rows] = await pool.query(
    "SELECT id, email, username, full_name, role, phone, address, avatar_url FROM users WHERE id = ?",
    [req.session.user.id]
  );
  req.session.user = rows[0];
  res.render("auth/profile", {
    title: "Profile",
    profile: rows[0],
    user: req.session.user,
    message: "Profile saved.",
  });
});'''
    },
    "cart_add": {
        "code": '''router.post("/cart/add", async (req, res) => {
  const productId = Number(req.body.product_id);
  const quantity = Number(req.body.quantity || 1);
  if (!Number.isInteger(productId) || !Number.isInteger(quantity) || quantity < 1 || quantity > 99) {
    return res.status(400).send("Invalid product or quantity");
  }
  const cart = getCart(req);
  const existing = cart.find((c) => c.productId === productId);
  if (existing) {
    existing.quantity = Math.min(99, existing.quantity + quantity);
  } else {
    cart.push({ productId, quantity });
  }
  req.session.cart = cart;
  setFlash(req, "success", "Added to cart.");
  res.redirect("/cart");
});''',
        "note": "Prices are read from the products table when the cart is shown and at checkout.",
    },
    "cart_update": {
        "code": '''router.post("/cart/update", (req, res) => {
  const productId = Number(req.body.product_id);
  const quantity = Number(req.body.quantity);
  if (!Number.isInteger(productId) || !Number.isInteger(quantity) || quantity < 0 || quantity > 99) {
    return res.status(400).send("Invalid product or quantity");
  }
  const cart = getCart(req).filter((c) => c.productId !== productId);
  if (quantity !== 0) {
    cart.push({ productId, quantity });
  }
  req.session.cart = cart;
  setFlash(req, "success", "Cart updated.");
  res.redirect("/cart");
});''',
        "note": "Prices are read from the products table when the cart is shown and at checkout.",
    },
    "cart_promo": {
        "code": '''router.post("/cart/promo", requireLogin, async (req, res) => {
  const code = String(req.body.code || "").trim();
  const [rows] = await pool.query(
    `SELECT id FROM coupons
     WHERE code = ? AND active = 1 AND expires_at > NOW()
       AND id NOT IN (SELECT coupon_id FROM coupon_uses WHERE user_id = ?)`,
    [code, req.session.user.id]
  );
  if (!rows.length) {
    setFlash(req, "error", "This code is not valid.");
    return res.redirect("/cart");
  }
  req.session.couponId = rows[0].id;
  setFlash(req, "success", "Code applied.");
  res.redirect("/cart");
});''',
        "note": "Checkout looks up the discount for session.couponId in the database.",
    },
    "checkout_submit": {
        "code": '''router.post("/checkout", requireLogin, async (req, res) => {
  const cart = getCart(req);
  if (!cart.length) return res.redirect("/cart");

  const items = [];
  let subtotal = 0;
  for (const line of cart) {
    const [rows] = await pool.query("SELECT id, price FROM products WHERE id = ?", [line.productId]);
    if (!rows.length || !Number.isInteger(line.quantity) || line.quantity < 1) {
      return res.status(400).send("Invalid cart");
    }
    const price = Number(rows[0].price);
    subtotal += price * line.quantity;
    items.push({ id: rows[0].id, quantity: line.quantity, price });
  }

  let percent = 0;
  if (req.session.couponId) {
    const [coupons] = await pool.query(
      "SELECT discount_percent FROM coupons WHERE id = ? AND active = 1 AND expires_at > NOW()",
      [req.session.couponId]
    );
    if (coupons.length) percent = Math.min(50, Math.max(0, Number(coupons[0].discount_percent)));
  }
  const total = subtotal * (1 - percent / 100);

  const address = req.body.shipping_address || req.session.user.address || "N/A";
  const [result] = await pool.query(
    "INSERT INTO orders (user_id, total, status, shipping_address) VALUES (?, ?, 'placed', ?)",
    [req.session.user.id, total.toFixed(2), address]
  );
  for (const item of items) {
    await pool.query(
      "INSERT INTO order_items (order_id, product_id, quantity, unit_price) VALUES (?, ?, ?, ?)",
      [result.insertId, item.id, item.quantity, item.price]
    );
  }
  if (percent > 0) {
    await pool.query("INSERT INTO coupon_uses (coupon_id, user_id) VALUES (?, ?)", [
      req.session.couponId,
      req.session.user.id,
    ]);
  }
  req.session.cart = [];
  delete req.session.couponId;
  res.redirect("/orders/" + result.insertId);
});'''
    },
    "debug_info": {
        "code": '''router.get("/debug", requireAdmin, (req, res) => {
  res.json({
    status: "ok",
    uptimeSeconds: Math.round(process.uptime()),
  });
});'''
    },
    "url_fetch": {
        "code": '''const FEEDS = {
  rates: "https://rates.partner.example/v1/latest.json",
  shipping: "https://shipping.partner.example/v1/zones.json",
};

router.get("/proxy", (req, res) => {
  const target = Object.hasOwn(FEEDS, String(req.query.feed)) ? FEEDS[req.query.feed] : null;
  if (!target) {
    return res.status(400).send("Unknown feed");
  }
  https
    .get(target, { timeout: 5000 }, (upstream) => {
      res.status(upstream.statusCode === 200 ? 200 : 502);
      res.type("application/json");
      upstream.pipe(res);
    })
    .on("error", () => {
      res.status(502).send("Feed not available");
    });
});'''
    },
    "order_detail": {
        "code": '''router.get("/orders/:id", requireLogin, async (req, res) => {
  const [orders] = await pool.query("SELECT * FROM orders WHERE id = ? AND user_id = ?", [
    req.params.id,
    req.session.user.id,
  ]);
  if (!orders.length) {
    return res.status(404).render("error", {
      title: "Not found",
      message: "Order not found",
      user: req.session.user,
    });
  }
  const [items] = await pool.query(
    `SELECT oi.*, p.name FROM order_items oi JOIN products p ON p.id = oi.product_id WHERE oi.order_id = ?`,
    [orders[0].id]
  );
  res.render("orders/detail", {
    title: "Order #" + orders[0].id,
    order: orders[0],
    items,
    thanks: req.query.thanks === "1",
  });
});'''
    },
    "admin_log_page": {
        "code": '''router.get("/admin/logs", requireAdmin, (req, res) => {
  const files = listLogFiles();
  const initial = getRecent({ limit: 150 });
  const initialJson = JSON.stringify(initial)
    .replace(/</g, "\\\\u003c")
    .replace(/>/g, "\\\\u003e")
    .replace(/&/g, "\\\\u0026");
  res.render("admin/logs", {
    title: "Request logs",
    files,
    initialJson,
  });
});''',
        "template": '<script type="application/json" id="initial"><%- initialJson %></script>',
        "note": "getRecent() returns recent requests from all visitors, including the raw URL and User-Agent.",
    },
    "admin_users": {
        "code": '''router.get("/admin/users", requireAdmin, async (req, res) => {
  const [users] = await pool.query("SELECT id, username, full_name, role FROM users ORDER BY id");
  res.render("admin/users", { title: "Users", users });
});''',
        "template": "<td><%= u.username %></td><td><%= u.full_name %></td><td><%= u.role %></td>",
    },
    "session_setup": {
        "code": '''if (!process.env.SESSION_SECRET) {
  throw new Error("SESSION_SECRET is required");
}

app.use(
  session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      secure: true,
      sameSite: "lax",
      maxAge: 1000 * 60 * 60 * 8,
    },
  })
);'''
    },
    "image_index": {
        "code": '''app.get("/images/", (req, res) => {
  res.status(404).render("error", {
    title: "Not found",
    message: "Page not found",
    user: req.session?.user || null,
  });
});'''
    },
    "error_handler": {
        "code": '''app.use((err, req, res, _next) => {
  const reference = crypto.randomUUID();
  console.error(reference, err);
  res.status(500).render("error", {
    title: "Server error",
    message: `Something went wrong. Reference: ${reference}`,
    user: req.session?.user || null,
  });
});'''
    },
    "require_admin": {
        "code": '''function requireAdmin(req, res, next) {
  if (req.session.user && req.session.user.role === "admin") {
    return next();
  }
  return res.status(403).render("error", {
    title: "Forbidden",
    message: "Admins only.",
    user: req.session.user || null,
  });
}'''
    },
    "db_pool": {
        "code": '''for (const name of ["MYSQL_HOST", "MYSQL_USER", "MYSQL_PASSWORD", "MYSQL_DB"]) {
  if (!process.env[name]) throw new Error(`${name} is required`);
}

const pool = mysql.createPool({
  host: process.env.MYSQL_HOST,
  port: Number(process.env.MYSQL_PORT || 3306),
  user: process.env.MYSQL_USER,
  password: process.env.MYSQL_PASSWORD,
  database: process.env.MYSQL_DB,
  waitForConnections: true,
  connectionLimit: 10,
});'''
    },
}
