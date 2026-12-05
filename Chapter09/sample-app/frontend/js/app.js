/**
 * app.js
 * ------
 * Handles all client-side logic:
 *   - Fetching products and categories from the Flask API
 *   - Rendering the product grid with pagination
 *   - Cart management (stored in localStorage so it survives page reloads)
 */

"use strict";

// ================================================================
// Configuration
// ================================================================
const API_BASE  = "/api";   // Nginx proxies /api/* → Flask on :5000
const PER_PAGE  = 12;

// ================================================================
// State
// ================================================================
let currentPage     = 1;
let currentQuery    = "";
let currentCategory = "";
let cart            = loadCart();

// ================================================================
// DOM references
// ================================================================
const productGrid    = document.getElementById("productGrid");
const resultsInfo    = document.getElementById("resultsInfo");
const paginationEl   = document.getElementById("pagination");
const searchInput    = document.getElementById("searchInput");
const categorySelect = document.getElementById("categorySelect");
const searchBtn      = document.getElementById("searchBtn");
const cartBtn        = document.getElementById("cartBtn");
const cartBadge      = document.getElementById("cartBadge");
const cartSidebar    = document.getElementById("cartSidebar");
const cartClose      = document.getElementById("cartClose");
const cartItems      = document.getElementById("cartItems");
const cartTotal      = document.getElementById("cartTotal");
const checkoutBtn    = document.getElementById("checkoutBtn");
const overlay        = document.getElementById("overlay");

// ================================================================
// Initialisation
// ================================================================
(async function init() {
  await loadCategories();
  await fetchProducts();
  renderCart();
})();

// ================================================================
// Event listeners
// ================================================================
searchBtn.addEventListener("click", () => {
  currentPage     = 1;
  currentQuery    = searchInput.value.trim();
  currentCategory = categorySelect.value;
  fetchProducts();
});

searchInput.addEventListener("keydown", (e) => {
  if (e.key === "Enter") searchBtn.click();
});

categorySelect.addEventListener("change", () => {
  currentPage     = 1;
  currentCategory = categorySelect.value;
  fetchProducts();
});

cartBtn.addEventListener("click",   openCart);
cartClose.addEventListener("click", closeCart);
overlay.addEventListener("click",   closeCart);

checkoutBtn.addEventListener("click", () => {
  alert("This is a demo — checkout is not implemented.");
});

// ================================================================
// API calls
// ================================================================
async function loadCategories() {
  try {
    const res  = await fetch(`${API_BASE}/categories`);
    const cats = await res.json();
    cats.forEach((cat) => {
      const opt   = document.createElement("option");
      opt.value   = cat;
      opt.textContent = cat;
      categorySelect.appendChild(opt);
    });
  } catch (err) {
    console.error("Failed to load categories:", err);
  }
}

async function fetchProducts() {
  productGrid.innerHTML = `<p class="loading">Loading products…</p>`;
  paginationEl.innerHTML = "";

  const params = new URLSearchParams({
    page:     currentPage,
    per_page: PER_PAGE,
  });
  if (currentQuery)    params.set("q",        currentQuery);
  if (currentCategory) params.set("category", currentCategory);

  try {
    const res  = await fetch(`${API_BASE}/products?${params}`);
    const data = await res.json();
    renderProducts(data);
    renderPagination(data.page, data.pages);

    const from = (data.page - 1) * data.per_page + 1;
    const to   = Math.min(data.page * data.per_page, data.total);
    resultsInfo.textContent = data.total === 0
      ? "No products found."
      : `Showing ${from}–${to} of ${data.total} products`;
  } catch (err) {
    productGrid.innerHTML = `<p class="loading">Could not load products. Is the API running?</p>`;
    console.error("Fetch error:", err);
  }
}

// ================================================================
// Rendering
// ================================================================
function renderProducts(data) {
  if (!data.results.length) {
    productGrid.innerHTML = `<p class="loading">No products match your search.</p>`;
    return;
  }

  productGrid.innerHTML = "";
  data.results.forEach((product) => {
    const card = document.createElement("div");
    card.className = "product-card";
    card.innerHTML = `
      <div class="product-card__body">
        <span class="product-card__category">${escapeHtml(product.category)}</span>
        <div class="product-card__name">${escapeHtml(product.name)}</div>
        <div class="product-card__desc">${escapeHtml(product.description)}</div>
      </div>
      <div class="product-card__footer">
        <div>
          <div class="product-card__price">£${Number(product.price).toFixed(2)}</div>
          <div class="product-card__stock">${product.stock > 0 ? `${product.stock} in stock` : "Out of stock"}</div>
        </div>
        <button
          class="add-to-cart-btn"
          data-id="${product.id}"
          ${product.stock === 0 ? "disabled" : ""}
        >Add to cart</button>
      </div>
    `;
    card.querySelector(".add-to-cart-btn").addEventListener("click", () => {
      addToCart(product);
    });
    productGrid.appendChild(card);
  });
}

function renderPagination(current, total) {
  paginationEl.innerHTML = "";
  if (total <= 1) return;

  const addBtn = (label, page, isActive = false) => {
    const btn = document.createElement("button");
    btn.className = `page-btn${isActive ? " page-btn--active" : ""}`;
    btn.textContent = label;
    btn.addEventListener("click", () => {
      currentPage = page;
      fetchProducts();
      window.scrollTo({ top: 0, behavior: "smooth" });
    });
    paginationEl.appendChild(btn);
  };

  if (current > 1) addBtn("← Prev", current - 1);

  // Show a window of up to 5 pages around the current page
  const start = Math.max(1, current - 2);
  const end   = Math.min(total, current + 2);
  for (let p = start; p <= end; p++) {
    addBtn(p, p, p === current);
  }

  if (current < total) addBtn("Next →", current + 1);
}

// ================================================================
// Cart
// ================================================================
function loadCart() {
  try {
    return JSON.parse(localStorage.getItem("cart") || "[]");
  } catch {
    return [];
  }
}

function saveCart() {
  localStorage.setItem("cart", JSON.stringify(cart));
}

function addToCart(product) {
  const existing = cart.find((item) => item.id === product.id);
  if (existing) {
    existing.qty += 1;
  } else {
    cart.push({ id: product.id, name: product.name, price: product.price, qty: 1 });
  }
  saveCart();
  renderCart();
  openCart();
}

function updateQty(id, delta) {
  const item = cart.find((i) => i.id === id);
  if (!item) return;
  item.qty += delta;
  if (item.qty <= 0) cart = cart.filter((i) => i.id !== id);
  saveCart();
  renderCart();
}

function removeFromCart(id) {
  cart = cart.filter((i) => i.id !== id);
  saveCart();
  renderCart();
}

function renderCart() {
  const totalItems = cart.reduce((sum, i) => sum + i.qty, 0);
  cartBadge.textContent = totalItems;

  if (!cart.length) {
    cartItems.innerHTML = `<p class="cart-empty">Your cart is empty.</p>`;
    cartTotal.textContent = "£0.00";
    return;
  }

  cartItems.innerHTML = "";
  let grandTotal = 0;

  cart.forEach((item) => {
    const lineTotal = item.price * item.qty;
    grandTotal += lineTotal;

    const row = document.createElement("div");
    row.className = "cart-item";
    row.innerHTML = `
      <div class="cart-item__info">
        <div class="cart-item__name">${escapeHtml(item.name)}</div>
        <div class="cart-item__controls">
          <button class="qty-btn" data-action="dec" data-id="${item.id}">−</button>
          <span class="cart-item__qty">${item.qty}</span>
          <button class="qty-btn" data-action="inc" data-id="${item.id}">+</button>
        </div>
      </div>
      <span class="cart-item__price">£${lineTotal.toFixed(2)}</span>
      <button class="cart-item__remove" data-id="${item.id}" title="Remove">×</button>
    `;

    row.querySelector("[data-action='dec']").addEventListener("click", () => updateQty(item.id, -1));
    row.querySelector("[data-action='inc']").addEventListener("click", () => updateQty(item.id, +1));
    row.querySelector(".cart-item__remove").addEventListener("click",   () => removeFromCart(item.id));

    cartItems.appendChild(row);
  });

  cartTotal.textContent = `£${grandTotal.toFixed(2)}`;
}

function openCart() {
  cartSidebar.classList.add("open");
  overlay.classList.add("visible");
}

function closeCart() {
  cartSidebar.classList.remove("open");
  overlay.classList.remove("visible");
}

// ================================================================
// Utilities
// ================================================================
function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}
