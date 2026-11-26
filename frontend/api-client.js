// Hillsgoods API client starter.
// Never place MongoDB credentials or SETUP_SECRET in frontend code.
window.HillsgoodsAPI = (() => {
  const API_BASE = "https://hillsgoods-api.onrender.com";
  const tokenKey = "hillsgoods_session_token";

  function token() { return sessionStorage.getItem(tokenKey); }
  function setToken(value) { sessionStorage.setItem(tokenKey, value); }
  function signOut() { sessionStorage.removeItem(tokenKey); }

  async function request(path, options = {}) {
    const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
    if (token()) headers.Authorization = `Bearer ${token()}`;
    const response = await fetch(`${API_BASE}${path}`, { ...options, headers });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error || `Request failed (${response.status})`);
    return data;
  }
  const qs = (filters = {}) => { const p = new URLSearchParams(filters); return p.size ? `?${p}` : ""; };

  return {
    login: async (email, password) => {
      const data = await request("/api/login", { method: "POST", body: JSON.stringify({ email, password }) });
      setToken(data.token);
      return data.user;
    },
    logout: signOut,
    me: () => request("/api/me"),
    updateProfile: changes => request("/api/me", { method: "PATCH", body: JSON.stringify(changes) }),
    // Admin only: no current password needed. Returns a fresh token.
    changeOwnPassword: async newPassword => {
      const data = await request("/api/me/password", { method: "PATCH", body: JSON.stringify({ newPassword }) });
      if (data.token) setToken(data.token);
      return data;
    },
    getUsers: () => request("/api/users"),
    createUser: user => request("/api/users", { method: "POST", body: JSON.stringify(user) }),
    // changes: { name, role, language, password, canExport }
    updateUser: (id, changes) => request(`/api/users/${id}`, { method: "PATCH", body: JSON.stringify(changes) }),
    deleteUser: id => request(`/api/users/${id}`, { method: "DELETE" }),
    getProducts: () => request("/api/products"),
    addProduct: product => request("/api/products", { method: "POST", body: JSON.stringify(product) }),
    updateProduct: (id, changes) => request(`/api/products/${id}`, { method: "PATCH", body: JSON.stringify(changes) }),
    archiveProduct: id => request(`/api/products/${id}`, { method: "DELETE" }),
    getRates: () => request("/api/rates"),
    addRate: rate => request("/api/rates", { method: "POST", body: JSON.stringify(rate) }),
    getTransactions: (filters = {}) => request(`/api/transactions${qs(filters)}`),
    addTransaction: transaction => request("/api/transactions", { method: "POST", body: JSON.stringify(transaction) }),
    getSummary: () => request("/api/summary"),
    exportStock: () => request("/api/export/stock"),
    exportTransactions: (filters = {}) => request(`/api/export/transactions${qs(filters)}`),
    health: () => fetch(`${API_BASE}/api/health`).then(r => r.json())
  };
})();
