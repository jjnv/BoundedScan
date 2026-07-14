const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL || window.location.origin;
let csrfToken = sessionStorage.getItem("boundedscan_csrf") || "";

export function setCsrfToken(value) {
  csrfToken = value || "";
  if (value) sessionStorage.setItem("boundedscan_csrf", value);
  else sessionStorage.removeItem("boundedscan_csrf");
}

export function apiUrl(path) {
  return `${API_BASE_URL}${path}`;
}

export async function api(path, options = {}) {
  const method = options.method || "GET";
  const headers = { ...(options.headers || {}) };
  if (options.body && !(options.body instanceof FormData))
    headers["Content-Type"] = "application/json";
  if (["POST", "PUT", "PATCH", "DELETE"].includes(method) && csrfToken)
    headers["X-CSRF-Token"] = csrfToken;
  const response = await fetch(apiUrl(path), {
    credentials: "include",
    ...options,
    headers,
  });
  if (!response.ok) {
    const error = await response
      .json()
      .catch(() => ({ detail: response.statusText }));
    const detail =
      typeof error.detail === "string"
        ? error.detail
        : error.detail?.message || JSON.stringify(error.detail);
    const failure = new Error(detail || "Error de API");
    failure.status = response.status;
    if (
      response.status === 401 &&
      !path.endsWith("/auth/login") &&
      !path.endsWith("/auth/me")
    ) {
      setCsrfToken("");
      window.dispatchEvent(new CustomEvent("boundedscan:unauthorized"));
    }
    throw failure;
  }
  if (response.status === 204) return null;
  return response.json();
}

export async function login(email, password) {
  const result = await api("/api/v1/auth/login", {
    method: "POST",
    body: JSON.stringify({ email, password }),
  });
  setCsrfToken(result.csrf_token);
  return result;
}

export async function loadSession() {
  const result = await api("/api/v1/auth/me");
  setCsrfToken(result.csrf_token);
  return result;
}

export async function logout() {
  await api("/api/v1/auth/logout", { method: "POST" });
  setCsrfToken("");
}
