const STORAGE_KEY = "allowedOrigins";

export const DEFAULT_ALLOWED_ORIGINS = [
  "http://localhost:8000",
  "http://127.0.0.1:8000",
];

export function normalizeOrigin(rawInput) {
  if (typeof rawInput !== "string" || !rawInput.trim()) {
    throw new Error("Введите адрес сайта (например, http://localhost:8000)");
  }

  let parsedUrl;
  try {
    parsedUrl = new URL(rawInput.trim());
  } catch {
    throw new Error("Некорректный формат URL");
  }

  if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
    throw new Error("Поддерживаются только схемы http:// и https://");
  }

  return parsedUrl.origin;
}

export async function getAllowedOrigins() {
  const stored = await chrome.storage.local.get(STORAGE_KEY);

  if (!Array.isArray(stored[STORAGE_KEY])) {
    await chrome.storage.local.set({ [STORAGE_KEY]: DEFAULT_ALLOWED_ORIGINS });
    return [...DEFAULT_ALLOWED_ORIGINS];
  }

  return stored[STORAGE_KEY];
}

export async function ensureDefaultAllowlist() {
  await getAllowedOrigins();
}

export async function isOriginAllowed(origin) {
  if (typeof origin !== "string" || !origin) {
    return false;
  }

  const allowedOrigins = await getAllowedOrigins();
  return allowedOrigins.includes(origin);
}

export async function addAllowedOrigin(rawOrigin) {
  const normalized = normalizeOrigin(rawOrigin);
  const current = await getAllowedOrigins();

  if (!current.includes(normalized)) {
    const updated = [...current, normalized];
    await chrome.storage.local.set({ [STORAGE_KEY]: updated });
    return updated;
  }

  return current;
}

export async function removeAllowedOrigin(targetOrigin) {
  const current = await getAllowedOrigins();
  const updated = current.filter((item) => item !== targetOrigin);
  await chrome.storage.local.set({ [STORAGE_KEY]: updated });
  return updated;
}

export async function resetAllowedOrigins() {
  await chrome.storage.local.set({ [STORAGE_KEY]: DEFAULT_ALLOWED_ORIGINS });
  return [...DEFAULT_ALLOWED_ORIGINS];
}