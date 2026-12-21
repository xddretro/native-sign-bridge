const PAGE_TO_EXTENSION_CHANNEL = "NATIVE_SIGN_BRIDGE_REQUEST";
const EXTENSION_TO_PAGE_CHANNEL = "NATIVE_SIGN_BRIDGE_RESPONSE";
const PROTOCOL_VERSION = "1.0";

export const MAX_DIRECT_DOCUMENT_BYTES = 524_288;

const STATUS_TIMEOUT_MS = 3_000;
const DEFAULT_TIMEOUT_MS = 15_000;
const SIGNING_TIMEOUT_MS = 120_000;

export class NativeSignBridgeError extends Error {
  constructor(code, message, requestId = "unknown") {
    super(message);
    this.name = "NativeSignBridgeError";
    this.code = code;
    this.requestId = requestId;
  }
}

export function encodeBytesToBase64(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError("Expected Uint8Array for Base64 encoding");
  }

  let binaryString = "";
  for (let index = 0; index < bytes.byteLength; index += 1) {
    binaryString += String.fromCharCode(bytes[index]);
  }

  return btoa(binaryString);
}

export function decodeBase64ToBytes(base64String) {
  const binaryString = atob(base64String.trim());
  const bytes = new Uint8Array(binaryString.length);

  for (let index = 0; index < binaryString.length; index += 1) {
    bytes[index] = binaryString.charCodeAt(index);
  }

  return bytes;
}

export async function computeSha256Hex(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError("Expected Uint8Array for SHA-256 hashing");
  }

  const digestBuffer = await window.crypto.subtle.digest("SHA-256", bytes);
  const digestArray = new Uint8Array(digestBuffer);

  return Array.from(digestArray)
    .map((byteValue) => byteValue.toString(16).padStart(2, "0"))
    .join("");
}

export async function prepareSigningPayload(bytes, forceHashMode = false) {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0) {
    throw new NativeSignBridgeError(
      "EMPTY_PAYLOAD",
      "Подписываемые данные не должны быть пустыми"
    );
  }

  const sha256Hex = await computeSha256Hex(bytes);
  const useHashOnly =
    forceHashMode || bytes.byteLength > MAX_DIRECT_DOCUMENT_BYTES;

  if (useHashOnly) {
    return {
      payloadMode: "SHA256_HASH",
      data: sha256Hex,
      sha256Hex,
      byteLength: bytes.byteLength,
    };
  }

  return {
    payloadMode: "DOCUMENT",
    data: encodeBytesToBase64(bytes),
    sha256Hex,
    byteLength: bytes.byteLength,
  };
}

function generateRequestId() {
  if (typeof window.crypto.randomUUID === "function") {
    return window.crypto.randomUUID();
  }

  return `req-${Date.now()}-${Math.random().toString(16).slice(2, 10)}`;
}

export class NativeSignBridgeClient {
  constructor() {
    this._pendingRequests = new Map();
    this._boundMessageHandler = this._handleWindowMessage.bind(this);
    window.addEventListener("message", this._boundMessageHandler);
  }

  dispose() {
    window.removeEventListener("message", this._boundMessageHandler);
    for (const [requestId, pending] of this._pendingRequests.entries()) {
      clearTimeout(pending.timerId);
      pending.reject(
        new NativeSignBridgeError(
          "CLIENT_DISPOSED",
          "Клиент моста был закрыт до получения ответа",
          requestId
        )
      );
    }
    this._pendingRequests.clear();
  }

  async checkBridgeStatus() {
    return this._sendRequest("CHECK_BRIDGE_STATUS", {}, STATUS_TIMEOUT_MS);
  }

  async listCertificates() {
    const result = await this._sendRequest(
      "LIST_CERTIFICATES",
      {},
      DEFAULT_TIMEOUT_MS
    );
    return Array.isArray(result?.certificates) ? result.certificates : [];
  }

  async signBytes({
    thumbprint,
    bytes,
    documentName = "document.bin",
    forceHashMode = false,
  }) {
    if (typeof thumbprint !== "string" || !thumbprint.trim()) {
      throw new NativeSignBridgeError(
        "CERTIFICATE_NOT_SELECTED",
        "Выберите сертификат для подписания"
      );
    }

    const prepared = await prepareSigningPayload(bytes, forceHashMode);

    return this._sendRequest(
      "SIGN_PAYLOAD",
      {
        thumbprint: thumbprint.trim(),
        payloadMode: prepared.payloadMode,
        data: prepared.data,
        documentName,
      },
      SIGNING_TIMEOUT_MS
    );
  }

  async signText({
    thumbprint,
    text,
    documentName = "document.txt",
    forceHashMode = false,
  }) {
    const encoder = new TextEncoder();
    const bytes = encoder.encode(text);
    return this.signBytes({ thumbprint, bytes, documentName, forceHashMode });
  }

  async verifyBytes({
    bytes,
    signatureBase64,
    forceHashMode = false,
  }) {
    if (typeof signatureBase64 !== "string" || !signatureBase64.trim()) {
      throw new NativeSignBridgeError(
        "EMPTY_SIGNATURE",
        "Отсутствует Base64-подпись CMS для проверки"
      );
    }

    const prepared = await prepareSigningPayload(bytes, forceHashMode);

    return this._sendRequest(
      "VERIFY_SIGNATURE",
      {
        payloadMode: prepared.payloadMode,
        data: prepared.data,
        signatureBase64: signatureBase64.trim(),
      },
      DEFAULT_TIMEOUT_MS
    );
  }

  _sendRequest(command, payload, timeoutMs) {
    const requestId = generateRequestId();
    const envelope = {
      protocolVersion: PROTOCOL_VERSION,
      requestId,
      command,
      payload,
    };

    return new Promise((resolve, reject) => {
      const timerId = window.setTimeout(() => {
        this._pendingRequests.delete(requestId);
        reject(
          new NativeSignBridgeError(
            "BRIDGE_TIMEOUT",
            "Расширение браузера не ответило в установленное время. Проверьте, что расширение включено.",
            requestId
          )
        );
      }, timeoutMs);

      this._pendingRequests.set(requestId, { resolve, reject, timerId });

      window.postMessage(
        {
          channel: PAGE_TO_EXTENSION_CHANNEL,
          request: envelope,
        },
        window.location.origin
      );
    });
  }

  _handleWindowMessage(event) {
    if (event.source !== window || event.origin !== window.location.origin) {
      return;
    }

    const packet = event.data;
    if (!packet || packet.channel !== EXTENSION_TO_PAGE_CHANNEL) {
      return;
    }

    const response = packet.response;
    if (!response || typeof response.requestId !== "string") {
      return;
    }

    const pending = this._pendingRequests.get(response.requestId);
    if (!pending) {
      return;
    }

    clearTimeout(pending.timerId);
    this._pendingRequests.delete(response.requestId);

    if (response.status === "SUCCESS") {
      pending.resolve(response.result);
      return;
    }

    pending.reject(
      new NativeSignBridgeError(
        response.errorCode || "UNKNOWN_BRIDGE_ERROR",
        response.errorMessage || "Ошибка выполнения операции",
        response.requestId
      )
    );
  }
}