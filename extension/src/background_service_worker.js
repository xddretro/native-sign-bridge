import { ensureDefaultAllowlist, isOriginAllowed } from "./allowlist_storage.js";

const NATIVE_HOST_NAME = "com.kb231.native_sign_bridge";
const PROTOCOL_VERSION = "1.0";
const STATUS_CHECK_COMMAND = "CHECK_BRIDGE_STATUS";

const NATIVE_COMMANDS = new Set([
  "LIST_CERTIFICATES",
  "SIGN_PAYLOAD",
  "VERIFY_SIGNATURE",
]);

chrome.runtime.onInstalled.addListener(() => {
  ensureDefaultAllowlist();
});

function createErrorResponse(requestId, errorCode, errorMessage) {
  return {
    protocolVersion: PROTOCOL_VERSION,
    requestId: requestId || "unknown",
    status: "ERROR",
    result: null,
    errorCode,
    errorMessage,
  };
}

function extractSenderOrigin(sender) {
  if (typeof sender.origin === "string" && sender.origin) {
    return sender.origin;
  }

  if (typeof sender.url === "string" && sender.url) {
    try {
      return new URL(sender.url).origin;
    } catch {
      return "";
    }
  }

  return "";
}

function sendToNativeHost(nativeRequest) {
  return new Promise((resolve) => {
    chrome.runtime.sendNativeMessage(
      NATIVE_HOST_NAME,
      nativeRequest,
      (nativeResponse) => {
        if (chrome.runtime.lastError) {
          resolve(
            createErrorResponse(
              nativeRequest.requestId,
              "NATIVE_HOST_UNAVAILABLE",
              chrome.runtime.lastError.message || "Native host connection failed"
            )
          );
          return;
        }

        if (!nativeResponse || typeof nativeResponse !== "object") {
          resolve(
            createErrorResponse(
              nativeRequest.requestId,
              "INVALID_HOST_RESPONSE",
              "Empty or invalid response from native host"
            )
          );
          return;
        }

        resolve(nativeResponse);
      }
    );
  });
}

async function handleContentBridgeRequest(rawRequest, sender) {
  if (!rawRequest || typeof rawRequest !== "object") {
    return createErrorResponse(
      "unknown",
      "INVALID_MESSAGE_FORMAT",
      "Request body must be a JSON object"
    );
  }

  const requestId =
    typeof rawRequest.requestId === "string" && rawRequest.requestId.trim()
      ? rawRequest.requestId.trim()
      : "unknown";
  const command =
    typeof rawRequest.command === "string" ? rawRequest.command.trim() : "";
  const senderOrigin = extractSenderOrigin(sender);

  if (!senderOrigin) {
    return createErrorResponse(
      requestId,
      "ORIGIN_NOT_ALLOWED",
      "Unable to determine trustworthy sender origin"
    );
  }

  const originAllowed = await isOriginAllowed(senderOrigin);

  if (command === STATUS_CHECK_COMMAND) {
    return {
      protocolVersion: PROTOCOL_VERSION,
      requestId,
      status: "SUCCESS",
      result: {
        extensionReady: true,
        origin: senderOrigin,
        isOriginAllowed: originAllowed,
      },
      errorCode: null,
      errorMessage: null,
    };
  }

  if (!originAllowed) {
    return createErrorResponse(
      requestId,
      "ORIGIN_NOT_ALLOWED",
      `Сайт ${senderOrigin} не входит в список доверенных (allowlist)`
    );
  }

  if (!NATIVE_COMMANDS.has(command)) {
    return createErrorResponse(
      requestId,
      "UNSUPPORTED_COMMAND",
      `Unsupported command: ${command}`
    );
  }

  const nativeEnvelope = {
    protocolVersion: rawRequest.protocolVersion || PROTOCOL_VERSION,
    requestId,
    command,
    origin: senderOrigin,
    payload:
      rawRequest.payload && typeof rawRequest.payload === "object"
        ? rawRequest.payload
        : {},
  };

  return sendToNativeHost(nativeEnvelope);
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || message.type !== "NSB_FORWARD_TO_BACKGROUND") {
    return false;
  }

  handleContentBridgeRequest(message.request, sender)
    .then((response) => sendResponse(response))
    .catch((error) => {
      sendResponse(
        createErrorResponse(
          message.request?.requestId,
          "EXTENSION_INTERNAL_ERROR",
          error instanceof Error ? error.message : "Unexpected extension error"
        )
      );
    });

  return true;
});