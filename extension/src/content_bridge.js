const PAGE_TO_EXTENSION_CHANNEL = "NATIVE_SIGN_BRIDGE_REQUEST";
const EXTENSION_TO_PAGE_CHANNEL = "NATIVE_SIGN_BRIDGE_RESPONSE";

function postResponseToPage(responsePayload) {
  window.postMessage(
    {
      channel: EXTENSION_TO_PAGE_CHANNEL,
      response: responsePayload,
    },
    window.location.origin
  );
}

function buildBridgeError(requestId, errorCode, errorMessage) {
  return {
    protocolVersion: "1.0",
    requestId: requestId || "unknown",
    status: "ERROR",
    result: null,
    errorCode,
    errorMessage,
  };
}

window.addEventListener("message", (event) => {
  if (event.source !== window) {
    return;
  }

  if (event.origin !== window.location.origin) {
    return;
  }

  const packet = event.data;
  if (!packet || typeof packet !== "object") {
    return;
  }

  if (packet.channel !== PAGE_TO_EXTENSION_CHANNEL) {
    return;
  }

  const request = packet.request;
  const requestId =
    request && typeof request.requestId === "string"
      ? request.requestId
      : "unknown";

  try {
    chrome.runtime.sendMessage(
      {
        type: "NSB_FORWARD_TO_BACKGROUND",
        request,
      },
      (response) => {
        if (chrome.runtime.lastError) {
          postResponseToPage(
            buildBridgeError(
              requestId,
              "EXTENSION_CONTEXT_ERROR",
              chrome.runtime.lastError.message || "Service worker unavailable"
            )
          );
          return;
        }

        postResponseToPage(
          response ||
            buildBridgeError(
              requestId,
              "EMPTY_EXTENSION_RESPONSE",
              "No response received from background service worker"
            )
        );
      }
    );
  } catch (error) {
    postResponseToPage(
      buildBridgeError(
        requestId,
        "EXTENSION_CONTEXT_INVALIDATED",
        error instanceof Error ? error.message : "Extension context error"
      )
    );
  }
});