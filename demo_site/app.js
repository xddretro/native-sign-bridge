import {
  MAX_DIRECT_DOCUMENT_BYTES,
  NativeSignBridgeClient,
  NativeSignBridgeError,
  decodeBase64ToBytes,
} from "../client_sdk/native_sign_client.js";

const client = new NativeSignBridgeClient();

const originText = document.getElementById("bridge-origin-text");
const statusBadge = document.getElementById("bridge-status-badge");
const checkStatusBtn = document.getElementById("check-status-btn");
const operationAlert = document.getElementById("operation-alert");

const loadCertsBtn = document.getElementById("load-certs-btn");
const certSelect = document.getElementById("certificate-select");
const certDetails = document.getElementById("certificate-details");

const sourceTextRadio = document.getElementById("source-text-radio");
const sourceFileRadio = document.getElementById("source-file-radio");
const textSourcePanel = document.getElementById("text-source-panel");
const fileSourcePanel = document.getElementById("file-source-panel");

const documentNameInput = document.getElementById("document-name-input");
const documentTextInput = document.getElementById("document-text-input");
const documentFileInput = document.getElementById("document-file-input");
const generateLargeBtn = document.getElementById("generate-large-btn");
const fileSummaryText = document.getElementById("file-summary-text");
const forceHashCheckbox = document.getElementById("force-hash-checkbox");

const signBtn = document.getElementById("sign-btn");
const resultMetaGrid = document.getElementById("result-meta-grid");
const signatureTextarea = document.getElementById("signature-base64-textarea");
const downloadP7sBtn = document.getElementById("download-p7s-btn");
const verifyBtn = document.getElementById("verify-btn");
const verifyResultBox = document.getElementById("verify-result-box");

let loadedCertificates = [];
let activeFileBytes = null;
let activeFileName = "document.bin";

originText.textContent = window.location.origin;

function showBanner(targetElement, isSuccess, message) {
  if (!message) {
    targetElement.hidden = true;
    targetElement.textContent = "";
    return;
  }

  targetElement.className = isSuccess
    ? "alert-box alert-success"
    : "alert-box alert-error";
  targetElement.textContent = message;
  targetElement.hidden = false;
}

function formatError(error) {
  if (error instanceof NativeSignBridgeError) {
    return `[${error.code}] ${error.message}`;
  }

  return error instanceof Error ? error.message : "Неизвестная ошибка";
}

function setStatusBadge(text, isOk) {
  statusBadge.textContent = text;
  statusBadge.className = isOk ? "badge badge-ok" : "badge badge-error";
}

function renderSelectedCertificate() {
  const selected = loadedCertificates.find(
    (item) => item.thumbprint === certSelect.value
  );

  if (!selected) {
    certDetails.textContent = "Выберите сертификат из списка.";
    return;
  }

  const validityStatus = selected.isValidNow ? "Действителен" : "Истёк / неактивен";
  certDetails.innerHTML = [
    `<strong>Владелец:</strong> ${selected.subjectCommonName}`,
    `<strong>Издатель:</strong> ${selected.issuerCommonName}`,
    `<strong>Алгоритм ключа:</strong> ${selected.keyAlgorithm} (${validityStatus})`,
    `<strong>Срок действия:</strong> ${selected.validFrom} — ${selected.validUntil}`,
    `<strong>SHA-256 отпечаток:</strong> <code>${selected.thumbprint}</code>`,
  ].join("<br>");
}

async function refreshBridgeStatus() {
  showBanner(operationAlert, true, "");

  try {
    const status = await client.checkBridgeStatus();

    if (status.isOriginAllowed) {
      setStatusBadge("Готов (Origin разрешён)", true);
      return true;
    }

    setStatusBadge("Origin не в allowlist", false);
    showBanner(
      operationAlert,
      false,
      `Сайт ${status.origin} заблокирован расширением. Добавьте его в список доверенных во всплывающем окне расширения.`
    );
    return false;
  } catch (error) {
    setStatusBadge("Расширение недоступно", false);
    showBanner(operationAlert, false, formatError(error));
    return false;
  }
}

async function loadCertificates() {
  showBanner(operationAlert, true, "");
  loadCertsBtn.disabled = true;

  try {
    loadedCertificates = await client.listCertificates();
    certSelect.textContent = "";

    if (loadedCertificates.length === 0) {
      const emptyOpt = document.createElement("option");
      emptyOpt.value = "";
      emptyOpt.textContent = "Контейнеры PKCS#12 не найдены в папке certificates/";
      certSelect.appendChild(emptyOpt);
      certDetails.textContent = "Список сертификатов пуст.";
      return;
    }

    for (const cert of loadedCertificates) {
      const option = document.createElement("option");
      option.value = cert.thumbprint;
      option.textContent = `${cert.subjectCommonName} [${cert.keyAlgorithm}]`;
      certSelect.appendChild(option);
    }

    renderSelectedCertificate();
  } catch (error) {
    showBanner(operationAlert, false, formatError(error));
  } finally {
    loadCertsBtn.disabled = false;
  }
}

function resolveCurrentPayloadBytes() {
  if (sourceTextRadio.checked) {
    const encoder = new TextEncoder();
    const bytes = encoder.encode(documentTextInput.value);
    const name = documentNameInput.value.trim() || "document.txt";
    return { bytes, documentName: name };
  }

  if (!activeFileBytes) {
    throw new NativeSignBridgeError(
      "FILE_NOT_SELECTED",
      "Выберите локальный файл или сгенерируйте тестовый буфер 600 КБ"
    );
  }

  return { bytes: activeFileBytes, documentName: activeFileName };
}

function updateSourcePanels() {
  const isFileMode = sourceFileRadio.checked;
  textSourcePanel.hidden = isFileMode;
  fileSourcePanel.hidden = !isFileMode;
}

documentFileInput.addEventListener("change", async () => {
  const file = documentFileInput.files?.[0];
  if (!file) {
    return;
  }

  const buffer = await file.arrayBuffer();
  activeFileBytes = new Uint8Array(buffer);
  activeFileName = file.name;

  const exceedsLimit = activeFileBytes.byteLength > MAX_DIRECT_DOCUMENT_BYTES;
  if (exceedsLimit) {
    forceHashCheckbox.checked = true;
  }

  fileSummaryText.textContent = exceedsLimit
    ? `Выбран файл "${file.name}" (${activeFileBytes.byteLength} байт > 512 КБ — будет передан только SHA-256 хэш).`
    : `Выбран файл "${file.name}" (${activeFileBytes.byteLength} байт).`;
});

generateLargeBtn.addEventListener("click", () => {
  const sizeBytes = 600_000;
  const generated = new Uint8Array(sizeBytes);
  for (let index = 0; index < sizeBytes; index += 1) {
    generated[index] = 65 + (index % 26);
  }

  activeFileBytes = generated;
  activeFileName = "test_large_600kb.bin";
  documentFileInput.value = "";
  forceHashCheckbox.checked = true;
  fileSummaryText.textContent =
    "Сгенерирован буфер test_large_600kb.bin (600 000 байт > 512 КБ — включён режим передачи SHA-256 хэша).";
});

signBtn.addEventListener("click", async () => {
  showBanner(operationAlert, true, "");
  showBanner(verifyResultBox, true, "");
  signBtn.disabled = true;

  try {
    const { bytes, documentName } = resolveCurrentPayloadBytes();
    const signResult = await client.signBytes({
      thumbprint: certSelect.value,
      bytes,
      documentName,
      forceHashMode: forceHashCheckbox.checked,
    });

    signatureTextarea.value = signResult.signatureBase64;
    downloadP7sBtn.disabled = false;

    resultMetaGrid.innerHTML = [
      `<strong>Формат:</strong> ${signResult.signatureFormat}`,
      `<strong>Подписант:</strong> ${signResult.signerCommonName}`,
      `<strong>Алгоритм подписи:</strong> ${signResult.signatureAlgorithm}`,
      `<strong>Режим передачи:</strong> ${signResult.payloadMode}`,
      `<strong>SHA-256 хэш данных:</strong> <code>${signResult.sha256Hex}</code>`,
    ].join("<br>");

    showBanner(
      operationAlert,
      true,
      "Откреплённая подпись CMS успешно сформирована нативным хостом."
    );
  } catch (error) {
    showBanner(operationAlert, false, formatError(error));
  } finally {
    signBtn.disabled = false;
  }
});

verifyBtn.addEventListener("click", async () => {
  showBanner(verifyResultBox, true, "");
  verifyBtn.disabled = true;

  try {
    const { bytes } = resolveCurrentPayloadBytes();
    const verification = await client.verifyBytes({
      bytes,
      signatureBase64: signatureTextarea.value,
      forceHashMode: forceHashCheckbox.checked,
    });

    if (verification.isValid) {
      showBanner(
        verifyResultBox,
        true,
        `Подпись действительна. Подписант: ${verification.signerCommonName} (отпечаток: ${verification.signerThumbprint})`
      );
    } else {
      showBanner(
        verifyResultBox,
        false,
        `Подпись НЕДЕЙСТВИТЕЛЬНА. Причина: ${verification.errorReason}`
      );
    }
  } catch (error) {
    showBanner(verifyResultBox, false, formatError(error));
  } finally {
    verifyBtn.disabled = false;
  }
});

downloadP7sBtn.addEventListener("click", () => {
  const base64Value = signatureTextarea.value.trim();
  if (!base64Value) {
    return;
  }

  const derBytes = decodeBase64ToBytes(base64Value);
  const blob = new Blob([derBytes], { type: "application/pkcs7-signature" });
  const objectUrl = URL.createObjectURL(blob);

  const baseName = sourceTextRadio.checked
    ? documentNameInput.value.trim() || "document.txt"
    : activeFileName;

  const anchor = document.createElement("a");
  anchor.href = objectUrl;
  anchor.download = `${baseName}.p7s`;
  anchor.click();
  URL.revokeObjectURL(objectUrl);
});

signatureTextarea.addEventListener("input", () => {
  downloadP7sBtn.disabled = !signatureTextarea.value.trim();
});

certSelect.addEventListener("change", renderSelectedCertificate);
sourceTextRadio.addEventListener("change", updateSourcePanels);
sourceFileRadio.addEventListener("change", updateSourcePanels);
checkStatusBtn.addEventListener("click", refreshBridgeStatus);
loadCertsBtn.addEventListener("click", loadCertificates);

(async () => {
  const ready = await refreshBridgeStatus();
  if (ready) {
    await loadCertificates();
  }
})();