import {
  addAllowedOrigin,
  getAllowedOrigins,
  removeAllowedOrigin,
  resetAllowedOrigins,
} from "./allowlist_storage.js";

const formElement = document.getElementById("add-origin-form");
const inputElement = document.getElementById("origin-input");
const listElement = document.getElementById("origins-list");
const errorBox = document.getElementById("error-box");
const resetButton = document.getElementById("reset-button");

function showError(message) {
  if (!message) {
    errorBox.hidden = true;
    errorBox.textContent = "";
    return;
  }

  errorBox.textContent = message;
  errorBox.hidden = false;
}

function renderOrigins(origins) {
  listElement.textContent = "";

  if (origins.length === 0) {
    const emptyItem = document.createElement("li");
    emptyItem.className = "empty-note";
    emptyItem.textContent = "Список пуст — все сайты заблокированы";
    listElement.appendChild(emptyItem);
    return;
  }

  for (const origin of origins) {
    const listItem = document.createElement("li");
    listItem.className = "origin-item";

    const textSpan = document.createElement("span");
    textSpan.textContent = origin;

    const removeButton = document.createElement("button");
    removeButton.type = "button";
    removeButton.className = "remove-btn";
    removeButton.textContent = "Удалить";
    removeButton.addEventListener("click", async () => {
      showError("");
      const updated = await removeAllowedOrigin(origin);
      renderOrigins(updated);
    });

    listItem.appendChild(textSpan);
    listItem.appendChild(removeButton);
    listElement.appendChild(listItem);
  }
}

formElement.addEventListener("submit", async (event) => {
  event.preventDefault();
  showError("");

  try {
    const updated = await addAllowedOrigin(inputElement.value);
    inputElement.value = "";
    renderOrigins(updated);
  } catch (error) {
    showError(error instanceof Error ? error.message : "Ошибка добавления");
  }
});

resetButton.addEventListener("click", async () => {
  showError("");
  const defaults = await resetAllowedOrigins();
  renderOrigins(defaults);
});

getAllowedOrigins().then(renderOrigins);