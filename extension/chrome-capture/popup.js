const originInput = document.getElementById("originInput");
const tokenInput = document.getElementById("tokenInput");
const saveButton = document.getElementById("saveButton");
const configStatus = document.getElementById("configStatus");
const captureStatus = document.getElementById("captureStatus");
const startButton = document.getElementById("startButton");
const stopButton = document.getElementById("stopButton");

let activeTabId = null;

function sendMessage(message) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(message, (response) => {
      const lastError = chrome.runtime.lastError;
      if (lastError) {
        reject(new Error(lastError.message));
        return;
      }
      if (!response || !response.ok) {
        reject(new Error(response && response.error ? response.error : "Request failed"));
        return;
      }
      resolve(response);
    });
  });
}

function setBusy(isBusy) {
  saveButton.disabled = isBusy;
  startButton.disabled = isBusy || activeTabId === null;
  stopButton.disabled = isBusy || activeTabId === null;
}

async function loadConfiguration() {
  try {
    const response = await sendMessage({ type: "imtrex:getConfig" });
    originInput.value = response.origin || "";
    tokenInput.value = "";
    tokenInput.placeholder = response.hasToken
      ? "Token saved (leave blank to keep)"
      : "Bearer token";
    configStatus.textContent = response.hasToken && response.origin
      ? "Configured"
      : "Not configured";
  } catch (error) {
    configStatus.textContent = error.message;
  }
}

async function refreshCaptureStatus() {
  if (activeTabId === null) {
    captureStatus.textContent = "No active tab";
    startButton.disabled = true;
    stopButton.disabled = true;
    return;
  }
  try {
    const response = await sendMessage({ type: "imtrex:getStatus", tabId: activeTabId });
    captureStatus.textContent = response.isCapturing
      ? "Capturing this tab"
      : "Not capturing this tab";
    startButton.disabled = Boolean(response.isCapturing);
    stopButton.disabled = !response.isCapturing;
  } catch (error) {
    captureStatus.textContent = error.message;
    startButton.disabled = false;
    stopButton.disabled = true;
  }
}

async function saveConfiguration() {
  setBusy(true);
  configStatus.textContent = "Saving...";
  try {
    const response = await sendMessage({
      type: "imtrex:saveConfig",
      origin: originInput.value,
      token: tokenInput.value,
    });
    originInput.value = response.origin;
    tokenInput.value = "";
    tokenInput.placeholder = "Token saved (leave blank to keep)";
    configStatus.textContent = "Saved";
  } catch (error) {
    configStatus.textContent = error.message;
  } finally {
    setBusy(false);
    await refreshCaptureStatus();
  }
}

async function startCapture() {
  if (activeTabId === null) {
    return;
  }
  setBusy(true);
  captureStatus.textContent = "Starting...";
  try {
    await sendMessage({ type: "imtrex:start", tabId: activeTabId });
  } catch (error) {
    captureStatus.textContent = error.message;
    setBusy(false);
    return;
  }
  setBusy(false);
  await refreshCaptureStatus();
}

async function stopCapture() {
  if (activeTabId === null) {
    return;
  }
  setBusy(true);
  captureStatus.textContent = "Stopping...";
  try {
    await sendMessage({ type: "imtrex:stop", tabId: activeTabId });
  } catch (error) {
    captureStatus.textContent = error.message;
    setBusy(false);
    return;
  }
  setBusy(false);
  await refreshCaptureStatus();
}

async function initializePopup() {
  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    const activeTab = tabs && tabs.length > 0 ? tabs[0] : null;
    activeTabId = activeTab && Number.isInteger(activeTab.id) ? activeTab.id : null;
  } catch (error) {
    activeTabId = null;
  }
  saveButton.addEventListener("click", saveConfiguration);
  startButton.addEventListener("click", startCapture);
  stopButton.addEventListener("click", stopCapture);
  await loadConfiguration();
  await refreshCaptureStatus();
}

initializePopup();
