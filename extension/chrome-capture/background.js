const STORAGE_ORIGIN_KEY = "imtrexOrigin";
const STORAGE_TOKEN_KEY = "imtrexToken";
const MAX_IN_FLIGHT_REQUESTS = 500;
const MAX_BODY_CHARS = 256 * 1024;
const TRUNCATION_MARKER = "[truncated by extension]";
const BATCH_MAX_EXCHANGES = 20;
const FLUSH_INTERVAL_MS = 2000;
const DEBUGGER_PROTOCOL_VERSION = "1.3";

const captureSessions = new Map();

function isLoopbackHostname(hostname) {
  const normalized = String(hostname || "").toLowerCase();
  return normalized === "localhost" ||
    normalized === "127.0.0.1" ||
    normalized === "::1" ||
    normalized === "[::1]" ||
    normalized.endsWith(".localhost");
}

function normalizeOrigin(rawOrigin) {
  if (typeof rawOrigin !== "string" || rawOrigin.trim() === "") {
    throw new Error("IMTREX URL is required");
  }
  let parsed;
  try {
    parsed = new URL(rawOrigin.trim());
  } catch (error) {
    throw new Error("IMTREX URL is not valid");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("IMTREX URL must use http or https");
  }
  if (parsed.username || parsed.password) {
    throw new Error("IMTREX URL must not contain credentials");
  }
  if (parsed.protocol === "http:" && !isLoopbackHostname(parsed.hostname)) {
    throw new Error("IMTREX URL must use https unless it is loopback");
  }
  return parsed.origin;
}

async function getStoredConfig() {
  const stored = await chrome.storage.local.get([STORAGE_ORIGIN_KEY, STORAGE_TOKEN_KEY]);
  const origin = typeof stored[STORAGE_ORIGIN_KEY] === "string" ? stored[STORAGE_ORIGIN_KEY] : "";
  const token = typeof stored[STORAGE_TOKEN_KEY] === "string" ? stored[STORAGE_TOKEN_KEY] : "";
  return { origin, token };
}

async function saveStoredConfig(message) {
  const origin = normalizeOrigin(message.origin);
  const stored = await chrome.storage.local.get(STORAGE_TOKEN_KEY);
  let token = typeof message.token === "string" ? message.token.trim() : "";
  if (token === "" && typeof stored[STORAGE_TOKEN_KEY] === "string") {
    token = stored[STORAGE_TOKEN_KEY];
  }
  if (token === "") {
    throw new Error("Bearer token is required");
  }
  await chrome.storage.local.set({
    [STORAGE_ORIGIN_KEY]: origin,
    [STORAGE_TOKEN_KEY]: token,
  });
  return { origin, hasToken: true };
}

function createSession(tabId, origin, token) {
  return {
    tabId,
    origin,
    token,
    isCapturing: true,
    requests: new Map(),
    exchanges: [],
    flushTimer: null,
    flushChain: Promise.resolve(),
  };
}

function getSessionStatus(tabId) {
  const session = captureSessions.get(tabId);
  return {
    tabId,
    isCapturing: Boolean(session && session.isCapturing),
  };
}

function normalizeHeaders(rawHeaders) {
  const headers = {};
  if (!rawHeaders) {
    return headers;
  }
  if (Array.isArray(rawHeaders)) {
    for (const entry of rawHeaders) {
      if (!entry || typeof entry.name !== "string") {
        continue;
      }
      headers[entry.name.toLowerCase()] = String(entry.value === undefined ? "" : entry.value);
    }
    return headers;
  }
  if (typeof rawHeaders === "object") {
    for (const [name, value] of Object.entries(rawHeaders)) {
      headers[String(name).toLowerCase()] = String(value === undefined ? "" : value);
    }
  }
  return headers;
}

function isTextualContentType(contentType) {
  if (!contentType) {
    return false;
  }
  const normalized = String(contentType).toLowerCase();
  return normalized.startsWith("text/") ||
    normalized.includes("json") ||
    normalized.includes("xml") ||
    normalized.includes("javascript") ||
    normalized.includes("ecmascript") ||
    normalized.includes("x-www-form-urlencoded") ||
    normalized.includes("graphql");
}

function truncateBody(body) {
  if (typeof body !== "string") {
    return { text: "", isTruncated: false };
  }
  if (body.length <= MAX_BODY_CHARS) {
    return { text: body, isTruncated: false };
  }
  return {
    text: body.slice(0, MAX_BODY_CHARS) + TRUNCATION_MARKER,
    isTruncated: true,
  };
}

function decodeBody(body, isBase64Encoded) {
  if (typeof body !== "string") {
    return "";
  }
  if (!isBase64Encoded) {
    return body;
  }
  try {
    const binary = atob(body);
    const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
    return new TextDecoder("utf-8").decode(bytes);
  } catch (error) {
    return "";
  }
}

function handleRequestWillBeSent(session, params) {
  if (!params || typeof params.requestId !== "string" || !params.request) {
    return;
  }
  const request = params.request;
  const rawURL = typeof request.url === "string" ? request.url : "";
  if (!/^https?:\/\//i.test(rawURL)) {
    return;
  }
  if (session.requests.size >= MAX_IN_FLIGHT_REQUESTS) {
    const oldestKey = session.requests.keys().next().value;
    if (oldestKey !== undefined) {
      session.requests.delete(oldestKey);
    }
  }
  session.requests.set(params.requestId, {
    requestId: params.requestId,
    startedAt: Date.now(),
    method: typeof request.method === "string" ? request.method : "GET",
    url: rawURL,
    headers: normalizeHeaders(request.headers),
    postData: typeof request.postData === "string" ? request.postData : "",
  });
}

function handleResponseReceived(session, params) {
  if (!params || typeof params.requestId !== "string" || !params.response) {
    return;
  }
  const record = session.requests.get(params.requestId);
  if (!record) {
    return;
  }
  const response = params.response;
  const responseHeaders = normalizeHeaders(response.headers);
  const contentType = responseHeaders["content-type"] || "";
  record.status = typeof response.status === "number" ? response.status : 0;
  record.responseURL = typeof response.url === "string" && response.url !== "" ? response.url : record.url;
  record.responseHeaders = responseHeaders;
  record.contentType = contentType;
  record.shouldCaptureBody = isTextualContentType(contentType);
}

function handleLoadingFailed(session, params) {
  if (!params || typeof params.requestId !== "string") {
    return;
  }
  session.requests.delete(params.requestId);
}

function queueExchange(session, exchange) {
  if (!session.isCapturing) {
    return;
  }
  session.exchanges.push(exchange);
  if (session.exchanges.length >= BATCH_MAX_EXCHANGES) {
    flushSession(session);
  }
}

async function postBatch(origin, token, payload) {
  const response = await fetch(origin + "/api/traffic", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Authorization": "Bearer " + token,
    },
    body: JSON.stringify(payload),
    credentials: "omit",
    cache: "no-store",
  });
  if (!response.ok) {
    throw new Error("IMTREX capture upload failed with status " + response.status);
  }
}

function flushSession(session) {
  const batch = session.exchanges.splice(0, session.exchanges.length);
  if (batch.length === 0) {
    return session.flushChain;
  }
  const payload = {
    source: "chrome-extension",
    captured_at: Math.floor(Date.now() / 1000),
    exchanges: batch,
  };
  const nextUpload = session.flushChain
    .then(() => postBatch(session.origin, session.token, payload))
    .catch(() => {});
  session.flushChain = nextUpload;
  return nextUpload;
}

async function handleLoadingFinished(session, params) {
  if (!params || typeof params.requestId !== "string") {
    return;
  }
  const record = session.requests.get(params.requestId);
  if (!record) {
    return;
  }
  session.requests.delete(params.requestId);
  let responseBody = "";
  if (record.shouldCaptureBody) {
    try {
      const result = await chrome.debugger.sendCommand(
        { tabId: session.tabId },
        "Network.getResponseBody",
        { requestId: params.requestId }
      );
      responseBody = decodeBody(result && result.body, Boolean(result && result.base64Encoded));
    } catch (error) {
      responseBody = "";
    }
  }
  if (!session.isCapturing) {
    return;
  }
  const requestBodyResult = truncateBody(record.postData);
  const responseBodyResult = truncateBody(responseBody);
  queueExchange(session, {
    ts: Math.floor(record.startedAt / 1000),
    method: record.method,
    url: record.responseURL || record.url,
    status: record.status || 0,
    content_type: record.contentType || "",
    request_headers: record.headers || {},
    request_body: requestBodyResult.text,
    response_headers: record.responseHeaders || {},
    response_body: responseBodyResult.text,
    truncated: requestBodyResult.isTruncated || responseBodyResult.isTruncated,
  });
}

async function detachQuietly(tabId) {
  try {
    await chrome.debugger.detach({ tabId });
  } catch (error) {
    return;
  }
}

async function startCapture(tabId) {
  if (!Number.isInteger(tabId)) {
    throw new Error("No active tab to capture");
  }
  const existingSession = captureSessions.get(tabId);
  if (existingSession && existingSession.isCapturing) {
    return getSessionStatus(tabId);
  }
  const config = await getStoredConfig();
  if (!config.origin || !config.token) {
    throw new Error("Configure the IMTREX URL and Bearer token first");
  }
  normalizeOrigin(config.origin);
  await chrome.debugger.attach({ tabId }, DEBUGGER_PROTOCOL_VERSION);
  try {
    await chrome.debugger.sendCommand({ tabId }, "Network.enable", {});
  } catch (error) {
    await detachQuietly(tabId);
    throw error;
  }
  const session = createSession(tabId, config.origin, config.token);
  captureSessions.set(tabId, session);
  session.flushTimer = setInterval(() => {
    flushSession(session);
  }, FLUSH_INTERVAL_MS);
  return getSessionStatus(tabId);
}

async function stopCapture(tabId) {
  if (!Number.isInteger(tabId)) {
    throw new Error("No active tab to stop");
  }
  const session = captureSessions.get(tabId);
  if (!session) {
    await detachQuietly(tabId);
    return getSessionStatus(tabId);
  }
  session.isCapturing = false;
  captureSessions.delete(tabId);
  if (session.flushTimer !== null) {
    clearInterval(session.flushTimer);
    session.flushTimer = null;
  }
  try {
    await flushSession(session);
  } finally {
    session.requests.clear();
    session.exchanges = [];
    await detachQuietly(tabId);
  }
  return getSessionStatus(tabId);
}

chrome.debugger.onEvent.addListener((source, method, params) => {
  if (!source || !Number.isInteger(source.tabId)) {
    return;
  }
  const session = captureSessions.get(source.tabId);
  if (!session || !session.isCapturing) {
    return;
  }
  if (method === "Network.requestWillBeSent") {
    handleRequestWillBeSent(session, params);
  } else if (method === "Network.responseReceived") {
    handleResponseReceived(session, params);
  } else if (method === "Network.loadingFinished") {
    handleLoadingFinished(session, params);
  } else if (method === "Network.loadingFailed") {
    handleLoadingFailed(session, params);
  }
});

chrome.debugger.onDetach.addListener((source) => {
  if (!source || !Number.isInteger(source.tabId)) {
    return;
  }
  const session = captureSessions.get(source.tabId);
  if (!session) {
    return;
  }
  captureSessions.delete(source.tabId);
  session.isCapturing = false;
  if (session.flushTimer !== null) {
    clearInterval(session.flushTimer);
    session.flushTimer = null;
  }
  flushSession(session).finally(() => {
    session.requests.clear();
    session.exchanges = [];
  });
});

chrome.tabs.onRemoved.addListener((tabId) => {
  const session = captureSessions.get(tabId);
  if (!session) {
    return;
  }
  captureSessions.delete(tabId);
  session.isCapturing = false;
  if (session.flushTimer !== null) {
    clearInterval(session.flushTimer);
    session.flushTimer = null;
  }
  flushSession(session).finally(() => {
    session.requests.clear();
    session.exchanges = [];
  });
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message.type !== "string") {
    return false;
  }
  const respond = (promise) => {
    promise
      .then((result) => sendResponse(Object.assign({ ok: true }, result)))
      .catch((error) => {
        const messageText = error instanceof Error ? error.message : "Unexpected error";
        sendResponse({ ok: false, error: messageText });
      });
    return true;
  };
  if (message.type === "imtrex:getConfig") {
    return respond(getStoredConfig().then((config) => ({
      origin: config.origin,
      hasToken: Boolean(config.token),
    })));
  }
  if (message.type === "imtrex:saveConfig") {
    return respond(saveStoredConfig(message));
  }
  if (message.type === "imtrex:getStatus") {
    return respond(Promise.resolve(getSessionStatus(message.tabId)));
  }
  if (message.type === "imtrex:start") {
    return respond(startCapture(message.tabId));
  }
  if (message.type === "imtrex:stop") {
    return respond(stopCapture(message.tabId));
  }
  return false;
});
