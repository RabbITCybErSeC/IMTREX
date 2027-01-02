import { sseUrl } from "@/lib/api";
import { auth } from "@/lib/auth";

// SSEStream mirrors the subset of EventSource used by the app, but authenticates
// with an Authorization: Bearer header via fetch (tokens are never placed in URLs).
export interface SSEStream {
  close(): void;
}

export interface SSEHandlers {
  onOpen?: () => void;
  onError?: () => void;
  onMessage?: (data: string, event: string, id: string) => void;
  listeners?: Record<string, (data: string, id: string) => void>;
}

// openSSE connects to a server-sent-events endpoint and reconnects with
// Last-Event-ID when the stream drops, matching EventSource recovery.
export function openSSE(path: string, handlers: SSEHandlers): SSEStream {
  let closed = false;
  let controller: AbortController | null = null;
  let retryTimer: ReturnType<typeof setTimeout> | null = null;
  let lastEventId = "";
  let retryMs = 1000;

  const dispatch = (event: string, data: string, id: string) => {
    if (id) lastEventId = id;
    if (event === "message") {
      handlers.onMessage?.(data, event, lastEventId);
    } else {
      handlers.listeners?.[event]?.(data, lastEventId);
    }
  };

  const connect = async () => {
    if (closed) return;
    controller = new AbortController();
    const token = typeof window !== "undefined" ? auth.getToken() : null;
    const headers: Record<string, string> = { Accept: "text/event-stream" };
    if (token) headers.Authorization = `Bearer ${token}`;
    if (lastEventId) headers["Last-Event-ID"] = lastEventId;
    try {
      const response = await fetch(sseUrl(path), {
        headers,
        signal: controller.signal,
        cache: "no-store",
      });
      if (!response.ok || !response.body) throw new Error(`SSE request failed (${response.status})`);
      handlers.onOpen?.();
      retryMs = 1000;
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      let event = "message";
      let dataLines: string[] = [];
      let frameId = "";
      const flush = () => {
        if (dataLines.length > 0) dispatch(event, dataLines.join("\n"), frameId);
        event = "message";
        dataLines = [];
        frameId = "";
      };
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        let newline = buffer.indexOf("\n");
        while (newline >= 0) {
          let line = buffer.slice(0, newline);
          buffer = buffer.slice(newline + 1);
          if (line.endsWith("\r")) line = line.slice(0, -1);
          if (line === "") {
            flush();
          } else if (!line.startsWith(":")) {
            const colon = line.indexOf(":");
            const field = colon >= 0 ? line.slice(0, colon) : line;
            let val = colon >= 0 ? line.slice(colon + 1) : "";
            if (val.startsWith(" ")) val = val.slice(1);
            if (field === "data") dataLines.push(val);
            else if (field === "event") event = val || "message";
            else if (field === "id" && !val.includes("\u0000")) frameId = val;
            else if (field === "retry") {
              const parsed = Number(val);
              if (Number.isFinite(parsed) && parsed > 0) retryMs = parsed;
            }
          }
          newline = buffer.indexOf("\n");
        }
      }
      if (!closed) throw new Error("SSE stream closed");
    } catch {
      if (closed) return;
      handlers.onError?.();
      retryTimer = setTimeout(() => void connect(), retryMs);
    }
  };

  void connect();
  return {
    close() {
      closed = true;
      if (retryTimer) clearTimeout(retryTimer);
      controller?.abort();
    },
  };
}
