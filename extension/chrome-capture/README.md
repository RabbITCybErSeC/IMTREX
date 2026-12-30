# IMTREX Capture Extension

Unpacked Manifest V3 extension for Chrome and Edge that captures HTTP and HTTPS
traffic from one browser tab through the Chrome DevTools Protocol and batches
the exchanges to IMTREX at `POST /api/traffic`.

## Load unpacked

1. Open `chrome://extensions` in Chrome or `edge://extensions` in Edge.
2. Enable Developer mode and choose **Load unpacked**.
3. Select the `extension/chrome-capture` directory.

## Configure

Open the extension popup and enter:

- **IMTREX URL**: the origin of your IMTREX server, for example
  `https://imtrex.example` or `http://127.0.0.1:8080`. HTTPS is required
  except for loopback hosts.
- **Bearer token**: an IMTREX API bearer token. The token is stored in
  `chrome.storage.local`, sent only as the `Authorization: Bearer` header to
  the configured origin, and is never written to logs. Leave the field blank
  when saving to keep the token already stored.

The background service worker refuses to capture until both values are set.

## Capture

1. Open the tab to capture and open the popup.
2. Click **Start capture** to attach `chrome.debugger` with protocol `1.3`,
   enable the CDP `Network` domain, and start collecting exchanges for that
   tab. The popup reports whether the active tab is being captured.
3. Click **Stop capture** to flush the final batch and detach the debugger.
   Closing the tab or a browser-initiated detach also flushes remaining data.

Capture is scoped to the single tab and remains attached only while capturing.
Starting capture on a page owned by another debugger fails and shows the
browser error in the popup.

## Captured data and limits

- CDP `Network.responseReceived` headers are accepted both as an object map and
  as a `[{name, value}]` array. Header names are lowercased before the
  `content-type` gate is evaluated.
- Only `http` and `https` requests are captured. Response bodies are fetched
  only when the lowercase `content-type` is textual (`text/*`, JSON, XML,
  JavaScript, form-urlencoded, or GraphQL); other responses keep metadata with
  an empty body.
- The in-flight request map is capped at 500 entries. When the cap is reached
  the oldest entry is evicted, and failed loads (`Network.loadingFailed`) are
  dropped immediately.
- Request and response bodies are truncated at 262,144 UTF-16 code units
  (256K characters). Truncated bodies end with the marker
  `[truncated by extension]` and the exchange sets `truncated: true`.
- Exchanges are batched up to 20 entries or every 2 seconds and uploaded as:

```json
{
  "source": "chrome-extension",
  "captured_at": 1766350000,
  "exchanges": [
    {
      "ts": 1766350000,
      "method": "GET",
      "url": "https://example.test/login",
      "status": 200,
      "content_type": "text/html; charset=utf-8",
      "request_headers": { "accept": "text/html" },
      "request_body": "",
      "response_headers": { "content-type": "text/html; charset=utf-8" },
      "response_body": "<html>...</html>",
      "truncated": false
    }
  ]
}
```

Uploads use `POST <origin>/api/traffic` with the configured bearer token and
do not follow credentials; failed uploads are dropped without logging the
token or payload. The batch shape matches `sharedbrowser.CaptureBatch`.
