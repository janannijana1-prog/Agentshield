const API_BASE = "";

export async function apiFetch<T>(path: string, options?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    try {
      const err = await res.json();
      msg = err.detail || err.error || msg;
    } catch {
      // ignore
    }
    throw new Error(msg);
  }
  return res.json();
}

export function createStateWebSocket(
  onUpdate: (data: unknown) => void,
  onStatusChange?: (connected: boolean) => void
): () => void {
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  const url = `${proto}//${window.location.host}/ws`;
  let ws: WebSocket | null = null;
  let closed = false;
  let retryTimer: number | undefined;

  function connect() {
    if (closed) return;
    ws = new WebSocket(url);
    ws.onopen = () => {
      onStatusChange?.(true);
    };
    ws.onmessage = (evt) => {
      try {
        const msg = JSON.parse(evt.data);
        if (msg.type === "state_update" && msg.payload) {
          onUpdate(msg.payload);
        }
      } catch {
        // ignore malformed message
      }
    };
    ws.onclose = () => {
      onStatusChange?.(false);
      if (!closed) {
        retryTimer = window.setTimeout(connect, 2500);
      }
    };
    ws.onerror = () => {
      onStatusChange?.(false);
      ws?.close();
    };
  }

  connect();

  return () => {
    closed = true;
    if (retryTimer) window.clearTimeout(retryTimer);
    ws?.close();
  };
}
