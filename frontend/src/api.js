import { mockScans } from "./data/mockScans";

// Set VITE_API_URL in .env / Vercel (e.g., https://pr-sentinel-ikj3.onrender.com)
const API_BASE = import.meta.env.VITE_API_URL || "http://localhost:8000";

export async function fetchScans() {
  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 15000);

    const res = await fetch(`${API_BASE}/api/scans`, {
      signal: controller.signal,
    });
    clearTimeout(timeoutId);

    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();

    // Backend returns { scans: [...] }
    const scans = Array.isArray(data) ? data : data?.scans;

    if (Array.isArray(scans) && scans.length > 0) {
      const normalized = scans.map((s) => ({
        ...s,
        security_score: s.security_score ?? s.score ?? 100,
        timestamp:
          s.timestamp ||
          (s.created_at
            ? new Date(s.created_at).toLocaleString("en-IN", {
                year: "numeric",
                month: "2-digit",
                day: "2-digit",
                hour: "2-digit",
                minute: "2-digit",
              })
            : "—"),
      }));
      return { scans: normalized, isLive: true };
    }
    return { scans: mockScans, isLive: false };
  } catch {
    // Backend not running yet -> smoothly fall back to mock data
    return { scans: mockScans, isLive: false };
  }
}