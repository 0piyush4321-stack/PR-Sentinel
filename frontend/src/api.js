import { mockScans } from "./data/mockScans";

// Set VITE_API_URL in .env later (e.g., https://your-backend.onrender.com)
const API_BASE = import.meta.env.VITE_API_URL || "http://localhost:8000";

export async function fetchScans() {
  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 3000);

    const res = await fetch(`${API_BASE}/api/scans`, {
      signal: controller.signal,
      headers: {
        "ngrok-skip-browser-warning": "true",
      },
    });
    clearTimeout(timeoutId);

    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();

    if (Array.isArray(data) && data.length > 0) {
      return { scans: data, isLive: true };
    }
    return { scans: mockScans, isLive: false };
  } catch {
    // Backend not running yet -> smoothly fall back to mock data
    return { scans: mockScans, isLive: false };
  }
}