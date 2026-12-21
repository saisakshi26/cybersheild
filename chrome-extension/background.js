const DEFAULT_API_BASE = "http://localhost:8000";

chrome.runtime.onInstalled.addListener(() => {
  chrome.storage.local.set({ apiBase: DEFAULT_API_BASE });
});
