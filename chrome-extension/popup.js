const API_CANDIDATES = ["http://127.0.0.1:8000", "http://localhost:8000"];
const WEB_DASHBOARD = "http://localhost:3000";

const SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rb.gy", "cutt.ly"
]);

const CAUTION_TLDS = [
  ".cc", ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click", ".work", ".icu", ".vip", ".zip", ".mov"
];

let resolvedApiBase = API_CANDIDATES[0];
let activeTabUrl = "";
let isAuthenticated = false;
let bearerToken = null;

function inspectUrlLocally(rawUrl) {
  const reasons = [];
  let level = "green";

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { level: "yellow", label: "Non-web page", reasons: ["This tab is not an HTTP/HTTPS website."] };
  }

  if (parsed.protocol === "file:") {
    return {
      level: "yellow",
      label: "Local file / PDF",
      reasons: [
        "Local files cannot be scanned as websites. Paste any link from this file below, or upload the file in Download Guardian on the dashboard."
      ]
    };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { level: "yellow", label: "Internal browser page", reasons: ["Only HTTP and HTTPS websites are scanned."] };
  }

  const host = parsed.hostname.toLowerCase();

  if (parsed.protocol === "http:") {
    level = "red";
    reasons.push("Connection is unencrypted HTTP (not HTTPS).");
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    level = "red";
    reasons.push("Website uses a raw IP address instead of a domain name.");
  }
  if (host.includes("xn--")) {
    if (level !== "red") level = "yellow";
    reasons.push("Domain uses Punycode (xn--), check spelling carefully.");
  }
  if (SHORTENERS.has(host)) {
    if (level !== "red") level = "yellow";
    reasons.push("URL shortener detected — destination is hidden until followed.");
  }
  const matchedTld = CAUTION_TLDS.find((tld) => host.endsWith(tld));
  if (matchedTld) {
    if (level !== "red") level = "yellow";
    reasons.push(`Domain uses ${matchedTld}, a TLD often seen on unverified or mirror sites.`);
  }
  if (parsed.searchParams.has("redirect_uri") || parsed.searchParams.has("client_id")) {
    reasons.push("OAuth authorization parameters detected in URL.");
  }

  if (reasons.length === 0) {
    reasons.push("Uses HTTPS. Run a Deep Website Scan for header & threat checks.");
  }

  const label =
    level === "red"
      ? "High-Risk Indicators"
      : level === "yellow"
        ? "Caution Recommended"
        : "HTTPS Active — No Quick Flags";

  return { level, label, reasons };
}

function showResult(title, badgeText, badgeClass, summary, findings) {
  const card = document.getElementById("result-card");
  document.getElementById("result-title").textContent = title;
  const badge = document.getElementById("result-badge");
  badge.textContent = badgeText;
  badge.className = `badge ${badgeClass}`;
  document.getElementById("result-summary").textContent = summary;

  const list = document.getElementById("result-findings");
  list.innerHTML = "";
  (findings || []).slice(0, 6).forEach((item) => {
    const li = document.createElement("li");
    li.textContent = item;
    list.appendChild(li);
  });
  card.classList.remove("hidden");
}

function authHeaders(extra = {}) {
  const headers = { ...extra };
  if (bearerToken) {
    headers["Authorization"] = `Bearer ${bearerToken}`;
  }
  return headers;
}

let lastBackendError = "";

async function detectBackend() {
  lastBackendError = "";
  for (const base of API_CANDIDATES) {
    try {
      const res = await fetch(`${base}/api/health`, { cache: "no-store" });
      if (res.ok) {
        resolvedApiBase = base;
        return true;
      }
      lastBackendError = `HTTP ${res.status} from ${base}`;
    } catch (err) {
      lastBackendError = err?.message || "Connection refused";
    }
  }
  return false;
}

async function checkAuth() {
  const badge = document.getElementById("auth-badge");
  const prompt = document.getElementById("auth-prompt");
  const logoutBtn = document.getElementById("btn-ext-logout");
  const authMsg = document.getElementById("auth-message");

  const stored = await chrome.storage.local.get(["accessToken"]);
  bearerToken = stored.accessToken || null;

  const backendUp = await detectBackend();
  if (!backendUp) {
    isAuthenticated = false;
    badge.textContent = "Backend Offline";
    badge.className = "badge badge-warn";
    authMsg.textContent = "Start the FastAPI backend on port 8000, then sign in here.";
    prompt.classList.remove("hidden");
    logoutBtn.classList.add("hidden");
    return;
  }

  try {
    const res = await fetch(`${resolvedApiBase}/api/auth/me`, {
      credentials: "include",
      headers: authHeaders(),
    });
    if (res.ok) {
      const user = await res.json();
      isAuthenticated = true;
      badge.textContent = user.username || "Signed In";
      badge.className = "badge badge-ok";
      prompt.classList.add("hidden");
      logoutBtn.classList.remove("hidden");
    } else {
      isAuthenticated = false;
      bearerToken = null;
      await chrome.storage.local.remove(["accessToken"]);
      badge.textContent = "Signed Out";
      badge.className = "badge badge-warn";
      authMsg.textContent = "Sign in to run deep backend scans and save reports.";
      prompt.classList.remove("hidden");
      logoutBtn.classList.add("hidden");
    }
  } catch {
    isAuthenticated = false;
    badge.textContent = "Auth Error";
    badge.className = "badge badge-warn";
    prompt.classList.remove("hidden");
  }
}

async function handleExtensionLogin(event) {
  event.preventDefault();
  const errEl = document.getElementById("ext-login-error");
  const btn = document.getElementById("btn-ext-login");
  errEl.classList.add("hidden");
  btn.disabled = true;
  btn.textContent = "Signing in...";

  try {
    const backendUp = await detectBackend();
    if (!backendUp) {
      throw new Error(
        `Backend is not reachable on port 8000 (${lastBackendError || "connection refused"}). Make sure uvicorn is running.`
      );
    }

    const email = document.getElementById("ext-email").value.trim();
    const password = document.getElementById("ext-password").value;
    const body = new URLSearchParams();
    body.set("username", email);
    body.set("password", password);

    const res = await fetch(`${resolvedApiBase}/api/auth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: body.toString(),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.detail || "Invalid email or password.");
    }

    bearerToken = data.access_token;
    await chrome.storage.local.set({ accessToken: bearerToken });
    document.getElementById("ext-password").value = "";
    await checkAuth();
  } catch (err) {
    errEl.textContent = err.message || "Sign in failed.";
    errEl.classList.remove("hidden");
  } finally {
    btn.disabled = false;
    btn.textContent = "Sign In";
  }
}

async function runDeepScan() {
  if (!isAuthenticated) {
    document.getElementById("auth-prompt").classList.remove("hidden");
    return;
  }
  const targetUrl = (document.getElementById("target-url-input").value || "").trim() || activeTabUrl;
  const btn = document.getElementById("btn-deep-scan");
  btn.disabled = true;
  btn.textContent = "Scanning...";

  try {
    const res = await fetch(`${resolvedApiBase}/api/scans/website`, {
      method: "POST",
      credentials: "include",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ scan_type: "website", target: targetUrl }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Website scan failed.");

    const r = data.result || {};
    if (!r.success) {
      showResult("Deep Website Scan", "Failed", "badge-warn", r.error || "Scan could not complete.", []);
      return;
    }

    const badgeClass =
      r.risk_level === "critical" || r.risk_level === "high"
        ? "badge-warn"
        : "badge-ok";
    const summary = `Score: ${r.security_score ?? "—"}/100 · Redirects: ${r.redirect_count ?? 0} · HTTP ${r.http_status}`;
    const findings = (r.findings || [])
      .filter((f) => f.severity !== "info")
      .map((f) => `[${String(f.severity).toUpperCase()}] ${f.name}`);

    showResult(
      "Deep Website Scan",
      r.risk_label || data.status,
      badgeClass,
      summary,
      findings.length ? findings : ["No high/medium/low indicators flagged."]
    );
  } catch (err) {
    showResult("Deep Website Scan", "Error", "badge-warn", err.message, []);
  } finally {
    btn.disabled = false;
    btn.textContent = "Deep Website Scan";
  }
}

async function runOAuthScan() {
  if (!isAuthenticated) {
    document.getElementById("auth-prompt").classList.remove("hidden");
    return;
  }
  const targetUrl = (document.getElementById("target-url-input").value || "").trim() || activeTabUrl;
  const btn = document.getElementById("btn-oauth-scan");
  btn.disabled = true;
  btn.textContent = "Checking...";

  try {
    const res = await fetch(`${resolvedApiBase}/api/oauth/scan`, {
      method: "POST",
      credentials: "include",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ url: targetUrl }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "OAuth check failed.");

    const r = data.result || {};
    const badgeClass = r.risk_level === "none_detected" ? "badge-ok" : "badge-warn";
    const findings = (r.findings || []).map((f) => `[${String(f.severity).toUpperCase()}] ${f.name}`);
    showResult(
      "Login & OAuth Check",
      r.risk_level === "none_detected" ? "Verified" : "Review",
      badgeClass,
      r.classification_label || "Completed",
      findings
    );
  } catch (err) {
    showResult("Login & OAuth Check", "Error", "badge-warn", err.message, []);
  } finally {
    btn.disabled = false;
    btn.textContent = "Check Login / OAuth";
  }
}

async function runPermissionScan() {
  if (!isAuthenticated) {
    document.getElementById("auth-prompt").classList.remove("hidden");
    return;
  }
  const selected = Array.from(document.querySelectorAll(".perm-check:checked")).map((el) => el.value);
  if (selected.length === 0) {
    showResult("Permission Check", "Select 1+", "badge-muted", "Check at least one browser permission above.", []);
    return;
  }

  try {
    const res = await fetch(`${resolvedApiBase}/api/permissions/scan`, {
      method: "POST",
      credentials: "include",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ source: "browser", permissions: selected }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Permission scan failed.");

    const r = data.result || {};
    const counts = r.risk_counts || {};
    const findings = (r.findings || []).map((f) => `[${String(f.severity).toUpperCase()}] ${f.name}: ${f.recommendation}`);
    showResult(
      "Site Permission Analysis",
      `${counts.high || 0} High`,
      counts.high > 0 ? "badge-warn" : "badge-ok",
      `Risk guide for ${r.total_permissions} checked permission(s) (does not mean all are granted).`,
      findings
    );
  } catch (err) {
    showResult("Site Permission Analysis", "Error", "badge-warn", err.message, []);
  }
}

async function detectSitePermissions(rawUrl) {
  const noteEl = document.getElementById("perm-detected-note");
  if (!chrome.contentSettings || !rawUrl.startsWith("http")) {
    noteEl.textContent = "Select permissions to inspect privacy risk:";
    return;
  }

  const checks = [
    { key: "camera", api: chrome.contentSettings.camera, elId: "state-camera" },
    { key: "microphone", api: chrome.contentSettings.microphone, elId: "state-microphone" },
    { key: "geolocation", api: chrome.contentSettings.location, elId: "state-geolocation" },
    { key: "notifications", api: chrome.contentSettings.notifications, elId: "state-notifications" },
  ];

  let allowedCount = 0;
  await Promise.all(
    checks.map(
      (item) =>
        new Promise((resolve) => {
          if (!item.api) return resolve();
          item.api.get({ primaryUrl: rawUrl }, (details) => {
            const setting = details?.setting || "ask";
            const badge = document.getElementById(item.elId);
            if (badge) {
              badge.textContent = `(${setting})`;
              badge.className =
                setting === "allow"
                  ? "perm-state perm-state-allow"
                  : setting === "block"
                    ? "perm-state perm-state-block"
                    : "perm-state";
            }
            if (setting === "allow") {
              allowedCount += 1;
              const cb = document.querySelector(`.perm-check[value="${item.key}"]`);
              if (cb) cb.checked = true;
            }
            resolve();
          });
        })
    )
  );

  noteEl.textContent =
    allowedCount > 0
      ? `Detected ${allowedCount} allowed permission(s) for this site (pre-selected):`
      : "No sensitive permissions currently allowed. Select any to analyze:";
}

async function inspectActivePageDom(tabId, rawUrl) {
  const badge = document.getElementById("page-audit-badge");
  const list = document.getElementById("page-audit-list");
  list.innerHTML = "";

  if (!chrome.scripting || !rawUrl.startsWith("http")) {
    badge.textContent = "Skipped";
    badge.className = "badge badge-muted";
    const li = document.createElement("li");
    li.textContent = "Live page inspection only runs on HTTP/HTTPS web pages.";
    list.appendChild(li);
    return;
  }

  try {
    const [{ result }] = await chrome.scripting.executeScript({
      target: { tabId },
      func: async () => {
        const findings = [];
        let risk = "green";
        const pageHost = location.hostname.toLowerCase();

        // 1. Query navigator.permissions directly inside the page
        const permNames = ["camera", "microphone", "geolocation", "notifications"];
        const grantedInPage = [];
        if (navigator.permissions && navigator.permissions.query) {
          for (const name of permNames) {
            try {
              const status = await navigator.permissions.query({ name });
              if (status.state === "granted") {
                grantedInPage.push(name);
              }
            } catch {
              // Permission name unsupported in this context
            }
          }
        }
        if (grantedInPage.length > 0) {
          risk = "red";
          findings.push(`Page navigator.permissions reports GRANTED: ${grantedInPage.join(", ")}.`);
        }

        // 2. Detect hidden iframes (often used for ad-fraud, tracking, or clickjacking)
        let hiddenIframes = 0;
        let externalIframes = 0;
        document.querySelectorAll("iframe").forEach((frame) => {
          const style = window.getComputedStyle(frame);
          const rect = frame.getBoundingClientRect();
          const isHidden =
            style.display === "none" ||
            style.visibility === "hidden" ||
            parseFloat(style.opacity || "1") === 0 ||
            rect.width <= 2 ||
            rect.height <= 2;
          if (isHidden) hiddenIframes += 1;
          try {
            if (frame.src && new URL(frame.src).hostname.toLowerCase() !== pageHost) {
              externalIframes += 1;
            }
          } catch {
            // ignore about:blank
          }
        });
        if (hiddenIframes > 0) {
          if (risk !== "red") risk = "yellow";
          findings.push(`Detected ${hiddenIframes} hidden or zero-size <iframe> element(s) on this page.`);
        }
        if (externalIframes > 0) {
          findings.push(`Page embeds ${externalIframes} external-domain <iframe>(s).`);
        }

        // 3. Check password forms (never read values — only check target action!)
        const pwInputs = document.querySelectorAll('input[type="password"]');
        if (pwInputs.length > 0) {
          if (location.protocol !== "https:") {
            risk = "red";
            findings.push("Password input found on an unencrypted HTTP page!");
          }
          pwInputs.forEach((input) => {
            const form = input.closest("form");
            if (form && form.action) {
              try {
                const actionUrl = new URL(form.action, location.href);
                if (actionUrl.protocol !== "https:") {
                  risk = "red";
                  findings.push(`Login form submits over insecure ${actionUrl.protocol}`);
                } else if (actionUrl.hostname.toLowerCase() !== pageHost) {
                  risk = "red";
                  findings.push(`Login form posts credentials to a different host: ${actionUrl.hostname}`);
                }
              } catch {
                // ignore malformed action
              }
            }
          });
        }

        // 4. Scan inline script text for sensitive API calls or popup triggers
        let scriptBlob = "";
        document.querySelectorAll("script:not([src])").forEach((s) => {
          scriptBlob += " " + (s.textContent || "").slice(0, 8000);
        });
        const sensitiveCalls = [];
        if (/getUserMedia/i.test(scriptBlob)) sensitiveCalls.push("camera/mic (getUserMedia)");
        if (/navigator\.geolocation/i.test(scriptBlob)) sensitiveCalls.push("geolocation");
        if (/Notification\.requestPermission/i.test(scriptBlob)) sensitiveCalls.push("notifications");
        if (/clipboard\.read/i.test(scriptBlob)) sensitiveCalls.push("clipboard read");
        if (sensitiveCalls.length > 0) {
          if (risk !== "red") risk = "yellow";
          findings.push(`Inline scripts reference sensitive APIs: ${sensitiveCalls.join(", ")}.`);
        }

        // 5. Check visible text for deceptive scareware / forced-disable warnings
        const bodyText = (document.body?.innerText || "").toLowerCase().slice(0, 15000);
        const scarePhrases = [
          "adblock",
          "dns blocking detected",
          "disable to continue",
          "your computer is infected",
          "click allow to",
          "cashed out $",
        ];
        const matchedScare = scarePhrases.filter((p) => bodyText.includes(p));
        if (matchedScare.length > 0) {
          if (risk !== "red") risk = "yellow";
          findings.push(`Deceptive/aggressive overlay text detected: "${matchedScare.slice(0, 2).join('", "')}".`);
        }

        // 6. Count third-party scripts
        const thirdPartyHosts = new Set();
        document.querySelectorAll("script[src]").forEach((s) => {
          try {
            const h = new URL(s.src).hostname.toLowerCase();
            if (h && h !== pageHost) thirdPartyHosts.add(h);
          } catch {
            // ignore
          }
        });
        if (thirdPartyHosts.size > 0) {
          findings.push(`Loads scripts from ${thirdPartyHosts.size} external domain(s).`);
        }

        // 7. Extract outbound or flagged <a href> links (up to 5)
        const outboundLinks = [];
        const seenLinks = new Set();
        document.querySelectorAll("a[href]").forEach((a) => {
          if (outboundLinks.length >= 5) return;
          try {
            const u = new URL(a.href, location.href);
            if ((u.protocol === "http:" || u.protocol === "https:") && u.hostname.toLowerCase() !== pageHost) {
              if (!seenLinks.has(u.href)) {
                seenLinks.add(u.href);
                outboundLinks.push(u.href);
              }
            }
          } catch {
            // ignore
          }
        });

        return { risk, findings, outboundLinks };
      },
    });

    if (result.risk === "red") {
      badge.textContent = "High Risk";
      badge.className = "badge badge-warn";
    } else if (result.risk === "yellow") {
      badge.textContent = "Suspicious";
      badge.className = "badge badge-warn";
    } else {
      badge.textContent = "Clean DOM";
      badge.className = "badge badge-ok";
    }

    const items = result.findings.length
      ? result.findings
      : ["No hidden iframes, third-party login forms, or scareware overlays found."];
    items.forEach((msg) => {
      const li = document.createElement("li");
      li.textContent = msg;
      list.appendChild(li);
    });

    const linksBox = document.getElementById("page-links-box");
    const linksList = document.getElementById("page-links-list");
    if (linksBox && linksList) {
      linksList.innerHTML = "";
      const links = result.outboundLinks || [];
      if (links.length > 0) {
        linksBox.classList.remove("hidden");
        links.forEach((href) => {
          const chip = document.createElement("button");
          chip.type = "button";
          chip.className = "btn btn-secondary";
          chip.style.padding = "4px 7px";
          chip.style.fontSize = "10px";
          try {
            chip.textContent = new URL(href).hostname;
          } catch {
            chip.textContent = href.slice(0, 28);
          }
          chip.title = href;
          chip.addEventListener("click", () => {
            const urlInput = document.getElementById("target-url-input");
            if (urlInput) urlInput.value = href;
          });
          linksList.appendChild(chip);
        });
      } else {
        linksBox.classList.add("hidden");
      }
    }
  } catch (err) {
    badge.textContent = "Unavailable";
    badge.className = "badge badge-muted";
    const li = document.createElement("li");
    li.textContent = "Page script inspection is blocked on this page.";
    list.appendChild(li);
  }
}

document.addEventListener("DOMContentLoaded", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  activeTabUrl = tab?.url || "";
  document.getElementById("current-url").textContent = activeTabUrl || "No active URL";
  const urlInput = document.getElementById("target-url-input");
  if (urlInput && activeTabUrl.startsWith("http")) {
    urlInput.value = activeTabUrl;
  }

  const quick = inspectUrlLocally(activeTabUrl);
  const pill = document.getElementById("quick-status");
  pill.textContent = quick.label;
  pill.className = `status-pill status-${quick.level}`;

  const reasonsList = document.getElementById("quick-reasons");
  quick.reasons.forEach((reason) => {
    const li = document.createElement("li");
    li.textContent = reason;
    reasonsList.appendChild(li);
  });

  await detectSitePermissions(activeTabUrl);
  if (tab?.id) {
    await inspectActivePageDom(tab.id, activeTabUrl);
  }
  await checkAuth();

  document.getElementById("ext-login-form").addEventListener("submit", handleExtensionLogin);
  document.getElementById("btn-ext-logout").addEventListener("click", async () => {
    bearerToken = null;
    await chrome.storage.local.remove(["accessToken"]);
    await checkAuth();
  });
  document.getElementById("btn-deep-scan").addEventListener("click", runDeepScan);
  document.getElementById("btn-oauth-scan").addEventListener("click", runOAuthScan);
  document.getElementById("btn-perm-scan").addEventListener("click", runPermissionScan);
  document.getElementById("btn-site-settings").addEventListener("click", () => {
    try {
      const origin = new URL(activeTabUrl).origin;
      chrome.tabs.create({
        url: `chrome://settings/content/siteDetails?site=${encodeURIComponent(origin)}`,
      });
    } catch {
      chrome.tabs.create({ url: "chrome://settings/content" });
    }
  });
  document.getElementById("btn-open-dashboard").addEventListener("click", () => {
    chrome.tabs.create({ url: WEB_DASHBOARD });
  });
});
