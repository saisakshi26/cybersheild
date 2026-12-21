
"use client";

import { useCallback, useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  Cell,
} from "recharts";
import { getApiBase } from "../lib/api";
import type {
  AdvisorResult,
  AdvisorSource,
  AdvisorStatus,
  AdvisorReferencedScan,
  BreachRecord,
  CleanupAudit,
  CleanupItem,
  ExtractedLink,
  HygieneGuide,
  OAuthFlowGuideItem,
  RedirectHop,
  ScanFinding,
  ScanRecord,
} from "../types/cybershield";
import {
  Shield,
  LayoutDashboard,
  Globe,
  LogOut,
  Download,
  ShieldCheck,
  KeyRound,
  FileSearch,
  Trash2,
  Bot,
  FileText,
  Settings,
  Bell,
  Search,
  ArrowUpRight,
  LockKeyhole,
  Activity,
  Fingerprint,
  Menu,
  X,
  Plus,
  Clock3,
  CircleHelp,
  CheckCircle2,
  AlertTriangle,
  ShieldAlert,
} from "lucide-react";

const navigation = [
  { label: "Dashboard", icon: LayoutDashboard },
  { label: "Website Scanner", icon: Globe },
  { label: "Phishing Analyzer", icon: ShieldAlert },
  { label: "Download Guardian", icon: Download },
  { label: "Permission Guardian", icon: ShieldCheck },
  { label: "OAuth Security", icon: KeyRound },
  { label: "Data Protection", icon: FileSearch },
  { label: "Digital Cleanup", icon: Trash2 },
  { label: "AI Security Advisor", icon: Bot },
  { label: "Reports", icon: FileText },
];

const modules = [
  {
    name: "Website Scanner",
    description: "Check websites before you visit them.",
    icon: Globe,
    color: "blue",
    status: "Active",
  },
  {
    name: "Download Guardian",
    description: "Inspect files before opening or sharing.",
    icon: Download,
    color: "purple",
    status: "Active",
  },
  {
    name: "Permission Guardian",
    description: "Review sensitive website and app permissions.",
    icon: ShieldCheck,
    color: "cyan",
    status: "Active",
  },
  {
    name: "Login & OAuth Security",
    description: "Understand third-party account access.",
    icon: KeyRound,
    color: "orange",
    status: "Active",
  },
  {
    name: "Personal Data Protection",
    description: "Find sensitive information in selected files.",
    icon: Fingerprint,
    color: "pink",
    status: "Active",
  },
  {
    name: "Digital Cleanup",
    description: "Review risky activity, permissions, and security hygiene.",
    icon: Trash2,
    color: "green",
    status: "Active",
  },
];
const API_BASE = getApiBase();
export default function Home() {
  const [activePage, setActivePage] = useState("Dashboard");
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [showSetup, setShowSetup] = useState(false);
  const [search, setSearch] = useState("");
  const router = useRouter();

const [authReady, setAuthReady] = useState(false);
const [loggingOut, setLoggingOut] = useState(false);
const [websiteUrl, setWebsiteUrl] = useState("");
const [websiteScanning, setWebsiteScanning] = useState(false);
const [websiteResult, setWebsiteResult] = useState<ScanRecord | null>(null);
const [websiteError, setWebsiteError] = useState("");
const [scanHistory, setScanHistory] = useState<ScanRecord[]>([]);
const [historyLoading, setHistoryLoading] = useState(false);
const [selectedReport, setSelectedReport] = useState<ScanRecord | null>(null);
const [selectedFile, setSelectedFile] = useState<File | null>(null);
const [fileScanning, setFileScanning] =
 useState(false);
const [fileResult, setFileResult] = useState<ScanRecord | null>(null);
const [fileError, setFileError] = useState("");
const [permissionSource, setPermissionSource] = useState("android_apk");
const [permissionInput, setPermissionInput] = useState(
  [
    "android.permission.CAMERA",
    "android.permission.RECORD_AUDIO",
    "android.permission.INTERNET",
    "android.permission.READ_CONTACTS",
  ].join("\n")
);
const [permissionScanning, setPermissionScanning] = useState(false);
const [permissionResult, setPermissionResult] = useState<ScanRecord | null>(null);
const [permissionError, setPermissionError] = useState("");
const [apkFile, setApkFile] = useState<File | null>(null);
const [apkScanning, setApkScanning] = useState(false);
const [apkError, setApkError] = useState("");
const [oauthUrl, setOauthUrl] = useState("");
const [oauthScanning, setOauthScanning] = useState(false);
const [oauthResult, setOauthResult] = useState<ScanRecord | null>(null);
const [oauthError, setOauthError] = useState("");
const [dpEmail, setDpEmail] = useState("");
const [dpEmailConsent, setDpEmailConsent] = useState(false);
const [dpText, setDpText] = useState("");
const [dpTextConsent, setDpTextConsent] = useState(false);
const [dpEmailScanning, setDpEmailScanning] = useState(false);
const [dpTextScanning, setDpTextScanning] = useState(false);
const [dpResult, setDpResult] = useState<ScanRecord | null>(null);
const [dpError, setDpError] = useState("");
const [cleanupAudit, setCleanupAudit] = useState<CleanupAudit | null>(null);
const [cleanupLoading, setCleanupLoading] = useState(false);
const [cleanupError, setCleanupError] = useState("");
const [advisorQuestion, setAdvisorQuestion] = useState("");
const [advisorScanId, setAdvisorScanId] = useState<string>("");
const [advisorLoading, setAdvisorLoading] = useState(false);
const [advisorResult, setAdvisorResult] = useState<AdvisorResult | null>(null);
const [advisorError, setAdvisorError] = useState("");
const [advisorStatus, setAdvisorStatus] = useState<AdvisorStatus | null>(null);
const [phishText, setPhishText] = useState("");
const [phishSender, setPhishSender] = useState("");
const [phishReplyTo, setPhishReplyTo] = useState("");
const [phishScanning, setPhishScanning] = useState(false);
const [phishResult, setPhishResult] = useState<ScanRecord | null>(null);
const [phishError, setPhishError] = useState("");
const [currentUser, setCurrentUser] = useState<{ id: number; username: string; email: string } | null>(null);
const [showNotifications, setShowNotifications] = useState(false);
const [integrationsStatus, setIntegrationsStatus] = useState<{
  google_safe_browsing: boolean;
  virustotal: boolean;
  hibp: boolean;
  gemini_ai: boolean;
} | null>(null);
const [dashboardData, setDashboardData] = useState<{
  security_score: number | null;
  total_scans: number;
  websites_scanned: number;
  files_analyzed: number;
  permissions_scanned: number;
  oauth_scanned?: number;
  data_protection_scanned?: number;
  risks_identified: number;
  risk_distribution?: Array<{ name: string; count: number }>;
  recent_alerts?: Array<{
    scan_id: number;
    scan_type: string;
    target: string;
    high_count: number;
    created_at: string | null;
  }>;
  recent_activity: Array<{
    id: number;
    scan_type: string;
    target: string;
    status: string;
    created_at: string | null;
  }>;
  message: string;
} | null>(null);

useEffect(() => {
  let cancelled = false;

  async function verifySession() {
    try {
      const response = await fetch(`${API_BASE}/api/auth/me`, {
        credentials: "include",
        cache: "no-store",
      });

      if (!response.ok) {
        router.replace("/login");
        return;
      }

      const userData = await response.json();
      if (!cancelled) {
        setCurrentUser(userData);
        setAuthReady(true);
      }
    } catch (error) {
      console.error("Session verification failed:", error);
      router.replace("/login");
    }
  }

  verifySession();

  return () => {
    cancelled = true;
  };
}, [router]);

  const activeModule = modules.find((module) => module.name === activePage);
  async function handleLogout() {
  setLoggingOut(true);

  try {
    const response = await fetch(`${API_BASE}/api/auth/logout`, {
      method: "POST",
      credentials: "include",
    });

    if (!response.ok) {
      throw new Error("Logout failed");
    }

    router.replace("/login");
    router.refresh();
  } catch (error) {
    console.error("Logout failed:", error);
    setLoggingOut(false);
    alert("Unable to log out. Please try again.");
  }
}

const loadDashboardOverview = useCallback(async () => {
  try {
    const response = await fetch(`${API_BASE}/api/dashboard/overview`, {
      credentials: "include",
      cache: "no-store",
    });
    if (response.status === 401) {
      router.replace("/login");
      return;
    }
    if (!response.ok) return;
    const data = await response.json();
    setDashboardData(data);
  } catch (error) {
    console.warn("Dashboard overview unavailable:", error);
  }
}, [router]);

const loadScanHistory = useCallback(async () => {
  setHistoryLoading(true);
  try {
    const response = await fetch(`${API_BASE}/api/scans/`, {
      credentials: "include",
      cache: "no-store",
    });
    if (response.status === 401) {
      router.replace("/login");
      return;
    }
    if (!response.ok) {
      console.warn("Scan history request returned", response.status);
      return;
    }
    const data = await response.json();
    setScanHistory(Array.isArray(data) ? data : []);
  } catch (error) {
    console.warn("Scan history unavailable:", error);
  } finally {
    setHistoryLoading(false);
  }
}, [router]);

async function runPermissionScan(event: React.FormEvent<HTMLFormElement>) {
  event.preventDefault();
  setPermissionError("");
  setPermissionResult(null);

  const permissions = permissionInput
  .split(/[\r\n,;]+/)
  .map((item) => item.trim())
  .filter(Boolean);

  if (permissions.length === 0) {
    setPermissionError("Enter at least one permission to analyze.");
    return;
  }

  setPermissionScanning(true);
  try {
    const response = await fetch(`${API_BASE}/api/permissions/scan`, {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        source: permissionSource,
        permissions,
      }),
    });

    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.detail || "Permission analysis failed.");
    }

    setPermissionResult(data);
    await loadScanHistory();
  } catch (error) {
    setPermissionError(
      error instanceof Error ? error.message : "Unable to analyze permissions."
    );
  } finally {
    setPermissionScanning(false);
  }
}

async function runApkPermissionScan(event: React.FormEvent<HTMLFormElement>) {
  event.preventDefault();
  setApkError("");
  setPermissionError("");
  setPermissionResult(null);

  if (!apkFile) {
    setApkError("Choose an APK file first.");
    return;
  }

  if (!apkFile.name.toLowerCase().endsWith(".apk")) {
    setApkError("Please choose a file with the .apk extension.");
    return;
  }

  if (apkFile.size > 50 * 1024 * 1024) {
    setApkError("APK exceeds the 50 MB upload limit.");
    return;
  }

  setApkScanning(true);
  try {
    const formData = new FormData();
    formData.append("file", apkFile);

    const response = await fetch(`${API_BASE}/api/permissions/scan-apk`, {
      method: "POST",
      credentials: "include",
      body: formData,
    });

    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.detail || "APK permission analysis failed.");
    }

    setPermissionResult(data);
    await loadScanHistory();
  } catch (error) {
    setApkError(
      error instanceof Error ? error.message : "Unable to analyze this APK."
    );
  } finally {
    setApkScanning(false);
  }
}

async function runFileScan(event: React.FormEvent<HTMLFormElement>) {
  event.preventDefault();
  setFileError("");
  setFileResult(null);

  if (!selectedFile) {
    setFileError("Choose a PDF, ZIP, APK or EXE file first.");
    return;
  }

  setFileScanning(true);
  try {
    const formData = new FormData();
    formData.append("file", selectedFile);

    const response = await fetch(`${API_BASE}/api/files/scan`, {
      method: "POST",
      credentials: "include",
      body: formData,
    });

    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.detail || "File scan failed.");
    }

    setFileResult(data);
    await loadScanHistory();
  } catch (error) {
    setFileError(error instanceof Error ? error.message : "Unable to scan this file.");
  } finally {
    setFileScanning(false);
  }
}

async function runPhishingMessageScan(event: React.FormEvent<HTMLFormElement>) {
  event.preventDefault();
  setPhishError("");
  setPhishResult(null);

  if (phishText.trim().length < 5) {
    setPhishError("Paste at least 5 characters of message or email text.");
    return;
  }

  setPhishScanning(true);
  try {
    const response = await fetch(`${API_BASE}/api/phishing/analyze-message`, {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        message: phishText,
        sender: phishSender.trim() || null,
        reply_to: phishReplyTo.trim() || null,
      }),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.detail || "Phishing message analysis failed.");
    setPhishResult(data);
    await loadScanHistory();
  } catch (error) {
    setPhishError(error instanceof Error ? error.message : "Unable to analyze message.");
  } finally {
    setPhishScanning(false);
  }
}

async function loadIntegrationsStatus() {
  try {
    const response = await fetch(`${API_BASE}/api/system/integrations`, {
      credentials: "include",
      cache: "no-store",
    });
    if (!response.ok) return;
    setIntegrationsStatus(await response.json());
  } catch (error) {
    console.warn("Integrations status unavailable:", error);
  }
}

async function loadAdvisorStatus() {
  try {
    const response = await fetch(`${API_BASE}/api/advisor/status`, {
      credentials: "include",
      cache: "no-store",
    });
    if (!response.ok) return;
    setAdvisorStatus(await response.json());
  } catch (error) {
    console.warn("Advisor status unavailable:", error);
  }
}

async function askSecurityAdvisor(event: React.FormEvent<HTMLFormElement>) {
  event.preventDefault();
  setAdvisorError("");
  setAdvisorResult(null);

  const q = advisorQuestion.trim();
  if (q.length < 2) {
    setAdvisorError("Enter a cybersecurity question (at least 2 characters).");
    return;
  }

  setAdvisorLoading(true);
  try {
    const payload: { question: string; scan_id?: number } = { question: q };
    if (advisorScanId) {
      payload.scan_id = Number(advisorScanId);
    }
    const response = await fetch(`${API_BASE}/api/advisor/ask`, {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.detail || "Unable to get advisor response.");
    setAdvisorResult(data);
    await loadAdvisorStatus();
  } catch (error) {
    setAdvisorError(error instanceof Error ? error.message : "Unable to reach AI Security Advisor.");
  } finally {
    setAdvisorLoading(false);
  }
}

const loadCleanupAudit = useCallback(async () => {
  setCleanupLoading(true);
  setCleanupError("");
  try {
    const response = await fetch(`${API_BASE}/api/cleanup/audit`, {
      credentials: "include",
      cache: "no-store",
    });
    if (response.status === 401) {
      router.replace("/login");
      return;
    }
    const data = await response.json();
    if (!response.ok) throw new Error(data.detail || "Unable to load cleanup audit.");
    setCleanupAudit(data);
  } catch (error) {
    setCleanupError(error instanceof Error ? error.message : "Unable to load cleanup audit.");
  } finally {
    setCleanupLoading(false);
  }
}, [router]);

async function removeCleanupScanRecord(scanId: number) {
  const confirmed = window.confirm(
    `Remove scan #${scanId} from your CyberShield history? This only removes the saved report record and does not delete any files on your device.`
  );
  if (!confirmed) return;

  try {
    const response = await fetch(`${API_BASE}/api/cleanup/scans/${scanId}?confirm=true`, {
      method: "DELETE",
      credentials: "include",
    });
    if (!response.ok) {
      const data = await response.json().catch(() => ({}));
      throw new Error(data.detail || "Could not remove scan record.");
    }
    await loadCleanupAudit();
    await loadDashboardOverview();
  } catch (error) {
    setCleanupError(error instanceof Error ? error.message : "Could not remove scan record.");
  }
}

async function downloadScanPdf(scanId?: number) {
  if (!scanId) return;
  try {
    const response = await fetch(`${API_BASE}/api/scans/${scanId}/pdf`, {
      credentials: "include",
    });
    if (!response.ok) {
      throw new Error("Could not download PDF report.");
    }
    const blob = await response.blob();
    const url = window.URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `cybershield-report-${scanId}.pdf`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.URL.revokeObjectURL(url);
  } catch (error) {
    console.error("PDF download error:", error);
    alert("Unable to download the PDF report. Please try again.");
  }
}

async function runEmailExposureCheck(event: React.FormEvent<HTMLFormElement>) {
  event.preventDefault();
  setDpError("");
  setDpResult(null);
  if (!dpEmailConsent) {
    setDpError("Please confirm explicit consent before checking your email.");
    return;
  }
  setDpEmailScanning(true);
  try {
    const response = await fetch(`${API_BASE}/api/data-protection/check-email`, {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: dpEmail.trim(), consent_given: dpEmailConsent }),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.detail || "Email exposure check failed.");
    setDpResult(data);
    await loadScanHistory();
  } catch (error) {
    setDpError(error instanceof Error ? error.message : "Unable to check email exposure.");
  } finally {
    setDpEmailScanning(false);
  }
}

async function runTextPiiScan(event: React.FormEvent<HTMLFormElement>) {
  event.preventDefault();
  setDpError("");
  setDpResult(null);
  if (!dpTextConsent) {
    setDpError("Please confirm explicit consent before scanning text.");
    return;
  }
  setDpTextScanning(true);
  try {
    const response = await fetch(`${API_BASE}/api/data-protection/scan-text`, {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: dpText, consent_given: dpTextConsent }),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.detail || "Sensitive data scan failed.");
    setDpResult(data);
    await loadScanHistory();
  } catch (error) {
    setDpError(error instanceof Error ? error.message : "Unable to inspect text.");
  } finally {
    setDpTextScanning(false);
  }
}

async function runOAuthScan(event: React.FormEvent<HTMLFormElement>) {
  event.preventDefault();
  setOauthError("");
  setOauthResult(null);

  const target = oauthUrl.trim();
  if (!target) {
    setOauthError("Enter a login or OAuth authorization URL to inspect.");
    return;
  }

  setOauthScanning(true);
  try {
    const response = await fetch(`${API_BASE}/api/oauth/scan`, {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: target }),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.detail || "OAuth analysis failed.");
    setOauthResult(data);
    await loadScanHistory();
  } catch (error) {
    setOauthError(error instanceof Error ? error.message : "Unable to analyze this URL.");
  } finally {
    setOauthScanning(false);
  }
}

async function runWebsiteScan(event: React.FormEvent<HTMLFormElement>) {
  event.preventDefault();
  setWebsiteError("");
  setWebsiteResult(null);

  const target = websiteUrl.trim();
  if (!target) {
    setWebsiteError("Enter a website URL to scan.");
    return;
  }

  setWebsiteScanning(true);
  try {
    const response = await fetch(`${API_BASE}/api/scans/website`, {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scan_type: "website", target }),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.detail || data.error || "Website scan failed.");
    setWebsiteResult(data);
    await loadScanHistory();
  } catch (error) {
    setWebsiteError(error instanceof Error ? error.message : "Unable to complete the scan.");
  } finally {
    setWebsiteScanning(false);
  }
}

useEffect(() => {
  if (!authReady) return;
  const timer = window.setTimeout(() => {
    if (activePage === "Dashboard") {
      void loadDashboardOverview();
    }
    if (["Website Scanner", "Phishing Analyzer", "Download Guardian", "Permission Guardian", "OAuth Security", "Login & OAuth Security", "Data Protection", "Personal Data Protection", "AI Security Advisor", "Reports"].includes(activePage)) {
      void loadScanHistory();
    }
    if (activePage === "Digital Cleanup") {
      void loadCleanupAudit();
    }
    if (activePage === "AI Security Advisor") {
      void loadAdvisorStatus();
    }
    if (activePage === "Settings") {
      void loadIntegrationsStatus();
    }
  }, 0);
  return () => window.clearTimeout(timer);
}, [authReady, activePage, loadDashboardOverview, loadScanHistory, loadCleanupAudit]);

if (!authReady) {
  return (
    <div className="flex min-h-screen items-center justify-center bg-[#090F1D] text-cyan-400">
      <div className="text-center">
        <Shield className="mx-auto mb-4 h-10 w-10 animate-pulse" />
        <p className="text-sm font-medium">
          Verifying your CyberShield session...
        </p>
      </div>
    </div>
  );
}
  return (
    <div className="min-h-screen bg-[#090F1D] text-slate-100">
      <div className="flex min-h-screen">
        {sidebarOpen && (
          <button
            aria-label="Close sidebar"
            onClick={() => setSidebarOpen(false)}
            className="fixed inset-0 z-40 bg-black/60 lg:hidden"
          />
        )}

        <aside
          className={`fixed inset-y-0 left-0 z-50 flex w-[265px] flex-col border-r border-white/[0.07] bg-[#0D1526] transition-transform duration-300 lg:static lg:translate-x-0 ${
            sidebarOpen ? "translate-x-0" : "-translate-x-full"
          }`}
        >
          <div className="flex h-[82px] items-center justify-between border-b border-white/[0.07] px-6">
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-400/30 bg-cyan-400/10">
                <Shield className="h-6 w-6 text-cyan-400" />
              </div>
              <div className="text-[21px] font-extrabold tracking-tight">
                <span className="text-white">CYBER</span>
                <span className="text-cyan-400">SHIELD</span>
              </div>
            </div>
            <button
              onClick={() => setSidebarOpen(false)}
              className="text-slate-400 lg:hidden"
              aria-label="Close menu"
            >
              <X size={20} />
            </button>
          </div>

          <div className="px-4 pt-7">
            <p className="mb-3 px-3 text-[10px] font-bold uppercase tracking-[2px] text-slate-500">
              Workspace
            </p>
            <nav className="space-y-1">
              {navigation.map((item) => {
                const Icon = item.icon;
                const selected = activePage === item.label;
                return (
                  <button
                    key={item.label}
                    onClick={() => {
                      setActivePage(item.label);
                      setSidebarOpen(false);
                    }}
                    className={`group flex w-full items-center gap-3 rounded-xl px-3 py-3 text-left text-[13px] font-medium transition ${
                      selected
                        ? "border border-cyan-400/20 bg-cyan-400/[0.10] text-cyan-300"
                        : "text-slate-400 hover:bg-white/[0.04] hover:text-white"
                    }`}
                  >
                    <Icon
                      size={18}
                      className={
                        selected
                          ? "text-cyan-400"
                          : "text-slate-500 group-hover:text-slate-300"
                      }
                    />
                    {item.label}
                    {selected && (
                      <span className="ml-auto h-1.5 w-1.5 rounded-full bg-cyan-400" />
                    )}
                  </button>
                );
              })}
            </nav>
          </div>

          <div className="mt-auto p-4">
            <div className="rounded-2xl border border-cyan-400/15 bg-gradient-to-br from-blue-500/10 to-cyan-400/[0.04] p-4">
              <div className="mb-3 flex h-9 w-9 items-center justify-center rounded-xl bg-cyan-400/10">
                <LockKeyhole size={18} className="text-cyan-400" />
              </div>
              <p className="text-sm font-semibold text-white">Stay protected</p>
              <p className="mt-1 text-xs leading-5 text-slate-400">
                Learn how to protect your digital identity.
              </p>
              <button
                onClick={() => setActivePage("AI Security Advisor")}
                className="mt-3 flex items-center gap-2 text-xs font-semibold text-cyan-400 hover:text-cyan-300"
              >
                Explore security tips <ArrowUpRight size={14} />
              </button>
            </div>

            <button
              onClick={() => setActivePage("Settings")}
              className="mt-4 flex w-full items-center gap-3 rounded-xl px-3 py-3 text-sm text-slate-400 hover:bg-white/[0.04] hover:text-white"
            >
              <Settings size={18} />
              Settings
            </button>
            <div className="mt-3 border-t border-white/[0.07] pt-4">
              <div className="flex items-center gap-3 px-2">
                <div className="flex h-9 w-9 items-center justify-center rounded-full bg-gradient-to-br from-blue-500 to-cyan-400 text-sm font-bold text-white">
                  {(currentUser?.username?.[0] || "U").toUpperCase()}
                </div>
                <div className="min-w-0 flex-1">
                  <p className="truncate text-sm font-semibold text-white">{currentUser?.username || "Your account"}</p>
                  <p className="truncate text-xs text-slate-500">{currentUser?.email || "Personal workspace"}</p>
                </div>
              </div>
            </div>
          </div>
        </aside>

        <main className="min-w-0 flex-1">
          <header className="sticky top-0 z-30 flex h-[82px] items-center justify-between border-b border-white/[0.07] bg-[#090F1D]/95 px-5 backdrop-blur-xl sm:px-8">
            <div className="flex items-center gap-3">
              <button
                onClick={() => setSidebarOpen(true)}
                className="text-slate-400 lg:hidden"
                aria-label="Open menu"
              >
                <Menu size={22} />
              </button>
              <div>
                <p className="text-xs text-slate-500">Workspace / {activePage}</p>
                <h1 className="mt-1 text-lg font-bold text-white">{activePage}</h1>
              </div>
            </div>

            <div className="flex items-center gap-3">
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  setActivePage("Reports");
                }}
                className="hidden items-center gap-2 rounded-xl border border-white/[0.08] bg-[#111B2E] px-3 py-2.5 md:flex"
              >
                <Search size={16} className="text-slate-500" />
                <input
                  value={search}
                  onChange={(e) => {
                    setSearch(e.target.value);
                    if (activePage !== "Reports" && e.target.value.trim().length > 0) {
                      setActivePage("Reports");
                    }
                  }}
                  placeholder="Search reports..."
                  className="w-36 bg-transparent text-xs text-white outline-none placeholder:text-slate-500"
                />
                <span className="rounded border border-white/10 px-1.5 py-0.5 text-[10px] text-slate-500">
                  /
                </span>
              </form>
              <div className="relative">
                <button
                  type="button"
                  onClick={() => setShowNotifications((prev) => !prev)}
                  aria-label="Notifications"
                  className="relative rounded-xl border border-white/[0.08] bg-[#111B2E] p-2.5 text-slate-400 hover:text-white"
                >
                  <Bell size={17} />
                  {(dashboardData?.recent_alerts?.length ?? 0) > 0 && (
                    <span className="absolute right-2 top-2 h-1.5 w-1.5 rounded-full bg-red-400" />
                  )}
                </button>
                {showNotifications && (
                  <div className="absolute right-0 mt-2 w-80 rounded-2xl border border-white/10 bg-[#111B2E] p-4 shadow-2xl z-50">
                    <div className="flex items-center justify-between border-b border-white/[0.07] pb-2">
                      <p className="text-xs font-bold uppercase tracking-wider text-slate-300">Security Alerts</p>
                      <button
                        type="button"
                        onClick={() => setShowNotifications(false)}
                        className="text-slate-400 hover:text-white"
                        aria-label="Close alerts"
                      >
                        <X size={14} />
                      </button>
                    </div>
                    {(dashboardData?.recent_alerts || []).length === 0 ? (
                      <p className="mt-3 text-xs text-slate-400">No high-risk alerts recorded.</p>
                    ) : (
                      <div className="mt-3 space-y-2">
                        {dashboardData!.recent_alerts!.map((alertItem) => (
                          <button
                            type="button"
                            key={alertItem.scan_id}
                            onClick={() => {
                              setShowNotifications(false);
                              setActivePage("Reports");
                            }}
                            className="w-full rounded-xl border border-red-400/20 bg-red-500/[0.06] p-2.5 text-left hover:bg-red-500/10"
                          >
                            <p className="truncate text-xs font-semibold text-red-200">{alertItem.target}</p>
                            <p className="mt-0.5 text-[10px] text-red-300/80">
                              {alertItem.high_count} high/critical finding(s) · {alertItem.scan_type}
                            </p>
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>
              <button
                type="button"
                onClick={() => setActivePage("Settings")}
                title={currentUser?.username || "Settings"}
                className="hidden h-9 w-9 items-center justify-center rounded-full border border-cyan-400/20 bg-cyan-400/10 text-xs font-bold text-cyan-300 sm:flex"
              >
                {(currentUser?.username?.[0] || "U").toUpperCase()}
              </button>
              <button
                  onClick={handleLogout}
                 disabled={loggingOut}
                className="flex items-center gap-2 rounded-xl border border-red-400/20 bg-red-400/[0.06] px-3 py-2.5 text-xs font-semibold text-red-300 transition hover:bg-red-400/15 disabled:opacity-50"
>
  <LogOut size={16} />
  {loggingOut ? "Logging out..." : "Logout"}
</button>
            </div>
          </header>

          <div className="mx-auto max-w-[1500px] p-5 sm:p-8">
            {activePage === "Dashboard" ? (
              <>
                <div className="mb-8 flex flex-col justify-between gap-4 xl:flex-row xl:items-center">
                  <div>
                    <div className="mb-2 flex items-center gap-2">
                      <span className="h-2 w-2 rounded-full bg-cyan-400" />
                      <p className="text-[11px] font-bold uppercase tracking-[2px] text-cyan-400">
                        Your digital security center
                      </p>
                    </div>
                    <h2 className="text-2xl font-bold tracking-tight text-white sm:text-3xl">
                      Welcome to <span className="text-cyan-400">CyberShield.</span>
                    </h2>
                    <p className="mt-2 text-sm text-slate-400">
                      Discover your digital footprint. Understand your risks. Stay protected.
                    </p>
                  </div>
                  <button
                    onClick={() => setShowSetup(true)}
                    className="flex items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-blue-500 to-cyan-400 px-5 py-3 text-sm font-bold text-[#07111F] shadow-lg shadow-cyan-500/10 transition hover:brightness-110"
                  >
                    <Plus size={17} /> Start digital footprint audit
                  </button>
                </div>

                <div className="mb-6 grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
                  {[
                    {
                      label: "Security Score",
                      value:
                        dashboardData?.security_score !== null &&
                        dashboardData?.security_score !== undefined
                          ? `${dashboardData.security_score}%`
                          : "—",
                      note:
                        dashboardData?.security_score !== null &&
                        dashboardData?.security_score !== undefined
                          ? dashboardData.message
                          : "Not assessed yet",
                      icon: ShieldCheck,
                      color: "cyan",
                    },
                    {
                      label: "Websites Scanned",
                      value: String(dashboardData?.websites_scanned ?? 0),
                      note:
                        (dashboardData?.websites_scanned ?? 0) > 0
                          ? "Saved to your account"
                          : "No scans performed",
                      icon: Globe,
                      color: "blue",
                    },
                    {
                      label: "Files Analyzed",
                      value: String(dashboardData?.files_analyzed ?? 0),
                      note:
                        (dashboardData?.files_analyzed ?? 0) > 0
                          ? "Static inspections logged"
                          : "No files analyzed",
                      icon: FileSearch,
                      color: "purple",
                    },
                    {
                      label: "Risks Identified",
                      value: String(dashboardData?.risks_identified ?? 0),
                      note:
                        (dashboardData?.risks_identified ?? 0) > 0
                          ? "High & medium findings"
                          : dashboardData?.total_scans
                            ? "No high/medium findings"
                            : "Awaiting first audit",
                      icon: ShieldAlert,
                      color: "orange",
                    },
                  ].map((stat) => {
                    const Icon = stat.icon;
                    const colorMap: Record<string, string> = {
                      cyan: "bg-cyan-400/10 text-cyan-400",
                      blue: "bg-blue-400/10 text-blue-400",
                      purple: "bg-purple-400/10 text-purple-400",
                      orange: "bg-orange-400/10 text-orange-400",
                    };
                    return (
                      <div
                        key={stat.label}
                        className="rounded-2xl border border-white/[0.07] bg-[#111B2E] p-5 transition hover:border-cyan-400/20"
                      >
                        <div className="flex items-center justify-between">
                          <p className="text-xs font-medium text-slate-400">{stat.label}</p>
                          <div className={`rounded-xl p-2.5 ${colorMap[stat.color]}`}>
                            <Icon size={19} />
                          </div>
                        </div>
                        <p className="mt-5 text-3xl font-bold tracking-tight text-white">
                          {stat.value}
                        </p>
                        <p className="mt-1 text-xs text-slate-500">{stat.note}</p>
                      </div>
                    );
                  })}
                </div>

                <div className="mb-6 grid grid-cols-1 gap-5 xl:grid-cols-3">
                  <section className="rounded-2xl border border-white/[0.07] bg-[#111B2E] p-6 xl:col-span-2">
                    <div className="flex items-center justify-between">
                      <div>
                        <h3 className="font-semibold text-white">Your digital footprint</h3>
                        <p className="mt-1 text-xs text-slate-500">
                          Coverage and risk distribution across your CyberShield scans
                        </p>
                      </div>
                      <span className={`rounded-lg border px-3 py-1.5 text-[10px] font-semibold ${
                        (dashboardData?.total_scans ?? 0) > 0
                          ? "border-emerald-400/20 bg-emerald-400/10 text-emerald-300"
                          : "border-amber-400/20 bg-amber-400/[0.08] text-amber-300"
                      }`}>
                        {(dashboardData?.total_scans ?? 0) > 0 ? `${dashboardData?.total_scans} total scan(s)` : "Not started"}
                      </span>
                    </div>
                    <div className="mt-6 grid grid-cols-1 gap-3 sm:grid-cols-3">
                      {[
                        {
                          name: "Web & OAuth",
                          detail: "Websites & login checks",
                          count: (dashboardData?.websites_scanned ?? 0) + (dashboardData?.oauth_scanned ?? 0),
                          icon: Globe,
                        },
                        {
                          name: "Permissions & Data",
                          detail: "Apps, browser & PII checks",
                          count: (dashboardData?.permissions_scanned ?? 0) + (dashboardData?.data_protection_scanned ?? 0),
                          icon: ShieldCheck,
                        },
                        {
                          name: "Files & downloads",
                          detail: "Static file inspections",
                          count: dashboardData?.files_analyzed ?? 0,
                          icon: Download,
                        },
                      ].map((source) => {
                        const Icon = source.icon;
                        return (
                          <div
                            key={source.name}
                            className="rounded-xl border border-white/[0.07] bg-[#0C1526] p-4"
                          >
                            <Icon size={20} className="text-cyan-400" />
                            <p className="mt-4 text-sm font-semibold text-slate-200">
                              {source.name}
                            </p>
                            <p className="mt-1 text-[11px] text-slate-500">{source.detail}</p>
                            <p className="mt-4 flex items-center gap-1.5 text-[10px] text-cyan-300">
                              <Clock3 size={12} /> {source.count > 0 ? `${source.count} scan(s) logged` : "Awaiting first scan"}
                            </p>
                          </div>
                        );
                      })}
                    </div>

                    {dashboardData?.risk_distribution && (dashboardData.total_scans ?? 0) > 0 ? (
                      <div className="mt-6 rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                        <p className="mb-3 text-xs font-semibold text-slate-300">Findings Severity Distribution</p>
                        <div className="h-44 w-full">
                          <ResponsiveContainer width="100%" height="100%">
                            <BarChart data={dashboardData.risk_distribution}>
                              <XAxis dataKey="name" stroke="#94a3b8" fontSize={11} />
                              <YAxis stroke="#94a3b8" fontSize={11} allowDecimals={false} />
                              <Tooltip
                                contentStyle={{
                                  backgroundColor: "#090F1D",
                                  border: "1px solid rgba(255,255,255,0.1)",
                                  borderRadius: "10px",
                                  fontSize: "12px",
                                }}
                              />
                              <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                                {dashboardData.risk_distribution.map((entry) => (
                                  <Cell
                                    key={entry.name}
                                    fill={
                                      entry.name === "Critical"
                                        ? "#ef4444"
                                        : entry.name === "High"
                                          ? "#f97316"
                                          : entry.name === "Medium"
                                            ? "#eab308"
                                            : "#22d3ee"
                                    }
                                  />
                                ))}
                              </Bar>
                            </BarChart>
                          </ResponsiveContainer>
                        </div>
                      </div>
                    ) : (
                      <button
                        onClick={() => setShowSetup(true)}
                        className="mt-5 flex items-center gap-2 text-xs font-semibold text-cyan-400 hover:text-cyan-300"
                      >
                        Set up your first audit <ArrowUpRight size={14} />
                      </button>
                    )}
                  </section>

                  <section className="rounded-2xl border border-white/[0.07] bg-[#111B2E] p-6">
                    <div className="flex items-center gap-2">
                      <Activity size={18} className="text-cyan-400" />
                      <h3 className="font-semibold text-white">Security activity</h3>
                    </div>
                    {dashboardData?.recent_activity &&
                    dashboardData.recent_activity.length > 0 ? (
                      <div className="mt-4 space-y-2.5">
                        {dashboardData.recent_activity.map((item) => (
                          <div
                            key={item.id}
                            className="flex items-center justify-between gap-3 rounded-xl border border-white/[0.07] bg-[#0C1526] p-3"
                          >
                            <div className="min-w-0">
                              <p className="truncate text-xs font-semibold text-slate-200">
                                {item.target}
                              </p>
                              <p className="mt-0.5 text-[10px] uppercase tracking-wider text-slate-500">
                                {item.scan_type} ·{" "}
                                {item.created_at
                                  ? new Date(item.created_at).toLocaleDateString()
                                  : "Recent"}
                              </p>
                            </div>
                            <span
                              className={`shrink-0 rounded-md px-2 py-0.5 text-[10px] font-bold uppercase ${
                                item.status === "completed"
                                  ? "bg-emerald-400/10 text-emerald-300"
                                  : "bg-amber-400/10 text-amber-300"
                              }`}
                            >
                              {item.status}
                            </span>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <div className="flex min-h-[210px] flex-col items-center justify-center text-center">
                        <div className="flex h-14 w-14 items-center justify-center rounded-2xl border border-white/[0.07] bg-[#0C1526]">
                          <Activity size={24} className="text-slate-500" />
                        </div>
                        <p className="mt-4 text-sm font-semibold text-slate-300">
                          No activity yet
                        </p>
                        <p className="mt-2 max-w-[220px] text-xs leading-5 text-slate-500">
                          Your scan history and security events will appear here.
                        </p>
                      </div>
                    )}
                  </section>
                </div>

                <section className="rounded-2xl border border-white/[0.07] bg-[#111B2E] p-6">
                  <div className="mb-5 flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
                    <div>
                      <h3 className="font-semibold text-white">Protection modules</h3>
                      <p className="mt-1 text-xs text-slate-500">
                        Eight layers designed to protect your digital life
                      </p>
                    </div>
                    <span className="text-xs text-slate-500">6 core modules shown</span>
                  </div>
                  <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
                    {modules.map((module) => {
                      const Icon = module.icon;
                      const colors: Record<string, string> = {
                        blue: "bg-blue-400/10 text-blue-400",
                        purple: "bg-purple-400/10 text-purple-400",
                        cyan: "bg-cyan-400/10 text-cyan-400",
                        orange: "bg-orange-400/10 text-orange-400",
                        pink: "bg-pink-400/10 text-pink-400",
                        green: "bg-emerald-400/10 text-emerald-400",
                      };
                      return (
                        <button
                          key={module.name}
                          onClick={() => setActivePage(module.name)}
                          className="group rounded-xl border border-white/[0.07] bg-[#0C1526] p-4 text-left transition hover:-translate-y-0.5 hover:border-cyan-400/30"
                        >
                          <div className="flex items-start justify-between">
                            <div className={`rounded-xl p-2.5 ${colors[module.color]}`}>
                              <Icon size={20} />
                            </div>
                            <ArrowUpRight
                              size={16}
                              className="text-slate-600 transition group-hover:text-cyan-400"
                            />
                          </div>
                          <p className="mt-4 text-sm font-semibold text-slate-200">
                            {module.name}
                          </p>
                          <p className="mt-1 min-h-9 text-xs leading-5 text-slate-500">
                            {module.description}
                          </p>
                          <p className="mt-3 text-[10px] font-medium text-slate-500">
                            {module.status}
                          </p>
                        </button>
                      );
                    })}
                  </div>
                </section>

                <div className="mt-6 flex flex-col gap-3 rounded-2xl border border-blue-400/15 bg-blue-400/[0.05] p-5 sm:flex-row sm:items-center">
                  <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-blue-400/10">
                    <CircleHelp size={20} className="text-blue-400" />
                  </div>
                  <div className="flex-1">
                    <p className="text-sm font-semibold text-slate-200">
                      Your privacy comes first
                    </p>
                    <p className="mt-1 text-xs leading-5 text-slate-400">
                      CyberShield will only inspect data sources you explicitly connect or files you choose to provide.
                      Your dashboard does not automatically access your entire device.
                    </p>
                  </div>
                  <button
                    onClick={() => setActivePage("Settings")}
                    className="shrink-0 text-xs font-semibold text-cyan-400 hover:text-cyan-300"
                  >
                    Privacy settings
                  </button>
                </div>
              </>
            ) : activePage === "Phishing Analyzer" ? (
              <div className="space-y-6">
                <section className="rounded-2xl border border-cyan-400/15 bg-gradient-to-br from-[#111B2E] to-[#0C1526] p-6 sm:p-8">
                  <div className="flex items-center gap-3">
                    <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-cyan-400/10">
                      <ShieldAlert size={25} className="text-cyan-400" />
                    </div>
                    <div>
                      <h2 className="text-xl font-bold text-white">Phishing Message &amp; Link Analyzer</h2>
                      <p className="mt-1 text-sm text-slate-400">Paste a suspicious email, SMS, or message to inspect urgency tactics, sender spoofing, and embedded links.</p>
                    </div>
                  </div>

                  <form onSubmit={runPhishingMessageScan} className="mt-7 space-y-4">
                    <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                      <div>
                        <label htmlFor="phish-sender" className="mb-2 block text-xs font-semibold text-slate-300">From address (optional)</label>
                        <input
                          id="phish-sender"
                          value={phishSender}
                          onChange={(e) => setPhishSender(e.target.value)}
                          placeholder="alerts@example.com"
                          className="w-full rounded-xl border border-white/10 bg-[#090F1D] px-4 py-3 text-sm text-white outline-none placeholder:text-slate-500 focus:border-cyan-400/50"
                        />
                      </div>
                      <div>
                        <label htmlFor="phish-reply" className="mb-2 block text-xs font-semibold text-slate-300">Reply-To address (optional)</label>
                        <input
                          id="phish-reply"
                          value={phishReplyTo}
                          onChange={(e) => setPhishReplyTo(e.target.value)}
                          placeholder="support@other-domain.xyz"
                          className="w-full rounded-xl border border-white/10 bg-[#090F1D] px-4 py-3 text-sm text-white outline-none placeholder:text-slate-500 focus:border-cyan-400/50"
                        />
                      </div>
                    </div>

                    <div>
                      <label htmlFor="phish-text" className="mb-2 block text-xs font-semibold text-slate-300">Message or email content</label>
                      <textarea
                        id="phish-text"
                        required
                        rows={5}
                        value={phishText}
                        onChange={(e) => setPhishText(e.target.value)}
                        placeholder="Paste suspicious email or text message here (raw message is analyzed in memory and never saved)..."
                        className="w-full rounded-xl border border-white/10 bg-[#090F1D] p-4 text-sm text-white outline-none placeholder:text-slate-500 focus:border-cyan-400/50"
                      />
                    </div>

                    <button
                      type="submit"
                      disabled={phishScanning}
                      className="flex items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-blue-500 to-cyan-400 px-6 py-3 text-sm font-bold text-[#07111F] hover:brightness-110 disabled:opacity-60"
                    >
                      <ShieldAlert size={17} /> {phishScanning ? "Analyzing message..." : "Analyze message"}
                    </button>
                  </form>
                  {phishError && <div className="mt-5 rounded-xl border border-red-400/20 bg-red-400/[0.06] p-4 text-sm text-red-300">{phishError}</div>}
                </section>

                {phishResult?.result && (
                  <section className="rounded-2xl border border-white/[0.07] bg-[#111B2E] p-6">
                    <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
                      <div>
                        <h3 className="text-lg font-bold text-white">Phishing analysis report</h3>
                        <p className="mt-1 text-xs text-slate-400">
                          Score: {phishResult.result.security_score}/100 · {phishResult.result.extracted_links?.length ?? 0} link(s) extracted
                        </p>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className={`rounded-lg border px-3 py-1.5 text-xs font-semibold ${
                          phishResult.result.risk_level === "high"
                            ? "border-red-400/25 bg-red-500/15 text-red-300"
                            : phishResult.result.risk_level === "caution"
                              ? "border-amber-400/20 bg-amber-400/10 text-amber-300"
                              : "border-emerald-400/20 bg-emerald-400/10 text-emerald-300"
                        }`}>
                          {phishResult.result.risk_label}
                        </span>
                        {(phishResult.scan_id ?? phishResult.id) && (
                          <button
                            type="button"
                            onClick={() => downloadScanPdf(phishResult.scan_id ?? phishResult.id)}
                            className="flex items-center gap-1.5 rounded-lg border border-cyan-400/30 bg-cyan-400/10 px-3 py-1.5 text-xs font-semibold text-cyan-300 hover:bg-cyan-400/20"
                          >
                            <Download size={14} /> Download PDF
                          </button>
                        )}
                      </div>
                    </div>

                    {(phishResult.result.extracted_links || []).length > 0 && (
                      <div className="mt-5">
                        <h4 className="mb-2 text-sm font-semibold text-white">Extracted Links</h4>
                        <div className="space-y-2">
                          {(phishResult.result.extracted_links || []).map((lk: ExtractedLink, idx: number) => (
                            <div key={idx} className="flex flex-col justify-between gap-2 rounded-xl border border-white/[0.07] bg-[#0C1526] p-3 sm:flex-row sm:items-center">
                              <div className="min-w-0">
                                <p className="break-all text-xs font-medium text-cyan-200">{lk.url}</p>
                                <p className="mt-1 text-[11px] text-slate-400">
                                  {lk.flags?.length ? lk.flags.join(" · ") : "No local URL flags"}
                                </p>
                              </div>
                              <button
                                type="button"
                                onClick={() => {
                                  setWebsiteUrl(lk.url);
                                  setActivePage("Website Scanner");
                                }}
                                className="shrink-0 rounded-lg border border-cyan-400/25 bg-cyan-400/10 px-3 py-1.5 text-xs font-semibold text-cyan-300 hover:bg-cyan-400/20"
                              >
                                Deep Scan Link →
                              </button>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    <div className="mt-5 space-y-2">
                      <h4 className="font-semibold text-white">Findings</h4>
                      {(phishResult.result.findings || []).map((finding: ScanFinding, idx: number) => (
                        <div key={idx} className="rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                          <div className="flex items-center justify-between gap-2">
                            <p className="text-sm font-semibold text-slate-200">{finding.name}</p>
                            <span className={`rounded-md px-2 py-1 text-[10px] font-bold uppercase ${
                              finding.severity === "high" ? "bg-red-500/15 text-red-300" : finding.severity === "medium" ? "bg-amber-400/10 text-amber-300" : "bg-cyan-400/10 text-cyan-300"
                            }`}>{finding.severity}</span>
                          </div>
                          <p className="mt-1.5 text-xs leading-5 text-slate-400">{finding.description}</p>
                        </div>
                      ))}
                    </div>

                    {(phishResult.result.recommendations || []).length > 0 && (
                      <div className="mt-5 rounded-xl border border-amber-400/15 bg-amber-400/[0.05] p-4">
                        <h4 className="font-semibold text-amber-200">Recommendations</h4>
                        <ul className="mt-2 list-disc space-y-1.5 pl-5 text-xs leading-5 text-slate-300">
                          {(phishResult.result.recommendations || []).map((rec: string, idx: number) => <li key={idx}>{rec}</li>)}
                        </ul>
                      </div>
                    )}
                  </section>
                )}

                <section className="rounded-2xl border border-white/[0.07] bg-[#111B2E] p-6">
                  <div className="flex items-center justify-between gap-3">
                    <div>
                      <h3 className="font-semibold text-white">Recent phishing message checks</h3>
                      <p className="mt-1 text-xs text-slate-500">Saved to your account</p>
                    </div>
                    <button onClick={loadScanHistory} disabled={historyLoading} className="rounded-lg border border-white/10 px-3 py-2 text-xs font-semibold text-cyan-300 hover:bg-white/[0.04] disabled:opacity-50">{historyLoading ? "Refreshing..." : "Refresh"}</button>
                  </div>
                  {scanHistory.filter((scan) => scan.scan_type === "phishing_message").length === 0 ? (
                    <p className="mt-5 text-sm text-slate-500">No message checks saved yet.</p>
                  ) : (
                    <div className="mt-5 space-y-2">
                      {scanHistory.filter((scan) => scan.scan_type === "phishing_message").map((scan) => (
                        <button
                          type="button"
                          key={scan.id}
                          onClick={() => setPhishResult(scan)}
                          className="flex w-full flex-col justify-between gap-2 rounded-xl border border-white/[0.07] bg-[#0C1526] p-4 text-left transition hover:border-cyan-400/30 sm:flex-row sm:items-center"
                        >
                          <div className="min-w-0">
                            <p className="break-all text-sm font-medium text-slate-200">{scan.target}</p>
                            <p className="mt-1 text-[11px] text-slate-500">{scan.created_at ? new Date(scan.created_at).toLocaleString() : "Date unavailable"}</p>
                          </div>
                          <span className="w-fit rounded-md bg-emerald-400/10 px-2 py-1 text-[10px] font-bold uppercase text-emerald-300">{scan.status}</span>
                        </button>
                      ))}
                    </div>
                  )}
                </section>
              </div>
            ) : activePage === "Website Scanner" ? (
              <div className="space-y-6">
                <section className="rounded-2xl border border-cyan-400/15 bg-gradient-to-br from-[#111B2E] to-[#0C1526] p-6 sm:p-8">
                  <div className="flex items-center gap-3">
                    <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-cyan-400/10">
                      <Globe size={25} className="text-cyan-400" />
                    </div>
                    <div>
                      <h2 className="text-xl font-bold text-white">Website Safety Scanner</h2>
                      <p className="mt-1 text-sm text-slate-400">Inspect HTTPS, TLS verification, redirects and security headers.</p>
                    </div>
                  </div>
                  <form onSubmit={runWebsiteScan} className="mt-7">
                    <label htmlFor="website-url" className="mb-2 block text-xs font-semibold text-slate-300">Website URL</label>
                    <div className="flex flex-col gap-3 sm:flex-row">
                      <input
                        id="website-url"
                        type="url"
                        required
                        value={websiteUrl}
                        onChange={(event) => setWebsiteUrl(event.target.value)}
                        placeholder="https://example.com"
                        className="min-w-0 flex-1 rounded-xl border border-white/10 bg-[#090F1D] px-4 py-3 text-sm text-white outline-none placeholder:text-slate-500 focus:border-cyan-400/50"
                      />
                      <button
                        type="submit"
                        disabled={websiteScanning}
                        className="flex items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-blue-500 to-cyan-400 px-6 py-3 text-sm font-bold text-[#07111F] hover:brightness-110 disabled:opacity-60"
                      >
                        <Search size={17} /> {websiteScanning ? "Scanning..." : "Scan website"}
                      </button>
                    </div>
                    <p className="mt-3 text-[11px] leading-5 text-slate-500">Only scan websites you are authorized to inspect. This basic check is not a malware or phishing verdict.</p>
                  </form>
                  {websiteError && <div className="mt-5 rounded-xl border border-red-400/20 bg-red-400/[0.06] p-4 text-sm text-red-300">{websiteError}</div>}
                  {websiteScanning && <div className="mt-5 rounded-xl border border-cyan-400/15 bg-cyan-400/[0.05] p-4 text-sm text-cyan-200">Checking website connection and security headers...</div>}
                </section>

                {websiteResult && (
                  <section className="rounded-2xl border border-white/[0.07] bg-[#111B2E] p-6">
                    <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
                      <div>
                        <h3 className="text-lg font-bold text-white">Scan results</h3>
                        <p className="mt-1 break-all text-xs text-slate-400">{websiteResult.target}</p>
                        {websiteResult.result?.final_url && websiteResult.result.final_url !== websiteResult.target && (
                          <p className="mt-1 break-all text-[11px] text-cyan-300">Final destination: {websiteResult.result.final_url}</p>
                        )}
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        {websiteResult.result?.risk_label && (
                          <span className={`w-fit rounded-lg border px-3 py-1.5 text-xs font-semibold ${
                            websiteResult.result.risk_level === "critical"
                              ? "border-red-400/20 bg-red-500/10 text-red-300"
                              : websiteResult.result.risk_level === "high"
                                ? "border-orange-400/20 bg-orange-400/10 text-orange-300"
                                : websiteResult.result.risk_level === "caution"
                                  ? "border-amber-400/20 bg-amber-400/10 text-amber-300"
                                  : "border-emerald-400/20 bg-emerald-400/10 text-emerald-300"
                          }`}>
                            {websiteResult.result.risk_label}
                          </span>
                        )}
                        <span className="w-fit rounded-lg border border-white/10 bg-white/[0.04] px-3 py-1.5 text-xs font-semibold text-slate-300">{websiteResult.status}</span>
                        {websiteResult.id && (
                          <button
                            type="button"
                            onClick={() => downloadScanPdf(websiteResult.id)}
                            className="flex items-center gap-1.5 rounded-lg border border-cyan-400/30 bg-cyan-400/10 px-3 py-1.5 text-xs font-semibold text-cyan-300 hover:bg-cyan-400/20"
                          >
                            <Download size={14} /> Download PDF
                          </button>
                        )}
                      </div>
                    </div>
                    {websiteResult.result?.success ? (
                      <>
                        <div className="mt-5 grid grid-cols-2 gap-3 lg:grid-cols-5">
                          {[
                            { label: "Security score", value: websiteResult.result.security_score !== undefined ? `${websiteResult.result.security_score}/100` : "—" },
                            { label: "HTTP status", value: websiteResult.result.http_status ?? "—" },
                            { label: "HTTPS", value: websiteResult.result.https_enabled ? "Enabled" : "Not enabled" },
                            { label: "TLS verified", value: websiteResult.result.tls_verified ? "Yes" : "No" },
                            { label: "Redirects", value: websiteResult.result.redirect_count ?? 0 },
                          ].map((item) => (
                            <div key={item.label} className="rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                              <p className="text-[11px] text-slate-500">{item.label}</p>
                              <p className="mt-2 text-lg font-bold text-white">{item.value}</p>
                            </div>
                          ))}
                        </div>

                        {websiteResult.result.threat_intelligence && (
                          <div className="mt-5 grid grid-cols-1 gap-3 sm:grid-cols-2">
                            <div className="rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                              <p className="text-[11px] text-slate-500">Google Safe Browsing</p>
                              <p className="mt-1 text-xs font-semibold text-slate-200">
                                {websiteResult.result.threat_intelligence.google_safe_browsing?.status === "not_configured"
                                  ? "Not configured on server"
                                  : (websiteResult.result.threat_intelligence.google_safe_browsing?.threats?.length ?? 0) > 0
                                    ? `Threats: ${(websiteResult.result.threat_intelligence.google_safe_browsing?.threats || []).join(", ")}`
                                    : "No matches returned"}
                              </p>
                            </div>
                            <div className="rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                              <p className="text-[11px] text-slate-500">VirusTotal URL Intelligence</p>
                              <p className="mt-1 text-xs font-semibold text-slate-200">
                                {websiteResult.result.threat_intelligence.virustotal?.status === "not_configured"
                                  ? "Not configured on server"
                                  : websiteResult.result.threat_intelligence.virustotal?.status === "checked"
                                    ? `${websiteResult.result.threat_intelligence.virustotal.malicious ?? 0} malicious · ${websiteResult.result.threat_intelligence.virustotal.suspicious ?? 0} suspicious`
                                    : websiteResult.result.threat_intelligence.virustotal?.status || "Unavailable"}
                              </p>
                            </div>
                          </div>
                        )}

                        {websiteResult.result.tls_certificate && (
                          <div className="mt-5 grid grid-cols-1 gap-3 sm:grid-cols-3">
                            <div className="rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                              <p className="text-[11px] text-slate-500">TLS Protocol</p>
                              <p className="mt-1 text-sm font-bold text-white">{websiteResult.result.tls_certificate.tls_version}</p>
                            </div>
                            <div className="rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                              <p className="text-[11px] text-slate-500">Certificate Issuer</p>
                              <p className="mt-1 truncate text-sm font-bold text-white">{websiteResult.result.tls_certificate.issuer}</p>
                            </div>
                            <div className="rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                              <p className="text-[11px] text-slate-500">Certificate Validity</p>
                              <p className="mt-1 text-sm font-bold text-white">
                                {websiteResult.result.tls_certificate.days_remaining !== null
                                  ? `${websiteResult.result.tls_certificate.days_remaining} day(s) remaining`
                                  : "Verified"}
                              </p>
                            </div>
                          </div>
                        )}

                        {(websiteResult.result.redirect_history || []).length > 0 && (
                          <div className="mt-5 rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                            <h4 className="text-xs font-semibold text-slate-300">Redirect chain</h4>
                            <ul className="mt-2 space-y-1 text-[11px] text-slate-400">
                              {(websiteResult.result.redirect_history || []).map((hop: RedirectHop, idx: number) => (
                                <li key={idx} className="break-all">
                                  {hop.from} → <span className="text-cyan-300">{hop.to}</span>
                                </li>
                              ))}
                            </ul>
                          </div>
                        )}

                        <div className="mt-6">
                          <h4 className="mb-3 font-semibold text-white">Findings</h4>
                          <div className="space-y-2">
                            {(websiteResult.result.findings || []).map((finding: ScanFinding, index: number) => (
                              <div key={`${finding.name}-${index}`} className="rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                                <div className="flex flex-wrap items-center justify-between gap-2">
                                  <p className="text-sm font-semibold text-slate-200">{finding.name}</p>
                                  <span className={`rounded-md px-2 py-1 text-[10px] font-bold uppercase ${
                                    finding.severity === "critical" || finding.severity === "high"
                                      ? "bg-red-400/10 text-red-300"
                                      : finding.severity === "medium"
                                        ? "bg-orange-400/10 text-orange-300"
                                        : finding.severity === "low"
                                          ? "bg-amber-400/10 text-amber-300"
                                          : "bg-cyan-400/10 text-cyan-300"
                                  }`}>{finding.severity}</span>
                                </div>
                                <p className="mt-2 text-xs leading-5 text-slate-400">{finding.description}</p>
                              </div>
                            ))}
                          </div>
                        </div>
                        {(websiteResult.result.recommendations || []).length > 0 && (
                          <div className="mt-6 rounded-xl border border-amber-400/15 bg-amber-400/[0.05] p-4">
                            <h4 className="font-semibold text-amber-200">Recommendations</h4>
                            <ul className="mt-3 list-disc space-y-2 pl-5 text-xs leading-5 text-slate-300">
                              {(websiteResult.result.recommendations || []).map((recommendation: string, index: number) => <li key={index}>{recommendation}</li>)}
                            </ul>
                          </div>
                        )}
                        <p className="mt-5 text-[11px] leading-5 text-slate-500">No detection does not guarantee a website is safe. Always verify the domain before entering sensitive information.</p>
                      </>
                    ) : (
                      <div className="mt-5 rounded-xl border border-red-400/15 bg-red-400/[0.05] p-4 text-sm text-red-200">{websiteResult.result?.error || "The scanner could not complete this inspection."}</div>
                    )}
                  </section>
                )}

                <section className="rounded-2xl border border-white/[0.07] bg-[#111B2E] p-6">
                  <div className="flex items-center justify-between gap-3">
                    <div>
                      <h3 className="font-semibold text-white">Your scan history</h3>
                      <p className="mt-1 text-xs text-slate-500">Website scans saved to your account</p>
                    </div>
                    <button onClick={loadScanHistory} disabled={historyLoading} className="rounded-lg border border-white/10 px-3 py-2 text-xs font-semibold text-cyan-300 hover:bg-white/[0.04] disabled:opacity-50">{historyLoading ? "Refreshing..." : "Refresh"}</button>
                  </div>
                  {historyLoading ? (
                    <p className="mt-5 text-sm text-slate-400">Loading your scan history...</p>
                  ) : scanHistory.filter((scan) => scan.scan_type === "website").length === 0 ? (
                    <p className="mt-5 text-sm text-slate-500">No website scans saved yet.</p>
                  ) : (
                    <div className="mt-5 space-y-2">
                      {scanHistory.filter((scan) => scan.scan_type === "website").map((scan) => (
                        <button
                          type="button"
                          key={scan.id}
                          onClick={() => setWebsiteResult(scan)}
                          className="flex w-full flex-col justify-between gap-2 rounded-xl border border-white/[0.07] bg-[#0C1526] p-4 text-left transition hover:border-cyan-400/30 sm:flex-row sm:items-center"
                        >
                          <div className="min-w-0">
                            <p className="break-all text-sm font-medium text-slate-200">{scan.target}</p>
                            <p className="mt-1 text-[11px] text-slate-500">{scan.created_at ? new Date(scan.created_at).toLocaleString() : "Date unavailable"}</p>
                          </div>
                          <span className={`w-fit rounded-md px-2 py-1 text-[10px] font-bold uppercase ${scan.status === "completed" ? "bg-emerald-400/10 text-emerald-300" : "bg-amber-400/10 text-amber-300"}`}>{scan.status}</span>
                        </button>
                      ))}
                    </div>
                  )}
                </section>
              </div>
            ) : activePage === "Permission Guardian" ? (
              <div className="space-y-6">
                <section className="rounded-2xl border border-cyan-400/15 bg-gradient-to-br from-[#111B2E] to-[#0C1526] p-6 sm:p-8">
                  <div className="flex items-center gap-3">
                    <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-cyan-400/10">
                      <ShieldCheck size={25} className="text-cyan-400" />
                    </div>
                    <div>
                      <h2 className="text-xl font-bold text-white">Permission Guardian</h2>
                      <p className="mt-1 text-sm text-slate-400">Review declared or supplied permissions and understand their privacy impact.</p>
                    </div>
                  </div>

                  <form onSubmit={runApkPermissionScan} className="mt-7 rounded-xl border border-cyan-400/15 bg-[#0C1526] p-5">
                    <div className="flex flex-col gap-1">
                      <h3 className="text-sm font-semibold text-white">Automatic APK permission extraction</h3>
                      <p className="text-xs leading-5 text-slate-400">
                        Upload an Android APK. CyberShield will read its manifest and analyze the permissions it declares.
                      </p>
                    </div>
                    <label htmlFor="permission-apk" className="mb-2 mt-4 block text-xs font-semibold text-slate-300">Choose APK file</label>
                    <input
                      id="permission-apk"
                      type="file"
                      accept=".apk,application/vnd.android.package-archive"
                      onChange={(event) => {
                        setApkFile(event.target.files?.[0] || null);
                        setApkError("");
                        setPermissionResult(null);
                      }}
                      className="block w-full cursor-pointer rounded-xl border border-white/10 bg-[#090F1D] p-3 text-sm text-slate-300 file:mr-4 file:rounded-lg file:border-0 file:bg-cyan-400/10 file:px-4 file:py-2 file:text-xs file:font-semibold file:text-cyan-300 hover:file:bg-cyan-400/20"
                    />
                    {apkFile && (
                      <p className="mt-2 break-all text-xs text-slate-400">
                        Selected: {apkFile.name} · {(apkFile.size / (1024 * 1024)).toFixed(2)} MB
                      </p>
                    )}
                    <p className="mt-2 text-[11px] text-slate-500">Maximum size: 50 MB. APK files are parsed as data and are never installed or executed.</p>
                    <button
                      type="submit"
                      disabled={apkScanning || !apkFile}
                      className="mt-4 flex items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-blue-500 to-cyan-400 px-5 py-3 text-sm font-bold text-[#07111F] hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      <ShieldCheck size={17} /> {apkScanning ? "Extracting and analyzing..." : "Upload & analyze APK"}
                    </button>
                    {apkError && <div className="mt-4 rounded-xl border border-red-400/20 bg-red-400/[0.06] p-3 text-sm text-red-300">{apkError}</div>}
                    {apkScanning && <div className="mt-4 rounded-xl border border-cyan-400/15 bg-cyan-400/[0.05] p-3 text-sm text-cyan-200">Reading AndroidManifest.xml and classifying declared permissions...</div>}
                  </form>

                  <form onSubmit={runPermissionScan} className="mt-7 space-y-5">
                    <div>
                      <label htmlFor="permission-source" className="mb-2 block text-xs font-semibold text-slate-300">Permission source</label>
                      <select
                        id="permission-source"
                        value={permissionSource}
                        onChange={(event) => {
                          setPermissionSource(event.target.value);
                          setPermissionResult(null);
                          setPermissionError("");
                        setPermissionInput(
  event.target.value === "browser"
    ? [
        "camera",
        "microphone",
        "geolocation",
        "notifications",
        "clipboard-read",
      ].join("\n")
    : [
        "android.permission.CAMERA",
        "android.permission.RECORD_AUDIO",
        "android.permission.INTERNET",
        "android.permission.READ_CONTACTS",
      ].join("\n")
);
                        }}
                        className="w-full rounded-xl border border-white/10 bg-[#090F1D] p-3 text-sm text-slate-200 outline-none focus:border-cyan-400/50"
                      >
                        <option value="android_apk">Android app / APK permissions</option>
                        <option value="browser">Browser website permissions</option>
                      </select>
                    </div>

                    <div>
                      <label htmlFor="permission-list" className="mb-2 block text-xs font-semibold text-slate-300">Permissions to analyze</label>
                      <textarea
                        id="permission-list"
                        value={permissionInput}
                        onChange={(event) => setPermissionInput(event.target.value)}
                        rows={7}
                        placeholder={"Enter one permission per line"}
                        className="w-full rounded-xl border border-white/10 bg-[#090F1D] p-4 font-mono text-xs leading-6 text-slate-200 outline-none placeholder:text-slate-600 focus:border-cyan-400/50"
                      />
                      <p className="mt-2 text-[11px] leading-5 text-slate-500">Enter permission identifiers separated by new lines or commas. Maximum 200 entries. This stage analyzes supplied permissions; it does not inspect your device automatically.</p>
                    </div>

                    <button
                      type="submit"
                      disabled={permissionScanning}
                      className="flex items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-blue-500 to-cyan-400 px-6 py-3 text-sm font-bold text-[#07111F] hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      <ShieldCheck size={17} /> {permissionScanning ? "Analyzing permissions..." : "Analyze permissions"}
                    </button>
                    {permissionError && <div className="rounded-xl border border-red-400/20 bg-red-400/[0.06] p-4 text-sm text-red-300">{permissionError}</div>}
                    {permissionScanning && <div className="rounded-xl border border-cyan-400/15 bg-cyan-400/[0.05] p-4 text-sm text-cyan-200">Classifying supplied permissions and preparing recommendations...</div>}
                  </form>
                </section>

                {permissionResult?.result && (
                  <section className="rounded-2xl border border-white/[0.07] bg-[#111B2E] p-6">
                    <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
                      <div>
                        <h3 className="text-lg font-bold text-white">Permission analysis results</h3>
                        <p className="mt-1 text-xs text-slate-400">Scan ID: {permissionResult.scan_id} · {permissionResult.result.source === "browser" ? "Browser permissions" : "Android APK permissions"}</p>
                        {permissionResult.result.app_name && (
                          <div className="mt-2 space-y-1 text-xs text-slate-400">
                            <p>App: <span className="font-semibold text-slate-200">{permissionResult.result.app_name}</span></p>
                            <p className="break-all">Package: {permissionResult.result.package_name}</p>
                          </div>
                        )}
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="w-fit rounded-lg border border-emerald-400/20 bg-emerald-400/10 px-3 py-1.5 text-xs font-semibold text-emerald-300">{permissionResult.status}</span>
                        {(permissionResult.scan_id ?? permissionResult.id) && (
                          <button
                            type="button"
                            onClick={() => downloadScanPdf(permissionResult.scan_id ?? permissionResult.id)}
                            className="flex items-center gap-1.5 rounded-lg border border-cyan-400/30 bg-cyan-400/10 px-3 py-1.5 text-xs font-semibold text-cyan-300 hover:bg-cyan-400/20"
                          >
                            <Download size={14} /> Download PDF
                          </button>
                        )}
                      </div>
                    </div>

                    <div className="mt-5 grid grid-cols-2 gap-3 sm:grid-cols-5">
                      {[
                        { label: "Total", value: permissionResult.result.total_permissions ?? 0, color: "text-white" },
                        { label: "High", value: permissionResult.result.risk_counts?.high ?? 0, color: "text-red-300" },
                        { label: "Medium", value: permissionResult.result.risk_counts?.medium ?? 0, color: "text-amber-300" },
                        { label: "Low", value: permissionResult.result.risk_counts?.low ?? 0, color: "text-cyan-300" },
                        { label: "Unknown", value: permissionResult.result.risk_counts?.unknown ?? 0, color: "text-slate-300" },
                      ].map((item) => (
                        <div key={item.label} className="rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                          <p className="text-[11px] text-slate-500">{item.label}</p>
                          <p className={`mt-2 text-2xl font-bold ${item.color}`}>{item.value}</p>
                        </div>
                      ))}
                    </div>

                    <div className="mt-6 space-y-3">
                      <h4 className="font-semibold text-white">Permission findings</h4>
                      {(permissionResult.result.findings || []).map((finding: ScanFinding, index: number) => (
                        <div key={`${finding.permission}-${index}`} className="rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <p className="text-sm font-semibold text-slate-200">{finding.name}</p>
                            <span className={`rounded-md px-2 py-1 text-[10px] font-bold uppercase ${finding.severity === "high" ? "bg-red-400/10 text-red-300" : finding.severity === "medium" ? "bg-amber-400/10 text-amber-300" : finding.severity === "low" ? "bg-cyan-400/10 text-cyan-300" : "bg-slate-400/10 text-slate-300"}`}>{finding.severity}</span>
                          </div>
                          <p className="mt-2 break-all font-mono text-[10px] text-slate-500">{finding.permission}</p>
                          <p className="mt-2 text-xs leading-5 text-slate-400">{finding.description}</p>
                          <p className="mt-2 text-xs leading-5 text-cyan-200">Recommendation: {finding.recommendation}</p>
                        </div>
                      ))}
                    </div>

                    <div className="mt-5 rounded-xl border border-amber-400/15 bg-amber-400/[0.05] p-4">
                      <h4 className="font-semibold text-amber-200">Important limitations</h4>
                      <ul className="mt-3 list-disc space-y-2 pl-5 text-xs leading-5 text-slate-300">
                        {(permissionResult.result.limitations || []).map((item: string, index: number) => <li key={index}>{item}</li>)}
                      </ul>
                    </div>
                  </section>
                )}

                <section className="rounded-2xl border border-white/[0.07] bg-[#111B2E] p-6">
                  <div className="flex items-center justify-between gap-3">
                    <div>
                      <h3 className="font-semibold text-white">Recent permission scans</h3>
                      <p className="mt-1 text-xs text-slate-500">Permission analyses saved to your account</p>
                    </div>
                    <button onClick={loadScanHistory} disabled={historyLoading} className="rounded-lg border border-white/10 px-3 py-2 text-xs font-semibold text-cyan-300 hover:bg-white/[0.04] disabled:opacity-50">{historyLoading ? "Refreshing..." : "Refresh"}</button>
                  </div>
                  {historyLoading ? (
                    <p className="mt-5 text-sm text-slate-400">Loading permission scan history...</p>
                  ) : scanHistory.filter((scan) => scan.scan_type === "permission").length === 0 ? (
                    <p className="mt-5 text-sm text-slate-500">No permission scans saved yet.</p>
                  ) : (
                    <div className="mt-5 space-y-2">
                      {scanHistory.filter((scan) => scan.scan_type === "permission").map((scan) => (
                        <div key={scan.id} className="flex flex-col justify-between gap-2 rounded-xl border border-white/[0.07] bg-[#0C1526] p-4 sm:flex-row sm:items-center">
                          <div className="min-w-0">
                            <p className="break-all text-sm font-medium text-slate-200">{scan.target}</p>
                            <p className="mt-1 text-[11px] text-slate-500">{scan.created_at ? new Date(scan.created_at).toLocaleString() : "Date unavailable"}</p>
                          </div>
                          <span className="w-fit rounded-md bg-emerald-400/10 px-2 py-1 text-[10px] font-bold uppercase text-emerald-300">{scan.status}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </section>
              </div>
            ) : activePage === "Download Guardian" ? (
              <div className="space-y-6">
                <section className="rounded-2xl border border-cyan-400/15 bg-gradient-to-br from-[#111B2E] to-[#0C1526] p-6 sm:p-8">
                  <div className="flex items-center gap-3">
                    <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-cyan-400/10">
                      <Download size={25} className="text-cyan-400" />
                    </div>
                    <div>
                      <h2 className="text-xl font-bold text-white">Download Guardian</h2>
                      <p className="mt-1 text-sm text-slate-400">Inspect selected files before you open or share them.</p>
                    </div>
                  </div>

                  <form onSubmit={runFileScan} className="mt-7">
                    <label htmlFor="guardian-file" className="mb-2 block text-xs font-semibold text-slate-300">Choose a file</label>
                    <input
                      id="guardian-file"
                      type="file"
                      accept=".pdf,.zip,.apk,.exe"
                      onChange={(event) => {
                        setSelectedFile(event.target.files?.[0] || null);
                        setFileResult(null);
                        setFileError("");
                      }}
                      className="block w-full cursor-pointer rounded-xl border border-white/10 bg-[#090F1D] p-3 text-sm text-slate-300 file:mr-4 file:rounded-lg file:border-0 file:bg-cyan-400/10 file:px-4 file:py-2 file:text-xs file:font-semibold file:text-cyan-300 hover:file:bg-cyan-400/20"
                    />
                    <p className="mt-3 text-[11px] leading-5 text-slate-500">Supported: PDF, ZIP, APK and EXE. Maximum size: 20 MB.</p>
                    {selectedFile && (
                      <div className="mt-4 rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                        <p className="break-all text-sm font-semibold text-white">{selectedFile.name}</p>
                        <p className="mt-1 text-xs text-slate-500">{(selectedFile.size / (1024 * 1024)).toFixed(2)} MB</p>
                      </div>
                    )}
                    <button
                      type="submit"
                      disabled={fileScanning || !selectedFile}
                      className="mt-5 flex items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-blue-500 to-cyan-400 px-6 py-3 text-sm font-bold text-[#07111F] hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      <ShieldCheck size={17} /> {fileScanning ? "Analyzing file..." : "Scan file"}
                    </button>
                    {fileError && <div className="mt-5 rounded-xl border border-red-400/20 bg-red-400/[0.06] p-4 text-sm text-red-300">{fileError}</div>}
                    {fileScanning && <div className="mt-5 rounded-xl border border-cyan-400/15 bg-cyan-400/[0.05] p-4 text-sm text-cyan-200">Calculating file hash and inspecting basic file indicators...</div>}
                  </form>
                </section>

                {fileResult?.result && (
                  <section className="rounded-2xl border border-white/[0.07] bg-[#111B2E] p-6">
                    <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
                      <div>
                        <h3 className="text-lg font-bold text-white">File scan results</h3>
                        <p className="mt-1 break-all text-xs text-slate-400">{fileResult.result.filename}</p>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        {fileResult.result.risk_label && (
                          <span className={`w-fit rounded-lg border px-3 py-1.5 text-xs font-semibold ${
                            fileResult.result.risk_classification === "confirmed_malicious"
                              ? "border-red-400/20 bg-red-500/10 text-red-300"
                              : fileResult.result.risk_classification === "suspicious"
                                ? "border-orange-400/20 bg-orange-400/10 text-orange-300"
                                : fileResult.result.risk_classification === "could_not_analyze"
                                  ? "border-amber-400/20 bg-amber-400/10 text-amber-300"
                                  : "border-emerald-400/20 bg-emerald-400/10 text-emerald-300"
                          }`}>
                            {fileResult.result.risk_label}
                          </span>
                        )}
                        <span className="w-fit rounded-lg border border-white/10 bg-white/[0.04] px-3 py-1.5 text-xs font-semibold text-slate-300">{fileResult.status}</span>
                        {(fileResult.scan_id ?? fileResult.id) && (
                          <button
                            type="button"
                            onClick={() => downloadScanPdf(fileResult.scan_id ?? fileResult.id)}
                            className="flex items-center gap-1.5 rounded-lg border border-cyan-400/30 bg-cyan-400/10 px-3 py-1.5 text-xs font-semibold text-cyan-300 hover:bg-cyan-400/20"
                          >
                            <Download size={14} /> Download PDF
                          </button>
                        )}
                      </div>
                    </div>

                    <div className="mt-5 grid grid-cols-2 gap-3 sm:grid-cols-4">
                      {[
                        { label: "Detected type", value: fileResult.result.file_type },
                        { label: "File size", value: `${((fileResult.result.file_size ?? 0) / 1024).toFixed(1)} KB` },
                        {
                          label: "Shannon entropy",
                          value: fileResult.result.entropy !== undefined ? `${fileResult.result.entropy} / 8.0` : "—",
                        },
                        {
                          label: "YARA matches",
                          value: fileResult.result.yara ? `${fileResult.result.yara.match_count} rule(s)` : "—",
                        },
                      ].map((item) => (
                        <div key={item.label} className="rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                          <p className="text-[11px] text-slate-500">{item.label}</p>
                          <p className="mt-2 break-all text-sm font-bold text-white">{item.value}</p>
                        </div>
                      ))}
                    </div>

                    <div className="mt-5 grid grid-cols-1 gap-3 sm:grid-cols-3">
                      <div className="rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                        <p className="text-xs font-semibold text-slate-400">SHA-256</p>
                        <p className="mt-2 break-all font-mono text-xs leading-5 text-cyan-200">{fileResult.result.sha256}</p>
                      </div>
                      <div className="rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                        <p className="text-xs font-semibold text-slate-400">YARA Malware Scanner</p>
                        <p className="mt-2 text-xs font-semibold text-slate-200">
                          {fileResult.result.yara
                            ? fileResult.result.yara.match_count > 0
                              ? `${fileResult.result.yara.match_count} rule(s) matched (${fileResult.result.yara.engine})`
                              : `0 matches (${fileResult.result.yara.engine})`
                            : "Not available"}
                        </p>
                      </div>
                      <div className="rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                        <p className="text-xs font-semibold text-slate-400">VirusTotal Hash Reputation</p>
                        <p className="mt-2 text-xs font-semibold text-slate-200">
                          {!fileResult.result.reputation?.virustotal || fileResult.result.reputation.virustotal.status === "not_configured"
                            ? "Not configured on server"
                            : fileResult.result.reputation.virustotal.status === "checked"
                              ? `${fileResult.result.reputation.virustotal.malicious ?? 0} malicious · ${fileResult.result.reputation.virustotal.suspicious ?? 0} suspicious`
                              : fileResult.result.reputation.virustotal.status === "not_in_database"
                                ? "Hash not found in VirusTotal database"
                                : fileResult.result.reputation.virustotal.status}
                        </p>
                      </div>
                    </div>

                    <div className="mt-6">
                      <h4 className="mb-3 font-semibold text-white">Findings</h4>
                      <div className="space-y-2">
                        {(fileResult.result.findings || []).map((finding: ScanFinding, index: number) => (
                          <div key={`${finding.title}-${index}`} className="rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <p className="text-sm font-semibold text-slate-200">{finding.title}</p>
                              <span className={`rounded-md px-2 py-1 text-[10px] font-bold uppercase ${
                                finding.severity === "critical" || finding.severity === "high"
                                  ? "bg-red-400/10 text-red-300"
                                  : finding.severity === "medium"
                                    ? "bg-orange-400/10 text-orange-300"
                                    : "bg-cyan-400/10 text-cyan-300"
                              }`}>{finding.severity}</span>
                            </div>
                            <p className="mt-2 text-xs leading-5 text-slate-400">{finding.description}</p>
                          </div>
                        ))}
                      </div>
                    </div>

                    {(fileResult.result.recommendations || []).length > 0 && (
                      <div className="mt-6 rounded-xl border border-amber-400/15 bg-amber-400/[0.05] p-4">
                        <h4 className="font-semibold text-amber-200">Recommendations</h4>
                        <ul className="mt-3 list-disc space-y-2 pl-5 text-xs leading-5 text-slate-300">
                          {(fileResult.result.recommendations || []).map((item: string, index: number) => <li key={index}>{item}</li>)}
                        </ul>
                      </div>
                    )}
                    <p className="mt-5 text-[11px] leading-5 text-slate-500">Basic static inspection only. No file is executed. A result without detected indicators does not guarantee that a file is safe.</p>
                  </section>
                )}

                <section className="rounded-2xl border border-white/[0.07] bg-[#111B2E] p-6">
                  <div className="flex items-center justify-between gap-3">
                    <div>
                      <h3 className="font-semibold text-white">Recent file scans</h3>
                      <p className="mt-1 text-xs text-slate-500">File scans saved to your account</p>
                    </div>
                    <button onClick={loadScanHistory} disabled={historyLoading} className="rounded-lg border border-white/10 px-3 py-2 text-xs font-semibold text-cyan-300 hover:bg-white/[0.04] disabled:opacity-50">{historyLoading ? "Refreshing..." : "Refresh"}</button>
                  </div>
                  {historyLoading ? (
                    <p className="mt-5 text-sm text-slate-400">Loading your file scan history...</p>
                  ) : scanHistory.filter((scan) => scan.scan_type === "file").length === 0 ? (
                    <p className="mt-5 text-sm text-slate-500">No file scans saved yet.</p>
                  ) : (
                    <div className="mt-5 space-y-2">
                      {scanHistory.filter((scan) => scan.scan_type === "file").map((scan) => (
                        <button
                          type="button"
                          key={scan.id}
                          onClick={() => setFileResult(scan)}
                          className="flex w-full flex-col justify-between gap-2 rounded-xl border border-white/[0.07] bg-[#0C1526] p-4 text-left transition hover:border-cyan-400/30 sm:flex-row sm:items-center"
                        >
                          <div className="min-w-0">
                            <p className="break-all text-sm font-medium text-slate-200">{scan.target}</p>
                            <p className="mt-1 text-[11px] text-slate-500">{scan.created_at ? new Date(scan.created_at).toLocaleString() : "Date unavailable"}</p>
                          </div>
                          <span className={`w-fit rounded-md px-2 py-1 text-[10px] font-bold uppercase ${scan.status === "completed" ? "bg-emerald-400/10 text-emerald-300" : "bg-amber-400/10 text-amber-300"}`}>{scan.status}</span>
                        </button>
                      ))}
                    </div>
                  )}
                </section>
              </div>
            ) : activePage === "OAuth Security" || activePage === "Login & OAuth Security" ? (
              <div className="space-y-6">
                <section className="rounded-2xl border border-cyan-400/15 bg-gradient-to-br from-[#111B2E] to-[#0C1526] p-6 sm:p-8">
                  <div className="flex items-center gap-3">
                    <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-cyan-400/10">
                      <KeyRound size={25} className="text-cyan-400" />
                    </div>
                    <div>
                      <h2 className="text-xl font-bold text-white">Login &amp; OAuth Security Checker</h2>
                      <p className="mt-1 text-sm text-slate-400">Inspect login links and OAuth authorization URLs before you sign in or grant access.</p>
                    </div>
                  </div>
                  <form onSubmit={runOAuthScan} className="mt-7">
                    <label htmlFor="oauth-url" className="mb-2 block text-xs font-semibold text-slate-300">Login or OAuth authorization URL</label>
                    <div className="flex flex-col gap-3 sm:flex-row">
                      <input
                        id="oauth-url"
                        type="url"
                        required
                        value={oauthUrl}
                        onChange={(event) => setOauthUrl(event.target.value)}
                        placeholder="https://accounts.google.com/o/oauth2/v2/auth?client_id=...&redirect_uri=..."
                        className="min-w-0 flex-1 rounded-xl border border-white/10 bg-[#090F1D] px-4 py-3 text-sm text-white outline-none placeholder:text-slate-500 focus:border-cyan-400/50"
                      />
                      <button
                        type="submit"
                        disabled={oauthScanning}
                        className="flex items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-blue-500 to-cyan-400 px-6 py-3 text-sm font-bold text-[#07111F] hover:brightness-110 disabled:opacity-60"
                      >
                        <KeyRound size={17} /> {oauthScanning ? "Analyzing..." : "Check URL"}
                      </button>
                    </div>
                    <p className="mt-3 text-[11px] leading-5 text-slate-500">CyberShield never asks for, collects, or stores your passwords. OAuth alone is not a sign of compromise.</p>
                  </form>
                  {oauthError && <div className="mt-5 rounded-xl border border-red-400/20 bg-red-400/[0.06] p-4 text-sm text-red-300">{oauthError}</div>}
                </section>

                {oauthResult?.result && (
                  <section className="rounded-2xl border border-white/[0.07] bg-[#111B2E] p-6">
                    <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
                      <div>
                        <h3 className="text-lg font-bold text-white">Analysis results</h3>
                        <p className="mt-1 break-all text-xs text-slate-400">{oauthResult.result.analyzed_url}</p>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className={`w-fit rounded-lg border px-3 py-1.5 text-xs font-semibold ${
                          oauthResult.result.risk_level === "high"
                            ? "border-orange-400/20 bg-orange-400/10 text-orange-300"
                            : oauthResult.result.risk_level === "caution"
                              ? "border-amber-400/20 bg-amber-400/10 text-amber-300"
                              : "border-emerald-400/20 bg-emerald-400/10 text-emerald-300"
                        }`}>
                          {oauthResult.result.classification_label}
                        </span>
                        {(oauthResult.scan_id ?? oauthResult.id) && (
                          <button
                            type="button"
                            onClick={() => downloadScanPdf(oauthResult.scan_id ?? oauthResult.id)}
                            className="flex items-center gap-1.5 rounded-lg border border-cyan-400/30 bg-cyan-400/10 px-3 py-1.5 text-xs font-semibold text-cyan-300 hover:bg-cyan-400/20"
                          >
                            <Download size={14} /> Download PDF
                          </button>
                        )}
                      </div>
                    </div>

                    <div className="mt-5 grid grid-cols-1 gap-3 sm:grid-cols-3">
                      <div className="rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                        <p className="text-[11px] text-slate-500">Host domain</p>
                        <p className="mt-2 break-all text-sm font-bold text-white">{oauthResult.result.hostname}</p>
                      </div>
                      <div className="rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                        <p className="text-[11px] text-slate-500">HTTPS</p>
                        <p className="mt-2 text-sm font-bold text-white">{oauthResult.result.https_enabled ? "Enabled" : "Not enabled"}</p>
                      </div>
                      <div className="rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                        <p className="text-[11px] text-slate-500">Recognized provider</p>
                        <p className="mt-2 text-sm font-bold text-white">{oauthResult.result.trusted_provider || "None"}</p>
                      </div>
                    </div>

                    {oauthResult.result.oauth_details && (
                      <div className="mt-5 rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                        <h4 className="text-xs font-semibold text-cyan-300">OAuth Parameters</h4>
                        <div className="mt-2 space-y-1 text-xs text-slate-300">
                          {oauthResult.result.oauth_details.redirect_uri && (
                            <p className="break-all"><span className="text-slate-500">redirect_uri:</span> {oauthResult.result.oauth_details.redirect_uri}</p>
                          )}
                          {(oauthResult.result.oauth_details.scopes?.length ?? 0) > 0 && (
                            <p className="break-all"><span className="text-slate-500">scopes:</span> {(oauthResult.result.oauth_details.scopes || []).join(", ")}</p>
                          )}
                          <p><span className="text-slate-500">CSRF state parameter:</span> {oauthResult.result.oauth_details.has_state ? "Present" : "Missing"}</p>
                        </div>
                      </div>
                    )}

                    <div className="mt-6 space-y-2">
                      <h4 className="font-semibold text-white">Findings</h4>
                      {(oauthResult.result.findings || []).map((finding: ScanFinding, idx: number) => (
                        <div key={idx} className="rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                          <div className="flex items-center justify-between gap-2">
                            <p className="text-sm font-semibold text-slate-200">{finding.name}</p>
                            <span className={`rounded-md px-2 py-1 text-[10px] font-bold uppercase ${
                              finding.severity === "high" ? "bg-red-400/10 text-red-300" : finding.severity === "medium" ? "bg-orange-400/10 text-orange-300" : "bg-cyan-400/10 text-cyan-300"
                            }`}>{finding.severity}</span>
                          </div>
                          <p className="mt-2 text-xs leading-5 text-slate-400">{finding.description}</p>
                        </div>
                      ))}
                    </div>

                    {(oauthResult.result.flow_guide || []).length > 0 && (
                      <div className="mt-6 rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                        <h4 className="text-sm font-semibold text-white">How to tell flows apart</h4>
                        <div className="mt-3 grid grid-cols-1 gap-3 md:grid-cols-3">
                          {(oauthResult.result.flow_guide || []).map((item: OAuthFlowGuideItem, idx: number) => (
                            <div key={idx} className="rounded-lg border border-white/[0.06] bg-[#090F1D] p-3">
                              <p className="text-xs font-semibold text-cyan-300">{item.type}</p>
                              <p className="mt-1.5 text-[11px] leading-5 text-slate-400">{item.summary}</p>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </section>
                )}

                <section className="rounded-2xl border border-white/[0.07] bg-[#111B2E] p-6">
                  <div className="flex items-center justify-between gap-3">
                    <div>
                      <h3 className="font-semibold text-white">Recent OAuth &amp; login checks</h3>
                      <p className="mt-1 text-xs text-slate-500">Saved to your account</p>
                    </div>
                    <button onClick={loadScanHistory} disabled={historyLoading} className="rounded-lg border border-white/10 px-3 py-2 text-xs font-semibold text-cyan-300 hover:bg-white/[0.04] disabled:opacity-50">{historyLoading ? "Refreshing..." : "Refresh"}</button>
                  </div>
                  {scanHistory.filter((scan) => scan.scan_type === "oauth").length === 0 ? (
                    <p className="mt-5 text-sm text-slate-500">No login or OAuth checks saved yet.</p>
                  ) : (
                    <div className="mt-5 space-y-2">
                      {scanHistory.filter((scan) => scan.scan_type === "oauth").map((scan) => (
                        <button
                          type="button"
                          key={scan.id}
                          onClick={() => setOauthResult(scan)}
                          className="flex w-full flex-col justify-between gap-2 rounded-xl border border-white/[0.07] bg-[#0C1526] p-4 text-left transition hover:border-cyan-400/30 sm:flex-row sm:items-center"
                        >
                          <div className="min-w-0">
                            <p className="break-all text-sm font-medium text-slate-200">{scan.target}</p>
                            <p className="mt-1 text-[11px] text-slate-500">{scan.created_at ? new Date(scan.created_at).toLocaleString() : "Date unavailable"}</p>
                          </div>
                          <span className="w-fit rounded-md bg-emerald-400/10 px-2 py-1 text-[10px] font-bold uppercase text-emerald-300">{scan.status}</span>
                        </button>
                      ))}
                    </div>
                  )}
                </section>
              </div>
            ) : activePage === "Data Protection" || activePage === "Personal Data Protection" ? (
              <div className="space-y-6">
                <section className="rounded-2xl border border-cyan-400/15 bg-gradient-to-br from-[#111B2E] to-[#0C1526] p-6 sm:p-8">
                  <div className="flex items-center gap-3">
                    <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-cyan-400/10">
                      <Fingerprint size={25} className="text-cyan-400" />
                    </div>
                    <div>
                      <h2 className="text-xl font-bold text-white">Personal Data Protection</h2>
                      <p className="mt-1 text-sm text-slate-400">Check email breach exposure and detect exposed personal data or secrets with explicit consent.</p>
                    </div>
                  </div>

                  <div className="mt-7 grid grid-cols-1 gap-6 lg:grid-cols-2">
                    <form onSubmit={runEmailExposureCheck} className="rounded-xl border border-white/[0.07] bg-[#0C1526] p-5">
                      <h3 className="text-sm font-semibold text-white">Email Breach Exposure Check</h3>
                      <p className="mt-1 text-xs text-slate-400">Raw email addresses are never stored in CyberShield scan logs.</p>
                      <label htmlFor="dp-email" className="mb-2 mt-4 block text-xs font-semibold text-slate-300">Email address</label>
                      <input
                        id="dp-email"
                        type="email"
                        required
                        value={dpEmail}
                        onChange={(e) => setDpEmail(e.target.value)}
                        placeholder="you@example.com"
                        className="w-full rounded-xl border border-white/10 bg-[#090F1D] px-4 py-3 text-sm text-white outline-none placeholder:text-slate-500 focus:border-cyan-400/50"
                      />
                      <label className="mt-3 flex cursor-pointer items-start gap-2.5 text-xs text-slate-300">
                        <input
                          type="checkbox"
                          checked={dpEmailConsent}
                          onChange={(e) => setDpEmailConsent(e.target.checked)}
                          className="mt-0.5 rounded border-white/20"
                        />
                        <span>I explicitly consent to checking this email against configured breach intelligence sources.</span>
                      </label>
                      <button
                        type="submit"
                        disabled={dpEmailScanning}
                        className="mt-4 flex w-full items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-blue-500 to-cyan-400 px-5 py-3 text-sm font-bold text-[#07111F] hover:brightness-110 disabled:opacity-60"
                      >
                        <FileSearch size={17} /> {dpEmailScanning ? "Checking..." : "Check email exposure"}
                      </button>
                    </form>

                    <form onSubmit={runTextPiiScan} className="rounded-xl border border-white/[0.07] bg-[#0C1526] p-5">
                      <h3 className="text-sm font-semibold text-white">Sensitive Data &amp; Secret Scanner</h3>
                      <p className="mt-1 text-xs text-slate-400">Detects emails, phone numbers, payment cards, and API keys. Raw text is never saved.</p>
                      <label htmlFor="dp-text" className="mb-2 mt-4 block text-xs font-semibold text-slate-300">Paste text or config snippet</label>
                      <textarea
                        id="dp-text"
                        required
                        rows={4}
                        value={dpText}
                        onChange={(e) => setDpText(e.target.value)}
                        placeholder="Paste text to check for exposed personal data or API keys..."
                        className="w-full rounded-xl border border-white/10 bg-[#090F1D] p-3 font-mono text-xs text-slate-200 outline-none placeholder:text-slate-600 focus:border-cyan-400/50"
                      />
                      <label className="mt-3 flex cursor-pointer items-start gap-2.5 text-xs text-slate-300">
                        <input
                          type="checkbox"
                          checked={dpTextConsent}
                          onChange={(e) => setDpTextConsent(e.target.checked)}
                          className="mt-0.5 rounded border-white/20"
                        />
                        <span>I explicitly consent to inspecting this text in memory (all matched values are masked).</span>
                      </label>
                      <button
                        type="submit"
                        disabled={dpTextScanning}
                        className="mt-4 flex w-full items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-blue-500 to-cyan-400 px-5 py-3 text-sm font-bold text-[#07111F] hover:brightness-110 disabled:opacity-60"
                      >
                        <ShieldCheck size={17} /> {dpTextScanning ? "Scanning..." : "Scan for sensitive data"}
                      </button>
                    </form>
                  </div>
                  {dpError && <div className="mt-5 rounded-xl border border-red-400/20 bg-red-400/[0.06] p-4 text-sm text-red-300">{dpError}</div>}
                </section>

                {dpResult?.result && (
                  <section className="rounded-2xl border border-white/[0.07] bg-[#111B2E] p-6">
                    <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
                      <div>
                        <h3 className="text-lg font-bold text-white">Protection report</h3>
                        <p className="mt-1 text-xs text-slate-400">
                          {dpResult.result.masked_identifier || dpResult.result.source_label}
                        </p>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        {dpResult.result.risk_label && (
                          <span className={`rounded-lg border px-3 py-1.5 text-xs font-semibold ${
                            dpResult.result.risk_level === "critical" || dpResult.result.risk_level === "high"
                              ? "border-red-400/25 bg-red-500/15 text-red-300"
                              : dpResult.result.risk_level === "caution"
                                ? "border-amber-400/20 bg-amber-400/10 text-amber-300"
                                : "border-emerald-400/20 bg-emerald-400/10 text-emerald-300"
                          }`}>
                            {dpResult.result.risk_label}
                          </span>
                        )}
                        {(dpResult.scan_id ?? dpResult.id) && (
                          <button
                            type="button"
                            onClick={() => downloadScanPdf(dpResult.scan_id ?? dpResult.id)}
                            className="flex items-center gap-1.5 rounded-lg border border-cyan-400/30 bg-cyan-400/10 px-3 py-1.5 text-xs font-semibold text-cyan-300 hover:bg-cyan-400/20"
                          >
                            <Download size={14} /> Download PDF
                          </button>
                        )}
                      </div>
                    </div>

                    {(dpResult.result.breach_intelligence?.breaches || []).length > 0 && (
                      <div className="mt-5">
                        <h4 className="mb-3 text-sm font-semibold text-red-300">
                          Websites &amp; Services Where This Email Appeared ({dpResult.result.breach_intelligence?.breaches?.length})
                        </h4>
                        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                          {(dpResult.result.breach_intelligence?.breaches || []).slice(0, 30).map((b: BreachRecord, idx: number) => (
                            <div key={`${b.name}-${idx}`} className="rounded-xl border border-red-400/20 bg-[#0C1526] p-4">
                              <div className="flex items-start justify-between gap-2">
                                <div>
                                  <p className="text-sm font-bold text-white">{b.name || b.domain || "Breached service"}</p>
                                  {b.domain && <p className="text-[11px] text-cyan-300">{b.domain}</p>}
                                </div>
                                {b.breach_date && (
                                  <span className="rounded bg-red-500/15 px-2 py-0.5 text-[10px] font-semibold text-red-300">
                                    {b.breach_date}
                                  </span>
                                )}
                              </div>
                              {(b.data_classes || []).length > 0 && (
                                <p className="mt-2 text-[11px] leading-5 text-slate-300">
                                  <span className="text-slate-500">Exposed data:</span> {(b.data_classes || []).join(", ")}
                                </p>
                              )}
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    <div className="mt-5 space-y-2">
                      {(dpResult.result.findings || []).map((finding: ScanFinding, idx: number) => (
                        <div key={idx} className="rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                          <div className="flex items-center justify-between gap-2">
                            <p className="text-sm font-semibold text-slate-200">{finding.name}</p>
                            <span className={`rounded-md px-2 py-1 text-[10px] font-bold uppercase ${
                              finding.severity === "critical" || finding.severity === "high"
                                ? "bg-red-400/10 text-red-300"
                                : finding.severity === "medium"
                                  ? "bg-orange-400/10 text-orange-300"
                                  : "bg-cyan-400/10 text-cyan-300"
                            }`}>{finding.severity}</span>
                          </div>
                          <p className="mt-2 text-xs leading-5 text-slate-400">{finding.description}</p>
                        </div>
                      ))}
                    </div>

                    {(dpResult.result.recommendations || []).length > 0 && (
                      <div className="mt-5 rounded-xl border border-amber-400/15 bg-amber-400/[0.05] p-4">
                        <h4 className="font-semibold text-amber-200">Recommendations</h4>
                        <ul className="mt-2 list-disc space-y-1.5 pl-5 text-xs leading-5 text-slate-300">
                          {(dpResult.result.recommendations || []).map((rec: string, idx: number) => <li key={idx}>{rec}</li>)}
                        </ul>
                      </div>
                    )}
                  </section>
                )}

                <section className="rounded-2xl border border-white/[0.07] bg-[#111B2E] p-6">
                  <div className="flex items-center justify-between gap-3">
                    <div>
                      <h3 className="font-semibold text-white">Recent data protection checks</h3>
                      <p className="mt-1 text-xs text-slate-500">Saved with masked identifiers only</p>
                    </div>
                    <button onClick={loadScanHistory} disabled={historyLoading} className="rounded-lg border border-white/10 px-3 py-2 text-xs font-semibold text-cyan-300 hover:bg-white/[0.04] disabled:opacity-50">{historyLoading ? "Refreshing..." : "Refresh"}</button>
                  </div>
                  {scanHistory.filter((scan) => scan.scan_type === "data_protection").length === 0 ? (
                    <p className="mt-5 text-sm text-slate-500">No data protection checks saved yet.</p>
                  ) : (
                    <div className="mt-5 space-y-2">
                      {scanHistory.filter((scan) => scan.scan_type === "data_protection").map((scan) => (
                        <button
                          type="button"
                          key={scan.id}
                          onClick={() => setDpResult(scan)}
                          className="flex w-full flex-col justify-between gap-2 rounded-xl border border-white/[0.07] bg-[#0C1526] p-4 text-left transition hover:border-cyan-400/30 sm:flex-row sm:items-center"
                        >
                          <div className="min-w-0">
                            <p className="break-all text-sm font-medium text-slate-200">{scan.target}</p>
                            <p className="mt-1 text-[11px] text-slate-500">{scan.created_at ? new Date(scan.created_at).toLocaleString() : "Date unavailable"}</p>
                          </div>
                          <span className="w-fit rounded-md bg-emerald-400/10 px-2 py-1 text-[10px] font-bold uppercase text-emerald-300">{scan.status}</span>
                        </button>
                      ))}
                    </div>
                  )}
                </section>
              </div>
            ) : activePage === "Digital Cleanup" ? (
              <div className="space-y-6">
                <section className="rounded-2xl border border-cyan-400/15 bg-gradient-to-br from-[#111B2E] to-[#0C1526] p-6 sm:p-8">
                  <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
                    <div className="flex items-center gap-3">
                      <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-cyan-400/10">
                        <Trash2 size={25} className="text-cyan-400" />
                      </div>
                      <div>
                        <h2 className="text-xl font-bold text-white">Digital Cleanup Assistant</h2>
                        <p className="mt-1 text-sm text-slate-400">Prioritized hygiene recommendations generated from your actual scan history.</p>
                      </div>
                    </div>
                    <button
                      onClick={loadCleanupAudit}
                      disabled={cleanupLoading}
                      className="w-fit rounded-xl border border-white/10 px-4 py-2.5 text-xs font-semibold text-cyan-300 hover:bg-white/[0.04] disabled:opacity-50"
                    >
                      {cleanupLoading ? "Refreshing..." : "Refresh audit"}
                    </button>
                  </div>
                  {cleanupError && <div className="mt-5 rounded-xl border border-red-400/20 bg-red-400/[0.06] p-4 text-sm text-red-300">{cleanupError}</div>}
                </section>

                {cleanupAudit && (
                  <>
                    <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
                      {[
                        { label: "Scans Reviewed", value: cleanupAudit.summary?.total_scans_reviewed ?? 0, color: "text-white" },
                        { label: "High-Priority Actions", value: cleanupAudit.summary?.high_priority_items ?? 0, color: "text-red-300" },
                        { label: "Medium-Priority Actions", value: cleanupAudit.summary?.medium_priority_items ?? 0, color: "text-amber-300" },
                        { label: "Total Action Items", value: cleanupAudit.summary?.total_cleanup_items ?? 0, color: "text-cyan-300" },
                      ].map((stat) => (
                        <div key={stat.label} className="rounded-2xl border border-white/[0.07] bg-[#111B2E] p-5">
                          <p className="text-xs text-slate-400">{stat.label}</p>
                          <p className={`mt-3 text-3xl font-bold ${stat.color}`}>{stat.value}</p>
                        </div>
                      ))}
                    </div>

                    <section className="rounded-2xl border border-white/[0.07] bg-[#111B2E] p-6">
                      <h3 className="text-base font-semibold text-white">Actionable Cleanup Queue</h3>
                      <p className="mt-1 text-xs text-slate-400">CyberShield never deletes browser data, files, or apps automatically. All actions require your confirmation.</p>

                      {!cleanupAudit.has_data ? (
                        <p className="mt-5 text-sm text-slate-400">No scans found yet. Run a Website, Download, Permission, OAuth, or Data Protection scan first.</p>
                      ) : cleanupAudit.cleanup_items.length === 0 ? (
                        <div className="mt-5 rounded-xl border border-emerald-400/20 bg-emerald-400/[0.06] p-4 text-sm text-emerald-300">
                          No high or medium risk items found across your {cleanupAudit.summary.total_scans_reviewed} recorded scan(s).
                        </div>
                      ) : (
                        <div className="mt-5 space-y-3">
                          {cleanupAudit.cleanup_items.map((item: CleanupItem) => (
                            <div key={`${item.scan_id}-${item.scan_type}`} className="rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                              <div className="flex flex-wrap items-start justify-between gap-2">
                                <div className="min-w-0 flex-1">
                                  <div className="flex flex-wrap items-center gap-2">
                                    <span className={`rounded-md px-2 py-0.5 text-[10px] font-bold uppercase ${
                                      item.priority === "high"
                                        ? "bg-red-500/15 text-red-300"
                                        : "bg-amber-400/15 text-amber-300"
                                    }`}>
                                      {item.priority} priority
                                    </span>
                                    <span className="text-[11px] uppercase tracking-wider text-slate-500">{item.scan_type}</span>
                                  </div>
                                  <p className="mt-2 break-all text-sm font-semibold text-white">{item.title}</p>
                                  <p className="mt-1 text-xs text-slate-400">{item.reason}</p>
                                  <p className="mt-2 text-xs leading-5 text-cyan-200">Recommended action: {item.how_to_fix}</p>
                                </div>
                                <div className="flex shrink-0 items-center gap-2">
                                  <button
                                    type="button"
                                    onClick={() => downloadScanPdf(item.scan_id)}
                                    className="rounded-lg border border-cyan-400/25 bg-cyan-400/10 px-3 py-1.5 text-xs font-semibold text-cyan-300 hover:bg-cyan-400/20"
                                  >
                                    PDF
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => removeCleanupScanRecord(item.scan_id)}
                                    className="rounded-lg border border-red-400/20 bg-red-500/10 px-3 py-1.5 text-xs font-semibold text-red-300 hover:bg-red-500/20"
                                  >
                                    Dismiss
                                  </button>
                                </div>
                              </div>
                            </div>
                          ))}
                        </div>
                      )}
                    </section>

                    <section className="rounded-2xl border border-white/[0.07] bg-[#111B2E] p-6">
                      <h3 className="text-base font-semibold text-white">Browser &amp; Device Hygiene Checklist</h3>
                      <div className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-2">
                        {(cleanupAudit.hygiene_guides || []).map((guide: HygieneGuide) => (
                          <div key={guide.title} className="rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                            <p className="text-sm font-semibold text-cyan-300">{guide.title}</p>
                            <ol className="mt-2 list-decimal space-y-1.5 pl-4 text-xs leading-5 text-slate-300">
                              {(guide.steps || []).map((step: string, idx: number) => (
                                <li key={idx}>{step}</li>
                              ))}
                            </ol>
                          </div>
                        ))}
                      </div>
                    </section>
                  </>
                )}
              </div>
            ) : activePage === "Reports" ? (
              <div className="space-y-6">
                <section className="rounded-2xl border border-white/[0.07] bg-[#111B2E] p-6">
                  <div className="flex items-center justify-between gap-3">
                    <div>
                      <h2 className="text-xl font-bold text-white">Security Reports</h2>
                      <p className="mt-1 text-sm text-slate-400">
                        Inspect detailed reports from all scans saved to your account.
                      </p>
                    </div>
                    <button
                      onClick={loadScanHistory}
                      disabled={historyLoading}
                      className="rounded-lg border border-white/10 px-3 py-2 text-xs font-semibold text-cyan-300 hover:bg-white/[0.04] disabled:opacity-50"
                    >
                      {historyLoading ? "Refreshing..." : "Refresh"}
                    </button>
                  </div>

                  {historyLoading ? (
                    <p className="mt-6 text-sm text-slate-400">Loading security reports...</p>
                  ) : scanHistory.length === 0 ? (
                    <p className="mt-6 text-sm text-slate-500">
                      No security reports yet. Run a scan in Website Scanner, Download Guardian, or Permission Guardian.
                    </p>
                  ) : (
                    <div className="mt-6 space-y-2">
                      {scanHistory
                        .filter((scan) => {
                          const q = search.trim().toLowerCase();
                          if (!q) return true;
                          return (
                            String(scan.target || "").toLowerCase().includes(q) ||
                            String(scan.scan_type || "").toLowerCase().includes(q)
                          );
                        })
                        .map((scan) => (
                        <button
                          type="button"
                          key={scan.id}
                          onClick={() => setSelectedReport(scan)}
                          className={`flex w-full flex-col justify-between gap-2 rounded-xl border p-4 text-left transition sm:flex-row sm:items-center ${
                            selectedReport?.id === scan.id
                              ? "border-cyan-400/40 bg-cyan-400/[0.06]"
                              : "border-white/[0.07] bg-[#0C1526] hover:border-cyan-400/25"
                          }`}
                        >
                          <div className="min-w-0">
                            <p className="break-all text-sm font-semibold text-slate-200">{scan.target}</p>
                            <p className="mt-1 text-[11px] uppercase tracking-wider text-slate-500">
                              {scan.scan_type} · {scan.created_at ? new Date(scan.created_at).toLocaleString() : "Date unavailable"}
                            </p>
                          </div>
                          <span className={`w-fit rounded-md px-2 py-1 text-[10px] font-bold uppercase ${scan.status === "completed" ? "bg-emerald-400/10 text-emerald-300" : "bg-amber-400/10 text-amber-300"}`}>
                            {scan.status}
                          </span>
                        </button>
                      ))}
                    </div>
                  )}
                </section>

                {selectedReport && (
                  <section className="rounded-2xl border border-white/[0.07] bg-[#111B2E] p-6">
                    <div className="flex items-start justify-between gap-3">
                      <div>
                        <p className="text-[11px] font-bold uppercase tracking-wider text-cyan-400">
                          {selectedReport.scan_type} report #{selectedReport.id}
                        </p>
                        <h3 className="mt-1 break-all text-lg font-bold text-white">{selectedReport.target}</h3>
                        <p className="mt-1 text-xs text-slate-400">
                          {selectedReport.created_at ? new Date(selectedReport.created_at).toLocaleString() : ""}
                        </p>
                      </div>
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => downloadScanPdf(selectedReport.id)}
                          className="flex items-center gap-1.5 rounded-lg border border-cyan-400/30 bg-cyan-400/10 px-3 py-1.5 text-xs font-semibold text-cyan-300 hover:bg-cyan-400/20"
                        >
                          <Download size={14} /> Download PDF
                        </button>
                        <button
                          type="button"
                          onClick={() => setSelectedReport(null)}
                          className="text-slate-400 hover:text-white"
                          aria-label="Close report"
                        >
                          <X size={18} />
                        </button>
                      </div>
                    </div>

                    {selectedReport.result?.risk_label && (
                      <p className="mt-4 text-sm font-semibold text-cyan-300">
                        Risk assessment: {selectedReport.result.risk_label}
                        {selectedReport.result.security_score !== undefined ? ` (Score: ${selectedReport.result.security_score}/100)` : ""}
                      </p>
                    )}

                    {(selectedReport.result?.findings || []).length > 0 && (
                      <div className="mt-5 space-y-2">
                        <h4 className="text-sm font-semibold text-white">Findings</h4>
                        {(selectedReport.result?.findings || []).map((finding: ScanFinding, idx: number) => (
                          <div key={idx} className="rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                            <div className="flex items-center justify-between gap-2">
                              <p className="text-sm font-semibold text-slate-200">{finding.name || finding.title || finding.permission}</p>
                              <span className="rounded-md bg-white/[0.06] px-2 py-0.5 text-[10px] font-bold uppercase text-slate-300">
                                {finding.severity || "info"}
                              </span>
                            </div>
                            {finding.description && (
                              <p className="mt-1.5 text-xs leading-5 text-slate-400">{finding.description}</p>
                            )}
                          </div>
                        ))}
                      </div>
                    )}

                    {(selectedReport.result?.recommendations || []).length > 0 && (
                      <div className="mt-5 rounded-xl border border-amber-400/15 bg-amber-400/[0.05] p-4">
                        <h4 className="text-sm font-semibold text-amber-200">Recommendations</h4>
                        <ul className="mt-2 list-disc space-y-1.5 pl-5 text-xs leading-5 text-slate-300">
                          {(selectedReport.result?.recommendations || []).map((rec: string, idx: number) => (
                            <li key={idx}>{rec}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </section>
                )}
              </div>
            ) : activePage === "Settings" ? (
              <div className="space-y-6">
                <section className="rounded-2xl border border-white/[0.07] bg-[#111B2E] p-6">
                  <div className="flex items-center gap-3">
                    <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-cyan-400/10">
                      <Settings size={22} className="text-cyan-400" />
                    </div>
                    <div>
                      <h2 className="text-xl font-bold text-white">Account &amp; Security Settings</h2>
                      <p className="mt-0.5 text-sm text-slate-400">Your profile, server integrations, and privacy controls.</p>
                    </div>
                  </div>

                  <div className="mt-6 grid grid-cols-1 gap-4 sm:grid-cols-3">
                    <div className="rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                      <p className="text-[11px] text-slate-500">Username</p>
                      <p className="mt-1.5 text-sm font-semibold text-white">{currentUser?.username || "—"}</p>
                    </div>
                    <div className="rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                      <p className="text-[11px] text-slate-500">Email</p>
                      <p className="mt-1.5 break-all text-sm font-semibold text-white">{currentUser?.email || "—"}</p>
                    </div>
                    <div className="rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                      <p className="text-[11px] text-slate-500">Session Protection</p>
                      <p className="mt-1.5 text-sm font-semibold text-emerald-300">HttpOnly JWT Active</p>
                    </div>
                  </div>
                </section>

                <section className="rounded-2xl border border-white/[0.07] bg-[#111B2E] p-6">
                  <h3 className="text-base font-semibold text-white">Threat Intelligence &amp; AI Integrations</h3>
                  <p className="mt-1 text-xs text-slate-400">
                    External keys are configured safely on the backend in <code className="text-cyan-300">backend/.env</code> and never exposed to the browser.
                  </p>
                  <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2">
                    {[
                      { label: "Google Safe Browsing", active: integrationsStatus?.google_safe_browsing },
                      { label: "VirusTotal Threat Intel", active: integrationsStatus?.virustotal },
                      { label: "Have I Been Pwned (HIBP)", active: integrationsStatus?.hibp },
                      { label: "Gemini AI Security Advisor", active: integrationsStatus?.gemini_ai },
                    ].map((item) => (
                      <div key={item.label} className="flex items-center justify-between rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                        <span className="text-sm font-medium text-slate-200">{item.label}</span>
                        <span className={`rounded-md px-2.5 py-1 text-[10px] font-bold uppercase ${
                          item.active
                            ? "bg-emerald-400/10 text-emerald-300"
                            : "bg-amber-400/10 text-amber-300"
                        }`}>
                          {item.active ? "Configured" : "Not configured"}
                        </span>
                      </div>
                    ))}
                  </div>
                </section>

                <section className="rounded-2xl border border-white/[0.07] bg-[#111B2E] p-6">
                  <h3 className="text-base font-semibold text-white">Privacy &amp; Data Hygiene</h3>
                  <ul className="mt-3 list-disc space-y-2 pl-5 text-xs leading-5 text-slate-300">
                    <li>CyberShield never collects, logs, or stores your passwords.</li>
                    <li>Email exposure and PII scans store only masked identifiers.</li>
                    <li>You can review or dismiss saved scan records anytime in Digital Cleanup.</li>
                  </ul>
                  <button
                    type="button"
                    onClick={() => setActivePage("Digital Cleanup")}
                    className="mt-4 rounded-xl border border-cyan-400/30 bg-cyan-400/10 px-4 py-2 text-xs font-semibold text-cyan-300 hover:bg-cyan-400/20"
                  >
                    Open Digital Cleanup Assistant →
                  </button>
                </section>
              </div>
            ) : activePage === "AI Security Advisor" ? (
              <div className="space-y-6">
                <section className="rounded-2xl border border-cyan-400/15 bg-gradient-to-br from-[#111B2E] to-[#0C1526] p-6 sm:p-8">
                  <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
                    <div className="flex items-center gap-3">
                      <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-cyan-400/10">
                        <Bot size={25} className="text-cyan-400" />
                      </div>
                      <div>
                        <h2 className="text-xl font-bold text-white">AI Security Advisor (RAG)</h2>
                        <p className="mt-1 text-sm text-slate-400">Plain-language explanations grounded in CyberShield&apos;s verified knowledge base and your actual scan reports.</p>
                      </div>
                    </div>
                    {advisorStatus && (
                      <div className="flex flex-wrap items-center gap-2 text-[11px]">
                        <span className={`rounded-lg border px-2.5 py-1 font-semibold ${
                          advisorStatus.gemini_configured
                            ? "border-emerald-400/20 bg-emerald-400/10 text-emerald-300"
                            : "border-amber-400/20 bg-amber-400/10 text-amber-300"
                        }`}>
                          {advisorStatus.gemini_configured ? "Gemini Connected" : "Gemini Key Not Set (KB Mode)"}
                        </span>
                        <span className="rounded-lg border border-white/10 bg-white/[0.04] px-2.5 py-1 text-slate-300">
                          {advisorStatus.chunk_count} KB chunks
                        </span>
                      </div>
                    )}
                  </div>

                  <div className="mt-5 flex flex-wrap gap-2">
                    {[
                      "Explain my latest scan results in simple terms",
                      "How do I tell a real OAuth login from a fake sign-in page?",
                      "Why are Camera, SMS, and Accessibility permissions risky?",
                      "What should I do if a downloaded file looks suspicious?",
                    ].map((prompt) => (
                      <button
                        type="button"
                        key={prompt}
                        onClick={() => setAdvisorQuestion(prompt)}
                        className="rounded-lg border border-white/10 bg-[#090F1D] px-3 py-1.5 text-xs text-slate-300 hover:border-cyan-400/40 hover:text-cyan-300"
                      >
                        {prompt}
                      </button>
                    ))}
                  </div>

                  <form onSubmit={askSecurityAdvisor} className="mt-6 space-y-4">
                    <div>
                      <label htmlFor="advisor-scan" className="mb-2 block text-xs font-semibold text-slate-300">
                        Attach a specific scan report (optional)
                      </label>
                      <select
                        id="advisor-scan"
                        value={advisorScanId}
                        onChange={(e) => setAdvisorScanId(e.target.value)}
                        className="w-full rounded-xl border border-white/10 bg-[#090F1D] p-3 text-sm text-slate-200 outline-none focus:border-cyan-400/50"
                      >
                        <option value="">Use my recent scans automatically</option>
                        {scanHistory.map((scan) => (
                          <option key={scan.id} value={String(scan.id)}>
                            #{scan.id} · {scan.scan_type} · {scan.target}
                          </option>
                        ))}
                      </select>
                    </div>

                    <div>
                      <label htmlFor="advisor-question" className="mb-2 block text-xs font-semibold text-slate-300">
                        Ask a cybersecurity question
                      </label>
                      <textarea
                        id="advisor-question"
                        rows={3}
                        required
                        value={advisorQuestion}
                        onChange={(e) => setAdvisorQuestion(e.target.value)}
                        placeholder="Ask about a scan result, phishing link, suspicious file, or permission..."
                        className="w-full rounded-xl border border-white/10 bg-[#090F1D] p-4 text-sm text-white outline-none placeholder:text-slate-500 focus:border-cyan-400/50"
                      />
                    </div>

                    <button
                      type="submit"
                      disabled={advisorLoading}
                      className="flex items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-blue-500 to-cyan-400 px-6 py-3 text-sm font-bold text-[#07111F] hover:brightness-110 disabled:opacity-60"
                    >
                      <Bot size={17} /> {advisorLoading ? "Retrieving & analyzing..." : "Ask AI Security Advisor"}
                    </button>
                  </form>

                  {advisorError && <div className="mt-5 rounded-xl border border-red-400/20 bg-red-400/[0.06] p-4 text-sm text-red-300">{advisorError}</div>}
                </section>

                {advisorResult && (
                  <section className="rounded-2xl border border-white/[0.07] bg-[#111B2E] p-6 space-y-5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h3 className="text-lg font-bold text-white">Advisor Explanation</h3>
                      {advisorResult.low_confidence_retrieval && (
                        <span className="rounded-lg border border-amber-400/20 bg-amber-400/10 px-3 py-1 text-xs font-semibold text-amber-300">
                          Low-confidence KB match
                        </span>
                      )}
                    </div>

                    <div className="whitespace-pre-wrap rounded-xl border border-white/[0.07] bg-[#0C1526] p-4 text-sm leading-6 text-slate-200">
                      {advisorResult.answer}
                    </div>

                    {(advisorResult.referenced_scans || []).length > 0 && (
                      <div>
                        <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">Referenced Scan Context</h4>
                        <div className="flex flex-wrap gap-2">
                          {(advisorResult.referenced_scans || []).map((s: AdvisorReferencedScan) => (
                            <span key={s.scan_id} className="rounded-lg border border-cyan-400/20 bg-cyan-400/10 px-3 py-1.5 text-xs text-cyan-200">
                              #{s.scan_id} ({s.scan_type}): {s.target}
                            </span>
                          ))}
                        </div>
                      </div>
                    )}

                    {(advisorResult.sources || []).length > 0 && (
                      <div>
                        <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">Verified Knowledge Sources</h4>
                        <div className="space-y-2">
                          {(advisorResult.sources || []).map((src: AdvisorSource, idx: number) => (
                            <div key={idx} className="rounded-xl border border-white/[0.07] bg-[#0C1526] p-4">
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <p className="text-xs font-semibold text-cyan-300">{src.source_title}</p>
                                <span className="text-[10px] text-slate-500">Match score: {src.similarity}</span>
                              </div>
                              <p className="mt-1 text-[11px] text-slate-500">{src.source_reference}</p>
                              <p className="mt-2 text-xs leading-5 text-slate-300">{src.excerpt}</p>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    <p className="text-[11px] leading-5 text-slate-500">
                      AI explanations are grounded in verified CyberShield sources and your saved scans, and do not replace technical security analysis.
                    </p>
                  </section>
                )}
              </div>
            ) : activeModule ? (
              <section className="rounded-2xl border border-white/[0.07] bg-[#111B2E] p-6">
                <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-cyan-400/10 text-cyan-400">
                  <activeModule.icon size={24} />
                </div>
                <h2 className="mt-5 text-xl font-bold text-white">{activeModule.name}</h2>
                <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-400">
                  {activeModule.description}
                </p>
                <div className="mt-6 rounded-xl border border-amber-400/15 bg-amber-400/[0.05] p-4">
                  <p className="flex items-center gap-2 text-sm font-semibold text-amber-300">
                    <AlertTriangle size={16} /> Development in progress
                  </p>
                  <p className="mt-2 text-xs leading-5 text-slate-400">
                    This module&apos;s real scanning and analysis functions have not been connected yet.
                    We will implement and test them before showing results here.
                  </p>
                </div>
                <button
                  onClick={() => setActivePage("Dashboard")}
                  className="mt-5 text-sm font-semibold text-cyan-400 hover:text-cyan-300"
                >
                  ← Back to dashboard
                </button>
              </section>
            ) : (
              <section className="rounded-2xl border border-white/[0.07] bg-[#111B2E] p-6">
                <h2 className="text-xl font-bold text-white">{activePage}</h2>
                <p className="mt-2 text-sm text-slate-400">This section will be implemented in a later development stage.</p>
              </section>
            )}
          </div>
        </main>
      </div>

      {showSetup && (
        <div className="fixed inset-0 z-[60] flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
          <div className="w-full max-w-lg rounded-2xl border border-white/10 bg-[#111B2E] p-6 shadow-2xl">
            <div className="flex items-start justify-between">
              <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-cyan-400/10">
                <Fingerprint size={23} className="text-cyan-400" />
              </div>
              <button
                onClick={() => setShowSetup(false)}
                aria-label="Close dialog"
                className="text-slate-400 hover:text-white"
              >
                <X size={20} />
              </button>
            </div>
            <h2 className="mt-5 text-xl font-bold text-white">Digital Footprint Audit</h2>
            <p className="mt-2 text-sm leading-6 text-slate-400">
              Choose any security check below to inspect your digital exposure. CyberShield only scans items you explicitly provide.
            </p>
            <div className="mt-5 space-y-2.5">
              {[
                {
                  label: "Check websites & email breaches",
                  detail: "See which websites have exposed your email or pose phishing risks",
                  targetPage: "Data Protection",
                  count: dashboardData?.data_protection_scanned ?? 0,
                },
                {
                  label: "Scan websites & TLS certificates",
                  detail: "Inspect HTTPS, headers, redirects, and threat intelligence",
                  targetPage: "Website Scanner",
                  count: dashboardData?.websites_scanned ?? 0,
                },
                {
                  label: "Verify login & OAuth links",
                  detail: "Spot fake sign-in pages and risky third-party authorizations",
                  targetPage: "OAuth Security",
                  count: dashboardData?.oauth_scanned ?? 0,
                },
                {
                  label: "Inspect downloads & archives",
                  detail: "Run SHA-256, entropy, and YARA malware checks before opening files",
                  targetPage: "Download Guardian",
                  count: dashboardData?.files_analyzed ?? 0,
                },
                {
                  label: "Audit Android APKs & browser permissions",
                  detail: "Review Camera, Mic, SMS, Location, and manifest permissions",
                  targetPage: "Permission Guardian",
                  count: dashboardData?.permissions_scanned ?? 0,
                },
              ].map((step) => (
                <button
                  type="button"
                  key={step.targetPage}
                  onClick={() => {
                    setShowSetup(false);
                    setActivePage(step.targetPage);
                  }}
                  className="flex w-full items-center justify-between gap-3 rounded-xl border border-white/[0.08] bg-[#0C1526] p-3.5 text-left transition hover:border-cyan-400/40"
                >
                  <div className="flex items-start gap-3">
                    <CheckCircle2 size={17} className="mt-0.5 shrink-0 text-cyan-400" />
                    <div>
                      <p className="text-sm font-semibold text-white">{step.label}</p>
                      <p className="mt-0.5 text-[11px] text-slate-400">{step.detail}</p>
                    </div>
                  </div>
                  <span className="shrink-0 rounded-md bg-cyan-400/10 px-2 py-1 text-[10px] font-semibold text-cyan-300">
                    {step.count > 0 ? `${step.count} done` : "Open →"}
                  </span>
                </button>
              ))}
            </div>
            <div className="mt-5 flex gap-3">
              <button
                type="button"
                onClick={() => {
                  setShowSetup(false);
                  setActivePage("Digital Cleanup");
                }}
                className="flex-1 rounded-xl bg-gradient-to-r from-blue-500 to-cyan-400 py-3 text-sm font-bold text-[#07111F] hover:brightness-110"
              >
                Review Digital Cleanup Queue
              </button>
              <button
                type="button"
                onClick={() => setShowSetup(false)}
                className="rounded-xl border border-white/10 px-4 py-3 text-sm font-semibold text-slate-300 hover:bg-white/[0.04]"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
