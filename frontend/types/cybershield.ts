export interface ScanFinding {
  name?: string;
  title?: string;
  permission?: string;
  severity?: string;
  description?: string;
  recommendation?: string;
}

export interface RedirectHop {
  from: string;
  to: string;
}

export interface ExtractedLink {
  url: string;
  hostname?: string;
  flags?: string[];
}

export interface OAuthFlowGuideItem {
  type: string;
  summary: string;
}

export interface BreachRecord {
  name?: string;
  domain?: string;
  breach_date?: string;
  data_classes?: string[];
  industry?: string;
}

export interface ScanResultPayload {
  success?: boolean;
  error?: string;
  filename?: string;
  file_type?: string;
  file_size?: number;
  sha256?: string;
  entropy?: number;
  yara?: {
    engine: string;
    rules_file: string;
    match_count: number;
  };
  reputation?: {
    virustotal?: {
      status?: string;
      malicious?: number;
      suspicious?: number;
    };
  };
  requested_url?: string;
  final_url?: string;
  http_status?: number;
  https_enabled?: boolean;
  tls_verified?: boolean;
  tls_certificate?: {
    tls_version: string;
    issuer: string;
    subject: string;
    valid_until: string | null;
    days_remaining: number | null;
  } | null;
  redirect_count?: number;
  redirect_history?: RedirectHop[];
  threat_intelligence?: {
    google_safe_browsing?: { status?: string; threats?: string[] };
    virustotal?: { status?: string; malicious?: number; suspicious?: number };
  };
  security_score?: number;
  risk_level?: string;
  risk_label?: string;
  risk_classification?: string;
  classification_label?: string;
  source?: string;
  app_name?: string;
  package_name?: string;
  total_permissions?: number;
  risk_counts?: {
    high: number;
    medium: number;
    low: number;
    info: number;
    unknown: number;
  };
  analyzed_url?: string;
  hostname?: string;
  trusted_provider?: string | null;
  oauth_details?: {
    redirect_uri?: string | null;
    scopes?: string[];
    has_state?: boolean;
  } | null;
  flow_guide?: OAuthFlowGuideItem[];
  masked_identifier?: string;
  source_label?: string;
  breach_intelligence?: {
    status?: string;
    provider?: string;
    breach_count?: number;
    breaches?: BreachRecord[];
  };
  extracted_links?: ExtractedLink[];
  findings?: ScanFinding[];
  recommendations?: string[];
  limitations?: string[];
}

export interface ScanRecord {
  id?: number;
  scan_id?: number;
  scan_type?: string;
  target?: string;
  status: string;
  created_at?: string | null;
  result?: ScanResultPayload | null;
}

export interface CleanupItem {
  priority: string;
  scan_id: number;
  scan_type: string;
  target: string;
  title: string;
  reason: string;
  how_to_fix: string;
}

export interface HygieneGuide {
  title: string;
  steps: string[];
}

export interface CleanupAudit {
  has_data: boolean;
  summary: {
    total_scans_reviewed: number;
    total_cleanup_items: number;
    high_priority_items: number;
    medium_priority_items: number;
  };
  cleanup_items: CleanupItem[];
  hygiene_guides: HygieneGuide[];
}

export interface AdvisorStatus {
  gemini_configured: boolean;
  chunk_count: number;
}

export interface AdvisorSource {
  source_title: string;
  source_reference: string;
  similarity: number;
  excerpt: string;
}

export interface AdvisorReferencedScan {
  scan_id: number;
  scan_type: string;
  target: string;
}

export interface AdvisorResult {
  answer: string;
  low_confidence_retrieval?: boolean;
  referenced_scans?: AdvisorReferencedScan[];
  sources?: AdvisorSource[];
}
