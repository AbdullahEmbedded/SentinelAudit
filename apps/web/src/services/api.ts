// ============================================================
// SentinelAudit — API Service
// ============================================================

const API_BASE = '/api';

export interface Audit {
  id: string;
  project_name: string;
  input_mode: 'source_code' | 'url_only' | 'source_and_url';
  target_url: string | null;
  original_filename: string | null;
  stored_filename: string | null;
  uploaded_file_size: number | null;
  authorization_confirmed: boolean;
  scope_description: string;
  status: string;
  created_at: string;
  updated_at: string;
}

export type InspectionStatus = 'pending' | 'inspecting' | 'completed' | 'failed';
export type DetectionConfidence = 'high' | 'medium' | 'low';
export type TechnologyCategory =
  | 'language'
  | 'frontend_framework'
  | 'backend_framework'
  | 'cms'
  | 'database'
  | 'build_tool'
  | 'deployment'
  | 'api_spec';

export interface DetectedTechnology {
  name: string;
  category: TechnologyCategory;
  version?: string | null;
  confidence: DetectionConfidence;
  evidence: string;
}

export interface DetectedComponent {
  name: string;
  path: string;
  architecture: string;
  technologies: string[];
  confidence: DetectionConfidence;
  evidence: string;
}

export interface ProjectInspection {
  id: string;
  audit_id: string;
  inspection_status: InspectionStatus;
  project_root_count: number;
  total_files: number;
  total_directories: number;
  total_uncompressed_bytes: number;
  total_extracted_bytes: number;
  detected_languages: string[];
  detected_frameworks: string[];
  detected_components: DetectedComponent[];
  detected_technologies: DetectedTechnology[];
  dependency_manifests: string[];
  lockfiles: string[];
  configuration_files: string[];
  api_specifications: string[];
  skipped_entries: string[];
  error_code?: string | null;
  error_message?: string | null;
  started_at?: string | null;
  completed_at?: string | null;
  created_at: string;
}

interface ApiResponse<T> {
  data: T;
}

interface ApiError {
  error: string;
}

class ApiService {
  private async request<T>(url: string, options?: RequestInit): Promise<T> {
    const res = await fetch(`${API_BASE}${url}`, {
      ...options,
      headers: {
        ...(options?.headers || {}),
      },
    });

    const body = await res.json();

    if (!res.ok) {
      throw new Error((body as ApiError).error || 'An unknown error occurred.');
    }

    return body as T;
  }

  async getHealth() {
    return this.request<{ status: string; version: string; timestamp: string }>('/health');
  }

  async getAudits(): Promise<Audit[]> {
    const result = await this.request<ApiResponse<Audit[]>>('/audits');
    return result.data;
  }

  async getAudit(id: string): Promise<Audit> {
    const result = await this.request<ApiResponse<Audit>>(`/audits/${id}`);
    return result.data;
  }

  async getInspection(id: string): Promise<ProjectInspection | null> {
    try {
      const result = await this.request<ApiResponse<ProjectInspection>>(`/audits/${id}/inspection`);
      return result.data;
    } catch {
      return null;
    }
  }

  async triggerInspection(id: string): Promise<ProjectInspection> {
    const result = await this.request<ApiResponse<ProjectInspection>>(`/audits/${id}/inspect`, {
      method: 'POST',
    });
    return result.data;
  }

  async createAuditUrlOnly(data: {
    project_name: string;
    input_mode: string;
    target_url: string;
    authorization_confirmed: boolean;
    scope_description: string;
  }): Promise<Audit> {
    const result = await this.request<ApiResponse<Audit>>('/audits', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    });
    return result.data;
  }

  async createAuditWithUpload(formData: FormData): Promise<Audit> {
    const result = await this.request<ApiResponse<Audit>>('/audits/upload', {
      method: 'POST',
      body: formData,
    });
    return result.data;
  }
}

export const api = new ApiService();
