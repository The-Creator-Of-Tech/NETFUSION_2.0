import { Store } from './base';
import { request } from '../api/request';

export interface CriticalIncident {
  id: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  title: string;
  affectedAssets: string[];
  assignedAnalyst: string;
  status: "Active" | "Triaged" | "Investigating" | "Escalated";
  timeOpened: string;
  projectId?: string;
  projectName?: string;
  description?: string;
  mitreTag?: string;
}

export interface ActiveInvestigation {
  id: string;
  name: string;
  description?: string;
  currentStage: "Triage" | "Evidence Analysis" | "Containment" | "Post-Incident" | "Threat Scoping";
  progress: number;
  lastActivity: string;
  priority: "P1 - Critical" | "P2 - High" | "P3 - Medium" | "P4 - Low";
  updatedAt: string;
  assetsCount: number;
  findingsCount: number;
  isPinned?: boolean;
}

export interface AIFinding {
  id: string;
  title: string;
  threatSummary: string;
  whyItMatters: string;
  confidence: number;
  primaryEvidence: string;
  recommendedNextAction: string;
  reason: string;
  mitreTechnique?: string;
  category: "Repeated IOC" | "Lateral Movement" | "MITRE Correlation" | "Emerging Campaign";
  projectId?: string;
  projectName?: string;
  createdAt: string;
}

export interface ActivityItem {
  id: string;
  type: "INVESTIGATION_CREATED" | "REPORT_GENERATED" | "CAPTURE_COMPLETED" | "WORKFLOW_EXECUTED" | "THREAT_INTEL_UPDATED";
  title: string;
  description: string;
  projectName?: string;
  timestamp: string;
  user: string;
}

export interface DashboardState {
  projects: any[];
  activeProjectId: string | null;
  loading: boolean;
  error: any | null;
  
  // Command Center Derived Datasets
  pinnedIds: string[];
  criticalIncidents: CriticalIncident[];
  activeInvestigations: ActiveInvestigation[];
  aiFindings: AIFinding[];
  recentActivityFeed: ActivityItem[];

  // Dashboard Statistics
  stats: {
    projectsCount: number;
    investigationsCount: number;
    assetsCount: number;
    findingsCount: number;
    alertsCount: number;
    reportsCount: number;
  };

  // Recent Activity
  activity: {
    timeline: any[];
    notifications: any[];
    activityLog: any[];
  };

  // Charts
  charts: {
    threatSeverity: { severity: string; count: number }[];
    assets: { name: string; count: number }[];
    findings: { name: string; count: number }[];
    investigations: { name: string; count: number }[];
    timeline: { name: string; count: number }[];
    alerts: { name: string; count: number }[];
  };

  // Recent Investigations
  investigations: {
    data: any[];
    total: number;
    page: number;
    limit: number;
    sortBy: string;
    sortOrder: 'asc' | 'desc';
    searchQuery: string;
  };

  // Health Widgets
  health: {
    database: 'healthy' | 'unhealthy' | 'unknown';
    backend: 'healthy' | 'unhealthy' | 'unknown' | 'degraded';
    nmap: 'healthy' | 'unhealthy' | 'unknown';
    tshark: 'healthy' | 'unhealthy' | 'unknown';
    scanScope: 'healthy' | 'unhealthy' | 'unknown';
    captureAgent: 'healthy' | 'unhealthy' | 'unknown';
    aiProviders: 'healthy' | 'unhealthy' | 'unknown';
    repositoryServer: 'healthy' | 'unhealthy' | 'unknown';
  };

  // Refresh metadata
  refresh: {
    lastRefreshedAt: string | null;
  };
}

function getStoredPinnedIds(): string[] {
  if (typeof window === 'undefined') return [];
  try {
    const raw = localStorage.getItem('netfusion_pinned_investigations');
    return raw ? JSON.parse(raw) : [];
  } catch {
    return [];
  }
}

function savePinnedIds(ids: string[]): void {
  if (typeof window === 'undefined') return;
  try {
    localStorage.setItem('netfusion_pinned_investigations', JSON.stringify(ids));
  } catch (e) {
    console.error('Failed to save pinned investigations:', e);
  }
}

const initialState: DashboardState = {
  projects: [],
  activeProjectId: null,
  loading: false,
  error: null,
  pinnedIds: [],
  criticalIncidents: [],
  activeInvestigations: [],
  aiFindings: [],
  recentActivityFeed: [],
  stats: {
    projectsCount: 0,
    investigationsCount: 0,
    assetsCount: 0,
    findingsCount: 0,
    alertsCount: 0,
    reportsCount: 0,
  },
  activity: {
    timeline: [],
    notifications: [],
    activityLog: [],
  },
  charts: {
    threatSeverity: [],
    assets: [],
    findings: [],
    investigations: [],
    timeline: [],
    alerts: [],
  },
  investigations: {
    data: [],
    total: 0,
    page: 1,
    limit: 5,
    sortBy: 'updatedAt',
    sortOrder: 'desc',
    searchQuery: '',
  },
  health: {
    database: 'unknown',
    backend: 'unknown',
    nmap:'unknown',tshark:'unknown',scanScope:'unknown',
    captureAgent: 'unknown',
    aiProviders: 'unknown',
    repositoryServer: 'unknown',
  },
  refresh: {
    lastRefreshedAt: null,
  },
};

export class DashboardStore extends Store<DashboardState> {
  constructor() {
    super(initialState);
  }

  setProjects(projects: any[]): void {
    this.setState({ projects });
  }

  setActiveProject(projectId: string | null): void {
    this.setState({ activeProjectId: projectId });
  }

  setLoading(loading: boolean): void {
    this.setState({ loading });
  }

  setError(error: any): void {
    this.setState({ error });
  }

  setStats(stats: Partial<DashboardState['stats']>): void {
    this.setState((state) => ({
      stats: { ...state.stats, ...stats },
    }));
  }

  reset(): void {
    this.setState(initialState);
  }

  // ─── Core Load Actions ─────────────────────────────────────────────────────

  loadStatistics(): void {
    const { projects } = this.getState();
    if (!projects || projects.length === 0) {
      this.setState({
        stats: {
          projectsCount: 0,
          investigationsCount: 0,
          assetsCount: 0,
          findingsCount: 0,
          alertsCount: 0,
          reportsCount: 0,
        }
      });
      return;
    }

    let assetsCount = 0;
    let findingsCount = 0;
    let reportsCount = 0;
    let alertsCount = 0;
    let investigationsCount = 0;

    projects.forEach((proj) => {
      assetsCount += proj._count?.assets ?? 0;
      findingsCount += proj._count?.findings ?? 0;
      reportsCount += proj._count?.reports ?? 0;
      if (proj.captureSession) {
        investigationsCount++;
        // alerts count from JSON array
        const alerts = proj.captureSession.alerts;
        if (Array.isArray(alerts)) {
          alertsCount += alerts.length;
        } else if (alerts && typeof alerts === 'object') {
          alertsCount += Object.keys(alerts).length;
        }
      }
    });

    this.setState({
      stats: {
        projectsCount: projects.length,
        investigationsCount,
        assetsCount,
        findingsCount,
        alertsCount,
        reportsCount,
      }
    });
  }

  loadActivity(): void {
    const { projects } = this.getState();
    if (!projects || projects.length === 0) {
      this.setState({
        activity: { timeline: [], notifications: [], activityLog: [] }
      });
      return;
    }

    // 1. Timeline Entries
    const allTimeline: any[] = [];
    projects.forEach((proj) => {
      if (Array.isArray(proj.timelineEntries)) {
        proj.timelineEntries.forEach((entry: any) => {
          allTimeline.push({
            ...entry,
            projectName: proj.name,
          });
        });
      }
    });
    allTimeline.sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());

    // 2. Notifications
    const notifications: any[] = [];
    projects.forEach((proj) => {
      if (proj.captureSession && Array.isArray(proj.captureSession.alerts)) {
        proj.captureSession.alerts.forEach((alert: any, idx: number) => {
          notifications.push({
            id: `alert-${proj.id}-${idx}`,
            projectName: proj.name,
            title: alert.title || 'Security Alert',
            severity: alert.severity || 'MEDIUM',
            message: alert.description || '',
            createdAt: proj.captureSession.updatedAt || proj.captureSession.createdAt,
          });
        });
      }
    });
    notifications.sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());

    // 3. Activity Log
    const activityLog = allTimeline.map((item) => ({
      id: item.id,
      projectName: item.projectName,
      action: item.action,
      user: item.user?.name || 'System',
      createdAt: item.createdAt,
    }));

    this.setState({
      activity: {
        timeline: allTimeline.slice(0, 15),
        notifications: notifications.slice(0, 15),
        activityLog: activityLog.slice(0, 15),
      }
    });
  }

  loadCharts(): void {
    const { projects } = this.getState();
    if (!projects || projects.length === 0) {
      this.setState({
        charts: { threatSeverity: [], assets: [], findings: [], investigations: [], timeline: [], alerts: [] }
      });
      return;
    }

    // 1. Threat Severity distribution
    const severityMap: Record<string, number> = {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
      INFO: 0,
    };
    projects.forEach((proj) => {
      if (Array.isArray(proj.findings)) {
        proj.findings.forEach((find: any) => {
          const sev = String(find.severity).toUpperCase();
          if (sev in severityMap) {
            severityMap[sev]++;
          } else {
            severityMap.INFO++;
          }
        });
      }
    });
    const threatSeverity = Object.entries(severityMap).map(([severity, count]) => ({
      severity,
      count,
    }));

    // 2. Assets per project
    const assetsData = projects.slice(0, 5).map((p) => ({
      name: p.name,
      count: p._count?.assets ?? 0,
    }));

    // 3. Findings per project
    const findingsData = projects.slice(0, 5).map((p) => ({
      name: p.name,
      count: p._count?.findings ?? 0,
    }));

    // 4. Investigations per project (alert counts in capture session)
    const investigationsData = projects.slice(0, 5).map((p) => {
      let count = 0;
      if (p.captureSession) {
        if (Array.isArray(p.captureSession.alerts)) {
          count = p.captureSession.alerts.length;
        } else if (p.captureSession.alerts && typeof p.captureSession.alerts === 'object') {
          count = Object.keys(p.captureSession.alerts).length;
        }
      }
      return {
        name: p.name,
        count,
      };
    });

    // 5. Timeline entries count per project
    const timelineData = projects.slice(0, 5).map((p) => ({
      name: p.name,
      count: p._count?.timelineEntries ?? 0,
    }));

    // 6. Alerts count per project
    const alertsData = projects.slice(0, 5).map((p) => {
      let count = 0;
      if (p.captureSession) {
        if (Array.isArray(p.captureSession.alerts)) {
          count = p.captureSession.alerts.length;
        }
      }
      return {
        name: p.name,
        count,
      };
    });

    this.setState({
      charts: {
        threatSeverity,
        assets: assetsData,
        findings: findingsData,
        investigations: investigationsData,
        timeline: timelineData,
        alerts: alertsData,
      }
    });
  }

  async loadHealth(): Promise<void> {
    const status=(value:unknown):"healthy"|"unhealthy"|"unknown"=>value==="healthy"||value==="unhealthy"?value:"unknown";
    try {
      const res=await request.get<any>('/api/health');
      this.setState({health:{database:status(res.database),backend:res.backend==="degraded"?"degraded":status(res.backend),nmap:status(res.nmap),tshark:status(res.tshark),scanScope:status(res.scanScope),captureAgent:status(res.captureAgent),aiProviders:status(res.aiProviders),repositoryServer:status(res.repositoryServer)}});
    } catch {this.setState({health:{database:"unknown",backend:"unknown",nmap:"unknown",tshark:"unknown",scanScope:"unknown",captureAgent:"unknown",aiProviders:"unknown",repositoryServer:"unknown"}});}
  }

  loadInvestigations(): void {
    const { projects, investigations } = this.getState();
    const { searchQuery, sortBy, sortOrder, page, limit } = investigations;

    // Filter
    let filtered = [...projects];
    if (searchQuery.trim()) {
      const query = searchQuery.toLowerCase().trim();
      filtered = filtered.filter((proj) => {
        return (
          proj.name.toLowerCase().includes(query) ||
          (proj.description && proj.description.toLowerCase().includes(query))
        );
      });
    }

    // Sort
    filtered.sort((a, b) => {
      let valA: any = a[sortBy];
      let valB: any = b[sortBy];

      if (sortBy === 'assetsCount') {
        valA = a._count?.assets ?? 0;
        valB = b._count?.assets ?? 0;
      } else if (sortBy === 'findingsCount') {
        valA = a._count?.findings ?? 0;
        valB = b._count?.findings ?? 0;
      } else if (sortBy === 'alertsCount') {
        valA = Array.isArray(a.captureSession?.alerts) ? a.captureSession.alerts.length : 0;
        valB = Array.isArray(b.captureSession?.alerts) ? b.captureSession.alerts.length : 0;
      }

      if (valA === undefined) valA = '';
      if (valB === undefined) valB = '';

      if (typeof valA === 'string') {
        return sortOrder === 'asc'
          ? valA.localeCompare(valB)
          : valB.localeCompare(valA);
      } else {
        return sortOrder === 'asc' ? valA - valB : valB - valA;
      }
    });

    // Paginate
    const total = filtered.length;
    const startIndex = (page - 1) * limit;
    const paginated = filtered.slice(startIndex, startIndex + limit);

    this.setState((state) => ({
      investigations: {
        ...state.investigations,
        data: paginated,
        total,
      }
    }));
  }

  // ─── State Modifiers for Paginated List ────────────────────────────────────

  setSearchQuery(searchQuery: string): void {
    this.setState((state) => ({
      investigations: { ...state.investigations, searchQuery, page: 1 }
    }));
    this.loadInvestigations();
  }

  setSorting(sortBy: string, sortOrder: 'asc' | 'desc'): void {
    this.setState((state) => ({
      investigations: { ...state.investigations, sortBy, sortOrder }
    }));
    this.loadInvestigations();
  }

  setPage(page: number): void {
    this.setState((state) => ({
      investigations: { ...state.investigations, page }
    }));
    this.loadInvestigations();
  }

  setLimit(limit: number): void {
    this.setState((state) => ({
      investigations: { ...state.investigations, limit, page: 1 }
    }));
    this.loadInvestigations();
  }

  // ─── Command Center Derived Datasets & Actions ─────────────────────────────

  initPinnedIds(): void {
    const pinned = getStoredPinnedIds();
    this.setState({ pinnedIds: pinned });
  }

  togglePin(projectId: string): void {
    const { pinnedIds } = this.getState();
    const exists = pinnedIds.includes(projectId);
    const newPinned = exists
      ? pinnedIds.filter((id) => id !== projectId)
      : [...pinnedIds, projectId];
    savePinnedIds(newPinned);
    this.setState({ pinnedIds: newPinned });
    this.loadCommandCenterData();
  }

  loadCommandCenterData(): void {
    const { projects, pinnedIds } = this.getState();

    // 1. Critical Incidents
    const incidents: CriticalIncident[] = [];
    projects.forEach((proj) => {
      if (proj.captureSession && Array.isArray(proj.captureSession.alerts)) {
        proj.captureSession.alerts.forEach((alert: any, idx: number) => {
          incidents.push({
            id: `inc-${proj.id}-${idx}`,
            severity: (alert.severity || "INFO").toUpperCase() as any,
            title: alert.title || "Critical Telemetry Anomaly",
            affectedAssets: Array.isArray(alert.affectedAssets) ? alert.affectedAssets : [],
            assignedAnalyst: alert.assignedAnalyst || "Unassigned",
            status: alert.status || "Active",
            timeOpened: proj.captureSession?.updatedAt || proj.createdAt,
            projectId: proj.id,
            projectName: proj.name,
            description: alert.description || "Automated threat telemetry engine flagged anomalous network behavior.",
            mitreTag: alert.mitreTag || "Not mapped",
          });
        });
      }
    });



    const sevWeight: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };
    incidents.sort((a, b) => (sevWeight[b.severity] || 0) - (sevWeight[a.severity] || 0));

    // 2. Active Investigations
    const activeInv: ActiveInvestigation[] = projects.map((proj, idx) => {
      const findingsCount = proj._count?.findings ?? 0;
      const assetsCount = proj._count?.assets ?? 0;
      const stageOptions: ActiveInvestigation["currentStage"][] = [
        "Triage",
        "Evidence Analysis",
        "Containment",
        "Post-Incident",
        "Threat Scoping",
      ];
      const stage = "Triage" as const;
      const progress = 0; // No persisted case progress available.
      const priority: ActiveInvestigation["priority"] =
        findingsCount > 5 ? "P1 - Critical" : findingsCount > 2 ? "P2 - High" : "P3 - Medium";

      return {
        id: proj.id,
        name: proj.name,
        description: proj.description,
        currentStage: stage,
        progress,
        lastActivity: proj.updatedAt ? `Last telemetry sync ${new Date(proj.updatedAt).toLocaleTimeString()}` : "Active",
        priority,
        updatedAt: proj.updatedAt || proj.createdAt,
        assetsCount,
        findingsCount,
        isPinned: pinnedIds.includes(proj.id),
      };
    });

    // 3. Proactive AI Findings (ATRE insights)
    const aiFindings: AIFinding[] = []; // No model findings without evidence.

    // 4. Structured Recent Activity Feed
    const activityFeed: ActivityItem[] = [];
    projects.forEach((proj) => {
      if (Array.isArray(proj.timelineEntries)) {
        proj.timelineEntries.forEach((entry: any) => {
          let type: ActivityItem["type"] = "INVESTIGATION_CREATED";
          const actionLower = (entry.action || "").toLowerCase();
          if (actionLower.includes("report")) type = "REPORT_GENERATED";
          else if (actionLower.includes("capture") || actionLower.includes("pcap")) type = "CAPTURE_COMPLETED";
          else if (actionLower.includes("workflow") || actionLower.includes("rule")) type = "WORKFLOW_EXECUTED";
          else if (actionLower.includes("threat") || actionLower.includes("intel") || actionLower.includes("ioc")) type = "THREAT_INTEL_UPDATED";

          activityFeed.push({
            id: entry.id,
            type,
            title: entry.action || "Workspace Activity",
            description: entry.details || `Activity recorded in ${proj.name}`,
            projectName: proj.name,
            timestamp: entry.createdAt,
            user: entry.user?.name || "SOC Analyst",
          });
        });
      }
    });



    activityFeed.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());

    this.setState({
      criticalIncidents: incidents,
      activeInvestigations: activeInv,
      aiFindings,
      recentActivityFeed: activityFeed.slice(0, 10),
    });
  }

  // ─── Main Refresh Method ───────────────────────────────────────────────────

  async refresh(): Promise<void> {
    this.setLoading(true);
    this.setError(null);
    try {
      this.initPinnedIds();
      const res = await request.get<{ projects: any[] }>('/api/projects');
      const projects = res.projects || [];
      
      this.setState({ projects });

      this.loadStatistics();
      this.loadActivity();
      this.loadCharts();
      this.loadInvestigations();
      this.loadCommandCenterData();
      await this.loadHealth();
      this.setState({ refresh: { lastRefreshedAt: new Date().toISOString() } });
    } catch (err: any) {
      console.error("Dashboard refresh error:", err);
      this.setError(err);
    } finally {
      this.setLoading(false);
    }
  }
}

export const dashboardStore = new DashboardStore();
