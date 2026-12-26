"use strict";
// NOTE: This file is imported ONLY from API routes (server-side).
// @react-pdf/renderer is in serverExternalPackages and must never be imported
// by any client component.
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.ReportDocument = ReportDocument;
const react_1 = __importDefault(require("react"));
const renderer_1 = require("@react-pdf/renderer");
// ── Styles ─────────────────────────────────────────────────────────────────────
const C = {
    bg: "#0d1117",
    surface: "#161b22",
    surface2: "#21262d",
    border: "#30363d",
    fg: "#e6edf3",
    muted: "#8b949e",
    accent: "#00b4d8",
    danger: "#f85149",
    success: "#3fb950",
    white: "#ffffff",
    // severity
    critical: "#f85149",
    high: "#f0883e",
    medium: "#d29922",
    low: "#58a6ff",
    info: "#8b949e",
};
const SEV_COLOR = {
    CRITICAL: C.critical,
    HIGH: C.high,
    MEDIUM: C.medium,
    LOW: C.low,
    INFO: C.info,
};
const PRI_COLOR = {
    HIGH: C.critical,
    MEDIUM: C.medium,
    LOW: C.low,
};
const s = renderer_1.StyleSheet.create({
    page: {
        backgroundColor: C.bg,
        color: C.fg,
        fontFamily: "Helvetica",
        fontSize: 9,
        paddingTop: 0,
        paddingBottom: 40,
        paddingHorizontal: 0,
    },
    // Header band
    header: {
        backgroundColor: C.surface,
        borderBottomWidth: 1,
        borderBottomColor: C.border,
        paddingHorizontal: 36,
        paddingTop: 28,
        paddingBottom: 20,
        marginBottom: 24,
    },
    headerTop: {
        flexDirection: "row",
        justifyContent: "space-between",
        alignItems: "flex-start",
        marginBottom: 14,
    },
    logoBox: {
        flexDirection: "row",
        alignItems: "center",
        gap: 6,
    },
    logoDot: {
        width: 18,
        height: 18,
        backgroundColor: C.accent,
        borderRadius: 4,
    },
    logoText: {
        fontSize: 12,
        fontFamily: "Helvetica-Bold",
        color: C.fg,
        letterSpacing: 0.5,
    },
    headerMeta: {
        fontSize: 7,
        color: C.muted,
        textAlign: "right",
    },
    reportTitle: {
        fontSize: 18,
        fontFamily: "Helvetica-Bold",
        color: C.white,
        marginBottom: 4,
    },
    reportSubtitle: {
        fontSize: 9,
        color: C.muted,
    },
    // Risk level badge in header
    riskBadge: {
        flexDirection: "row",
        alignItems: "center",
        gap: 6,
        marginTop: 12,
    },
    riskLabel: {
        fontSize: 8,
        color: C.muted,
    },
    riskValue: {
        fontSize: 9,
        fontFamily: "Helvetica-Bold",
        paddingHorizontal: 8,
        paddingVertical: 3,
        borderRadius: 4,
    },
    body: {
        paddingHorizontal: 36,
    },
    // Section
    section: {
        marginBottom: 22,
    },
    sectionTitle: {
        fontSize: 11,
        fontFamily: "Helvetica-Bold",
        color: C.accent,
        marginBottom: 8,
        paddingBottom: 5,
        borderBottomWidth: 1,
        borderBottomColor: C.border,
    },
    paragraph: {
        fontSize: 9,
        color: C.fg,
        lineHeight: 1.6,
        marginBottom: 6,
    },
    // Table
    table: {
        borderWidth: 1,
        borderColor: C.border,
        borderRadius: 4,
        overflow: "hidden",
    },
    tableHeader: {
        flexDirection: "row",
        backgroundColor: C.surface2,
        borderBottomWidth: 1,
        borderBottomColor: C.border,
        paddingHorizontal: 10,
        paddingVertical: 6,
    },
    tableHeaderCell: {
        fontSize: 7,
        fontFamily: "Helvetica-Bold",
        color: C.muted,
        textTransform: "uppercase",
        letterSpacing: 0.5,
    },
    tableRow: {
        flexDirection: "row",
        borderBottomWidth: 1,
        borderBottomColor: C.border,
        paddingHorizontal: 10,
        paddingVertical: 7,
    },
    tableRowAlt: {
        backgroundColor: "#0f151c",
    },
    tableCell: {
        fontSize: 8,
        color: C.fg,
    },
    tableCellMono: {
        fontSize: 8,
        color: C.fg,
        fontFamily: "Courier",
    },
    tableCellMuted: {
        fontSize: 8,
        color: C.muted,
    },
    // Severity / badge pill
    pill: {
        paddingHorizontal: 5,
        paddingVertical: 2,
        borderRadius: 3,
        fontSize: 7,
        fontFamily: "Helvetica-Bold",
    },
    // Finding card
    findingCard: {
        backgroundColor: C.surface,
        borderWidth: 1,
        borderColor: C.border,
        borderRadius: 4,
        padding: 10,
        marginBottom: 6,
    },
    findingHeader: {
        flexDirection: "row",
        alignItems: "center",
        gap: 7,
        marginBottom: 5,
    },
    findingTitle: {
        fontSize: 9,
        fontFamily: "Helvetica-Bold",
        color: C.fg,
        flex: 1,
    },
    findingAsset: {
        fontSize: 7,
        color: C.muted,
        fontFamily: "Courier",
    },
    findingDesc: {
        fontSize: 8,
        color: C.fg,
        lineHeight: 1.5,
    },
    findingRec: {
        fontSize: 8,
        color: C.muted,
        lineHeight: 1.4,
        marginTop: 4,
        paddingTop: 4,
        borderTopWidth: 1,
        borderTopColor: C.border,
    },
    // Recommendation card
    recCard: {
        flexDirection: "row",
        gap: 10,
        backgroundColor: C.surface,
        borderWidth: 1,
        borderColor: C.border,
        borderRadius: 4,
        padding: 10,
        marginBottom: 6,
    },
    recPriority: {
        fontSize: 7,
        fontFamily: "Helvetica-Bold",
        paddingHorizontal: 5,
        paddingVertical: 2,
        borderRadius: 3,
        alignSelf: "flex-start",
        minWidth: 34,
        textAlign: "center",
    },
    recContent: {
        flex: 1,
    },
    recTitle: {
        fontSize: 9,
        fontFamily: "Helvetica-Bold",
        color: C.fg,
        marginBottom: 3,
    },
    recDesc: {
        fontSize: 8,
        color: C.muted,
        lineHeight: 1.4,
    },
    // Timeline
    timelineRow: {
        flexDirection: "row",
        gap: 10,
        marginBottom: 5,
        paddingBottom: 5,
        borderBottomWidth: 1,
        borderBottomColor: C.border,
    },
    timelineDot: {
        width: 6,
        height: 6,
        borderRadius: 3,
        backgroundColor: C.accent,
        marginTop: 2,
        flexShrink: 0,
    },
    timelineAction: {
        flex: 1,
        fontSize: 8,
        color: C.fg,
        lineHeight: 1.4,
    },
    timelineMeta: {
        fontSize: 7,
        color: C.muted,
        textAlign: "right",
        width: 100,
    },
    // Footer
    footer: {
        position: "absolute",
        bottom: 16,
        left: 36,
        right: 36,
        flexDirection: "row",
        justifyContent: "space-between",
        borderTopWidth: 1,
        borderTopColor: C.border,
        paddingTop: 6,
    },
    footerText: {
        fontSize: 7,
        color: C.muted,
    },
});
// ── Helpers ────────────────────────────────────────────────────────────────────
function SevBadge({ severity }) {
    const color = SEV_COLOR[severity] ?? C.info;
    return (react_1.default.createElement(renderer_1.Text, { style: [s.pill, { color: C.bg, backgroundColor: color }] }, severity));
}
function PriLabel({ priority }) {
    const color = PRI_COLOR[priority] ?? C.low;
    return (react_1.default.createElement(renderer_1.Text, { style: [s.recPriority, { color: C.bg, backgroundColor: color }] }, priority));
}
function RiskBadge({ risk }) {
    const color = SEV_COLOR[risk] ?? C.info;
    return (react_1.default.createElement(renderer_1.View, { style: s.riskBadge },
        react_1.default.createElement(renderer_1.Text, { style: s.riskLabel }, "Overall Risk:"),
        react_1.default.createElement(renderer_1.Text, { style: [s.riskValue, { color: C.bg, backgroundColor: color }] }, risk)));
}
function SectionTitle({ children }) {
    return react_1.default.createElement(renderer_1.Text, { style: s.sectionTitle }, children);
}
function fmtDate(iso) {
    return new Date(iso).toLocaleDateString("en-US", {
        year: "numeric", month: "short", day: "numeric",
        hour: "2-digit", minute: "2-digit",
    });
}
// ── Document ───────────────────────────────────────────────────────────────────
function ReportDocument({ data }) {
    const inc = (s) => data.sections.includes(s);
    return (react_1.default.createElement(renderer_1.Document, { title: data.title, author: "NetFusion", subject: `Security Investigation Report — ${data.projectName}` },
        react_1.default.createElement(renderer_1.Page, { size: "A4", style: s.page },
            react_1.default.createElement(renderer_1.View, { style: s.header },
                react_1.default.createElement(renderer_1.View, { style: s.headerTop },
                    react_1.default.createElement(renderer_1.View, { style: s.logoBox },
                        react_1.default.createElement(renderer_1.View, { style: s.logoDot }),
                        react_1.default.createElement(renderer_1.Text, { style: s.logoText }, "NetFusion")),
                    react_1.default.createElement(renderer_1.View, null,
                        react_1.default.createElement(renderer_1.Text, { style: s.headerMeta },
                            "Generated: ",
                            fmtDate(data.generatedAt)),
                        react_1.default.createElement(renderer_1.Text, { style: s.headerMeta },
                            "By: ",
                            data.generatedBy),
                        react_1.default.createElement(renderer_1.Text, { style: s.headerMeta },
                            "Project: ",
                            data.projectName))),
                react_1.default.createElement(renderer_1.Text, { style: s.reportTitle }, data.title),
                react_1.default.createElement(renderer_1.Text, { style: s.reportSubtitle },
                    "Security Investigation Report  \u00B7  ",
                    data.findings.length,
                    " findings  \u00B7  ",
                    data.assets.length,
                    " assets"),
                react_1.default.createElement(RiskBadge, { risk: data.ai.riskLevel })),
            react_1.default.createElement(renderer_1.View, { style: s.body },
                inc("executiveSummary") && (react_1.default.createElement(renderer_1.View, { style: s.section },
                    react_1.default.createElement(SectionTitle, null, "Executive Summary"),
                    data.ai.executiveSummary.split("\n").filter(Boolean).map((para, i) => (react_1.default.createElement(renderer_1.Text, { key: i, style: s.paragraph }, para.trim()))))),
                inc("assetInventory") && (react_1.default.createElement(renderer_1.View, { style: s.section },
                    react_1.default.createElement(SectionTitle, null, "Asset Inventory"),
                    react_1.default.createElement(renderer_1.Text, { style: [s.paragraph, { marginBottom: 8 }] }, data.ai.assetSummary),
                    data.assets.length > 0 && (react_1.default.createElement(renderer_1.View, { style: s.table },
                        react_1.default.createElement(renderer_1.View, { style: s.tableHeader },
                            react_1.default.createElement(renderer_1.Text, { style: [s.tableHeaderCell, { width: 90 }] }, "IP Address"),
                            react_1.default.createElement(renderer_1.Text, { style: [s.tableHeaderCell, { width: 110 }] }, "Hostname"),
                            react_1.default.createElement(renderer_1.Text, { style: [s.tableHeaderCell, { width: 70 }] }, "Type"),
                            react_1.default.createElement(renderer_1.Text, { style: [s.tableHeaderCell, { width: 100 }] }, "Tags"),
                            react_1.default.createElement(renderer_1.Text, { style: [s.tableHeaderCell, { width: 40 }] }, "Findings")),
                        data.assets.map((a, i) => (react_1.default.createElement(renderer_1.View, { key: i, style: [s.tableRow, i % 2 === 1 ? s.tableRowAlt : {}] },
                            react_1.default.createElement(renderer_1.Text, { style: [s.tableCellMono, { width: 90 }] }, a.ip ?? "—"),
                            react_1.default.createElement(renderer_1.Text, { style: [s.tableCell, { width: 110 }] }, a.hostname ?? "—"),
                            react_1.default.createElement(renderer_1.Text, { style: [s.tableCell, { width: 70 }] }, a.type),
                            react_1.default.createElement(renderer_1.Text, { style: [s.tableCellMuted, { width: 100 }] }, a.tags.slice(0, 3).join(", ") || "—"),
                            react_1.default.createElement(renderer_1.Text, { style: [s.tableCell, { width: 40 }] }, a.findingCount)))))))),
                inc("findingsBySeverity") && (react_1.default.createElement(renderer_1.View, { style: s.section },
                    react_1.default.createElement(SectionTitle, null, "Findings by Severity"),
                    data.ai.keyFindings.map((f, i) => (react_1.default.createElement(renderer_1.View, { key: i, style: s.findingCard },
                        react_1.default.createElement(renderer_1.View, { style: s.findingHeader },
                            react_1.default.createElement(SevBadge, { severity: f.severity }),
                            react_1.default.createElement(renderer_1.Text, { style: s.findingTitle }, f.title)),
                        react_1.default.createElement(renderer_1.Text, { style: s.findingDesc }, f.description),
                        f.recommendation ? (react_1.default.createElement(renderer_1.Text, { style: s.findingRec },
                            "Recommendation: ",
                            f.recommendation)) : null))),
                    data.findings.length > 0 && (react_1.default.createElement(renderer_1.View, { style: [s.table, { marginTop: 8 }] },
                        react_1.default.createElement(renderer_1.View, { style: s.tableHeader },
                            react_1.default.createElement(renderer_1.Text, { style: [s.tableHeaderCell, { width: 62 }] }, "Severity"),
                            react_1.default.createElement(renderer_1.Text, { style: [s.tableHeaderCell, { width: 100 }] }, "Type"),
                            react_1.default.createElement(renderer_1.Text, { style: [s.tableHeaderCell, { width: 90 }] }, "Asset"),
                            react_1.default.createElement(renderer_1.Text, { style: [s.tableHeaderCell, { flex: 1 }] }, "Description")),
                        data.findings.map((f, i) => (react_1.default.createElement(renderer_1.View, { key: i, style: [s.tableRow, i % 2 === 1 ? s.tableRowAlt : {}] },
                            react_1.default.createElement(renderer_1.View, { style: { width: 62 } },
                                react_1.default.createElement(SevBadge, { severity: f.severity })),
                            react_1.default.createElement(renderer_1.Text, { style: [s.tableCell, { width: 100 }] }, f.type),
                            react_1.default.createElement(renderer_1.Text, { style: [s.tableCellMono, { width: 90 }] }, f.assetLabel),
                            react_1.default.createElement(renderer_1.Text, { style: [s.tableCellMuted, { flex: 1 }] }, f.description)))))))),
                inc("recommendations") && (react_1.default.createElement(renderer_1.View, { style: s.section },
                    react_1.default.createElement(SectionTitle, null, "Recommendations"),
                    data.ai.recommendations.map((r, i) => (react_1.default.createElement(renderer_1.View, { key: i, style: s.recCard },
                        react_1.default.createElement(PriLabel, { priority: r.priority }),
                        react_1.default.createElement(renderer_1.View, { style: s.recContent },
                            react_1.default.createElement(renderer_1.Text, { style: s.recTitle }, r.title),
                            react_1.default.createElement(renderer_1.Text, { style: s.recDesc }, r.description))))))),
                inc("timeline") && data.timeline.length > 0 && (react_1.default.createElement(renderer_1.View, { style: s.section },
                    react_1.default.createElement(SectionTitle, null, "Investigation Timeline"),
                    data.timeline.slice(0, 40).map((e, i) => (react_1.default.createElement(renderer_1.View, { key: i, style: s.timelineRow },
                        react_1.default.createElement(renderer_1.View, { style: s.timelineDot }),
                        react_1.default.createElement(renderer_1.Text, { style: s.timelineAction }, e.action),
                        react_1.default.createElement(renderer_1.Text, { style: s.timelineMeta },
                            e.userName ?? "System",
                            "\n",
                            fmtDate(e.createdAt)))))))),
            react_1.default.createElement(renderer_1.View, { style: s.footer, fixed: true },
                react_1.default.createElement(renderer_1.Text, { style: s.footerText }, "NetFusion Security Platform  \u00B7  Confidential"),
                react_1.default.createElement(renderer_1.Text, { style: s.footerText, render: ({ pageNumber, totalPages }) => `Page ${pageNumber} of ${totalPages}` })))));
}
