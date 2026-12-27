/**
 * hooks/useReportEditor.ts
 * ─────────────────────────────────────────────────────────────────────────────
 * Hook that drives the report generation / editor panel.
 * Wraps the generate flow and exposes progress, errors, and the result.
 */

import { useCallback } from 'react';
import { useScopedReportsStore } from './report-context';
import type { GenerateReportRequest, ReportRow } from '../types/reports';

export function useReportEditor(projectId: string) {
  const reportsStore=useScopedReportsStore();
  const state = reportsStore.useStore();

  const generate = useCallback(
    async (
      payload: GenerateReportRequest,
    ): Promise<{ blobUrl: string; filename: string; reportRow: ReportRow|null }> => {
      return reportsStore.generateReport(projectId, payload);
    },
    [projectId,reportsStore],
  );

  const clearGenerateError = useCallback(() => {
    reportsStore.clearError('generate');
  }, [reportsStore]);

  return {
    loading:  state.loading.generate,
    error:    state.error.generate,
    progress: state.generateProgress,
    generate,
    clearGenerateError,
  };
}
