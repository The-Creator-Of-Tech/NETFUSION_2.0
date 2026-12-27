/**
 * hooks/useReportStatistics.ts
 * ─────────────────────────────────────────────────────────────────────────────
 * Hook for the reports dashboard statistics panel.
 * Loads / refreshes statistics from the store and exposes derived counters.
 */

import { useEffect, useCallback } from 'react';
import { useScopedReportsStore } from './report-context';

export function useReportStatistics(projectId: string) {
  const reportsStore=useScopedReportsStore();
  const state = reportsStore.useStore();

  useEffect(() => {
    if (projectId) {
      reportsStore.loadStatistics(projectId);
    }
  }, [projectId,reportsStore]);

  const refresh = useCallback(() => reportsStore.loadStatistics(projectId), [projectId,reportsStore]);

  // If statistics haven't been fetched yet, compute them client-side from the list
  const statistics = reportsStore.computeStatistics();

  return {
    statistics,
    loading: state.loading.statistics,
    error: state.error.statistics,
    refresh,
  };
}
