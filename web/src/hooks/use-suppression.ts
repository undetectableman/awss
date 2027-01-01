/**
 * Mutation hook for finding suppression actions (single, global, unsuppress).
 * Uses the finding's `id` (not fingerprint) per API contract.
 */
"use client";

import { useMutation, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";

import { api, errorMessage, type SuppressionAction, type SuppressionScope } from "@/lib/api";
import { keys } from "@/lib/query-keys";

export type SuppressFindingVariables = {
  findingId: number;
  action: SuppressionAction;
  scope: SuppressionScope;
  reason?: string;
};

function successMessage(action: SuppressionAction, scope: SuppressionScope): string {
  if (action === "unsuppress") {
    return scope === "global" ? "Finding unsuppressed globally." : "Finding unsuppressed.";
  }
  return scope === "global" ? "Finding suppressed globally." : "Finding suppressed.";
}

export function useSuppressFinding(scanId: number) {
  const queryClient = useQueryClient();

  return useMutation({
    mutationFn: ({ findingId, action, scope, reason }: SuppressFindingVariables) =>
      api.suppressFinding(scanId, findingId, { action, reason }, scope),
    onSuccess: (_data, variables) => {
      toast.success(successMessage(variables.action, variables.scope));
    },
    onError: (error, variables) => {
      const fallback =
        variables.action === "unsuppress"
          ? "Could not unsuppress the finding."
          : "Could not suppress the finding.";
      toast.error(errorMessage(error, fallback));
    },
    onSettled: (_data, _error, variables) => {
      queryClient.invalidateQueries({
        queryKey:
          variables.scope === "global" ? keys.scans.findingsAll() : keys.scans.findings(scanId),
      });
      queryClient.invalidateQueries({ queryKey: keys.scans.findingChecks(scanId) });
    },
  });
}
