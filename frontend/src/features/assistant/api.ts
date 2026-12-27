import { useMutation, useQuery } from "@tanstack/react-query";
import { request } from "../../api/client";
import type { AiAnswer, AiStatus, AiTask, ChatTurn } from "../../api/types";

export const useAiStatus = () =>
  useQuery({ queryKey: ["ai", "status"], queryFn: () => request<AiStatus>("/ai/status"), staleTime: 300_000 });

export const useAlertAnalysis = (alertId: string) =>
  useMutation({
    mutationFn: (task: AiTask) => request<AiAnswer>(`/ai/alerts/${alertId}/analysis`, { method: "POST", body: { task } }),
  });

export const askAssistant = (message: string, history: ChatTurn[]) =>
  request<AiAnswer>("/ai/chat", { method: "POST", body: { message, history } });
