import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { token } from "../api/client";

export type LiveState = "connecting" | "live" | "offline";

/** Keeps alert and dashboard queries fresh from the alert WebSocket, reconnecting with backoff. */
export function useLiveAlerts(): LiveState {
  const queryClient = useQueryClient();
  const [state, setState] = useState<LiveState>("connecting");

  useEffect(() => {
    let socket: WebSocket | undefined;
    let retry: ReturnType<typeof setTimeout> | undefined;
    let refresh: ReturnType<typeof setTimeout> | undefined;
    let attempts = 0;
    let stopped = false;

    const refreshSoon = () => {
      // Detection can raise many alerts at once; refetch once for the burst.
      refresh ??= setTimeout(() => {
        refresh = undefined;
        void queryClient.invalidateQueries({ queryKey: ["alerts"] });
        void queryClient.invalidateQueries({ queryKey: ["dashboard"] });
      }, 500);
    };

    const connect = () => {
      const scheme = location.protocol === "https:" ? "wss" : "ws";
      socket = new WebSocket(`${scheme}://${location.host}/ws`);
      socket.onopen = () => socket?.send(JSON.stringify({ type: "auth", token: token.get() }));
      socket.onmessage = (event) => {
        const message = JSON.parse(event.data as string) as { type: string };
        if (message.type === "ready") {
          if (attempts > 0) refreshSoon();
          attempts = 0;
          setState("live");
        } else if (message.type.startsWith("alert.")) refreshSoon();
      };
      socket.onclose = () => {
        if (stopped) return;
        setState("offline");
        attempts += 1;
        retry = setTimeout(connect, Math.min(30_000, 1000 * 2 ** attempts));
      };
    };
    connect();
    return () => {
      stopped = true;
      clearTimeout(retry);
      clearTimeout(refresh);
      socket?.close();
    };
  }, [queryClient]);

  return state;
}
