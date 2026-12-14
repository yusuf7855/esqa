import { useCallback, useEffect, useState } from "react";
import { useParams, useSearchParams } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, subscribeRun, type JobEvent, type JobMessage, type JobStep } from "./api";

export function useProjectId(): string {
  const { pid } = useParams();
  return pid ?? "";
}

export function useProject() {
  const pid = useProjectId();
  return useQuery({ queryKey: ["project", pid], queryFn: () => api.project(pid), enabled: !!pid, refetchInterval: 15000 });
}

/** The run being viewed: `?run=<id>` or the latest completed run of the project. */
export function useRunId(): string | null {
  const [sp] = useSearchParams();
  const project = useProject();
  return sp.get("run") ?? project.data?.last_run?.id ?? null;
}

export function useRun() {
  const rid = useRunId();
  const q = useQuery({ queryKey: ["run", rid], queryFn: () => api.run(rid!), enabled: !!rid, staleTime: 30_000 });
  return { rid, ...q, result: q.data?.result ?? null, row: q.data?.row ?? null };
}

/** The run preceding the viewed one (used for deltas). */
export function usePreviousRun() {
  const pid = useProjectId();
  const rid = useRunId();
  const runs = useQuery({ queryKey: ["runs", pid, 100], queryFn: () => api.runs(pid, 100), enabled: !!pid });
  const items = (runs.data?.items ?? []).filter((r) => r.status === "completed");
  const idx = items.findIndex((r) => r.id === rid);
  return idx >= 0 && idx + 1 < items.length ? items[idx + 1] : null;
}

/** Keep the URL's search params while navigating between pages. */
export function useRunLink() {
  const [sp] = useSearchParams();
  const run = sp.get("run");
  return useCallback((path: string, extra?: Record<string, string>) => {
    const p = new URLSearchParams();
    if (run) p.set("run", run);
    for (const [k, v] of Object.entries(extra ?? {})) p.set(k, v);
    const s = p.toString();
    return s ? `${path}?${s}` : path;
  }, [run]);
}

export interface LiveJob {
  runId: string;
  progress: number;
  stage: string;
  message: string;
  status: string;
  done: boolean;
  score?: number;
  grade?: string;
  gate?: boolean;
  /** analyzer states in plan order */
  steps: JobStep[];
  /** latest messages, oldest first, with seconds since the start */
  recent: JobMessage[];
  /** seconds since the analysis started, as of the last event */
  elapsed: number;
  /** local clock time of the last event, to keep the elapsed counter running between events */
  at: number;
}

/** Follow an active analysis via SSE and refresh cached queries when it finishes. */
export function useLiveJob(projectId: string, runId: string | null | undefined): LiveJob | null {
  const qc = useQueryClient();
  const [job, setJob] = useState<LiveJob | null>(null);
  useEffect(() => {
    if (!runId) {
      setJob(null);
      return;
    }
    setJob({ runId, progress: 0, stage: "queued", message: "kuyrukta", status: "queued", done: false, steps: [], recent: [], elapsed: 0, at: Date.now() });
    const stop = subscribeRun(runId, (ev: JobEvent) => {
      if (ev.type === "error") return;
      setJob((prev) => ({
        runId,
        progress: typeof ev.progress === "number" ? ev.progress : prev?.progress ?? 0,
        stage: (ev.stage as string) ?? prev?.stage ?? "",
        message: (ev.message as string) ?? prev?.message ?? "",
        status: (ev.status as string) ?? prev?.status ?? "running",
        done: ev.type === "done",
        score: (ev.score as number | undefined) ?? prev?.score,
        grade: (ev.grade as string | undefined) ?? prev?.grade,
        gate: (ev.gate as boolean | undefined) ?? prev?.gate,
        steps: ev.steps ?? prev?.steps ?? [],
        recent: ev.recent ?? prev?.recent ?? [],
        elapsed: typeof ev.elapsed_s === "number" ? ev.elapsed_s : prev?.elapsed ?? 0,
        at: Date.now(),
      }));
      if (ev.type === "done") {
        qc.invalidateQueries({ queryKey: ["project", projectId] });
        qc.invalidateQueries({ queryKey: ["projects"] });
        qc.invalidateQueries({ queryKey: ["runs", projectId] });
        qc.invalidateQueries({ queryKey: ["trend", projectId] });
      }
    });
    return stop;
  }, [runId, projectId, qc]);
  return job;
}

export function useLocalStorage<T>(key: string, initial: T): [T, (v: T) => void] {
  const [v, setV] = useState<T>(() => {
    try {
      const raw = localStorage.getItem(key);
      return raw === null ? initial : (JSON.parse(raw) as T);
    } catch {
      return initial;
    }
  });
  const set = useCallback((nv: T) => {
    setV(nv);
    localStorage.setItem(key, JSON.stringify(nv));
  }, [key]);
  return [v, set];
}
