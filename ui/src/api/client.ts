// The backend's JSON API and its change stream.
import type {
  FindingList,
  FindingParams,
  HostDetail,
  HostList,
  MuteAction,
  MuteState,
  Overview,
  ProductDetail,
  VulnDetail,
} from "./types";

const base = "/api/v1";

// ApiError is a non-2xx answer; message is the backend's {"error": …} when it sent one.
export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(base + path, {
    ...init,
    headers: { Accept: "application/json", ...init?.headers },
  });
  if (!res.ok) {
    throw new ApiError(res.status, await errorMessage(res));
  }
  return (await res.json()) as T;
}

async function errorMessage(res: Response): Promise<string> {
  try {
    const body: unknown = await res.json();
    if (
      typeof body === "object" &&
      body !== null &&
      "error" in body &&
      typeof body.error === "string"
    ) {
      return body.error;
    }
  } catch {
    // not JSON: fall back to the status text
  }
  return res.statusText || `HTTP ${res.status}`;
}

const seg = encodeURIComponent;

export function getOverview(): Promise<Overview> {
  return request<Overview>("/overview");
}

export function findingsQuery(params: FindingParams = {}): string {
  const q = new URLSearchParams();
  if (params.product) q.set("product", params.product);
  if (params.level) q.set("level", params.level);
  if (params.q) q.set("q", params.q);
  if (params.resolved) q.set("resolved", "1");
  const s = q.toString();
  return s ? `?${s}` : "";
}

export function getFindings(params: FindingParams = {}): Promise<FindingList> {
  return request<FindingList>("/findings" + findingsQuery(params));
}

export function getProduct(id: string): Promise<ProductDetail> {
  return request<ProductDetail>(`/products/${seg(id)}`);
}

export function getVuln(id: string): Promise<VulnDetail> {
  return request<VulnDetail>(`/vulns/${seg(id)}`);
}

export function getHosts(): Promise<HostList> {
  return request<HostList>("/hosts");
}

export function getHost(name: string): Promise<HostDetail> {
  return request<HostDetail>(`/hosts/${seg(name)}`);
}

export function getMute(token: string): Promise<MuteState> {
  return request<MuteState>(`/mute/${seg(token)}`);
}

export function postMute(
  token: string,
  action: MuteAction,
  note = "",
): Promise<MuteState> {
  return request<MuteState>(`/mute/${seg(token)}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action, note }),
  });
}

// subscribe calls onChange whenever the backend's data changed; the returned
// function closes the stream. EventSource reconnects by itself.
export function subscribe(onChange: () => void): () => void {
  const es = new EventSource(`${base}/events`);
  const listener = () => onChange();
  es.addEventListener("change", listener);
  return () => {
    es.removeEventListener("change", listener);
    es.close();
  };
}
