// The backend's JSON API and its change stream.
import { subjectPath } from "../router";
import type {
  AddressDetail,
  EntryRow,
  FindingList,
  FindingParams,
  HostDetail,
  HostList,
  MuteAction,
  MuteState,
  NetworkList,
  Overview,
  ProductDetail,
  VulnDetail,
} from "./types";

// They live with the routes, which use the same form: page tests replace this
// module as a whole, and links must keep working there.
export { subjectFromPath, subjectPath } from "../router";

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

// Me is who the session belongs to.
export type Me = { name: string };

// signInAgain reloads the current page rather than opening /login: the reload
// passes the server's sign-in gate, which remembers the page and redirects to
// the login page, so the user lands back here afterwards. /login itself sits
// outside the gate and would remember nothing.
export function signInAgain(): void {
  window.location.reload();
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(base + path, {
    ...init,
    headers: { Accept: "application/json", ...init?.headers },
  });
  if (!res.ok) {
    if (res.status === 401) signInAgain();
    throw new ApiError(res.status, await errorMessage(res));
  }
  // A 204 has no body to parse; its callers ask for void.
  if (res.status === 204) return undefined as T;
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

export function me(): Promise<Me> {
  return request<Me>("/me");
}

export function getOverview(): Promise<Overview> {
  return request<Overview>("/overview");
}

export function findingsQuery(params: FindingParams = {}): string {
  const q = new URLSearchParams();
  if (params.product) q.set("product", params.product);
  if (params.level) q.set("level", params.level);
  if (params.type) q.set("type", params.type);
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

// setRunning changes the versions set by hand: from "" adds to, to "" removes
// from, both replace.
export function setRunning(
  productId: string,
  from: string,
  to: string,
): Promise<ProductDetail> {
  return request<ProductDetail>(`/products/${seg(productId)}/running`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ from, to }),
  });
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

export function getNetwork(): Promise<NetworkList> {
  return request<NetworkList>("/network");
}

// addEntry adds an address, a domain or a subnet to watch. The hub refuses an
// invalid or non-public value with 400, one it already has with 409.
export function addEntry(value: string, label: string): Promise<EntryRow> {
  return request<EntryRow>("/network/entries", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ value, label }),
  });
}

export function deleteEntry(id: number): Promise<void> {
  return request<void>(`/network/entries/${id}`, { method: "DELETE" });
}

export function getAddress(subject: string): Promise<AddressDetail> {
  return request<AddressDetail>(
    `/network/addresses/${seg(subjectPath(subject))}`,
  );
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
// function closes the stream. EventSource reconnects by itself, except when
// the server refused the stream: then one probe of /me tells an ended session
// (a 401, which redirects to the login page) apart from anything else.
export function subscribe(onChange: () => void): () => void {
  const es = new EventSource(`${base}/events`);
  const listener = () => onChange();
  let probed = false;
  const onError = () => {
    if (probed || es.readyState !== EventSource.CLOSED) return;
    probed = true;
    me().catch(() => {});
  };
  es.addEventListener("change", listener);
  es.addEventListener("error", onError);
  return () => {
    es.removeEventListener("change", listener);
    es.removeEventListener("error", onError);
    es.close();
  };
}
