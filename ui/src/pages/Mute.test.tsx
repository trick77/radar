import { fireEvent, render, screen } from "@testing-library/react";

import { getMute, postMute } from "../api/client";
import type { MuteState } from "../api/types";
import { finding } from "../test/fixtures";
import { maxNote, MutePage } from "./Mute";

vi.mock("../api/client", () => ({
  getMute: vi.fn(),
  postMute: vi.fn(),
  subscribe: vi.fn(() => () => {}),
}));

const getMuteMock = vi.mocked(getMute);
const postMuteMock = vi.mocked(postMute);
const ensp = String.fromCharCode(0x2002);

function state(over: Partial<MuteState> = {}): MuteState {
  return {
    finding: finding({
      productId: "spring-boot",
      productName: "Spring Boot",
      vulnId: "CVE-2025-24813",
      summary: "Partial PUT",
    }),
    muted: false,
    mutedAt: null,
    note: "",
    ...over,
  };
}

afterEach(() => {
  getMuteMock.mockReset();
  postMuteMock.mockReset();
});

// Chat apps prefetch link previews with GET: opening the page must not mute.
test("mutes only on the button's POST, with a note, and shows the new state", async () => {
  getMuteMock.mockResolvedValue(state());
  render(<MutePage token="tok" />);
  expect(document.title).toBe(`Radar${ensp}·${ensp}Mute`);
  expect(await screen.findByText("Partial PUT")).toBeInTheDocument();
  expect(getMuteMock).toHaveBeenCalledWith("tok");
  expect(postMuteMock).not.toHaveBeenCalled();

  const box = screen.getByRole("textbox", { name: /Note/ });
  expect(box).toHaveAttribute("maxLength", String(maxNote));
  fireEvent.change(box, { target: { value: "not deployed" } });

  postMuteMock.mockResolvedValue(
    state({
      muted: true,
      mutedAt: "2026-12-04T10:00:00Z",
      note: "not deployed",
    }),
  );
  getMuteMock.mockReturnValue(new Promise(() => {}));
  fireEvent.click(screen.getByRole("button", { name: "Mute this finding" }));
  expect(postMuteMock).toHaveBeenCalledWith("tok", "mute", "not deployed");
  expect(
    await screen.findByText("Muted since 04.12.2026 11:00"),
  ).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Unmute" })).toBeInTheDocument();
});

test("a finding nobody described is named by its ID, once", async () => {
  getMuteMock.mockResolvedValue(
    state({ finding: finding({ vulnId: "CVE-2025-24813", summary: "" }) }),
  );
  const { container } = render(<MutePage token="tok" />);
  await screen.findByText("CVE-2025-24813");
  expect(container.querySelector(".mute-title")).toHaveTextContent(
    /^CVE-2025-24813$/,
  );
});

test("unmutes; a failed POST says why", async () => {
  getMuteMock.mockResolvedValue(state({ muted: true }));
  render(<MutePage token="tok" />);
  expect(
    await screen.findByText("Muted since an unknown date"),
  ).toBeInTheDocument();

  postMuteMock.mockRejectedValue(new Error("finding was never alerted"));
  fireEvent.click(screen.getByRole("button", { name: "Unmute" }));
  expect(postMuteMock).toHaveBeenCalledWith("tok", "unmute", "");
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Could not save: finding was never alerted",
  );
});

test("a listing shows its address and feeds and mutes on the button only", async () => {
  const feed = {
    feed: "blocklist_de",
    detail: "",
    firstSeen: "2026-12-22T10:00:00Z",
    lastSeen: "2026-12-24T10:00:00Z",
    goneAt: null,
  };
  // The hub sends no finding with a listing.
  const listing = (over: Partial<MuteState> = {}): MuteState => ({
    ...state(over),
    finding: undefined as unknown as MuteState["finding"],
    kind: "listing",
    subject: "203.0.113.128/25",
    names: ["office", "mail.example.net"],
    feeds: [feed, { ...feed, feed: "cins", goneAt: "2026-12-23T10:00:00Z" }],
  });
  getMuteMock.mockResolvedValue(listing());
  render(<MutePage token="tok" />);
  expect(await screen.findByText("203.0.113.128/25")).toBeInTheDocument();
  expect(
    screen.getByRole("heading", { name: "Mute a listing" }),
  ).toBeInTheDocument();
  expect(screen.getByText("office, mail.example.net")).toBeInTheDocument();
  expect(screen.getByText("blocklist.de")).toBeInTheDocument();
  expect(screen.getByText("CINS Army, delisted")).toBeInTheDocument();
  expect(
    screen.getByRole("link", { name: "All watched addresses" }),
  ).toHaveAttribute("href", "/network");
  expect(postMuteMock).not.toHaveBeenCalled();

  postMuteMock.mockResolvedValue(listing({ muted: true }));
  getMuteMock.mockReturnValue(new Promise(() => {}));
  fireEvent.click(screen.getByRole("button", { name: "Mute this listing" }));
  expect(postMuteMock).toHaveBeenCalledWith("tok", "mute", "");
  expect(
    await screen.findByRole("button", { name: "Unmute" }),
  ).toBeInTheDocument();
});

test("a bad token says so and nothing else; other errors an alert", async () => {
  getMuteMock.mockRejectedValue(
    Object.assign(new Error("not found"), { status: 404 }),
  );
  const { container, unmount } = render(<MutePage token="bad" />);
  expect(
    await screen.findByText("This link is not valid."),
  ).toBeInTheDocument();
  expect(container).toHaveTextContent(/^This link is not valid\.$/);
  expect(screen.queryByRole("button")).toBeNull();
  unmount();

  getMuteMock.mockRejectedValue(new Error("offline"));
  render(<MutePage token="tok" />);
  expect(await screen.findByRole("alert")).toHaveTextContent("offline");
});
