import { fireEvent, render, screen } from "@testing-library/react";

import { getMute, postMute } from "../api/client";
import type { MuteState } from "../api/types";
import { bazarrFinding, finding } from "../test/fixtures";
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
      component: "tomcat",
      version: "10.1.33",
      running: "3.4.0",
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

test("the badge says the action, not the stored level", async () => {
  getMuteMock.mockResolvedValue({
    finding: bazarrFinding(),
    muted: false,
    mutedAt: null,
    note: "",
  });
  render(<MutePage token="tok" />);
  expect(await screen.findByText("No fix yet")).toHaveClass("do", "do-nofix");
  expect(screen.queryByText("Patch now")).toBeNull();
});

const hint =
  "A muted finding stays visible on the dashboard and alerts again if it becomes more urgent or exploited.";

test("mutes with a note and shows the new state in place", async () => {
  getMuteMock.mockResolvedValue(state());
  render(<MutePage token="tok" />);
  expect(document.title).toBe(`Radar${ensp}·${ensp}Mute`);
  expect(await screen.findByText("Partial PUT")).toBeInTheDocument();
  expect(getMuteMock).toHaveBeenCalledWith("tok");
  expect(screen.getByText("CVE-2025-24813")).toBeInTheDocument();
  expect(screen.getByText("Patch now")).toBeInTheDocument();
  expect(screen.getByText(hint)).toBeInTheDocument();

  const box = screen.getByRole("textbox", { name: /Note/ });
  expect(box).toHaveAttribute("maxLength", String(maxNote));
  fireEvent.change(box, { target: { value: "not deployed" } });
  expect(screen.getByText(`12 / ${maxNote}`)).toBeInTheDocument();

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
  expect(screen.getByText("not deployed")).toBeInTheDocument();
  expect(screen.getAllByRole("button")).toHaveLength(1);
  expect(screen.getByRole("button", { name: "Unmute" })).toBeInTheDocument();
  expect(screen.queryByRole("textbox")).toBeNull();
});

test("unmutes; a failed POST says why", async () => {
  getMuteMock.mockResolvedValue(
    state({ muted: true, mutedAt: null, note: "" }),
  );
  render(<MutePage token="tok" />);
  expect(
    await screen.findByText("Muted since an unknown date"),
  ).toBeInTheDocument();
  expect(screen.getByText("No note.")).toBeInTheDocument();

  postMuteMock.mockRejectedValue(new Error("finding was never alerted"));
  fireEvent.click(screen.getByRole("button", { name: "Unmute" }));
  expect(postMuteMock).toHaveBeenCalledWith("tok", "unmute", "");
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Could not save: finding was never alerted",
  );

  postMuteMock.mockResolvedValue(state());
  getMuteMock.mockResolvedValue(state());
  fireEvent.click(screen.getByRole("button", { name: "Unmute" }));
  expect(
    await screen.findByRole("button", { name: "Mute this finding" }),
  ).toBeInTheDocument();
});

test("a bad token says so and nothing else", async () => {
  getMuteMock.mockRejectedValue(
    Object.assign(new Error("not found"), { status: 404 }),
  );
  const { container } = render(<MutePage token="bad" />);
  expect(
    await screen.findByText("This link is not valid."),
  ).toBeInTheDocument();
  expect(container).toHaveTextContent(/^This link is not valid\.$/);
  expect(screen.queryByRole("button")).toBeNull();
});

test("other load errors offer a retry", async () => {
  getMuteMock.mockRejectedValue(new Error("offline"));
  render(<MutePage token="tok" />);
  expect(await screen.findByRole("alert")).toHaveTextContent("offline");
});
