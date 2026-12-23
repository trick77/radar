import { fireEvent, render, screen, waitFor } from "@testing-library/react";

import { setRunning } from "../api/client";
import type { ProductDetail } from "../api/types";
import { ReplaceRunning, SetRunning } from "./SetRunning";

vi.mock("../api/client", () => ({ setRunning: vi.fn() }));

const setRunningMock = vi.mocked(setRunning);
const ok = {} as ProductDetail;

afterEach(() => {
  setRunningMock.mockReset();
});

const press = (name: string) =>
  fireEvent.click(screen.getByRole("button", { name }));

const replace = {
  question: "Now running 1.99.0 instead of 1.98.1?",
  from: "1.98.1",
  to: "1.99.0",
};
const add = { question: "Also running 1.99.0?", from: "", to: "1.99.0" };
const remove = { question: "Stop tracking 1.98.1?", from: "1.98.1", to: "" };

describe.each([
  { label: "Done", ...replace },
  { label: "I run this now", ...replace },
  { label: "Set as running", ...add },
  { label: "Remove", ...remove },
])("$label", ({ label, question, from, to }) => {
  const show = (onDone?: () => void) =>
    render(
      <SetRunning
        productId="litellm"
        label={label}
        choices={[{ question, from, to }]}
        onDone={onDone}
      />,
    );

  test("asks first and sends nothing until then", () => {
    show();
    press(label);
    expect(screen.getByRole("group", { name: question })).toHaveFocus();
    expect(screen.queryByRole("button", { name: label })).toBeNull();
    press("Cancel");
    expect(screen.getByRole("button", { name: label })).toHaveFocus();
    expect(screen.queryByText(question)).toBeNull();
    expect(setRunningMock).not.toHaveBeenCalled();
  });

  test("Yes sends one request, the buttons off while it runs", async () => {
    let answer = (_: ProductDetail) => {};
    setRunningMock.mockReturnValue(
      new Promise((resolve) => {
        answer = resolve;
      }),
    );
    const onDone = vi.fn();
    show(onDone);
    press(label);
    press("Yes");
    expect(screen.getByRole("button", { name: "Yes" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Cancel" })).toBeDisabled();
    press("Yes");
    expect(onDone).not.toHaveBeenCalled();
    answer(ok);
    await screen.findByRole("button", { name: label });
    expect(onDone).toHaveBeenCalledTimes(1);
    expect(setRunningMock.mock.calls).toEqual([["litellm", from, to]]);
  });

  test("an error shows in place and can be tried again", async () => {
    setRunningMock.mockRejectedValueOnce(new Error("not set by hand"));
    const onDone = vi.fn();
    show(onDone);
    press(label);
    press("Yes");
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "not set by hand",
    );
    expect(onDone).not.toHaveBeenCalled();
    setRunningMock.mockResolvedValueOnce(ok);
    press("Yes");
    expect(screen.queryByRole("alert")).toBeNull();
    await waitFor(() => expect(onDone).toHaveBeenCalledTimes(1));
    expect(setRunningMock).toHaveBeenCalledTimes(2);
  });
});

describe("several choices", () => {
  const choices = [
    { label: "Replace 1.98.1", ...replace },
    { label: "Add", ...add },
  ];

  test("one button each, the first click sends nothing", async () => {
    setRunningMock.mockResolvedValue(ok);
    render(
      <SetRunning
        productId="litellm"
        label="Set as running"
        choices={choices}
      />,
    );
    press("Set as running");
    expect(screen.getAllByRole("button").map((b) => b.textContent)).toEqual([
      "Replace 1.98.1",
      "Add",
      "Cancel",
    ]);
    expect(setRunningMock).not.toHaveBeenCalled();
    press("Add");
    await screen.findByRole("button", { name: "Set as running" });
    expect(setRunningMock.mock.calls).toEqual([["litellm", "", "1.99.0"]]);
  });

  test("other choices close the open question", () => {
    const { rerender } = render(
      <SetRunning productId="litellm" label="Done" choices={[replace]} />,
    );
    press("Done");
    // The same choices again, as after any reload: it stays open.
    rerender(
      <SetRunning
        productId="litellm"
        label="Done"
        choices={[{ ...replace }]}
      />,
    );
    expect(screen.getByRole("button", { name: "Yes" })).toBeInTheDocument();
    rerender(
      <SetRunning
        productId="litellm"
        label="Done"
        choices={[{ ...replace, to: "1.99.1" }]}
      />,
    );
    expect(screen.queryByRole("button", { name: "Yes" })).toBeNull();
    expect(screen.getByRole("button", { name: "Done" })).toBeInTheDocument();
  });
});

test.each<["file" | "image", boolean, number]>([
  ["file", true, 1],
  ["file", false, 0],
  ["image", true, 0],
])("ReplaceRunning: origin %s, manual %s: %i button", (origin, manual, n) => {
  render(
    <ReplaceRunning
      product={{ id: "x", origin }}
      running={{ version: "1.0", manual, reported: !manual }}
      to="1.1"
      label="Done"
    />,
  );
  expect(screen.queryAllByRole("button")).toHaveLength(n);
});

test.each([
  [false, "Now running 1.99.0 instead of 1.98.1?"],
  [true, "Also running 1.99.0? A host still reports 1.98.1."],
])("ReplaceRunning, also reported %s: %s", async (reported, question) => {
  setRunningMock.mockResolvedValue(ok);
  render(
    <ReplaceRunning
      product={{ id: "litellm", origin: "file" }}
      running={{ version: "1.98.1", manual: true, reported }}
      to="1.99.0"
      label="Done"
    />,
  );
  press("Done");
  expect(screen.getByText(question)).toBeInTheDocument();
  press("Yes");
  await screen.findByRole("button", { name: "Done" });
  expect(setRunningMock.mock.calls).toEqual([["litellm", "1.98.1", "1.99.0"]]);
});
