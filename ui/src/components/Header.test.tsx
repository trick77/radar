import { render, screen } from "@testing-library/react";

import { overview } from "../test/fixtures";
import { Header } from "./Header";

const route = { name: "overview" } as const;

test("shows who is signed in and a sign-out form that posts", () => {
  render(<Header route={route} overview={undefined} name="Jan Example" />);
  expect(screen.getByText("Jan Example")).toHaveAttribute(
    "title",
    "Jan Example",
  );
  const button = screen.getByRole("button", { name: "Sign out" });
  expect(button).toHaveAttribute("type", "submit");
  const form = button.closest("form");
  expect(form).toHaveAttribute("method", "post");
  expect(form).toHaveAttribute("action", "/logout");
});

test("keeps the sign-out button without a name", () => {
  render(<Header route={route} overview={overview()} />);
  expect(screen.getByText("1 of 1 sources ok")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Sign out" })).toBeInTheDocument();
  expect(document.querySelector(".user-name")).toBeNull();
});
