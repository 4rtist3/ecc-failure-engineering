// @vitest-environment jsdom
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { App } from "../App.js";

describe("App", () => {
  it("renders the app title", () => {
    render(<App />);
    expect(screen.getByText(/ECC Lab Swap/i)).toBeInTheDocument();
  });
});
