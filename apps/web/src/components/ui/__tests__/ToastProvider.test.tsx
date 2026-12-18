// apps/web/src/components/ui/__tests__/ToastProvider.test.tsx
import { StrictMode } from "react";
import { render, screen, act, fireEvent } from "@testing-library/react";
import { vi } from "vitest";
import { ToastProvider, useToast } from "../ToastProvider";

function Helper() {
  const { addToast } = useToast();
  return (
    <>
      <button data-testid="add" onClick={() => addToast('Test toast')}>Add</button>
      <button
        data-testid="add-long"
        onClick={() => addToast('Long toast', { duration: 5000 })}
      >
        Add Long
      </button>
      <button
        data-testid="add-persistent"
        onClick={() => addToast('Persistent toast', { duration: 0 })}
      >
        Add Persistent
      </button>
    </>
  );
}

function MissingProvider() {
  // This component intentionally calls useToast outside a provider to trigger error.
  const _ = useToast();
  return null;
}

describe("ToastProvider", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
  });

  test("adds a toast and auto dismisses after default duration", () => {
    render(
      <ToastProvider>
        <Helper />
      </ToastProvider>
    );
    fireEvent.click(screen.getByTestId("add"));
    expect(screen.getByText("Test toast")).toBeInTheDocument();
    act(() => {
      vi.advanceTimersByTime(3000);
    });
    expect(screen.queryByText("Test toast")).not.toBeInTheDocument();
  });

  test("multiple toasts have independent timers", () => {
    render(
      <ToastProvider>
        <Helper />
      </ToastProvider>
    );
    fireEvent.click(screen.getByTestId("add"));
    fireEvent.click(screen.getByTestId("add-long"));
    expect(screen.getByText("Test toast")).toBeInTheDocument();
    expect(screen.getByText("Long toast")).toBeInTheDocument();

    act(() => {
      vi.advanceTimersByTime(3000);
    });
    // short toast should be gone, long remains
    expect(screen.queryByText("Test toast")).not.toBeInTheDocument();
    expect(screen.getByText("Long toast")).toBeInTheDocument();

    act(() => {
      vi.advanceTimersByTime(2000);
    });
    expect(screen.queryByText("Long toast")).not.toBeInTheDocument();
  });

  test("manual dismiss clears only that toast", () => {
    render(
      <ToastProvider>
        <Helper />
      </ToastProvider>
    );
    fireEvent.click(screen.getByTestId("add"));
    const dismissBtn = screen.getByRole("button", { name: /dismiss notification/i });
    fireEvent.click(dismissBtn);
    expect(screen.queryByText("Test toast")).not.toBeInTheDocument();
    // advancing timers should not error
    act(() => {
      vi.advanceTimersByTime(3000);
    });
  });

  test("throws when useToast is used outside provider", () => {
    const consoleError = vi.spyOn(console, "error").mockImplementation(() => {});
    expect(() => render(<MissingProvider />)).toThrow(
      "useToast must be used within a ToastProvider"
    );
    consoleError.mockRestore();
  });

  test("clears all timers on unmount", () => {
    const { unmount } = render(
      <ToastProvider>
        <Helper />
      </ToastProvider>
    );
    fireEvent.click(screen.getByTestId("add"));
    unmount();
    // after unmount there should be no timers left; advance to ensure no errors
    act(() => {
      vi.advanceTimersByTime(5000);
    });
    // No assertion needed – test passes if no errors thrown
  });

  test("persistent toast (duration: 0) does not auto dismiss", () => {
    render(
      <ToastProvider>
        <Helper />
      </ToastProvider>
    );
    fireEvent.click(screen.getByTestId("add-persistent"));
    expect(screen.getByText("Persistent toast")).toBeInTheDocument();

    act(() => {
      vi.advanceTimersByTime(60000);
    });
    expect(screen.getByText("Persistent toast")).toBeInTheDocument();

    const dismissBtn = screen.getByRole("button", { name: /dismiss notification/i });
    fireEvent.click(dismissBtn);
    expect(screen.queryByText("Persistent toast")).not.toBeInTheDocument();
  });

  test("assigns unique IDs so identical messages dismiss independently", () => {
    render(
      <ToastProvider>
        <Helper />
      </ToastProvider>
    );
    fireEvent.click(screen.getByTestId("add"));
    fireEvent.click(screen.getByTestId("add"));
    expect(screen.getAllByText("Test toast")).toHaveLength(2);

    const dismissBtns = screen.getAllByRole("button", { name: /dismiss notification/i });
    fireEvent.click(dismissBtns[0]);
    expect(screen.getAllByText("Test toast")).toHaveLength(1);
  });

  test("works correctly under React StrictMode", () => {
    render(
      <StrictMode>
        <ToastProvider>
          <Helper />
        </ToastProvider>
      </StrictMode>
    );
    fireEvent.click(screen.getByTestId("add"));
    expect(screen.getByText("Test toast")).toBeInTheDocument();

    act(() => {
      vi.advanceTimersByTime(3000);
    });
    expect(screen.queryByText("Test toast")).not.toBeInTheDocument();
  });
});
