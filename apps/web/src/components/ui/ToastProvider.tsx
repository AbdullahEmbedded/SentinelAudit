// apps/web/src/components/ui/ToastProvider.tsx
import React, {
  createContext,
  ReactNode,
  useCallback,
  useContext,
  useEffect,
  useId,
  useRef,
  useState,
} from "react";
import { Toast } from "./Toast";

type ToastOptions = {
  /** Duration in ms before auto‑dismiss. 0 means never auto‑dismiss. */
  duration?: number;
};

type ToastData = {
  id: string;
  message: React.ReactNode;
  duration: number;
};

type ToastContextValue = {
  /** Add a toast notification */
  addToast: (msg: React.ReactNode, opts?: ToastOptions) => void;
};

const ToastContext = createContext<ToastContextValue | null>(null);

/** Hook to consume the toast context */
export const useToast = (): ToastContextValue => {
  const ctx = useContext(ToastContext);
  if (!ctx) {
    throw new Error("useToast must be used within a ToastProvider");
  }
  return ctx;
};

/** Provider that manages toast state and timers */
export const ToastProvider = ({ children }: { children: ReactNode }) => {
  // 1️⃣ useId called once at the top level
  const baseId = useId();
  // 2️⃣ stable counter for uniqueness
  const counter = useRef(0);
  const nextId = useCallback(() => {
    const n = counter.current++;
    return `${baseId}-${n}`;
  }, [baseId]);

  // 3️⃣ toast list – only data, no timers
  const [toasts, setToasts] = useState<ToastData[]>([]);

  // 4️⃣ map of timer handles (id -> timeout)
  const timers = useRef(new Map<string, ReturnType<typeof setTimeout>>());

  const addToast = useCallback(
    (msg: React.ReactNode, opts: ToastOptions = {}) => {
      const id = nextId();
      const duration = opts.duration ?? 3000; // default 3 s
      const newToast: ToastData = { id, message: msg, duration };
      setToasts((prev) => [...prev, newToast]);

      if (duration > 0) {
        const handle = setTimeout(() => {
          setToasts((prev) => prev.filter((t) => t.id !== id));
          timers.current.delete(id);
        }, duration);
        timers.current.set(id, handle);
      }
    },
    [nextId]
  );

  const dismiss = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
    const handle = timers.current.get(id);
    if (handle) {
      clearTimeout(handle);
      timers.current.delete(id);
    }
  }, []);

  // Cleanup all timers on unmount
  useEffect(() => {
    return () => {
      timers.current.forEach((h) => clearTimeout(h));
      timers.current.clear();
    };
  }, []);

  return (
    <ToastContext.Provider value={{ addToast }}>
      {children}
      <div className="sa-toast-container" aria-live="polite">
        {toasts.map((t) => (
          <Toast key={t.id} id={t.id} message={t.message} onDismiss={dismiss} />
        ))}
      </div>
    </ToastContext.Provider>
  );
};
