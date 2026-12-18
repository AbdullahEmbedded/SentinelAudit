// In-memory fence for the single mounted authenticated shell. No credentials are stored here.
let epoch = 0;
let expired = false;
const listeners = new Set<() => void>();

export function beginIdentity() {
  expired = false;
  return ++epoch;
}

export function watchExpiry(listener: () => void) {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}

export const sessionTicket = () => epoch;
export const currentSession = (ticket: number) => !expired && ticket === epoch;

export function checkSession(ticket: number, status?: number) {
  if (ticket === epoch && status === 401) {
    expired = true;
    epoch++;
    listeners.forEach(listener => listener());
  }
  if (!currentSession(ticket)) throw new Error('Session no longer active');
}
