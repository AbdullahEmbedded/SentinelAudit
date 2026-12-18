export const IS_FRONTEND_DEMO = import.meta.env.VITE_DEMO_MODE === 'true';

export const DEMO_UNAVAILABLE_MESSAGE =
  'Backend API is not connected in this static frontend preview. Authentication, audit storage, archive uploads, and security scans require a connected SentinelAudit API server.';
