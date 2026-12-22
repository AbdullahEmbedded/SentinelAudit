# Trust boundaries

The Pages Function rebuilds upstream headers and restricts methods, origin, cookie format and destinations. Render checks the shared edge secret and host. Keep responses private and uncached. Never log cookies, Google credentials, challenges, report bodies, database URLs or request secrets.

The owner identity is provisioned before registration. Verify the pinned Google subject and require a new action-bound signed ID token for each owner change. No email-only linking or password fallback. Restricted enrollment is the default. Check expiry on access, deny suspended users and verify revocation across independent instances. Test ownership on every object and download. A hidden button is insufficient protection.

Use different staging and production secrets. Deny access on missing configuration. Treat identity provider compromise, session theft, provider logs and free-tier exhaustion as residual risks. Stop service and preserve sanitized evidence on privacy failures.