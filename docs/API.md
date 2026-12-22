# University HTTP interface

Use relative /api paths. The edge accepts GET, POST and DELETE only. Send JSON and the exact site Origin for POST. The browser manages the secure session cookie. Do not send bearer tokens. Successful routing still requires application authorization.

| Method | Path under /api | Purpose |
|---|---|---|
| POST | /access/challenge, /access/google | Obtain a nonce and redeem a Google credential with matching X-SA-Challenge and HttpOnly challenge cookie |
| GET | /access/panel | Owner policy panel |
| POST | /access/challenge, /access/google with action | Bind the owner session to the exact versioned operation and confirm with Google |
| GET | /auth/me, /user/quota | Identity and usage |
| POST | /auth/logout | End session |
| GET | /health, /config | Service and interface checks through the edge |
| GET, POST | /audits | List own audits or create an example |
| GET, DELETE | /audits/{id} | Read or delete an owned audit |
| GET | /audits/{id}/inspection, /audits/{id}/findings | Inspect results |
| GET | /audits/{id}/report, /audits/{id}/reports | Report view and saved versions |
| POST | /audits/{id}/reports | Save a report |
| GET | /audits/{id}/reports/{reportId}/download | Retrieve owned bytes |

See server.mjs for allowed paths and access.mjs for request schemas. Check both the edge and application responses. An explicitly disabled service rejects startup. A running service that detects disablement returns 503. Registration expiry only changes account eligibility. Never automatically replay writes after a timeout.