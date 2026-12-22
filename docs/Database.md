# Persistence

The core migrations live in apps/api/src/db. Users and sessions establish identity. Audits associate findings and saved reports with their owner. SQLite supports local development only for this guide.

For a fresh university PostgreSQL database, use a separate migration identity. Apply core migrations in order, then access.sql and parameterized bootstrap.sql in a controlled transaction for the access layer. Require one returned row and an empty initial user table. Bind an independently selected UUID, normalized owner mailbox and verified Google subject. Reject repeat bootstrap. Never grant migration ownership to the running service.

sa_policy stores the singleton owner and mode. sa_members controls eligibility. sa_challenges stores challenge state, sa_usage tracks rate limits and sa_history records changes. sa_files stores private report bytes up to 128 KiB each. Verify permissions, constraints and ownership after recovery before accepting requests. The data migration CLI is separate from fresh initialization.

Use a new empty schema for this release. Do not run access.sql on a populated legacy database. Preserve legacy snapshots offline. Do not import credentials, challenges, sessions or link identities by email. Reconcile subject-to-user mappings and ownership before accepting any restored data. Production stays untouched during verification.