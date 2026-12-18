# SentinelAudit frontend design system

## UI-CLOSE · Accepted design system · 14 December 2026

**FRONTEND REDESIGN MILESTONE ACCEPTED — PASS WITH LIMITATIONS**

UI-R11 independently verified the implemented UI-01 through UI-10 design and subsequent corrections within the [documented frontend scope](FRONTEND_REDESIGN_HANDOVER.md#ui-close). The accepted identity retains the shield wordmark, sky imagery, navy navigation, white application header, system typography, photographic workflow headers and dark technical evidence panels. Responsive navigation and table captions remain part of the accepted design.

Coverage and counts share one assessment. For the same terminal assessment, compare execution membership by scanner identity regardless of order. Preserve definitive outcomes through compatible unknown or compacted detail. Conflicting membership or definitive outcomes withhold current confidence and metrics. Check current primary attribution and severity totals while retaining usable redacted findings. Preserve prior confidence when a scan becomes historical. Evaluate newer assessments separately within the authorized workspace.

UI-R11 verified both warning states at seven viewport sizes in Chrome. Text alerts, wrapping, table labels, visible keyboard focus, Escape and focus restoration remained usable. Existing reduced-motion and media fallback behavior remains part of the design. The focused checks did not repeat every earlier route and media scenario. Other browsers, physical devices, formal WCAG certification and media redistribution rights remain unverified. Synthetic frontend acceptance confers no live integration, production or cloud qualification.

## UI-04 submission forms

Use the opt-in .sa-brand scope with the shared Input and Button controls. The NewAudit page and intake.css demonstrate a labelled native radio group, restrained selection cards, numbered sections and an adjacent configuration preview. Selected cards retain a visible radio indicator and keyboard focus. Put the summary before final actions when columns stack. Derive it from active form state without an extra request. Never label selection or readiness as a verified security result.

Keep a keyboard-accessible picker alongside drop support. Apply one validation path to both, show the runtime limit and distinguish replacement, removal and retaining an earlier selection. Keep authorization explicit and unchecked initially. Associate errors with controls, announce submission progress, and show a percentage only when measured. Keep media off intake surfaces.

## UI-03 application shell and overview

Layout owns the navy 240–260px rail, modal navigation through 1000px and white route header. Use real NavLink destinations and retain the active state for nested details. Apply .sa-brand to shell surfaces and redesigned page roots separately so legacy content keeps its styles. Preserve native dialog focus, Escape and return focus. Reuse Brand with the dashboard destination and the shared Sky player with a media descriptor, including its motion label. Align each poster with the video crop.

Dashboard uses container queries, white statistic cards, an ice-blue icon surface and a stable, linked recent-audit list. Counts describe the full returned dataset. Pair status colors with text and actual counts. Keep operational status separate from severity. Missing results must never imply zero vulnerabilities. Future audit and reporting page interiors remain outside UI-03.

UI-02 establishes a light workspace and navy text alongside UI-01’s open sky, shield wordmark and system typography. Apply `.sa-brand` only to a surface intentionally adopting this design. Source of truth for CSS values is [brand.css](../apps/web/src/styles/brand.css). [login.css](../apps/web/src/styles/login.css) owns the login composition. UI-01 retains its approved #102641 text, #125fae accents and #092443 footer. Do not globally remap existing dashboard styles.

## Palette and roles

| Role | Tokens and values |
|---|---|
| Primary, secondary, accent | Ocean #164B82, Sentinel Navy #0B1F3A, Sky #287FC0 |
| Focus and interactive states | Brand Blue #2563EB, hover #103D6D, active navy |
| Page, surface, elevated, inverse | Off White #F8FAFC, Cloud White #FFFFFF for the other three |
| Secondary interaction, disabled | Ice #EAF4FF, Soft Gray #F1F5F9 |
| Primary, secondary and muted copy | Navy, Charcoal #1E293B and #53667C |
| Neutral palette | Midnight #080F1E, Slate #64748B, Border Gray #E2E8F0 |
| Field boundaries | #8293A7 for usable controls, border gray for decorative separators |
| Severity | Critical #991B1B, high #DC2626, medium #D97706, low #2563EB, informational #64748B |
| Operations | Success #16A34A, warning #F59E0B, error #DC2626, processing #2563EB, neutral #64748B |

Use semantic properties such as `--brand-primary`, `--text-muted`, `--border-strong`, `--severity-critical` and `--processing`. Status and severity are distinct. Always include a text label. On white, Ocean measures 8.89:1, navy 16.52:1, muted text 5.90:1, focus blue 5.17:1 and field edges 3.14:1. Medium and success measure 3.19:1 and 3.30:1. Use dark text with colored accents for these and warning. Validate each actual pairing for 4.5:1 normal text, 3:1 large text and 3:1 control boundaries. Critical alerts use dark red on pale rose with an error border.

## Type and geometry

- System UI sans-serif throughout. Reserve ui-monospace and Consolas for technical values. Use weights 400, 500 and 600. Body leading is 1.5, headings 1.08 with -0.05em tracking.
- Desktop headings scale from 36 to 44px, panel display from 36 to 48px. Body and fields use 16px, labels 14px, captions 13px.
- Use `--space-N` in pixels for 4, 8, 12, 16, 20, 24, 32, 40, 48, 64, 80 and 96. Small through extra-large radii are 6, 10, 14 and 20px. Use 28px for cinematic panels and a pill for round controls.
- Use the subtle shadow for fields and reserve the floating shadow for raised surfaces. Do not stack form cards inside a workspace.

## Controls and accessibility

Reuse Button, Input and Alert from components/ui inside the brand scope. Primary buttons are Ocean with white copy, secondary buttons are outlined and text links use `.brand-text`. Use 50px fields and actions, 44px icon targets and a visible blue outline or field ring. Associate visible labels with inputs, preserve paste and autocomplete, and expose errors through an alert. Use the PasswordInput in Login for existing-password entry. The eye changes input type only. Maintain keyboard order, prevent repeat submissions, announce loading and restore controls on failure. Never render exception strings.

## Media and layout

Share Brand and Sky from components/Brand. Use the imported silent WebM, MP4 and WebP under src/assets/landing. Keep the original out of builds. Verify licensing before public redistribution. Use cover sizing, aligned poster and video cropping, a lower contrast overlay and visible playback control. Under reduced motion omit video and animation. Interaction durations are 120, 200 and 450ms. Do not animate layout continuously.

Login uses 45/55 columns, a 400px maximum form and 20–32px panel insets. At 950px and below allow 51% for the workspace. At 760px and below omit login video and hide the panel. Allow vertical scroll for short heights. UI-01 continues to show its mobile sky.

Future dashboard, audit, finding, report and settings surfaces should share these tokens, use navy navigation, light workspaces and explicit table and status labels. Those redesigns and dedicated severity widgets remain planned. Verify keyboard use, zoom, contrast, media failure, narrow and short viewports and existing routes before adopting the scope elsewhere.

## Audit workflow

Use Overview for technical status with a static 5px blurred valley or cloud WebP beneath a navy overlay. Reserve motion for existing cinematic pages. Use .flow-grid for Ice Blue technology and scanner cards, .flow-stats for labeled metrics and .flow-evidence for wrapping Midnight technical content. Keep progress textual when no numeric progress exists. Pair severity text with a contrasting tone and accessible meters scoped to the reported total. Stack table cells at narrow container widths, retain keyboard disclosures and focus outlines, and omit raw evidence from the DOM.

## UI-08 through UI-10 · Shared application conventions

The canonical .sa-brand tokens live in apps/web/src/styles/brand.css. Navy #0b1f3a anchors navigation, Ocean #164b82 primary actions, Sky #287fc0 accents and Blue #2563eb focus and selection. Use Cloud #fff, Ice #eaf4ff, Off White #f8fafc and Soft Gray #f1f5f9 for surfaces. Midnight #080f1e frames evidence. Charcoal #1e293b and Slate #64748b support text. Borders use #e2e8f0 or #8293a7 on controls. Pair semantic success, processing, warning, error, neutral and information colors with text. Severity labels use #991b1b, #b42318, #924508, #164b82 and #475569 from critical through informational. Never convey severity by color alone.

Use system sans, 16px base, 14px labels, 13px captions, 36–48px display and ui-monospace or Consolas for identifiers. The spacing scale is 4, 8, 12, 16, 20, 24, 32, 40, 48, 64, 80 and 96px. Radius tokens range from 6 through 10, 14, 20 and 28px to pills. Workflow panels use 16–26px fluid padding, --flow-muted #475e78, a restrained --flow-shadow and 44px minimum controls.

Keep shared navigation, skip link, current route and modal drawer in Layout. Use Overview with page for a route heading and without it for audit sections. Technical surfaces use CSS backgrounds only. The report panel pairs explicit on-demand exports with native guidance disclosures. Never render exported content into HTML. Use definition lists for read-only defaults and labeled, responsive controls for history filters. Keep form errors associated and preserve typed data. Keep keyboard order logical, status changes announced and focused controls visible. Support narrow layouts through container queries. Recheck 360px and magnification, reduced motion and poster fallback after visual changes. Verify media rights separately before distribution.

## UI-R2 · Technical controls and responsive tables

For stacked tables at container widths up to 720px, keep the native caption and header associations. Make the caption a full-width block with normal wrapping. Measure caption width and height and check table names in the accessibility tree. Document width alone cannot demonstrate readability.

Use AuditRole from the authenticated shell. Only admin and auditor receive creation and scan actions. Explain unavailable actions to readers without hiding permitted history or exports. Use presentScan for current status, metrics, findings and report context. Label retained older results explicitly. Never infer assessed scope from a completed lifecycle or an empty list.

## UI-R4 · Assessment confidence and identity

- Use the same assessment view for the audit overview, scanner, findings and report summary. During submission or uncertain reconciliation, withhold current coverage and identify earlier evidence as historical. A conflict alone cannot establish a running scan. Require a distinct, strictly newer server record for conflict replacement. Preserve terminal initiation evidence against an earlier active state of the same scan. Conflicting terminal results remain uncertain.
- Missing mandatory fields or malformed scan metadata make the record unavailable. Optional historical metadata may be absent. Reject affirmative coverage for duplicate or overlapping scanner identities, conflicting membership, failed completion evidence or incompatible outcomes. Scope zero-finding statements to confirmed completed assessments.
- Compare the unpaginated audit findings with the latest scan by scan ID, total and each severity. Exclude other scans. Show discrepancies above the table, identify reported metrics as unverified and withhold the current report count. Do not relabel or invent severities.
- Keep valid rows accessible when other rows are malformed. Warn when data is incomplete. Never show raw evidence. A failed or unusable refresh may retain a prior in-memory snapshot for this audit only. Mark it historical, hide current counts and offer reload. An authoritative empty response replaces the snapshot.
- Protected 401 responses invalidate the shell and open the sign-in gate. Discovery and login rejection have separate handling. A 403 denies the affected operation without signing out the user. Clear the workspace on loss of audit access and discard prior data on identity or audit changes. Do not persist findings in browser storage. The server remains responsible for authorization.

## UI-R6 · Assessment integrity and transfer messages

1. Validate the response variant before presentation. GET accepts a persisted scan. POST accepts that same shape or a distinct queue acknowledgement. Reject hybrids. Require valid identifiers, matching audit, lifecycle, execution lists, counts and nonempty isolation text. Preserve unrelated optional metadata.
2. Compare server timestamps only. The server serializes instants to millisecond precision. Reject malformed or finer scan times. Creation must precede or equal each supplied execution time and start must precede or equal completion. Missing optional timestamps are allowed.
3. A queue receipt establishes association only. A matching persisted ID must also advance beyond prior validated creation time when available. Equal instants across offsets and overlapping legacy day precision cannot prove advancement. Reconcile once without repeating a mutation. Require compatible same-record lifecycle changes and preserve terminal evidence.
4. Derive one assessment for overview, scanning, findings, severity and reports. Confirm successful execution, scope, outcome, aggregate and per-severity totals. Match current rows by scan and audit. Each primary scanner must have run successfully. Historical rows and correlation references do not establish current execution. Allow compact summaries and genuine partial scope. Zero findings describe only the assessed scope.
5. Retain usable redacted rows, distinguish historical results, and suppress current counts on provenance conflict. Use text alerts in existing warning surfaces and status labels for changing coverage. Never rely on color alone. Clear protected data on access loss and ignore stale route or identity responses.
6. Keep signed file transfers separate from application authentication. A storage rejection offers upload recovery without sign-in advice or provider diagnostics. Only protected application responses determine session expiry and application permission errors. Stop follow-up mutations after identity invalidation.

## UI-R8 · Scanner-specific outcomes and historical confidence

For each current finding, reconcile its primary scanner with successful execution and any supplied detection outcome. Another scanner's detection cannot override an explicit negative from the primary scanner. An omitted detail, compacted summary or unknown outcome does not assert zero detections. Continue checking lifecycle, coverage, scope, severity totals and execution evidence. Deduplication can merge detections, so do not infer per-scanner normalized counts from correlated references.

On an explicit contradiction, show Coverage unconfirmed across current summaries. Use a text alert in the existing findings warning surface, retain usable redacted rows and withhold current counts in the severity and report summaries. Conflicting terminal responses require verification. Valid partial and scoped zero-finding assessments remain distinct.

The Historical scan card uses the preceding reconciled confidence label. A failed request cannot upgrade disputed evidence. A separately validated newer assessment can have a different confidence. Keep at most one prior label and scan identity in the mounted audit workspace. Clear it on access loss and discard it with the audit or identity. Preserve existing table, navigation, warning and typography styles.

## UI-R10 · Terminal evidence reconciliation

- Compare terminal evidence only within the same audit, scan and creation instant in the authorized workspace. Keep receipt association, newer-scan freshness and active lifecycle transitions separate. Never carry outcomes into another scan.
- Require compatible terminal status, aggregate outcome, assessed scope, counts and severity distribution. Successful, failed and skipped scanner IDs are separate unordered sets. Reordering is harmless. Duplicates, overlapping categories or membership changes require qualification even with zero rows or compacted details.
- Compare supplied outcomes by scanner ID. Keep an established positive or negative through unknown or omitted detail. Accept compatible additional detail. Opposite definitive outcomes conflict. No revision protocol permits silent correction. Preserve each response's execution and limitation checks.
- An absent optional summary or empty detail list can be compatible with retained evidence. Required execution lists still apply. A missing required list is invalid. An explicitly empty list means no members in that category.
- Use the existing disagreement alert and unavailable current metrics for unresolved terminal conflicts. A retained negative contradicting a current primary finding keeps the outcome warning, unconfirmed coverage and withheld counts. Keep redacted rows accessible and prior historical confidence separate. No automatic replacement scan or persistent evidence history.
