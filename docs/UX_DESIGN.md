# Analyst console design rationale

## The job to be done
A professional should not spend time interpreting decorative charts or learning a maze of menus. The primary workflow is: open an authorized investigation, compare evidence, inspect exact observations, record a decision, and export a trustworthy report. The console must make this path obvious while preserving access to existing collection, case, and knowledge tools.

## Visual and interaction decisions
- Paper-white and cool neutral surfaces, locally bundled Manrope interface typography and IBM Plex Mono for technical evidence, and one consistent indigo action accent. Refined whitespace and clear visual hierarchy prioritize long investigation sessions. Reserve amber for review and red for actual errors or verified severity. No decorative glowing borders, generic activity counters, or invented "risk" scores.
- A single compact case context, useful navigation groups, evidence workbench as a primary workflow, optional specialist tools as secondary. User/project identity, role and data availability are visible.
- In a recorded comparison, show the observation queue and evidence inspector immediately rather than putting full capture upload, history and decorative metrics ahead of investigation activity. Capture identities remain easy to inspect; long hashes are selectable and readable.
- Distinguish recorded facts, unassessed or unavailable evidence, an incomplete connection, and a reviewer's disposition. A benign review is not a guarantee of safety. No external AI calls by default.
- Preserve meaningful empty, failed, pending, unconfigured and access-denied states. A saved confirmation must reflect actual persistence. Navigation must not silently lose a draft analyst note.
- The small-screen layout stacks queue and inspector, while preserving action labels, hashes, evidence and accessible controls. Keyboard focus is visible and a fixed header must never cover the page heading or selected controls.

## Acceptance
The real end-to-end browser test covers the authenticated login → project → evidence path, authorized synthetic capture upload, exact source identity/frames, review, report export, desktop first-screen evidence and mobile reflow. Additional controlled contract tests cover no-data, disabled collector, access denial and viewer restrictions. The CI screenshot artifacts are generated from the actual test browser, with synthetic evidence only.

Design influenced by the investigation tasks—not copied visual branding—from [Elastic Security alert triage](https://www.elastic.co/docs/solutions/security/detect-and-alert/manage-detection-alerts), [Elastic investigator navigation](https://www.elastic.co/docs/solutions/security/get-started/elastic-security-ui), [Microsoft Sentinel incident investigation](https://learn.microsoft.com/en-us/azure/sentinel/incident-investigation), [TheHive alert management](https://docs.strangebee.com/thehive/how-to/alert-management/), and [WCAG 2.2 reflow](https://www.w3.org/WAI/WCAG22/Understanding/reflow). This is a design judgment and validated workflow, not a claim of measured professional time savings or complete accessibility certification.
