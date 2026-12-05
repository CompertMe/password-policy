# TDR-009 The public API frozen by 1.0.0

| Field | Value |
| --- | --- |
| ID | TDR-009 |
| Status | Accepted |
| Area | API |
| Created | 2026-12-05 |
| Related | Amends TDR-006 (Decision: ten codes become eleven). P001-R1, P002-R12 |
| Approved by | CompertMe, 2026-12-05 |

## Context

Version 1.0.0 freezes the public API under semantic versioning (S1). TDR-006 covers only the violation codes and their params, and still counts ten codes; P002 added the eleventh, `character_run` (P002-R12). Two reviews before the release found public classes that no app is told to use, which 1.0.0 would freeze by accident, and two outputs apps persist without a compatibility rule (S2, S3).

## Decision

The public API is the list under Rules; everything else, and every type marked `@internal`, may change in any release. The eleven built-in codes and their params stay public API as TDR-006 says (TDR-009-Q1).

## Why

- Apps build only on what the README shows: the policy, its results, the extension interfaces and the bundled adapters (S2).
- The rule classes are built by the policy and never by apps, so freezing their constructors and helpers gains nothing (S2, S3).
- Apps store the output of `normalize()` (hashed) and `blocklistForm()` (in their own blocklist tables), so a change there silently stops old values matching (S2, S3).

## Rules

- Public API: `PasswordPolicy` (every public method and its parameter names); `Result`, `Violation`, `BreachCheck`, `Diagnostic`, `UserContext`, `Messages`; the interfaces `Rule`, `Blocklist`, `BreachChecker`, `HashVerifier`; `FileBlocklist`, `InMemoryBlocklist`, `PatternBlocklist`, `HaveIBeenPwned`, `NativeHashVerifier`; the enums and their cases; the two exceptions; the config keys of `fromArray()`; the shape of `Result::toArray()` and its JSON; the violation and diagnostic codes and their params (TDR-009-Q1).
- Internal: the `Rules` and `Normalizers` namespaces, `Normalizer`, `Text`, `Variants`, `CharacterRuns`, `AnyBlocklist`, and anything else marked `@internal` (TDR-009-Q1).
- Changing the output of `normalize()` or `blocklistForm()` for any input takes a major version, with the migration in the CHANGELOG (TDR-009-Q2).
- A new case in a public enum takes a minor version and is listed in the CHANGELOG, so apps with an exhaustive `match` can add it (TDR-009-Q3).
- Removing or renaming anything in the public API takes a major version (TDR-009-Q1, TDR-006).

## Alternatives considered

| Option | Why not |
| --- | --- |
| Every public class is public API | Freezes rule constructors and helpers no app uses (S2, S3). |
| Rename `withStrictNist()` and `withoutScreening()` before 1.0 | Their names are recorded in P001 (P001-R2, P001-R30); the docblocks say what they do (TDR-009-Q4). |

## Consequences

- Gain: rule internals can change in a minor version (TDR-009-Q1).
- Cost: an app that builds a rule class by hand may break in a minor version (TDR-009-Q1).

## Open questions

### TDR-009-Q1: What is public API in 1.0.0?

- **A.** The facade, results, extension interfaces, bundled adapters, enums, exceptions, config keys, JSON shape and codes; rule classes and normalizers internal **(Recommended)**
- **B.** Every public class

**Recommendation:** A. Both reviews asked for it (S2, S3).

**Answer:** A (agent's recommendation, accepted in a list), decided by CompertMe on 2026-12-05.

### TDR-009-Q2: Is a change to the folded or normalized form breaking?

- **A.** Yes, a major version with a migration note **(Recommended)**

**Recommendation:** A. Apps store these outputs (S2, S3).

**Answer:** A (agent's recommendation, accepted in a list), decided by CompertMe on 2026-12-05.

### TDR-009-Q3: Is a new enum case breaking?

- **A.** No: a minor version, listed in the CHANGELOG **(Recommended)**

**Recommendation:** A. Raised in review (S2).

**Answer:** A (agent's recommendation, accepted in a list), decided by CompertMe on 2026-12-05.

### TDR-009-Q4: Rename `withStrictNist()` and `withoutScreening()`?

- **A.** No, keep the names recorded in P001 **(Recommended)**
- **B.** Rename them before 1.0

**Recommendation:** A. Raised by one review only (S3); the other found the naming consistent (S2).

**Answer:** A (agent's recommendation, accepted in a list), decided by CompertMe on 2026-12-05.

## Sources

- S1: Request from CompertMe, 2026-12-05: "Prepare v1.0.0"
- S2: Release review by Fable, 2026-12-05: "`src/Rules/*.php` (all 10 classes) are public and not `@internal`, so their constructors and helpers freeze"; "That makes the output of `Text::fold()` a persisted format"; "TDR-006 allows new codes in a minor but says nothing about new enum cases"
- S3: Release review by Codex sol, 2026-12-05: "Declare the supported API before tagging."; "Treat changes to `normalize()` and `blocklistForm()` as migration-sensitive because apps use their outputs for hashes and persisted blocklist keys."
