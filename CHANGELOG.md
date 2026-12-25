# Changelog

All notable changes to FerrisETW are documented here.

This release draft covers changes since the published 1.2.0 crate. The version number is provisional until the compatibility review is complete.

## 1.2.1 (unreleased draft)

### Added

- Open existing real-time sessions without taking ownership, enumerate running session names, and explicitly stop a named session.
- Register custom event schemas for events without a usable TDH manifest, including explicit ImageID layouts.
- Expose property metadata and event maps, and support reading nested structures and arrays.
- Add provider predicates, kernel PID filtering, and runtime enable/disable operations for owned user traces.
- Add kernel stack tracing, selectable trace clocks, and an opt-in raw kernel timestamp API.
- Add trace-level callbacks and opt-in callback panic isolation for UserTrace, KernelTrace, and FileTrace. Retrieve isolated failures with `take_callback_failures()`.
- Expose additional trace properties and improve error chains and background failure diagnostics.

### Fixed

- Stop owned sessions on close, leave existing sessions running when their consumers close, drain buffered callbacks during shutdown, and roll back sessions when startup fails.
- Correct parsing of GUIDs, WBEM SIDs, UTF-16 and counted strings, and array counts. Preserve unknown TDH type codes and reject unterminated strings.
- Correct handling of unaligned values and validate the sizes of ETW extended data, including 32-bit and 64-bit stacks.
- Distinguish TraceLogging schemas with the same event name and bound the TraceLogging schema cache.
- Serialize the actual event property and the correct number of record fields, and preserve Win32 codes when converting HRESULTs.
- Correct kernel provider identifiers and ImageID layout, and improve provider lookup and callback context lifetime handling.
- Correct FILETIME conversion and preserve existing callback registrations when opening a session.

### Changed

- Update `windows` from 0.57 to 0.61, `rand` to 0.10, `bitflags` to 2, `zerocopy` to 0.8, and `num-derive` to 0.5. The development dependency `flexbuffers` is now 26.12.
- Trace builders do not replace an existing session by default. Use `stop_if_exist(true)` only when replacing that session is intended.
- Improve parser layout caching and avoid repeated property offset calculations.

### Compatibility

- The public `GUID` and `SID` re-exports now come from `windows` 0.61. Consumers passing types from `windows` 0.57 may need to update their dependency and imports.
- Callback panic isolation is opt-in. Existing callbacks retain their default behavior unless isolation is enabled.
- Review downstream builds and session collision behavior before publishing this draft. The dependency and API changes may warrant a different version number.

### Validation

- CI checks cover the `serde` feature, with regression tests for parsing, serialization, trace lifecycle, and callback handling.

### Contributors

Thank you to @arilou, @Fr4ctlize, @ilay423, @jdu2600, @Krakoer, @kroxiksut, @lightsing, @Serious-senpai, and @yuvald-sweet-security for their contributions since 1.2.0. Thanks also to Dependabot for dependency update PRs.
