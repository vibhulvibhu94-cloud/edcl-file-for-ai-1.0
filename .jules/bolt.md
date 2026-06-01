## 2024-05-24 - Pre-compile regex for sanitization

**Learning:** Recompiling `re.compile` patterns inside loops or inner functions causes measurable overhead in `ContentSanitizer.sanitize` which handles repeated string scans on content.
**Action:** Always pre-compile `re` module patterns to class-level or module-level variables (e.g. `_COMPILED_PATTERNS`) when the pattern logic is fixed.
