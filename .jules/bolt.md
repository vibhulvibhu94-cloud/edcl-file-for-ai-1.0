## 2024-06-01 - Regex Pre-Compilation Optimization

**Learning:** Recompiling regular expressions inside loops or frequently called methods (like `analyze`) can introduce significant performance overhead. This was an issue with `OVERRIDE_PATTERNS` and `ZERO_WIDTH_RE`.
**Action:** Always pre-compile regular expressions at the module or class level (e.g., using `re.compile()`) so they are compiled only once during initialization, rather than on every invocation.
