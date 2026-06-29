## 2024-05-31 - [Pre-compiled regexes in python]
**Learning:** Compiling regex patterns in Python via `re.compile` before usage inside tight loops or string replacements speeds up performance by around 3x.
**Action:** When searching/replacing many strings against the same set of regex patterns, join them and precompile the regex beforehand instead of looping and calling `re.sub`.
## 2024-11-20 - O(1) Pre-compiled Regexes for Substring Scanning
**Learning:** Replacing iterative array substring scanning (`any(w in text for w in lst)`) with pre-compiled regex searches joined by `|` inside non-capturing groups `(?:...)` changes O(n*m) complexity to O(n). It's critical to avoid using word boundaries (`\b`) if the original code performed raw substring matching, and never change `if/elif` evaluation order to prevent safety bypass regressions.
**Action:** Always look for `any(w in text)` patterns in hot paths (like `detector.py`) and replace them with class-level pre-compiled regexes while strictly maintaining the exact substring match logic and evaluation order.
