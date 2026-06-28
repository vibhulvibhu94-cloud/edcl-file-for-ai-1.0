## 2024-05-31 - [Pre-compiled regexes in python]
**Learning:** Compiling regex patterns in Python via `re.compile` before usage inside tight loops or string replacements speeds up performance by around 3x.
**Action:** When searching/replacing many strings against the same set of regex patterns, join them and precompile the regex beforehand instead of looping and calling `re.sub`.

## 2024-05-24 - Pre-compiled Regex over Array Substring Matching
**Learning:** Found iterative array substring scanning (`any(w in text for w in lst)`) in `detector.py`'s `_estimate_confidence` which was executing inside loops/frequently. This O(n*m) complexity is a bottleneck specific to safety scanning.
**Action:** Replaced it with module/class level pre-compiled regex searches (`re.compile("(?:...|...)")`) using non-capturing groups `(?:...)` and exact logic matching, achieving O(n) complexity. Always prefer pre-compiled regex when performing multi-keyword scans on input strings.
