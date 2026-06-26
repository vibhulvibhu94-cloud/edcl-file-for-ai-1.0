## 2024-05-31 - [Pre-compiled regexes in python]
**Learning:** Compiling regex patterns in Python via `re.compile` before usage inside tight loops or string replacements speeds up performance by around 3x.
**Action:** When searching/replacing many strings against the same set of regex patterns, join them and precompile the regex beforehand instead of looping and calling `re.sub`.

## 2024-06-03 - [Pre-compiled regexes for substring matching]
**Learning:** Replacing iterative O(N*M) array substring scanning (e.g. `any(w in text for w in lst)`) with pre-compiled regex matching using `re.search` on joined patterns provides a significant measurable performance improvement while preserving identical behavior.
**Action:** Join patterns with `|` in a non-capturing group `(?:...)` and use `re.compile` at the module/class level. Keep exact boundary matching consistent (avoid `\b` if raw substring was intended).