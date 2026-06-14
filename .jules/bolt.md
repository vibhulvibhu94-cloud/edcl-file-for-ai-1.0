## 2024-05-31 - [Pre-compiled regexes in python]
**Learning:** Compiling regex patterns in Python via `re.compile` before usage inside tight loops or string replacements speeds up performance by around 3x.
**Action:** When searching/replacing many strings against the same set of regex patterns, join them and precompile the regex beforehand instead of looping and calling `re.sub`.

## 2024-05-31 - [Pre-compiled Regex for Loop Optimization]
**Learning:** Checking for substrings using `any(w in text for w in list)` iterates the array and creates a sweep for every string, resulting in O(n*m) complexity. Replacing this with a pre-compiled regex joined by `|` optimizes to an O(n) scan in Python, improving search efficiency considerably for repeated checks.
**Action:** When scanning strings for multiple constant substrings inside loops, replace the `any` or `all` generators with a module-level pre-compiled regex `search()`.
