## 2024-05-31 - [Pre-compiled regexes in python]
**Learning:** Compiling regex patterns in Python via `re.compile` before usage inside tight loops or string replacements speeds up performance by around 3x.
**Action:** When searching/replacing many strings against the same set of regex patterns, join them and precompile the regex beforehand instead of looping and calling `re.sub`.

## 2024-06-03 - [Chained 'in' operators for substring matching]
**Learning:** For checking if any of a small collection of substrings exist in a text, explicitly chaining `in` operations with `or` (e.g. `"a" in text or "b" in text`) is significantly faster (around 3.5x in this codebase's benchmarks) than using a generator expression with `any(w in text for w in [...])` and even faster than pre-compiled regex `re.search("a|b")` due to avoiding generator/regex overhead and capitalizing on Python's highly optimized `in` operator (Boyer-Moore-Horspool algorithm).
**Action:** When evaluating simple substring existence checks against a fixed, small list of words, use chained `in` conditions rather than `any()` loops or pre-compiled regex, provided it does not make the code unreadably long.
