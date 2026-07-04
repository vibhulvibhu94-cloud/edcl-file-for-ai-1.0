## 2024-05-31 - [Pre-compiled regexes in python]
**Learning:** Compiling regex patterns in Python via `re.compile` before usage inside tight loops or string replacements speeds up performance by around 3x.
**Action:** When searching/replacing many strings against the same set of regex patterns, join them and precompile the regex beforehand instead of looping and calling `re.sub`.

## 2024-07-04 - [Performance: Pre-compiled Regex over iterative Any() in Python]
**Learning:** In Python, using `any(w in text for w in lst)` results in O(n*m) complexity. Replacing this pattern with pre-compiled regular expressions joined by `|` inside non-capturing groups `(?:...)` allows for O(n) text scanning. Benchmark tests demonstrate ~3x speedup.
**Action:** Always prefer pre-compiled regex at the module or class level for text substring scanning matching against a predefined list of words, to avoid performance overhead from iterating dynamically inside function calls.
