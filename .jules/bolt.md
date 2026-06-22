## 2024-05-31 - [Pre-compiled regexes in python]
**Learning:** Compiling regex patterns in Python via `re.compile` before usage inside tight loops or string replacements speeds up performance by around 3x.
**Action:** When searching/replacing many strings against the same set of regex patterns, join them and precompile the regex beforehand instead of looping and calling `re.sub`.
## 2026-01-12 - [O(n) text scanning with pre-compiled regex]
**Learning:** Iterating through string arrays and checking `any(w in text for w in lst)` in Python loops results in $O(n*m)$ scanning complexity. When evaluating multiple strings or inside busy loops like intent detection, this becomes a performance bottleneck.
**Action:** Replace `any()` subset iteration by compiling regex patterns at the class level via `re.compile(r'(?:' + '|'.join(patterns) + ')', flags=re.IGNORECASE)`. Use `.search(text)` for matching to achieve $O(n)$ time complexity without altering substring semantics.
