## 2024-05-31 - [Pre-compiled regexes in python]
**Learning:** Compiling regex patterns in Python via `re.compile` before usage inside tight loops or string replacements speeds up performance by around 3x.
**Action:** When searching/replacing many strings against the same set of regex patterns, join them and precompile the regex beforehand instead of looping and calling `re.sub`.
## 2024-05-31 - [Pre-compiled Regex for any() Array scanning]
**Learning:** Checking for substrings by iterating over array of strings inside loops (e.g. `any(w in text for w in list)`) causes redundant iterations. In Python backend code, scanning text over a list of tokens is dramatically faster when tokens are joined via `|` into a single regex and pre-compiled (`re.compile`) at the class level.
**Action:** Replace `any()` list comprehensions scanning texts with pre-compiled regex `search()` patterns, converting O(n*m) ops to O(n) scanning.
