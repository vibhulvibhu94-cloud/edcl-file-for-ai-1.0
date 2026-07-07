## 2024-05-31 - [Pre-compiled regexes in python]
**Learning:** Compiling regex patterns in Python via `re.compile` before usage inside tight loops or string replacements speeds up performance by around 3x.
**Action:** When searching/replacing many strings against the same set of regex patterns, join them and precompile the regex beforehand instead of looping and calling `re.sub`.
## 2026-05-15 - StateManager Memory Leak via Unbounded Session Tracking
**Learning:** The state manager tracked sessions infinitely in a dictionary, leading to a memory exhaustion vulnerability (DoS) for long-running deployments. Using `.pop()` and re-inserting elements to maintain an LRU cache can introduce thread-safety bugs due to the dictionary temporarily lacking the key.
**Action:** When implementing an LRU cache, always use `collections.OrderedDict` along with its `move_to_end()` and `popitem(last=False)` methods. This maintains LRU efficiently and safely without race conditions. Ensure `reset` methods also initialize an `OrderedDict`.
