## 2024-05-31 - [Pre-compiled regexes in python]
**Learning:** Compiling regex patterns in Python via `re.compile` before usage inside tight loops or string replacements speeds up performance by around 3x.
**Action:** When searching/replacing many strings against the same set of regex patterns, join them and precompile the regex beforehand instead of looping and calling `re.sub`.

## 2024-03-05 - Failed Regex Optimization in detector.py
**Learning:** Python's highly-optimized `in` operator (C implementation using Boyer-Moore-Horspool) outperformed a combined pre-compiled regular expression check for keyword matching in `detector.py`, even with larger text payloads, rendering the O(n) regex optimization attempt counterproductive.
**Action:** Do not attempt to replace simple multiple-substring `in` checks with regular expressions without benchmarking, as the regex engine overhead can exceed the string matching cost.

## 2024-03-05 - DoS Memory Leak Fix in state_manager.py
**Learning:** The `StateManager` used an unbounded dictionary (`_sessions`) to track user session risk scores over time. In a production environment, this permitted a memory DoS attack vector since obsolete sessions were never evicted.
**Action:** Implemented a lightweight Least Recently Used (LRU) cache using standard Python dictionary insertion ordering (Python 3.7+). When `.pop()` and re-insertion are used for accesses and `next(iter())` for eviction, it creates an O(1) LRU without additional dependencies.
