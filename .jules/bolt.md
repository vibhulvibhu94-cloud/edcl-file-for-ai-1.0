## 2024-05-31 - [Pre-compiled regexes in python]
**Learning:** Compiling regex patterns in Python via `re.compile` before usage inside tight loops or string replacements speeds up performance by around 3x.
**Action:** When searching/replacing many strings against the same set of regex patterns, join them and precompile the regex beforehand instead of looping and calling `re.sub`.
## 2024-06-27 - [Test hygiene & truncation awareness]
**Learning:** When optimizing files that are explicitly documented as truncated (e.g., `detector.py` missing methods), global tests (like `benchmark_v3.py`) will fail even if the specific method optimization is correct.
**Action:** Write small, isolated unit test scripts to verify the specifically optimized method instead of relying on the global test suite, and ensure all test scripts and artifacts are deleted before committing to prevent repository pollution.
