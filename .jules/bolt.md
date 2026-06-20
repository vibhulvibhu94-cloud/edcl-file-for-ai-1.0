## 2024-05-31 - [Pre-compiled regexes in python]
**Learning:** Compiling regex patterns in Python via `re.compile` before usage inside tight loops or string replacements speeds up performance by around 3x.
**Action:** When searching/replacing many strings against the same set of regex patterns, join them and precompile the regex beforehand instead of looping and calling `re.sub`.
## 2024-05-31 - [Avoid rewriting original files without checking formatting]
**Learning:** Naively using `cat << EOF` or replacement scripts can inadvertently alter the entire file's line endings or whitespace, resulting in a dirty `git diff` that obscures the actual logic change and causes merge conflicts.
**Action:** Always verify line endings (e.g. using `git diff`) before committing, and use targeted tools (`sed`, diff patches, or precise string replacements) that preserve the original formatting of the file.
