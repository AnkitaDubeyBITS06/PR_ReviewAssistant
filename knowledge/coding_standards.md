## STD-001: No silent exception handling
Never use a bare except, or swallow an exception with pass. Catch a specific error and log it.
## STD-002: No mutable default arguments
A function default such as list, dict or set is shared between calls. Use None.
## STD-003: Network calls need a timeout
Every HTTP request (requests get post put delete) must set a timeout.
## STD-004: Correctness
Code must do what its name, docstring and callers expect: check boundaries, off-by-one, None handling, inverted conditions, unclosed resources.
## CI-001: CI results must be addressed
A failing test or scanner result on changed code must be fixed or explained.
