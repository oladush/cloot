"""creds_extractor: hybrid credential extraction from files.

A tiny byte-level CNN (bardsai/password-detector) finds and scores secret-looking
strings; a local LLM (Bonsai-8B via mlx-lm) reads the surrounding context and binds
them into structured credentials: who, what, and where it belongs to.
"""

__version__ = "0.1.0"
