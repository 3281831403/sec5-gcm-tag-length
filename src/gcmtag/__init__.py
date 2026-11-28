"""Public interface for the sec5-gcm-tag-length exercise."""

from .gcm import batch_open, check_params, open_, seal

__all__ = ["check_params", "seal", "open_", "batch_open"]