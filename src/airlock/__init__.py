"""Airlock: a firewall for AI agents."""

__version__ = "0.1.0"

from .sdk import Airlock, AirlockBlocked

__all__ = ["Airlock", "AirlockBlocked", "__version__"]
