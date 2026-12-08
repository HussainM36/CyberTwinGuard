import re

def slugify_id(name: str) -> str:
    """Converts 'Finance Server' -> 'finance_server' consistently across all modules."""
    cleaned = re.sub(r"[^a-zA-Z0-9]+", "_", name.strip().lower())
    return cleaned.strip("_")