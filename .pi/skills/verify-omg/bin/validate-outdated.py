"""Validate the public fields used to identify an available package update."""
import json
import sys

def invalid_constant(value):
    raise ValueError(f"{value} is not a JSON number")


try:
    updates = json.loads(sys.stdin.buffer.read().decode("utf-8"), parse_constant=invalid_constant)
except (ValueError, UnicodeError) as error:
    sys.exit(f"invalid outdated JSON: {error}")

if not isinstance(updates, list):
    sys.exit("outdated JSON must be an array")
for index, update in enumerate(updates):
    for field in ("name", "current_version", "new_version"):
        if not isinstance(update, dict) or not isinstance(update.get(field), str) or not update[field]:
            sys.exit(f"update {index} requires a nonempty string for {field}")
