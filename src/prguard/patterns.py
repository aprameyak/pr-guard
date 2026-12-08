import re

REMOTE_EXEC = re.compile(
    r"(curl|wget)\b[^\n|;]*\|\s*(sudo\s+)?(ba|z|da)?sh\b"
    r"|(ba|z)?sh\s+<\(\s*(curl|wget)\b"
    r"|(curl|wget)\b[^\n]*\|\s*(sudo\s+)?python[0-9.]*\b"
)
