from . import direct


INVALID = set(b"defined and and_eq bitand bitor compl not not_eq or or_eq xor xor_eq".split())


def continued(body, start):
    end = start - (2 if body[start - 2:start] in (b"\r\n", b"\n\r") else 1)
    while end and body[end - 1] in b" \t\v\f":
        end -= 1

    return body.endswith((b"\\", b"??/"), 0, end)


def named(body, start, offset):
    if start and continued(body, start):
        return False

    end = offset + 3
    while end < len(body) and body[end] in b" \t\v\f":
        end += 1

    prefix = body[start:offset].lstrip()
    if not body.startswith(b")", end) or not prefix.startswith(b"#") or not prefix.isascii():
        return False

    directive, _, args = prefix[1:].partition(b"(")
    words = directive.split(None, 1)
    if len(words) != 2 or words[0] != b"define" or words[1] in INVALID or not words[1].decode().isidentifier():
        return False

    names = [name.strip().decode() for name in args.split(b",")]
    return all(name.isidentifier() for name in names) and len(names) == len(set(names))


def parameters(body, positions):
    if b"define" not in body or b"\0" in body:
        return set()

    candidates = set()
    previous = None
    for offset, line, column in positions:
        if line != previous and 0 < column <= offset + 1 and body.startswith(b"...", offset):
            if named(body, offset - column + 1, offset):
                candidates.add((offset, line, column))

        previous = line

    return {site[0] for site in direct.sites(body) if site in candidates} if candidates else set()
