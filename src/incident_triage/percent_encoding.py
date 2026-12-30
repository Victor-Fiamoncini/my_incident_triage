"""The ways a text can be read when parts of it are percent-encoded, each mapped back to the original text."""

import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass

_ESCAPE = re.compile(r"%[0-9A-Fa-f]{2}")

_LONE_BYTE = re.compile(r"(?<!%[89A-Fa-f][0-9A-Fa-f])%[89A-Fa-f][0-9A-Fa-f](?!%[89A-Fa-f][0-9A-Fa-f])")
"""An escape of one non-ASCII byte with no other beside it, which cannot be UTF-8."""

_OPAQUE = "\ue000"
"""Stands for an escape in a reading that leaves it encoded: not a word character, a space nor a delimiter."""

_MAX_SINGLE_LEVELS = 4
"""Levels of encoding read one by one; deeper ones are decoded all at once, so nesting cannot make reading slow."""

_BYTE_OFFSET = 0xDC00
"""Offset holding a decoded non-ASCII byte as a lone surrogate until its UTF-8 sequence is complete."""
_BYTES = re.compile("[\udc80-\udcff]+")


@dataclass(frozen=True)
class Reading:
    """A text whose character `i` came from `original[starts[i]:ends[i]]`."""

    text: str
    starts: Sequence[int]
    ends: Sequence[int]

    @classmethod
    def as_received(cls, text: str) -> Reading:
        """`text` itself, with anything that looks like an escape read as plain characters."""
        return cls(text, range(len(text)), range(1, len(text) + 1))

    def origin(self, start: int, end: int) -> tuple[int, int]:
        """The span of the original text that `text[start:end]` came from."""
        return self.starts[start], self.ends[end - 1]

    def replaced(self, replacements: Iterable[tuple[int, int, str]]) -> Reading:
        """This reading with each `(start, end, new)` applied; spans are ordered, not empty and do not overlap."""
        text: list[str] = []
        starts: list[int] = []
        ends: list[int] = []
        position = 0
        for start, end, new in replacements:
            origin_start, origin_end = self.origin(start, end)
            text += (self.text[position:start], new)
            starts += (*self.starts[position:start], *[origin_start] * len(new))
            ends += (*self.ends[position:start], *[origin_end] * len(new))
            position = end
        text.append(self.text[position:])
        starts += self.starts[position:]
        ends += self.ends[position:]
        return Reading("".join(text), starts, ends)


def readings(text: str) -> Iterator[Reading]:
    """`text` with its escapes recognized, then percent-decoded level by level until nothing is left to decode.

    While a level still has escapes, those that hide a delimiter stay opaque in it: in `password=a%26b` the `%26` is
    part of the value, although in the next level it looks like the end of it.
    """
    level = Reading.as_received(text)
    depth = 0
    while _ESCAPE.search(level.text):
        yield _with_opaque_escapes(level)
        depth += 1
        level = _decoded(level, nested=depth >= _MAX_SINGLE_LEVELS)
    yield level


def _with_opaque_escapes(level: Reading) -> Reading:
    """`level` with its escapes recognized but not decoded, so `%20` does not read as a `20` glued to what follows."""

    def replacements() -> Iterator[tuple[int, int, str]]:
        for match in _ESCAPE.finditer(level.text):
            char = chr(int(match.group()[1:], 16))
            if char in "_.-[]":
                # Part of a name, not a delimiter: `user%5Bpassword%5D=` names a secret.
                yield *match.span(), char
            elif (
                (char.isascii() and char.isalnum())
                or (char < " " and char not in "\t\r\n")
                or _LONE_BYTE.match(level.text, match.start())
            ):
                # Hardly ever an escape: more likely a `%` before a number or word, as in `LIKE '%adam@example.com%'`.
                continue
            else:
                yield *match.span(), _OPAQUE

    return level.replaced(replacements())


def _decoded(level: Reading, *, nested: bool) -> Reading:
    """`level` with its escapes decoded once or, if `nested`, until none is left. Takes linear time either way."""
    chars: list[str] = []
    starts: list[int] = []
    ends: list[int] = []
    settled = 0  # Characters before this index are decoded output, which only `nested` decodes again.
    for char, start, end in zip(level.text, level.starts, level.ends, strict=True):
        chars.append(char)
        starts.append(start)
        ends.append(end)
        while len(chars) - 3 >= settled and _ESCAPE.fullmatch(escape := "".join(chars[-3:])):
            byte = int(escape[1:], 16)
            chars[-3:] = [chr(byte) if byte < 0x80 else chr(_BYTE_OFFSET + byte)]
            del starts[-2:]
            ends[-3:] = ends[-1:]
            if not nested:
                settled = len(chars)
    decoded = Reading("".join(chars), starts, ends)
    return decoded.replaced(_utf8_characters(decoded.text))


def _utf8_characters(text: str) -> Iterator[tuple[int, int, str]]:
    """What replaces the decoded bytes in `text`: the character of each UTF-8 sequence, U+FFFD for an invalid byte."""
    for run in _BYTES.finditer(text):
        raw = bytes(ord(char) - _BYTE_OFFSET for char in run.group())
        position = 0
        while position < len(raw):
            char, length = "\ufffd", 1
            for candidate in (2, 3, 4):
                try:
                    char, length = raw[position : position + candidate].decode(), candidate
                    break
                except UnicodeDecodeError:
                    continue
            length = min(length, len(raw) - position)
            yield run.start() + position, run.start() + position + length, char
            position += length
