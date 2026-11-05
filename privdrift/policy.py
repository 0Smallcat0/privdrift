"""Parser for the QNX 8.0 security policy language (secpol text form).

The goal is a *semantic* model of what a policy grants, so two policies can be
compared by effect rather than by text.  Coverage follows the language
reference ("Security policy language", QNX OS 8.0 System Security Guide) and
the exact shapes emitted by ``secpolgenerate``.

Anything the parser does not model precisely is kept as an ``Opaque``
statement with its source line.  Opaque statements are compared textually by
the diff engine and always reported; they are never treated as harmless.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterator

__all__ = [
    "Token", "PolicyError", "AbilityEntry", "AbilityRule", "AttachRule",
    "LinkRule", "DeriveRule", "ConnectRule", "SpawnTypeRule", "AbilityDecl",
    "Opaque", "Policy", "parse_policy", "tokenize",
]


class PolicyError(ValueError):
    def __init__(self, msg: str, line: int):
        super().__init__(f"line {line}: {msg}")
        self.line = line


@dataclass(frozen=True)
class Token:
    text: str
    line: int


_PUNCT = set("{};,:")


def tokenize(text: str) -> list[Token]:
    """Split policy text into tokens; ``#`` starts a comment to end of line."""
    tokens: list[Token] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0]
        i, n = 0, len(line)
        while i < n:
            c = line[i]
            if c.isspace():
                i += 1
                continue
            if c in _PUNCT:
                tokens.append(Token(c, lineno))
                i += 1
                continue
            j = i
            while j < n and not line[j].isspace() and line[j] not in _PUNCT:
                j += 1
            tokens.append(Token(line[i:j], lineno))
            i = j
    return tokens


# ----------------------------------------------------------------- statements

@dataclass(frozen=True)
class AbilityEntry:
    """One entry inside ``allow T self:ability { ... }``.

    ``ranges`` is ``None`` when the entry has no subrange (granted
    unconditionally), otherwise the raw comma-separated range items.
    ``negated`` marks ``-name`` entries (explicit removal, used with
    default_priv).
    """
    name: str
    ranges: tuple[str, ...] | None
    negated: bool = False
    line: int = 0


@dataclass
class AbilityRule:
    subjects: tuple[str, ...]
    entries: list[AbilityEntry]
    nonroot: bool
    unlock: bool
    noinherit: bool
    line: int


@dataclass
class AttachRule:
    subjects: tuple[str, ...]
    ftype: str          # '' = _FTYPE_ANY, e.g. 'mount', 'socket+', 'all+', '*'
    path: str
    channel_type: str | None
    line: int


@dataclass
class LinkRule:
    subjects: tuple[str, ...]
    path: str
    line: int


@dataclass
class DeriveRule:
    sources: tuple[str, ...]
    names: tuple[str, ...]
    target: str
    line: int


@dataclass
class ConnectRule:
    """``allow S O:class perm...;`` other than ``self:ability``."""
    subjects: tuple[str, ...]
    objects: tuple[str, ...]
    classes: tuple[str, ...]
    perms: tuple[str, ...]
    line: int


@dataclass
class SpawnTypeRule:
    source: str
    target: str
    line: int


@dataclass
class AbilityDecl:
    """``ability name [allow {root nonroot}];`` -- declares a custom ability and
    optionally its default permissions (who gets it when no rule says)."""
    name: str
    default_allow: tuple[str, ...] | None
    line: int


@dataclass
class Opaque:
    """A statement kept verbatim because its semantics are not modelled."""
    keyword: str
    text: str
    line: int


@dataclass
class Policy:
    types: dict[str, tuple[str, ...]] = field(default_factory=dict)  # type -> attributes
    type_lines: dict[str, int] = field(default_factory=dict)
    attributes: set[str] = field(default_factory=set)
    ranges: set[str] = field(default_factory=set)
    classes: dict[str, tuple[str, ...]] = field(default_factory=dict)
    ability_decls: dict[str, AbilityDecl] = field(default_factory=dict)
    ability_rules: list[AbilityRule] = field(default_factory=list)
    attach_rules: list[AttachRule] = field(default_factory=list)
    link_rules: list[LinkRule] = field(default_factory=list)
    derive_rules: list[DeriveRule] = field(default_factory=list)
    connect_rules: list[ConnectRule] = field(default_factory=list)
    spawn_type_rules: list[SpawnTypeRule] = field(default_factory=list)
    opaque: list[Opaque] = field(default_factory=list)
    mount_points_commented: list[str] = field(default_factory=list)
    source_name: str = "<policy>"


# --------------------------------------------------------------------- parser

class _Parser:
    def __init__(self, tokens: list[Token], src_lines: list[str]):
        self.toks = tokens
        self.pos = 0
        self.src = src_lines

    # helpers
    def peek(self, k: int = 0) -> Token | None:
        p = self.pos + k
        return self.toks[p] if p < len(self.toks) else None

    def next(self) -> Token:
        t = self.peek()
        if t is None:
            last = self.toks[-1].line if self.toks else 1
            raise PolicyError("unexpected end of policy", last)
        self.pos += 1
        return t

    def expect(self, text: str) -> Token:
        t = self.next()
        if t.text != text:
            raise PolicyError(f"expected '{text}', found '{t.text}'", t.line)
        return t

    def at(self, text: str) -> bool:
        t = self.peek()
        return t is not None and t.text == text

    def word(self) -> Token:
        t = self.next()
        if t.text in _PUNCT:
            raise PolicyError(f"expected a name, found '{t.text}'", t.line)
        return t

    def name_set(self) -> tuple[str, ...]:
        """Either a single name or ``{ a b c }``."""
        if self.at("{"):
            self.next()
            names = []
            while not self.at("}"):
                t = self.next()
                if t.text == ",":
                    continue
                names.append(t.text)
            self.next()
            return tuple(names)
        return (self.word().text,)

    def skip_statement(self, start: Token) -> str:
        """Consume tokens to the terminating ';' (respecting braces)."""
        depth = 0
        parts = [start.text]
        while True:
            t = self.next()
            if t.text == "{":
                depth += 1
            elif t.text == "}":
                depth -= 1
            parts.append(t.text)
            if t.text == ";" and depth <= 0:
                return " ".join(parts)

    # top level
    def parse(self, pol: Policy) -> Policy:
        while self.peek() is not None:
            self.statement(pol)
        return pol

    def statement(self, pol: Policy) -> None:
        kw = self.next()
        handler = {
            "type": self.st_type,
            "attribute": self.st_attribute,
            "range": self.st_range,
            "ability": self.st_ability_decl,
            "allow": self.st_allow,
            "allow_attach": self.st_allow_attach,
            "allow_link": self.st_allow_link,
            "derive_type": self.st_derive,
            "default_spawn_type": self.st_spawn_type,
            "class": self.st_class,
        }.get(kw.text)
        if handler is None:
            # mount_point and anything new: keep verbatim, never drop
            pol.opaque.append(Opaque(kw.text, self.skip_statement(kw), kw.line))
            return
        handler(pol, kw)

    def st_type(self, pol: Policy, kw: Token) -> None:
        name = self.word()
        attrs = []
        while self.at(","):
            self.next()
            attrs.append(self.word().text)
        self.expect(";")
        if name.text in pol.types:
            # Redeclaration merges attributes (lenient; secpolcompile decides)
            attrs = list(pol.types[name.text]) + attrs
        pol.types[name.text] = tuple(dict.fromkeys(attrs))
        pol.type_lines.setdefault(name.text, name.line)

    def st_attribute(self, pol: Policy, kw: Token) -> None:
        pol.attributes.add(self.word().text)
        self.expect(";")

    def st_range(self, pol: Policy, kw: Token) -> None:
        pol.ranges.add(self.word().text)
        self.expect(";")

    def st_class(self, pol: Policy, kw: Token) -> None:
        name = self.word().text
        perms = self.name_set()
        self.expect(";")
        pol.classes[name] = perms

    def st_ability_decl(self, pol: Policy, kw: Token) -> None:
        name = self.word().text
        default_allow = None
        if self.at("allow"):
            self.next()
            default_allow = self.name_set()
        self.expect(";")
        pol.ability_decls[name] = AbilityDecl(name, default_allow, kw.line)

    def st_allow(self, pol: Policy, kw: Token) -> None:
        subjects = self.name_set()
        objects = self.name_set()
        self.expect(":")
        classes = self.name_set()
        if objects == ("self",) and classes == ("ability",):
            self.ability_block(pol, subjects, kw.line)
            return
        perms = self.name_set() if not self.at(";") else ()
        self.expect(";")
        pol.connect_rules.append(ConnectRule(subjects, objects, classes, perms, kw.line))

    def ability_block(self, pol: Policy, subjects: tuple[str, ...], line: int) -> None:
        entries: list[AbilityEntry] = []
        flags = {"nonroot": False, "unlock": False, "noinherit": False}
        if self.at("{"):
            self.next()
            while not self.at("}"):
                self.ability_entry(entries, flags)
            self.next()
        else:
            self.ability_entry(entries, flags)
        self.expect(";")
        pol.ability_rules.append(AbilityRule(subjects, entries, flags["nonroot"],
                                             flags["unlock"], flags["noinherit"], line))

    def ability_entry(self, entries: list[AbilityEntry], flags: dict[str, bool]) -> None:
        t = self.word()
        name, negated = t.text, False
        if name.startswith("-") and len(name) > 1:
            name, negated = name[1:], True
        if name in flags and not self.at(":"):
            flags[name] = True
            return
        ranges = None
        if self.at(":"):
            self.next()
            items = [self.range_item()]
            while self.at(","):
                self.next()
                items.append(self.range_item())
            ranges = tuple(items)
        entries.append(AbilityEntry(name, ranges, negated, t.line))

    def range_item(self) -> str:
        t = self.word()
        text = t.text
        # gain_priv custom-class form  class:perm:type
        while self.at(":"):
            self.next()
            text += ":" + self.word().text
        # tolerate "4 - 6" and "96 -" spellings
        nxt = self.peek()
        if nxt is not None and nxt.text == "-":
            self.next()
            text += "-"
            nxt = self.peek()
            if nxt is not None and nxt.text not in _PUNCT and re.match(r"^(0x[0-9a-fA-F]+|\d+)$", nxt.text):
                text += self.next().text
        elif nxt is not None and nxt.text.startswith("-") and text[-1:].isdigit() \
                and re.match(r"^-(0x[0-9a-fA-F]+|\d+)?$", nxt.text):
            text += self.next().text
        return text

    def st_allow_attach(self, pol: Policy, kw: Token) -> None:
        subjects = self.name_set()
        if self.at("{"):
            self.next()
            paths = []
            while not self.at("}"):
                paths.append(self.attach_path())
            self.next()
            chan = None
            if not self.at(";"):
                chan = self.word().text
            self.expect(";")
            for ftype, path, line in paths:
                pol.attach_rules.append(AttachRule(subjects, ftype, path, chan, line))
            return
        ftype, path, line = self.attach_path()
        chan = None
        if not self.at(";"):
            chan = self.word().text
        self.expect(";")
        pol.attach_rules.append(AttachRule(subjects, ftype, path, chan, line))

    def attach_path(self) -> tuple[str, str, int]:
        t = self.word()
        if self.at(":"):
            self.next()
            p = self.word()
            return t.text, p.text, t.line
        return "", t.text, t.line

    def st_allow_link(self, pol: Policy, kw: Token) -> None:
        subjects = self.name_set()
        if self.at("{"):
            self.next()
            while not self.at("}"):
                p = self.word()
                pol.link_rules.append(LinkRule(subjects, p.text, p.line))
            self.next()
        else:
            p = self.word()
            pol.link_rules.append(LinkRule(subjects, p.text, p.line))
        self.expect(";")

    def st_derive(self, pol: Policy, kw: Token) -> None:
        sources = self.name_set()
        names = self.name_set()
        target = self.word().text
        self.expect(";")
        pol.derive_rules.append(DeriveRule(sources, names, target, kw.line))

    def st_spawn_type(self, pol: Policy, kw: Token) -> None:
        src = self.word().text
        dst = self.word().text
        self.expect(";")
        pol.spawn_type_rules.append(SpawnTypeRule(src, dst, kw.line))


_MOUNT_COMMENT = re.compile(r"^#\s*mount_point\s+\.\.\.\s+(\S+);")


def parse_policy(text: str, source_name: str = "<policy>") -> Policy:
    pol = Policy(source_name=source_name)
    lines = text.splitlines()
    for raw in lines:
        m = _MOUNT_COMMENT.match(raw.strip())
        if m:
            pol.mount_points_commented.append(m.group(1))
    _Parser(tokenize(text), lines).parse(pol)
    return pol


def iter_subject_types(pol: Policy, subjects: tuple[str, ...]) -> Iterator[str]:
    """Expand subjects (types or attributes) to concrete type names."""
    for s in subjects:
        if s in pol.attributes:
            for t, attrs in pol.types.items():
                if s in attrs:
                    yield t
        else:
            yield s
