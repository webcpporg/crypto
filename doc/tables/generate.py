#!/usr/bin/env python3
# Copyright (c) 2026 WebCpp.org
#
# Distributed under the Boost Software License, Version 1.0. (See
# accompanying file LICENSE_1_0.txt or copy at
# https://www.boost.org/LICENSE_1_0.txt)

"""Writes crypto's generated tables, doc/generated/*.adoc, its index for LLMs, doc/llms.txt, and
the capability table's C++: include/webcpp/crypto/detail/capabilities.hpp and its test,
test/capabilities_test.cpp.

Nothing in them is typed by hand. What crypto supports, on which backend and which target, comes
from the programs the test Jamfiles declare: an operation's backend is supported on the targets of
the tests doc/tables/crypto.json names for it, and refused where a message test of test/messages
stops it. The messages are the texts those tests and the MSVC cases fix, and the stops of the
superproject's fixtures of the user's Jamfiles (tools/test/fixtures/crypto_jamfiles/<case>/), whose
Jamfile lines and printed results the page shows as the fixtures hold them. crypto.json holds what
no build produces: the facts about the world with their sources, the use cases, the fix of each
message and the description of each fixture. The table of Ed25519's twelve edge cases is
meta/ed25519_cases.json's, the verdicts test/ed25519_speccheck_test.cpp asserts. A measurement no
lane takes yet is written as not measured yet.

Each namespace's comparison table is crypto.json's rows, with two kinds of cell written from the
data: {speed:<family>}, the family's throughput from doc/performance.json (bench/collect.py, release
builds only), and {constant_time:<family>}, what crypto.json records of the family's measured
constant time; a fact about the world in a column the namespace lists as `cited` holds a source or
begins with "none", or the table is refused naming its row. The namespaces and the backends are
crypto.json's, in its order; llms.txt's summary is its `llms`, and each operation's entry gives its
backends, its default per target and the use cases that name it (a use case's `operations`, when
it has them, limit it to those operations' ids, for a name that several families' operations
share). A function's brief is its Doc Comment's first sentence; an operation's `overloads` name,
per function, a text its declaration holds, for a name another family's overload declares first.

The capability table is crypto.json's families: each family's algorithms and, per backend, the
targets on which it has them, which the tests of the family's operations must run on (a cell is
claimed only where a named test runs), and its default per target with the reason. From it come
the family and algorithm tags, `detail::supported`, which `supports_v` reads, the refusal of a
backend without the family, which names the backends that have it, and the test that asserts each
cell and makes each present one. Each family lists its capabilities and each backend's cell those
its engines have (design D5, D7): from them come the capability tags,
`detail::capability_supported`, which `supports_capability_v` reads, the secret-key traits of each
backend row, `detail::shipped_backends`, and the test's two-way check of each cell against the
engines, which counts an engine only where its specialisation marker,
`detail::specialized_engine_v`, is true.

Each fact is checked against the tree: a test, a message case, a fixture or an example that
crypto.json names and the tree does not hold is a fault, and so is a fixture or a message case of
the tree that crypto.json does not describe.

The table of the valid pairs of a format and a type (design D4) is crypto.json's `formats`, whose
list of formats must be detail::all_formats as include/webcpp/crypto/formats.hpp declares it, in
its order; a PEM's size is computed from its inner pair's (RFC 7468). test/formats_table_test.cpp
asserts each type's pairs against codecs' concepts and crypto's check: the two lists cannot drift
apart unseen.

The size matrix is the own lane sizes' (test/sizes/Jamfile): `--sizes <json>...` reads the tables
the lane wrote at variant=release on each target (webcpp.program-sizes's <name>.sizes.json), and
writes them, dated, into doc/tables/sizes.json, which no hand edits (its digest is checked); a cell
the lane has not built is not measured yet.

Usage: generate.py [--check] [--root <superproject>] [--sizes <json>...]. Without --check it writes
the files; with it, it writes nothing and fails when a file differs from what it would write, which
the doc build runs (doc/Jamfile). Exit 0, 1 naming each fault, 2 on a usage error.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import textwrap
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

HERE = Path(__file__).resolve().parent
DOC = HERE.parent
LIBRARY = DOC.parent
LICENCE = ('// Copyright (c) 2026 WebCpp.org\n//\n'
           '// Distributed under the Boost Software License, Version 1.0. (See\n'
           '// accompanying file LICENSE_1_0.txt or copy at\n'
           '// https://www.boost.org/LICENSE_1_0.txt)\n\n')
NOTICE = LICENCE + (
    '// Generated by doc/tables/generate.py from doc/tables/crypto.json, the test Jamfiles,\n'
    '// the message tests and the Jamfile fixtures: run it again, never edit this file.\n\n')
# The notice of the table of Ed25519's edge cases, whose data is meta/ed25519_cases.json alone.
CASES_NOTICE = LICENCE + (
    '// Generated by doc/tables/generate.py from meta/ed25519_cases.json, which\n'
    '// test/ed25519_speccheck_test.cpp asserts: run it again, never edit this file.\n\n')
FIXTURES = 'tools/test/fixtures/crypto_jamfiles'
ED25519_CASES = Path('meta/ed25519_cases.json')
# The outside views of the edge cases, by their key in meta/ed25519_cases.json: verdicts recorded
# beside the backends', which canonical is never compared with, headed by the versions that gave
# them.
OUTSIDE_TITLES = {'webcrypto-node': 'WebCrypto in node {node} (OpenSSL {openssl}), outside view'}
VERDICTS = ('accept', 'reject')
RUN_RULES = ('crypto-run', 'memory-run', 'webcpp.run', 'webcpp.compile',
             'webcpp.compile-diagnostic', 'webcpp.compile-fail', 'webcpp.link-fail',
             'webcpp.example')
# The test Jamfile's own rule for the browser tests: a program on Emscripten under JSPI and its
# twin under Asyncify (`<name>_asyncify`), each with exceptions on and off.
BROWSER_RUN_RULES = ('browser-run',)
# A message test's text: clang's -verify directive, with the count it takes when two calls raise
# the same text (`expected-error@<file>:* 2 {{text}}`), or a range of counts (`1+`, or `0-1` for a
# knock-on error that one clang version reports and another does not). A directive that ends with
# `(knock-on)` after its text pins an error clang adds because of another (an undeclared name the
# first error left, a call it corrected): the test checks it, and the page leaves it out. clang's
# -verify ignores the words after a directive.
EXPECTED_ERROR = re.compile(
    r'expected-error@\S+(?: \d+(?:\+|-\d+)?)? \{\{(.*)\}\}(\s*\(knock-on\))?')
SOURCE = re.compile(r'\{([a-z0-9-]+)\}')
# A comparison table's cell that the data writes: {speed:<family>}, the family's throughput from
# doc/performance.json, or {constant_time:<family>}, its measured constant time from crypto.json.
MEASURED = re.compile(r'\{(speed|constant_time):([a-z0-9_]+)\}')
NOT_MEASURED = 'not measured yet'
# The throughput page's data, which bench/collect.py writes from release builds alone.
PERFORMANCE = Path('doc/performance.json')
# The lane sizes' tables, as generate.py --sizes writes them, and the only variant they are of.
SIZES = Path('doc/tables/sizes.json')
RELEASE = 'release'
# What every table of the lane carries (tools/variants/variants.py programs).
TABLE_KEYS = ('variant', 'target', 'toolset', 'baseline', 'date', 'host', 'format', 'programs')
SIZES_ABOUT = ('The tables of the own lane sizes (test/sizes/Jamfile, webcpp.program-sizes), '
               'built at variant=release: a reference that decides nothing. Written by '
               'generate.py --sizes from the lane\'s <name>.sizes.json files, never by hand: '
               'digest is the SHA-256 of the rest, which generate.py checks.')
# The macro defined on each target, in the C++ written here: config.hpp defines the first where
# no WebAssembly target is defined.
TARGET_MACROS = {'native': 'WEBCPP_CRYPTO_DETAIL_TARGET_NATIVE', 'wasip2': 'WEBCPP_TARGET_WASIP2',
                 'wasip3': 'WEBCPP_TARGET_WASIP3', 'emscripten': 'WEBCPP_TARGET_EMSCRIPTEN'}
CAPABILITIES = Path('include/webcpp/crypto/detail/capabilities.hpp')
# The kinds of a family's capability (design D3, D7): what it does to a key (import, generate,
# public, export, which counts Ed25519's conversion to X25519 as it hands out a secret), an
# operation `supports_v` counts (use), or one on public values the family's types need besides
# (auxiliary: P-256's points and DER, secp256k1's points, signature forms and tweaks).
CAPABILITY_KINDS = ('import', 'generate', 'public', 'export', 'use', 'auxiliary')
# What each kind's tag says it is, in its Doc Comment.
CAPABILITY_TEXTS = {
    'import': 'a key made from secret bytes the program gives',
    'generate': 'a key whose secret the backend draws',
    'public': 'the public key of a key',
    'export': 'secret bytes of a key handed out of the backend',
    'use': 'an operation `supports_v` counts',
    'auxiliary': 'an operation on public values the family\'s types need',
}
# A backend row's traits (design D3's and D6's amendments), each true unless the row says false,
# with the kind of capability each governs.
SECRET_KEY_TRAITS = (('exports_secret_keys', 'export'), ('imports_secret_keys', 'import'))
CAPABILITIES_TEST = Path('test/capabilities_test.cpp')
HEADER_FREE_TEST = Path('test/supports_header_free_test.cpp')
DEFAULTS = Path('include/webcpp/crypto/detail/defaults.hpp')
BUILD = Path('build.jam')
# The lines around the block of build.jam that default_aliases writes.
ALIASES_BEGIN = "# generate.py: begin the defaults' aliases"
ALIASES_END = "# generate.py: end the defaults' aliases"

Data = Dict[str, Any]


class Fault(Exception):
    """A fact of crypto.json that the tree does not hold, or the reverse."""


def backend_order(data: Data) -> List[str]:
    """The backends in the order crypto.json lists them, the page's order."""
    return list(data['backends'])


def libraries(data: Data) -> List[str]:
    """The backends that are a C library of their own, with its facts: the rows of the backends'
    facts and constant time; the system's generator and the absence of a backend are none."""
    return [name for name in backend_order(data) if 'library' in data['backends'][name]]


def namespace_titles(data: Data) -> Dict[str, str]:
    """Each namespace of crypto.json, a chapter's comparison table and a part of llms.txt, with
    its title, in crypto.json's order."""
    return {name: entry['title'] for name, entry in data['namespaces'].items()}


def statements(jamfile: Path) -> List[List[List[str]]]:
    """Each statement of a Jamfile at its top level, its words cut into fields at each `:`.

    The body of a rule is skipped: it declares nothing until the rule is called. A program
    declared inside another block, an `if` or a `for`, is a fault: its targets would depend on
    a condition this reading does not evaluate, and the tables would say it runs everywhere.
    """
    words: List[str] = []
    for line in jamfile.read_text(encoding='utf-8').splitlines():
        words += line.split('#', 1)[0].split()
    found: List[List[List[str]]] = []
    current: List[List[str]] = [[]]
    blocks: List[str] = []
    for word in words:
        if word == '{':
            blocks.append('rule' if current[0][:1] == ['rule'] else 'other')
            current = [[]]
        elif word == '}':
            if blocks:
                blocks.pop()
            current = [[]]
        elif word == ';':
            head = current[0]
            if (head and head[0] in RUN_RULES + BROWSER_RUN_RULES and 'other' in blocks
                    and 'rule' not in blocks):
                raise Fault(f'{jamfile}: {head[0]} {head[1:2]} is declared inside a block, '
                            'which generate.py does not evaluate')
            if current != [[]] and not blocks:
                found.append(current)
            current = [[]]
        elif word == ':':
            current.append([])
        else:
            current[-1].append(word)
    return found


def programs(jamfile: Path, inherited: Optional[List[str]] = None) -> Dict[str, List[str]]:
    """The targets of each program a Jamfile declares with webcpp's rules, by its name."""
    default = list(inherited or ['native'])
    found: Dict[str, List[str]] = {}
    for fields in statements(jamfile):
        head = fields[0]
        if head and head[0] == 'webcpp.targets':
            default = head[1:]
        elif head and head[0] in RUN_RULES and len(head) > 1:
            targets = fields[3] if len(fields) > 3 and fields[3] else default
            found[head[1]] = list(targets)
        elif head and head[0] in BROWSER_RUN_RULES and len(head) > 1:
            found[head[1]] = ['emscripten']
            found[f'{head[1]}_asyncify'] = ['emscripten']
    return found


def tests(library: Path) -> Dict[str, List[str]]:
    """Every program of the test Jamfile, of each message test and of the OpenSSL memory
    option's tests (test/openssl_memory), with its targets. A name two Jamfiles declare is a
    fault: a table that cites it would name one of two programs."""
    found: Dict[str, List[str]] = {}
    test = library / 'test'
    jamfiles = [test / 'Jamfile', *sorted((test / 'messages').glob('*/Jamfile'))]
    if (test / 'openssl_memory' / 'Jamfile').is_file():
        jamfiles.append(test / 'openssl_memory' / 'Jamfile')
    for jamfile in jamfiles:
        for name, targets in programs(jamfile).items():
            if name in found:
                raise Fault(f'{jamfile}: the test {name} is declared twice')
            found[name] = targets
    return found


def messages(library: Path) -> Dict[str, Tuple[List[str], List[str]]]:
    """Each message test's case: every text its source states, each once, in the source's order
    (a test that pins several removed names lists them all, the first error first), but a
    knock-on error's, and its targets."""
    found: Dict[str, Tuple[List[str], List[str]]] = {}
    for directory in sorted((library / 'test' / 'messages').iterdir()):
        if not directory.is_dir():
            continue
        declared = programs(directory / 'Jamfile')
        for source in sorted(directory.glob('*.cpp')):
            if source.stem not in declared:
                continue
            texts: List[str] = []
            for line in source.read_text(encoding='utf-8').splitlines():
                text = EXPECTED_ERROR.search(line)
                if text and not text.group(2) and text.group(1) not in texts:
                    texts.append(text.group(1))
            if texts:
                found[source.stem] = (texts, declared[source.stem])
    return found


def msvc_cases(library: Path) -> Dict[str, str]:
    """Each MSVC case, and whether it stops at compile or at link time."""
    found: Dict[str, str] = {}
    for jamfile in sorted((library / 'test' / 'msvc').glob('*/Jamfile')):
        for fields in statements(jamfile):
            head = fields[0]
            if head and head[0] in ('webcpp.compile-fail', 'webcpp.link-fail'):
                found[head[1]] = 'compile' if head[0] == 'webcpp.compile-fail' else 'link'
    return found


class Outcome:
    """A fixture's .outcome: its targets, whether it builds, whether its program runs, what it
    prints or contains. A fixture that builds and runs nothing is a record: a misuse that only
    MSVC's linker stops, which links elsewhere."""

    def __init__(self, path: Path) -> None:
        self.targets: List[str] = []
        self.succeeds = False
        self.runs = False
        self.output: List[str] = []
        self.contains: List[Tuple[str, str]] = []
        self.absent: List[Tuple[str, str]] = []
        section = 'all'
        printing = False
        for line in path.read_text(encoding='utf-8').splitlines():
            if not line or line.startswith('#'):
                continue
            if line.startswith('[') and line.endswith(']'):
                section = line[1:-1]
                printing = False
            elif line.startswith('targets:'):
                self.targets = line.split()[1:]
            elif line.startswith('build:'):
                self.succeeds = line.split()[1] == 'succeeds'
            elif line.startswith('run:'):
                self.runs = printing = True
            elif line.startswith('contains:'):
                self.contains.append((section, line[len('contains:'):].strip()))
            elif line.startswith('not-contains:'):
                self.absent.append((section, line[len('not-contains:'):].strip()))
            elif printing:
                self.output.append(line)


def fixtures(root: Path) -> Dict[str, Tuple[List[str], Outcome]]:
    """Each fixture of the user's Jamfiles that names crypto: its Jamfile's lines, its outcome."""
    found: Dict[str, Tuple[List[str], Outcome]] = {}
    directory = root / FIXTURES
    for case in sorted(path for path in directory.iterdir() if path.is_dir()):
        jamfile = case / 'Jamfile'
        lines = [line for line in jamfile.read_text(encoding='utf-8').splitlines()
                 if line.strip() and not line.startswith('#')]
        if not any('/webcpp/crypto//crypto' in line for line in lines):
            continue
        outcome = Outcome(case / f'{case.name}.outcome')
        regions = [('Jamfile', 'jamfile')]
        if outcome.succeeds and outcome.runs:
            regions.append((f'{case.name}.outcome', 'output'))
        for file, wanted in regions:
            text = (case / file).read_text(encoding='utf-8')
            if f'tag::{wanted}[]' not in text or f'end::{wanted}[]' not in text:
                raise Fault(f'the fixture {case.name}: {file} has no region {wanted}, which '
                            'the page includes')
        found[case.name] = (lines, outcome)
    return found


def cite(data: Data, text: str) -> str:
    """text with each {source} written as a link to the source crypto.json names."""
    def link(match: 're.Match[str]') -> str:
        source = data['sources'].get(match.group(1))
        if source is None:
            raise Fault(f'crypto.json names the source {match.group(1)}, which it does not list')
        return f'link:{source[1]}[{source[0]}]'
    return SOURCE.sub(link, text)


def cite_markdown(data: Data, text: str) -> str:
    """text with each {source} written as a Markdown link to the source crypto.json names, as
    llms.txt writes links."""
    def link(match: 're.Match[str]') -> str:
        source = data['sources'].get(match.group(1))
        if source is None:
            raise Fault(f'crypto.json names the source {match.group(1)}, which it does not list')
        return f'[{source[0]}]({source[1]})'
    return SOURCE.sub(link, text)


def cell(text: str) -> str:
    """text made safe in a cell of a table: no | read as the cell's end."""
    return text.replace('|', '\\|')


def code(text: str) -> str:
    """text as inline code, every character as it is. A text that holds a `+` or a backtick is
    a raw passthrough inside the code, its HTML written here: a `+` would end a constrained one,
    `+em++: error:+` read as `+em+` and the rest, and a backtick is written as the reference
    the page keeps for it, as a literal one reads as two spans run together."""
    if '+' in text or '`' in text:
        escaped = (text.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
                   .replace('`', '&#96;').replace(']', '\\]'))
        return f'`pass:[{escaped}]`'
    return f'`+{text}+`'


# A name in crypto.json's text, `between backticks`, as Markdown writes code: llms.txt keeps it.
TICKED = re.compile(r'`([^`]+)`')


def kept(text: str) -> str:
    """text as inline code the page keeps on one line at every width, a file a reader copies
    (the role keep, tools/doc/docinfo.html)."""
    return f'[.keep]{code(text)}'


def marked(text: str) -> str:
    """text of crypto.json with each name between backticks written as inline code."""
    return TICKED.sub(lambda match: code(match.group(1)), text)


def names(text: str) -> str:
    """A list of names, "ciphers::gcm, aes128_gcm", each as inline code of its own, so that
    the list breaks between its names as a sentence does."""
    return ', '.join(code(name) for name in text.split(', '))


def table(columns: List[str], rows: List[List[str]], style: str = '') -> str:
    """An AsciiDoc table with a header row."""
    head = f'[{style}options="header"]\n' if style else '[options="header"]\n'
    lines = [head + '|===']
    lines.append(' '.join(f'|{cell(column)}' for column in columns))
    for row in rows:
        lines.append('')
        lines.extend(value if value.startswith('a|') else f'|{value}' for value in row)
    lines.append('|===')
    return '\n'.join(lines) + '\n'


class Matrix:
    """The support of each operation on each backend and target, from the tests' targets."""

    def __init__(self, data: Data, declared: Dict[str, List[str]],
                 refusals: Dict[str, Tuple[List[str], List[str]]]) -> None:
        self.data = data
        self.supported: Dict[Tuple[str, str], List[str]] = {}
        self.proofs: Dict[Tuple[str, str], List[str]] = {}
        self.refused: Dict[Tuple[str, str], str] = {}
        # Why an operation is missing on the targets its tests leave out, when it is not the
        # backend's own reason: a key of crypto.json's elsewhere.
        self.elsewhere: Dict[Tuple[str, str], str] = {}
        # What a backend that runs an operation refuses of it at compile time, each part with the
        # message test that refuses it, and the library it needs linked beside it (the browser's
        # secret(), its digest input, its P-256's p256-default): written on its row (note()).
        self.notes: Dict[Tuple[str, str], str] = {}
        # The aliases a `needs` may name: build.jam's, one per family with a default
        # (default_aliases).
        aliases = sorted(f'{family["name"]}-default' for family in data.get('families', [])
                         if any(default_on(family, target) for target in data['targets']))
        for operation in data['operations']:
            for backend, entry in operation['backends'].items():
                key = (operation['id'], backend)
                if 'tests' in entry:
                    targets: List[str] = []
                    for name in entry['tests']:
                        if name not in declared:
                            raise Fault(f'crypto.json: {operation["id"]} on {backend} names the '
                                        f'test {name}, which no test Jamfile declares')
                        targets += declared[name]
                    self.supported[key] = [target for target in data['targets']
                                           if target in targets]
                    self.proofs[key] = list(entry['tests'])
                    self.notes[key] = self.read_note(operation['id'], backend, entry, refusals,
                                                     aliases)
                    if 'elsewhere' in entry:
                        # Only OpenSSL's cells name what stops an operation elsewhere
                        # (targets()); another backend's reason would never be shown.
                        if backend != 'openssl':
                            raise Fault(f'crypto.json: {operation["id"]} on {backend} names '
                                        f'the reason {entry["elsewhere"]}, which only '
                                        'OpenSSL\'s entries may give')
                        if entry['elsewhere'] not in data['elsewhere']:
                            raise Fault(f'crypto.json: {operation["id"]} on {backend} names '
                                        f'the reason {entry["elsewhere"]}, which elsewhere '
                                        'does not hold')
                        self.elsewhere[key] = entry['elsewhere']
                else:
                    if entry['refused'] not in refusals:
                        raise Fault(f'crypto.json: {operation["id"]} on {backend} is refused by '
                                    f'{entry["refused"]}, which no message test declares')
                    self.refused[key] = entry['refused']

    @staticmethod
    def read_note(operation: str, backend: str, entry: Data,
                  refusals: Dict[str, Tuple[List[str], List[str]]], aliases: List[str]) -> str:
        """The words a row adds for an entry's `refuses` (the parts refused at compile time, each
        a `what` and the message `test` that refuses it) and `needs` (a crypto library `alias`,
        one of `aliases`, linked beside the backend, `for` the functions that need it when not
        all do, named after it so that no verb agrees with them), in crypto.json's own form,
        names between backticks."""
        parts: List[str] = []
        for part in entry.get('refuses', []):
            if part['test'] not in refusals:
                raise Fault(f'crypto.json: {operation} on {backend} refuses {part["what"]} by '
                            f'{part["test"]}, which no message test declares')
            parts.append(f'{part["what"]} (`{part["test"]}`)')
        words = f'; refused at compile time: {", ".join(parts)}' if parts else ''
        if 'needs' in entry:
            needs = entry['needs']
            if needs['alias'] not in aliases:
                raise Fault(f'crypto.json: {operation} on {backend} needs '
                            f'/webcpp/crypto//{needs["alias"]}, which is no alias of build.jam; '
                            f'the aliases are {", ".join(aliases)}')
            which = f' for {needs["for"]}' if 'for' in needs else ''
            words += f'; needs `/webcpp/crypto//{needs["alias"]}` linked{which}'
        return words

    def note(self, operation: str, backend: str) -> str:
        """What a backend refuses of an operation it runs, and what it needs linked, as a page's
        row says it after its targets; empty for most."""
        return marked(self.notes.get((operation, backend), ''))

    def plain_note(self, operation: str, backend: str) -> str:
        """note() as llms.txt says it, names between backticks."""
        return self.notes.get((operation, backend), '')

    def backends_of(self, operation: str) -> List[str]:
        """The backends that implement or refuse an operation, in the page's order."""
        return [backend for backend in backend_order(self.data)
                if (operation, backend) in self.supported or (operation, backend) in self.refused]

    def targets_of(self, backend: str) -> List[str]:
        """Every target on which a backend implements something."""
        found = {target for (_, name), targets in self.supported.items() if name == backend
                 for target in targets}
        return [target for target in self.data['targets'] if target in found]

    def targets(self, operation: str, backend: str) -> str:
        """A cell: the targets an operation runs on with a backend, or that it is refused."""
        key = (operation, backend)
        if key in self.refused:
            return self.data['elsewhere']['refused']
        text = ', '.join(self.supported[key])
        missing = [target for target in self.data['targets']
                   if target not in self.supported[key]]
        if missing and backend == 'openssl':
            reason = self.elsewhere.get(key, 'openssl')
            text += f'; not on {", ".join(missing)}: {marked(self.data["elsewhere"][reason])}'
        return text + self.note(operation, backend)

    def tests(self, operation: str, backend: str) -> str:
        """A cell: the tests that run an operation on a backend, or the message test that
        refuses it."""
        key = (operation, backend)
        if key in self.refused:
            return code(self.refused[key])
        return ', '.join(code(name) for name in self.proofs[key])

    def describe(self, operation: str, backend: str) -> str:
        """A cell: the targets an operation runs on with a backend and the tests that run it, or
        the message test that refuses it."""
        key = (operation, backend)
        if key in self.refused:
            return f'{self.targets(operation, backend)} ({self.tests(operation, backend)})'
        targets = ', '.join(self.supported[key])
        text = f'{targets} (tested by {self.tests(operation, backend)})'
        rest = self.targets(operation, backend)[len(targets):]
        return text + rest


def tags_of(data: Data) -> List[str]:
    """The backends that are tags of `backends`, in crypto.json's order: those built for targets
    of their own, where the rest (the system's generator, no backend at all) are not."""
    return [name for name, facts in data['backends'].items() if 'targets' in facts]


def cell_targets(data: Data, family: Data, backend: str) -> List[str]:
    """The targets on which a backend has a family, in crypto.json's order of targets: "all" is
    every target the backend is built for."""
    wanted = family['backends'][backend]['targets']
    if wanted == 'all':
        wanted = data['backends'][backend]['targets']
    return [target for target in data['targets'] if target in wanted]


def check_backend_sources(data: Data, sources: List[str]) -> None:
    """Checks that each text telling a build without b2 what to compile into a backend's library
    names every C file of crypto's for it: each `src/<name>_<backend>.c` of `sources`
    (libs/crypto/src), whatever it holds. A backend's `without_b2` names them all, and so does every
    other text of crypto.json that names one, a canary's fixture or fix; else a library built as the
    text says fails at link with a symbol whose name is no instruction."""
    for tag, facts in data['backends'].items():
        files = sorted(f'src/{name}' for name in sources if name.endswith(f'_{tag}.c'))
        if not files:
            continue
        if 'without_b2' in facts:
            for file in files:
                if file not in facts['without_b2']:
                    raise Fault(f'crypto.json: the backend {tag}\'s without_b2 names no {file}')

        def texts(value: object, path: str) -> List[Tuple[str, str]]:
            if isinstance(value, dict):
                return [found for key, item in value.items()
                        for found in texts(item, key if path == '' else f'{path} {key}')]
            if isinstance(value, list):
                return [found for item in value for found in texts(item, path)]
            return [(path, value)] if isinstance(value, str) else []

        for section, kind in (('fixes', 'fix'), ('fixtures', 'fixture')):
            for key, text in texts(data.get(section, {}), ''):
                named = [file for file in files if file in text]
                for file in files:
                    if named and file not in text:
                        raise Fault(f'crypto.json: the {kind} {key} names {named[0]} '
                                    f'and not {file}')


NOT_ON_MSVC = re.compile(r'^# Not on MSVC: (\S.*)$', re.MULTILINE)
MSVC_TWIN = re.compile(r'^# MSVC twin: (\S+)$', re.MULTILINE)
DIAGNOSTIC_RULES = ('webcpp.compile-diagnostic', 'webcpp.link-diagnostic')
# The longest path b2 writes for a case of test/msvc on the CI, with --abbreviate-paths, is its
# object file: the runner's checkout, D:\a\webcpp\webcpp\ (19 characters), then
# bin\libs\crypto\test\msvc\ (26), <directory>\, <target>.test\, the abbreviated properties
# msvc-14.5\dbg\adrs-mdl-64\archt-x86\cxstd-20-iso\thrd-mlt\ (58), and <target>.obj. Windows
# refuses a path of 260 characters or more (MAX_PATH, its terminating null included), and a case's
# own requirements may add a property directory (wbcp-scp25-tbls-lrg\, 20): the bound keeps room
# for one.
MSVC_PATH_FIXED = 19 + 26 + 1 + len('.test\\') + 58 + len('.obj')
MSVC_PATH_ROOM = 20
MSVC_PATH_LIMIT = 259


def msvc_object_path_size(directory: str, target: str) -> int:
    """The size of the longest path b2 writes for the case `target` of test/msvc/`directory` on
    the CI, a property directory of its own requirements included (MSVC_PATH_ROOM)."""
    return MSVC_PATH_FIXED + len(directory) + 2 * len(target) + MSVC_PATH_ROOM


def declared_twins(library: Path) -> Dict[str, str]:
    """Each MSVC twin a message test's Jamfile names in a line `# MSVC twin: <name>` (a shorter
    name than the test's, which keeps the twin's paths under Windows' limit), and the message
    test's directory it stands for."""
    found: Dict[str, str] = {}
    for jamfile in sorted((library / 'test' / 'messages').glob('*/Jamfile')):
        for twin in MSVC_TWIN.findall(jamfile.read_text(encoding='utf-8')):
            found[twin] = jamfile.parent.name
    return found


def check_projects_built(library: Path) -> None:
    """Checks that each directory of test/messages and test/msvc that holds a Jamfile is named by a
    `build-project` of its parent's Jamfile: a directory the parent does not name is never built,
    and its test never runs."""
    for parent in ('messages', 'msvc'):
        root = library / 'test' / parent
        listed = set(re.findall(r'^build-project ([A-Za-z0-9_]+) ;$',
                                (root / 'Jamfile').read_text(encoding='utf-8'), re.MULTILINE))
        for jamfile in sorted(root.glob('*/Jamfile')):
            name = jamfile.parent.name
            if name not in listed:
                raise Fault(f'test/{parent}/{name}: no build-project {name} in '
                            f'test/{parent}/Jamfile, so it is never built')


def check_msvc_twins(library: Path) -> None:
    """Checks that each message test of test/messages (a program its Jamfile declares with a
    diagnostic rule) has its MSVC twin, a case of test/msvc of its name, of its name and
    `_msvc`, or of the name a line `# MSVC twin: <name>` of its Jamfile gives, unless its Jamfile
    states why MSVC cannot build it, in a line `# Not on MSVC: <why>`: the global rule that a
    message test has its twin where MSVC builds it, made mechanical. Then that every case of
    test/msvc writes no path longer than Windows takes on the CI (msvc_object_path_size)."""
    twins = msvc_cases(library)
    for jamfile in sorted((library / 'test' / 'messages').glob('*/Jamfile')):
        text = jamfile.read_text(encoding='utf-8')
        stated = NOT_ON_MSVC.search(text)
        named = MSVC_TWIN.findall(text)
        for twin in named:
            if twin not in twins:
                raise Fault(f'{jamfile.relative_to(library)}: the MSVC twin {twin} it names is '
                            'no case of test/msvc')
        for fields in statements(jamfile):
            head = fields[0]
            if len(head) < 2 or head[0] not in DIAGNOSTIC_RULES:
                continue
            name = head[1]
            if name in twins or f'{name}_msvc' in twins or named or stated:
                continue
            raise Fault(f'{jamfile.relative_to(library)}: the message test {name} has no MSVC '
                        f'twin, test/msvc/{name}, and its Jamfile states no "# Not on MSVC: '
                        'why"')
    for jamfile in sorted((library / 'test' / 'msvc').glob('*/Jamfile')):
        for fields in statements(jamfile):
            head = fields[0]
            if len(head) < 2 or head[0] not in ('webcpp.compile-fail', 'webcpp.link-fail'):
                continue
            size = msvc_object_path_size(jamfile.parent.name, head[1])
            if size > MSVC_PATH_LIMIT:
                raise Fault(f'{jamfile.relative_to(library)}: the case {head[1]} writes a path of '
                            f'{size} characters on the CI, past Windows\' {MSVC_PATH_LIMIT}: '
                            'give it a shorter name, declared by its message test\'s Jamfile '
                            '("# MSVC twin: <name>")')


USER_GLOBALS_TEST = Path('test/user_globals_test.cpp')
CRYPTO_HEADER = Path('include/webcpp/crypto.hpp')
CRYPTO_INCLUDE = re.compile(r'^#include <(webcpp/crypto/[^>]+)>', re.MULTILINE)


def is_formats_header(header: str) -> bool:
    """Whether `header` is formats.hpp or a curve's formats header, which include codecs."""
    return header == 'webcpp/crypto/formats.hpp' or re.fullmatch(
        r'webcpp/crypto/curves/[a-z0-9]+/formats\.hpp', header) is not None


def check_user_globals(library: Path) -> None:
    """Checks that test/user_globals_test.cpp includes, of crypto's headers, every header
    <webcpp/crypto.hpp> includes but the formats headers (formats.hpp and each curve's), none of
    those, and beside them only headers of include/ that crypto.hpp leaves out: so that a header
    crypto.hpp gains is checked against a program's globals without a reviewer's eye."""
    umbrella = set(CRYPTO_INCLUDE.findall((library / CRYPTO_HEADER).read_text(encoding='utf-8')))
    tested = set(CRYPTO_INCLUDE.findall((library / USER_GLOBALS_TEST).read_text(
        encoding='utf-8')))
    wanted = {header for header in umbrella if not is_formats_header(header)}
    for header in sorted(wanted - tested):
        raise Fault(f'{USER_GLOBALS_TEST}: <{header}>, which <webcpp/crypto.hpp> includes, is '
                    'not included')
    for header in sorted(tested):
        if is_formats_header(header):
            raise Fault(f'{USER_GLOBALS_TEST}: <{header}> is a formats header, which the test '
                        'leaves out')
        if not (library / 'include' / header).is_file():
            raise Fault(f'{USER_GLOBALS_TEST}: <{header}> is no header of include/')


def check_header_free(data: Data, library: Path) -> None:
    """Checks that test/supports_header_free_test.cpp refuses the header guard of every tag of
    `backends`, so that a backend the table gains is one supports.hpp may not include either."""
    text = (library / HEADER_FREE_TEST).read_text(encoding='utf-8')
    # The code alone: a guard named in a comment refuses nothing.
    text = re.sub(r'/\*.*?\*/|//[^\n]*', '', text, flags=re.S)
    for backend in tags_of(data):
        guard = f'defined(WEBCPP_CRYPTO_BACKENDS_{backend.upper()}_HPP)'
        if guard not in text:
            raise Fault(f'{HEADER_FREE_TEST}: {guard} is not refused: supports.hpp may include '
                        f'the header of {backend}')


def check_families(data: Data, declared: Dict[str, List[str]]) -> None:
    """Checks crypto.json's families against its backends, its operations and the tests: a cell is
    claimed only for a tag of `backends`, on a target it is built for and where a test of the
    family's operations on it runs, and lists capabilities as check_capabilities asks; each target
    has one default, a backend that has the family there, or none."""
    names = {family['name'] for family in data['families']}
    for operation in data['operations']:
        if 'family' in operation and operation['family'] not in names:
            raise Fault(f'crypto.json: the operation {operation["id"]} names the family '
                        f'{operation["family"]}, which crypto.json does not list')
    tags = tags_of(data)
    for checker in data.get('unjudged_checkers', []):
        if checker not in data.get('checkers', {}):
            raise Fault(f'crypto.json: unjudged_checkers names the checker {checker}, which '
                        'checkers does not list')
    for family in data['families']:
        for backend in family['backends']:
            if backend not in tags:
                raise Fault(f'crypto.json: the family {family["name"]} names the backend '
                            f'{backend}, which is no tag of backends')
    check_capabilities(data)
    for family in data['families']:
        name = family['name']
        for backend, entry in family['backends'].items():
            built = data['backends'][backend]['targets']
            claimed = built if entry['targets'] == 'all' else entry['targets']
            tested: List[str] = []
            for operation in data['operations']:
                if operation.get('family') == name:
                    for test in operation['backends'].get(backend, {}).get('tests', []):
                        tested += declared.get(test, [])
            for target in claimed:
                if target not in built:
                    raise Fault(f'crypto.json: the family {name} claims {backend} on {target}, '
                                f'where {backend} is not built')
                if target not in tested:
                    raise Fault(f'crypto.json: the family {name} claims {backend} on {target}, '
                                f'where no test of its operations on {backend} runs')
            for target, checkers in entry.get('lane', {}).items():
                if target not in claimed:
                    raise Fault(f'crypto.json: the family {name} puts {backend} in the '
                                f'constant-time lane on {target}, where it does not claim it')
                for checker in checkers:
                    if checker not in data.get('checkers', {}):
                        raise Fault(f'crypto.json: the family {name} names the checker '
                                    f'{checker} for {backend} on {target}, which checkers does '
                                    'not list')
            note = entry.get('lane_note')
            if isinstance(note, dict):
                run = {checker for checkers in entry.get('lane', {}).values()
                       for checker in checkers}
                for checker in note:
                    if checker not in run:
                        raise Fault(f'crypto.json: the family {name} gives {backend} a lane note '
                                    f'for {checker}, which its lane does not run')
            for target, why in entry.get('constant_time', {}).items():
                if target not in claimed:
                    raise Fault(f'crypto.json: the family {name} states constant time for '
                                f'{backend} on {target}, where it does not claim it')
                if target not in entry.get('lane', {}):
                    raise Fault(f'crypto.json: the family {name} states constant time for '
                                f'{backend} on {target}, where the lane does not run it')
                cite(data, why)
            for target in entry.get('constant_time_checker', {}):
                for checker in finders(entry, target) or []:
                    if checker not in entry.get('lane', {}).get(target, []):
                        raise Fault(f'crypto.json: the family {name} names {checker} as the '
                                    f'checker of its finding for {backend} on {target}, which its '
                                    'lane does not run there')
                    if target not in entry.get('constant_time', {}):
                        raise Fault(f'crypto.json: the family {name} names {checker} as the '
                                    f'checker of a finding for {backend} on {target}, where it '
                                    'states none')
        # One default per target, chosen by the target alone (design D32): a row of some
        # compilers, named from crypto.json's compilers, restates it with a reason of its own, and
        # each compiler of a target has one row. Each is claimed only where a test that fixes it
        # runs.
        rows: List[Tuple[str, str]] = []
        for entry in family['default']:
            cite(data, entry['why'])
            backend = entry['backend']
            for target in entry['targets']:
                for compiler in entry.get('compilers', data['compilers']):
                    if compiler not in data['compilers']:
                        raise Fault(f'crypto.json: the family {name}\'s default on {target} '
                                    f'names the compiler {compiler}, which crypto.json\'s '
                                    'compilers does not list')
                    if (target, compiler) in rows:
                        raise Fault(f'crypto.json: the family {name} has two defaults on '
                                    f'{target} with {compiler}')
                    rows.append((target, compiler))
                chosen = default_on(family, target)
                if chosen != backend:
                    raise Fault(f'crypto.json: the family {name} has two default backends on '
                                f'{target}, {chosen or "none"} and {backend or "none"}: the '
                                'target alone chooses it')
                if backend is not None and (backend not in family['backends'] or
                                            target not in cell_targets(data, family, backend)):
                    raise Fault(f'crypto.json: the family {name} defaults to {backend} on '
                                f'{target}, which does not have it there')
                for test in entry['tests']:
                    if target not in declared.get(test, []):
                        raise Fault(f'crypto.json: the family {name}\'s default on {target} '
                                    f'names the test {test}, which does not run there')
        if any(default_on(family, target) and
               others_of(data, family, target, default_on(family, target) or '')
               for target in data['targets']):
            if 'shown' not in family:
                raise Fault(f'crypto.json: the family {name} has no shown name, which its '
                            'default\'s refusal names with another backend')
            if family['shown'] not in [entry['name'] for entry in family['names']]:
                raise Fault(f'crypto.json: the family {name} shows {family["shown"]}, which is '
                            'none of its names')
        covered = {target for target, _ in rows}
        missing = [target for target in data['targets'] if target not in covered]
        if missing:
            raise Fault(f'crypto.json: the family {name} has no default on {", ".join(missing)}')
        for target in data['targets']:
            for compiler in data['compilers']:
                if (target, compiler) not in rows:
                    raise Fault(f'crypto.json: the family {name} has no default on {target} '
                                f'with {compiler}')


def concept_of(capability: Data) -> str:
    """The concept of `detail::backend` a capability names: its `concept`, else its name."""
    return capability.get('concept', capability['name'])


def trait_of(data: Data, backend: str, trait: str) -> bool:
    """A backend row's trait (design D3's and D6's amendments), true unless the row says false:
    `exports_secret_keys` or `imports_secret_keys`."""
    return bool(data['backends'][backend].get(trait, True))


def cell_capabilities(family: Data, backend: str) -> List[Data]:
    """The capabilities a backend's cell of a family lists, in the family's order."""
    listed = family['backends'][backend]['capabilities']
    return [capability for capability in family['capabilities'] if capability['name'] in listed]


def cell_algorithms(family: Data, backend: str) -> List[str]:
    """The algorithms of a family a backend's cell has, in the family's order: those whose every
    use operation the cell lists, in one of its forms (a cell may lack an algorithm WebCrypto
    lacks, the browser's Ed25519ph; check_capabilities faults one that lists half of an
    algorithm's uses, or none of its algorithms)."""
    listed = family['backends'][backend]['capabilities']
    return [entry['name'] for entry in family['names']
            if all(any(tag in listed for tag in group)
                   for group in uses_of(family, entry['name']))]


def uses_of(family: Data, name: str) -> List[List[str]]:
    """The use operations `supports_v` counts for an algorithm of a family (design D7, R8), as
    groups of which a backend needs one capability each: a use capability alone, or with the
    forms it may stand for (`either`, P-256's digest and message forms)."""
    groups: List[List[str]] = []
    for capability in family['capabilities']:
        if capability['kind'] != 'use' or name not in capability.get('names', [name]):
            continue
        group = sorted([capability['name']] + capability.get('either', []))
        if group not in groups:
            groups.append(group)
    return groups


def check_capabilities(data: Data) -> None:
    """Checks the capability cells (design D5, D7): each family lists its capabilities, each of a
    known kind, a name no other family takes, and engines that name the backend; each backend's
    cell lists some of them, the use operations of each of the family's algorithms among them;
    and a backend row's traits agree with its cells."""
    seen: Dict[str, str] = {}
    for family in data['families']:
        name = family['name']
        algorithms = [entry['name'] for entry in family['names']]
        capabilities = family.get('capabilities')
        if not capabilities:
            raise Fault(f'crypto.json: the family {name} lists no capabilities')
        names = [capability['name'] for capability in capabilities]
        for capability in capabilities:
            tag = capability['name']
            if tag in seen:
                raise Fault(f'crypto.json: the capability {tag} is listed by the families '
                            f'{seen[tag]} and {name}')
            seen[tag] = name
            if capability['kind'] not in CAPABILITY_KINDS:
                raise Fault(f'crypto.json: the capability {tag} of the family {name} is of the '
                            f'kind {capability["kind"]}, which is none of '
                            f'{", ".join(CAPABILITY_KINDS)}')
            if not capability['engines'] or any('{backend}' not in engine
                                                for engine in capability['engines']):
                raise Fault(f'crypto.json: the capability {tag} of the family {name} names no '
                            'engine, or one that does not name {backend}')
            text = capability.get('text', '')
            concept = concept_of(capability)
            if (not text or any(word in text for word in ('detail::', 'backend::', 'engine'))
                    or f'`{concept}`' in text or ('_' in concept and concept in text)):
                raise Fault(f'crypto.json: the capability {tag} of the family {name} has no '
                            'text in a program\'s terms, which its public tag\'s comment says '
                            '(design D10: no internal name)')
            for other in capability.get('either', []):
                partner = next((entry for entry in capabilities if entry['name'] == other), None)
                if (partner is None or capability['kind'] != 'use' or partner['kind'] != 'use'
                        or tag not in partner.get('either', [])):
                    raise Fault(f'crypto.json: the capability {tag} of the family {name} may '
                                f'stand for {other}, which is no use capability of the family '
                                'that may stand for it')
                if 'form' not in capability or capability['form'] == partner.get('form'):
                    raise Fault(f'crypto.json: the capability {tag} of the family {name} may '
                                f'stand for {other}, and the two do not name two forms')
            for algorithm in capability.get('names', []):
                if algorithm not in algorithms:
                    raise Fault(f'crypto.json: the capability {tag} of the family {name} is for '
                                f'{algorithm}, which is none of its algorithms')
        for algorithm in algorithms:
            if not uses_of(family, algorithm):
                raise Fault(f'crypto.json: the family {name} has no use capability for '
                            f'{algorithm}, which supports_v would count')
        for backend, entry in family['backends'].items():
            listed = entry.get('capabilities')
            if not listed:
                raise Fault(f'crypto.json: the family {name} lists no capability of {backend}')
            for tag in listed:
                if tag not in names:
                    raise Fault(f'crypto.json: the family {name} gives {backend} the capability '
                                f'{tag}, which the family does not list')
            if len(set(listed)) != len(listed):
                raise Fault(f'crypto.json: the family {name} lists a capability of {backend} '
                            'twice')
            for algorithm in algorithms:
                groups = uses_of(family, algorithm)
                had = [group for group in groups if any(tag in listed for tag in group)]
                if had and len(had) != len(groups):
                    group = next(group for group in groups if group not in had)
                    raise Fault(f'crypto.json: the family {name} claims {backend}, whose '
                                f'cell has none of {", ".join(group)}: supports_v counts '
                                f'the use operations of {algorithm}')
            if not cell_algorithms(family, backend):
                raise Fault(f'crypto.json: the family {name} claims {backend}, whose cell has '
                            'the use operations of none of its algorithms')
            runtime = entry.get('runtime', False)
            if not isinstance(runtime, bool) and (
                    not isinstance(runtime, list) or not runtime
                    or any(late not in cell_algorithms(family, backend) for late in runtime)):
                raise Fault(f'crypto.json: the family {name} gives {backend} a runtime that is '
                            'neither true, false nor a list of the algorithms its cell has')
            if not isinstance(entry.get('needs_default', False), bool):
                raise Fault(f'crypto.json: the family {name} gives {backend} a needs_default '
                            'that is neither true nor false')
            check_one_form(family, backend, listed)
            kinds = {capability['kind'] for capability in cell_capabilities(family, backend)}
            if not trait_of(data, backend, 'exports_secret_keys') and 'export' in kinds:
                raise Fault(f'crypto.json: {backend} exports no secret keys, and its cell of '
                            f'the family {name} lists an export capability')
            if not trait_of(data, backend, 'imports_secret_keys'):
                if 'import' in kinds:
                    raise Fault(f'crypto.json: {backend} imports no secret keys, and its cell of '
                                f'the family {name} lists an import capability')
                if 'generate' not in kinds:
                    raise Fault(f'crypto.json: {backend} imports no secret keys and does not '
                                f'generate the keys of the family {name}: it has no way to make '
                                'one')


def check_one_form(family: Data, backend: str, listed: List[str]) -> None:
    """Checks that a cell has its uses that come in forms (`either`, P-256's digest and message
    forms) in one form at least: a backend that signs a digest and verifies a message alone would
    pass `supports_v`, though a program that signs and verifies in one form finds a half
    missing."""
    forms = {capability['name']: capability['form'] for capability in family['capabilities']
             if 'form' in capability}
    groups = [group for algorithm in family['names']
              for group in uses_of(family, algorithm['name']) if len(group) > 1]
    if not groups:
        return
    common = set.intersection(*({forms[tag] for tag in group if tag in listed}
                                for group in groups))
    if not common:
        raise Fault(f'crypto.json: the family {family["name"]} gives {backend} its uses in no '
                    'one form: a program that uses them in one form finds one missing ('
                    + '; '.join(', '.join(group) for group in groups) + ')')


def default_on(family: Data, target: str) -> Optional[str]:
    """A family's default backend on a target, or None: its first row there (check_families
    faults a row that names another)."""
    for entry in family['default']:
        if target in entry['targets']:
            return entry['backend']
    return None


def have_list(data: Data, family: Data) -> str:
    """The backends that have a family, each with its targets, as a refusal names them, and what
    each needs: the algorithms decided at run time (runtime_words), the default linked beside a
    cell that needs it (needs_words)."""
    parts: List[str] = []
    for backend, entry in family['backends'].items():
        targets = cell_targets(data, family, backend)
        late = runtime_words(entry) + needs_words(family, entry, targets)
        parts.append(f'{backend} ({", ".join(targets)}{late})')
    return ', '.join(parts)


def needs_words(family: Data, entry: Data, targets: List[str]) -> str:
    """What a cell that needs the family's default (`needs_default`, the browser's P-256, whose
    points BearSSL checks) adds to its targets in a refusal: the defaults of those targets, linked
    beside it."""
    if not entry.get('needs_default'):
        return ''
    defaults = list(dict.fromkeys(backend for target in targets
                                  if (backend := default_on(family, target))))
    return f', with {" or ".join(defaults)} linked' if defaults else ''


def runtime_words(entry: Data) -> str:
    """What a cell's `runtime` adds to its targets in a refusal: true, the whole cell decided when
    the program runs (the runtime may lack the algorithm); a list, those of its algorithms alone
    (the browser's AES-192, which Chrome lacks)."""
    runtime = entry.get('runtime')
    if runtime is True:
        return ', at run time'
    if isinstance(runtime, list) and runtime:
        return f', {" and ".join(runtime)} at run time'
    return ''


def refusal(data: Data, family: Data, backend: str) -> str:
    """The refusal of a backend without a family (spec, "a backend without a function
    refuses")."""
    return (f'webcpp::crypto: {backend} has no {family["title"]}. The backends that have it: '
            f'{have_list(data, family)}.')


def tag_of(family: Data, name: str) -> str:
    """The tag of an algorithm: a family of one algorithm of its own name is its own tag."""
    return f'families::{name}' if name == family['name'] else f'tags::{name}'


def doc_comment(text: str) -> List[str]:
    """A Doc Comment's lines, as clang-format leaves them: on one line where it fits in 100
    columns, else broken between words."""
    if len(text) + 7 <= 100:
        return [f'/** {text} */']
    return ['/**'] + [f' * {line}' for line in textwrap.wrap(text, 97)] + [' */']


def possessive(title: str) -> str:
    """A title in the possessive: an apostrophe alone after an s, else 's."""
    return title + ("'" if title.endswith('s') else "'s")


def namespace_of(family: Data) -> str:
    """The namespace a family's comment names: its group, or, where its header's directory is
    deeper inside that group (curves/secp256k1/ellswift.hpp for the group `curves`), that
    directory's namespace."""
    directory = family['header'].strip('<>').split('/')[2:-1]
    deeper = '::'.join(directory)
    group = family['group']
    return deeper if deeper.startswith(group + '::') else group


def program_type(data: Data, written: str, backend: str) -> str:
    """A type of crypto.json, written from webcpp::crypto, as the generated test names it: each
    of crypto's namespaces that starts a name is reached through `crypto::`, and `{backend}` is
    the backend's tag. Any other namespace, std:: among them, is left as it is."""
    namespaces = ({name for name in data.get('namespaces', {}) if name != 'root'}
                  | {family['group'].split('::')[0] for family in data['families']})
    qualified = re.compile(rf'(?<![\w:])((?:{"|".join(sorted(namespaces))})::)')
    return qualified.sub(r'crypto::\1', written).replace('{backend}', f'backends::{backend}')


def condition(targets: List[str]) -> str:
    """The preprocessor's condition that holds on the targets."""
    return ' || '.join(f'defined({TARGET_MACROS[target]})' for target in targets)


def opening(targets: List[str], first: bool = True) -> str:
    """The directive that opens, or with first false continues, a block that holds on the
    targets: #ifdef for one target where it opens one and, since C++23, #elifdef where it
    continues one, as clang-tidy's readability-use-concise-preprocessor-directives asks."""
    one = len(targets) == 1
    if not first:
        return f'#elifdef {TARGET_MACROS[targets[0]]}' if one else f'#elif {condition(targets)}'
    if one:
        return f'#ifdef {TARGET_MACROS[targets[0]]}'
    return f'#if {condition(targets)}'


def capabilities_header(data: Data) -> str:
    """include/webcpp/crypto/detail/capabilities.hpp: the family and algorithm tags, each cell of
    `detail::supported` on its targets, and the refusals of each family's primary engine."""
    out = ['#ifndef WEBCPP_CRYPTO_DETAIL_CAPABILITIES_HPP',
           '#define WEBCPP_CRYPTO_DETAIL_CAPABILITIES_HPP', '',
           '#include <webcpp/crypto/config.hpp>', '',
           '#include <webcpp/crypto/detail/asynchronous.hpp>',
           '#include <webcpp/crypto/detail/engines.hpp>', '',
           '#include <type_traits>', '',
           'namespace webcpp::crypto::families {', '']
    named: List[Tuple[Data, Data]] = []
    for family in data['families']:
        algorithms = [entry['name'] for entry in family['names']]
        listed = ', '.join(f'`{tag_of(family, name)}`' for name in algorithms)
        if algorithms == [family['name']]:
            text = (f'The family {family["title"]}, of `{namespace_of(family)}`, also the tag of '
                    'its one algorithm.')
        else:
            text = (f'The family {family["title"]}, of `{namespace_of(family)}`; its algorithms: '
                    f'{listed}.')
        out += doc_comment(text) + [f'struct {family["name"]};', '']
        named += [(family, entry) for entry in family['names'] if entry['name'] != family['name']]
    out += ['}  // namespace webcpp::crypto::families', '']
    if named:
        out += ['namespace webcpp::crypto::tags {', '']
        for family, entry in named:
            out += doc_comment(f'{entry["title"]}, of the family '
                               f'`families::{family["name"]}`.') + [f'struct {entry["name"]};',
                                                                    '']
        out += ['}  // namespace webcpp::crypto::tags', '']
    out += ['namespace webcpp::crypto::capabilities {', '']
    for family in data['families']:
        for capability in family['capabilities']:
            out += doc_comment(f'The capability `{capability["name"]}` of the family '
                               f'{family["title"]}, {CAPABILITY_TEXTS[capability["kind"]]}: '
                               f'{capability["text"]}.') + [f'struct {capability["name"]};', '']
    # A combined frame and a detached tag are different storage contracts.
    # Neither this nor unauthenticated CBC selects a default AEAD engine.
    buffers = data.get('buffer_capabilities', {})
    for name, facts in buffers.items():
        if facts['backend'] not in tags_of(data):
            raise Fault(f'crypto.json: unknown backend for {name}')
        out += doc_comment(f"{facts['text']}.") + [f'struct {name};', '']
    out += ['}  // namespace webcpp::crypto::capabilities', '']
    out += ['namespace webcpp::crypto::detail {', '',
            '/**',
            ' * One cell of the capability table, doc/tables/crypto.json, on the target being',
            ' * compiled: whether `Backend` has the algorithm `Name` of the family `Family`. False',
            ' * but where a specialisation below makes it true.',
            ' *',
            ' * @tparam Family A family tag of `families`.',
            ' * @tparam Name An algorithm\'s tag of `tags`, or the family\'s own tag for a',
            ' * family of one algorithm.',
            ' * @tparam Backend A backend tag of `backends`.',
            ' */',
            'template <class Family, class Name, class Backend>',
            'inline constexpr bool supported = false;', '',
            '// Each cell on its targets, as long as the table\'s names make its line.',
            '// clang-format off']
    for family in data['families']:
        for backend in family['backends']:
            targets = cell_targets(data, family, backend)
            out.append(f'// {family["title"]} on {backend}: {", ".join(targets)}.')
            for entry in family['names']:
                if entry['name'] not in cell_algorithms(family, backend):
                    continue
                out += [opening(targets), 'template <>',
                        f'inline constexpr bool supported<families::{family["name"]}, '
                        f'{tag_of(family, entry["name"])}, backends::{backend}> = true;',
                        '#endif']
    out += ['// clang-format on', '',
            '/**',
            ' * Whether `Backend`\'s library is linked: its `WEBCPP_CRYPTO_HAS_<NAME>` is defined.',
            ' *',
            ' * @tparam Backend A backend tag of `backends`.',
            ' */',
            'template <class Backend>', 'inline constexpr bool linked = false;']
    for backend in tags_of(data):
        out += [f'#ifdef WEBCPP_CRYPTO_HAS_{backend.upper()}', 'template <>',
                f'inline constexpr bool linked<backends::{backend}> = true;', '#endif']
    out += ['',
            '/**',
            ' * One capability cell of the table on the target being compiled (design D7, R8):',
            ' * whether `Backend`\'s engine has the capability `Capability`. False but where a',
            ' * specialisation below makes it true.',
            ' *',
            ' * @tparam Capability A capability tag of `capabilities`.',
            ' * @tparam Backend A backend tag of `backends`.',
            ' */',
            'template <class Capability, class Backend>',
            'inline constexpr bool capability_supported = false;', '',
            '// Each capability cell on its family\'s targets.',
            '// clang-format off']
    for family in data['families']:
        for backend in family['backends']:
            targets = cell_targets(data, family, backend)
            for capability in cell_capabilities(family, backend):
                out += [opening(targets), 'template <>',
                        f'inline constexpr bool capability_supported<capabilities::'
                        f'{capability["name"]}, backends::{backend}> = true;', '#endif']
    for name, facts in buffers.items():
        backend = facts['backend']
        out += [opening(data['backends'][backend]['targets']), 'template <>',
                f'inline constexpr bool capability_supported<capabilities::{name}, '
                f'backends::{backend}> = true;', '#endif']
    out += ['// clang-format on']
    for trait, kind in SECRET_KEY_TRAITS:
        words = 'leave' if kind == 'export' else 'enter'
        text = (f'Whether secret key bytes may {words} `Backend` (design D3\'s and D6\'s '
                f'amendments): the table\'s `{trait}` of its row, true unless the row says '
                'false. False for any type that is no backend of the table.')
        # The text's lines, then the parameter's paragraph, before the comment's end.
        lines = doc_comment(text)[:-1]
        out += [''] + lines + [' *', ' * @tparam Backend A backend tag of `backends`.', ' */',
                               'template <class Backend>',
                               f'inline constexpr bool {trait}_v = false;']
        for backend in tags_of(data):
            if trait_of(data, backend, trait):
                out += ['template <>',
                        f'inline constexpr bool {trait}_v<backends::{backend}> = true;']
    shipped = ', '.join(f'backends::{backend}' for backend in tags_of(data))
    out += ['',
            '/**',
            ' * A list of backend tags.',
            ' *',
            ' * @tparam Backends The tags.',
            ' */',
            'template <class... Backends>',
            'struct backend_list {};', '',
            '/**',
            ' * The backends crypto ships, every tag of `backends` built for a target of its own:',
            ' * the list over which `capabilities_test` checks that an engine meeting a',
            ' * capability\'s concept has its cell (design D5, R7).',
            ' */',
            '// clang-format off',
            f'using shipped_backends = backend_list<{shipped}>;',
            '// clang-format on']
    out += ['', '}  // namespace webcpp::crypto::detail', '',
            '// The body of each family\'s primary engine, which a backend reaches where its',
            '// header does not specialise the engine, per target: a backend without the family',
            '// there is refused, naming those that have it; the default there, not linked, says',
            '// the Jamfile line that links it and the type that names another backend; a backend',
            '// that has it there, whose header the program did not include, is told to include',
            '// it; any other type is no backend of the family.',
            '// clang-format off']
    tags = tags_of(data)
    for family in data['families']:
        have = have_list(data, family)
        known = ' || '.join(f'std::is_same_v<Backend, ::webcpp::crypto::backends::{backend}>'
                            for backend in tags)
        for index, target in enumerate(data['targets']):
            lines: List[str] = []
            for backend in tags:
                tag = f'::webcpp::crypto::backends::{backend}'
                if backend not in family['backends']:
                    lines.append(f'static_assert(!std::is_same_v<Backend, {tag}>, '
                                 f'"{refusal(data, family, backend)}")')
                    continue
                if target not in cell_targets(data, family, backend):
                    lines.append(f'static_assert(!std::is_same_v<Backend, {tag}>, '
                                 f'"webcpp::crypto: {backend} has no {family["title"]} on '
                                 f'{target}. The backends that have it: {have}.")')
                    continue
                facts = data['backends'][backend]
                include = (f'webcpp::crypto: {backend}\'s {family["title"]} is in '
                           f'{facts["header"]}, which the program does not include. Include '
                           f'it, and add {facts["jamfile"]} to the program\'s Jamfile.')
                if backend != default_on(family, target):
                    lines.append(f'static_assert(!std::is_same_v<Backend, {tag}>, "{include}")')
                    continue
                # The default: not linked, what the program needs; linked, its header.
                linked = f'::webcpp::crypto::detail::linked<{tag}>'
                lines += [f'static_assert(!std::is_same_v<Backend, {tag}> || {linked}, '
                          f'"{needs(data, family, target, backend)}")',
                          f'static_assert(!std::is_same_v<Backend, {tag}> || !{linked}, '
                          f'"{include}")']
            lines.append(f'static_assert({known}, "webcpp::crypto: {family["title"]} has no '
                         f'backend of that name. The backends that have it: {have}.")')
            out.append(opening([target], index == 0))
            out += doc_comment(f'The refusals of the family {possessive(family["title"])} primary '
                               f'engine for `Backend`, on {target}.') + [
                    f'#define WEBCPP_CRYPTO_DETAIL_REFUSE_{family["name"].upper()}(Backend) \\']
            out += [f'    {line}; \\' for line in lines[:-1]] + [f'    {lines[-1]}']
        out.append('#endif')
    for _, namespace, name in refused_keypair_families(data):
        out += ['', f'namespace webcpp::crypto::{namespace} {{', '',
                '// Declared for detail::family_refuses_backend_v alone: its header is not '
                'included.',
                'template <class Backend>', f'class {name};', '',
                f'}}  // namespace webcpp::crypto::{namespace}']
    out += ['', 'namespace webcpp::crypto::detail {', '']
    out += doc_comment('The refusal of the family `Family` on `Backend`, a backend that completes '
                       'by itself (design D6): instantiated by '
                       'detail/asynchronous.hpp\'s refuse_on_asynchronous_backend before any '
                       'member is named (ruling P12), it stops the build naming the backends that '
                       'have the family, the list its refusal of the browser above names; '
                       'WebCrypto\'s words for the browser\'s backend, those of a backend that '
                       'completes by itself for another. A family no specialisation names is no '
                       'construction such a backend refuses.')
    out += ['template <class Family, class Backend>', 'struct asynchronous_refusal {',
            '    static_assert(sizeof(Family) == 0, "webcpp::crypto: no refusal of this family on '
            'a backend that completes by itself is generated: name its capability\'s concept in '
            'doc/tables/generate.py\'s ASYNCHRONOUS_REFUSED.");',
            '};']
    browser = '::webcpp::crypto::backends::browser'
    for family in data['families']:
        if family['name'] not in asynchronous_refusals(data):
            continue
        browser_text, other_text = asynchronous_refusal(data, family)
        title = family['title'][:1].upper() + family['title'][1:]
        out += [''] + doc_comment(f'{title} on a backend that completes by itself.') + [
            'template <class Backend>',
            f'struct asynchronous_refusal<families::{family["name"]}, Backend> {{',
            f'    static_assert(!std::is_same_v<Backend, {browser}>, "{browser_text}");',
            f'    static_assert(!asynchronous_backend_v<Backend> || '
            f'std::is_same_v<Backend, {browser}>, "{other_text}");',
            '};']
    out += [''] + doc_comment(
        'Whether the family `Family` lacks `Backend` on this target: `supported` of the family\'s '
        'own tag false. A key-pair family WebCrypto lacks refuses its key pair\'s class on such a '
        'backend where it is named, on this predicate, so that family_refuses_backend_v, '
        'generated from it, is true only where naming the key pair gives the family\'s refusal '
        '(review 11 fix 3).') + [
        'template <class Family, class Backend>',
        'inline constexpr bool family_lacks_backend_v = !supported<Family, Family, Backend>;']
    out += [''] + doc_comment(
        'Whether `Type` is a key pair whose family refuses its backend: a key pair of a family '
        'WebCrypto lacks, named with a backend the family has not. Its class\'s own refusal, the '
        'family\'s generated one, which names the backends that have it, is then the build\'s one '
        'message, and an asynchronous function adds none of its own (T108); generated for every '
        'key-pair family without the browser in crypto.json, from family_lacks_backend_v '
        '(review 11 fixes N3 and 3).') + [
        'template <class Type>', 'inline constexpr bool family_refuses_backend_v = false;']
    for family, namespace, name in refused_keypair_families(data):
        out += ['', 'template <class Backend>',
                f'inline constexpr bool family_refuses_backend_v<{namespace}::{name}<Backend>> =',
                f'    family_lacks_backend_v<families::{family["name"]}, Backend>;']
    out += ['', '}  // namespace webcpp::crypto::detail', '',
            '// The refusals of what WebCrypto lacks within an algorithm it has (T108): each names',
            '// the backends that have it, from crypto.json; WebCrypto\'s words for the browser\'s',
            '// backend, those of a backend that completes by itself for another.']
    for name, text in browser_lacks(data):
        out.append(f'#define WEBCPP_CRYPTO_DETAIL_{name} "{text}"')
    out += ['// clang-format on', '', '#endif  // WEBCPP_CRYPTO_DETAIL_CAPABILITIES_HPP', '']
    return '\n'.join(out)


# What no form of a family's construction is, per its capability's concept, in the refusal on a
# backend that completes by itself, and whether the browser's AES-GCM is the one that seals there.
ASYNCHRONOUS_REFUSED = {
    'aead': ('it', True),
    'authenticated_box': ('it', True),
    'box': ('it', True),
    'stream_cipher': ('the raw stream cipher', False),
    'authenticator': ('the single-use key authenticator', False),
}


def operation_have_list(data: Data, operation_id: str) -> str:
    """The backends that run an operation, each with its family's targets for it, as a refusal names
    them: the operation's backends with tests, the browser's aside (it refuses the part named)."""
    operation = next(entry for entry in data['operations'] if entry['id'] == operation_id)
    family = next(entry for entry in data['families'] if entry['name'] == operation['family'])
    parts = [f'{backend} ({", ".join(cell_targets(data, family, backend))})'
             for backend, entry in operation['backends'].items()
             if 'tests' in entry and backend != 'browser']
    return ', '.join(parts)


def browser_lacks(data: Data) -> List[Tuple[str, str]]:
    """The texts of what WebCrypto lacks within an algorithm it has (T108), each naming the
    backends that have it: Ed25519ph and the prehashed input of P-256's ECDSA, refused on any
    backend that completes by itself (WebCrypto's words for the browser's), an Ed25519 public key's
    conversion to X25519 (the key pair's is the secret-key policy's), AES-GCM's incremental
    open (the `gcm` capability's backends), and ChaCha20-Poly1305 as an HPKE suite's cipher on the
    browser's backend, among the backends that run HPKE."""
    operations = {entry['id'] for entry in data['operations']}
    families = {entry['name'] for entry in data.get('families', [])}
    if not ({'ed25519ph', 'ed25519_to_x25519', 'p256_ecdsa', 'hpke'} <= operations
            and {'gcm', 'chacha20_poly1305'} <= families):
        return []  # a table of a few families, as generate_test's fixtures are
    ed25519ph = operation_have_list(data, 'ed25519ph')
    to_x25519 = operation_have_list(data, 'ed25519_to_x25519')
    prehashed = operation_have_list(data, 'p256_ecdsa')
    hpke = next(entry for entry in data['operations'] if entry['id'] == 'hpke')
    chacha = next(entry for entry in data['families'] if entry['name'] == 'chacha20_poly1305')
    cipher = ', '.join(f'{backend} ({", ".join(cell_targets(data, chacha, backend))})'
                       for backend in chacha['backends']
                       if 'tests' in hpke['backends'].get(backend, {}))
    gcm = next(entry for entry in data['families'] if entry['name'] == 'gcm')
    incremental = ', '.join(f'{backend} ({", ".join(cell_targets(data, gcm, backend))})'
                            for backend, entry in gcm['backends'].items()
                            if 'gcm' in entry.get('capabilities', []))
    forms = ('crypto::signing_schemes::eddsa_prehashed\'s sign, verify, async_sign and '
             'async_verify, and curves::ed25519::prehashed_signer')
    prehash = ('crypto::signing_schemes::prehashed\'s sign, verify, async_sign and async_verify '
               'of P-256\'s ECDSA')
    return [
        ('BROWSER_LACKS_ED25519PH',
         f'webcpp::crypto: WebCrypto has no Ed25519ph: {forms} run on a backend that has it. '
         f'The backends that have it: {ed25519ph}.'),
        ('ASYNCHRONOUS_LACKS_ED25519PH',
         f'webcpp::crypto: a backend that completes by itself has no Ed25519ph: {forms} run on a '
         f'backend that has it. The backends that have it: {ed25519ph}.'),
        ('BROWSER_LACKS_PREHASHED_ECDSA',
         f'webcpp::crypto: WebCrypto has no prehash mode: {prehash} run on a backend that has it; '
         f'on this one pass the message. The backends that have it: {prehashed}.'),
        ('ASYNCHRONOUS_LACKS_PREHASHED_ECDSA',
         f'webcpp::crypto: a backend that completes by itself has no prehash mode: {prehash} run '
         f'on a backend that has it; on this one pass the message. The backends that have it: '
         f'{prehashed}.'),
        ('BROWSER_LACKS_ED25519_PUBLIC_KEY_TO_X25519',
         'webcpp::crypto: WebCrypto has no map from Ed25519 to X25519: a public key\'s '
         'to_x25519<Backend>() runs on a backend that has it. The backends that have it: '
         f'{to_x25519}.'),
        ('BROWSER_LACKS_GCM_INCREMENTAL',
         'webcpp::crypto: WebCrypto\'s AES-GCM is one-shot: seal and open the whole message, or '
         f'use a backend that has the incremental open. The backends that have it: {incremental}.'),
        ('BROWSER_LACKS_HPKE_CHACHA20_POLY1305',
         'webcpp::crypto: WebCrypto has no ChaCha20-Poly1305: use '
         'hpke::backends<backends::browser, N> with N a backend that has it for the cipher. The '
         f'backends that have it: {cipher}.'),
    ]


KEYPAIR_TYPE = re.compile(r'^([a-z0-9_:]+)::([a-z0-9_]*keypair)<\{backend\}>$')


def refused_keypair_families(data: Data) -> List[Tuple[Data, str, str]]:
    """The key-pair families WebCrypto lacks: each family without the browser among its backends
    whose type is a key pair's template of its backend, with the template's namespace under
    webcpp::crypto and its name, for detail::family_refuses_backend_v (review 11 fix N3)."""
    found: List[Tuple[Data, str, str]] = []
    for family in data['families']:
        if 'browser' in family['backends']:
            continue
        for entry in family['names']:
            matched = KEYPAIR_TYPE.match(entry.get('type') or '')
            if matched and (matched.group(1), matched.group(2)) not in [
                    (namespace, name) for _, namespace, name in found]:
                found.append((family, matched.group(1), matched.group(2)))
    return found


def asynchronous_refusals(data: Data) -> List[str]:
    """The families refused on a backend that completes by itself (design D6): those the browser's
    backend lacks whose capability is a construction ASYNCHRONOUS_REFUSED names."""
    return [family['name'] for family in data['families']
            if 'browser' not in family['backends']
            and any(capability.get('concept') in ASYNCHRONOUS_REFUSED
                    for capability in family.get('capabilities', []))]


def asynchronous_refusal(data: Data, family: Data) -> Tuple[str, str]:
    """The refusal of a family on the browser's backend and on another backend that completes by
    itself: one message, its list of the backends that have it have_list's, as the family's own
    refusal of the browser names them (refusal)."""
    concept = next(capability['concept'] for capability in family['capabilities']
                   if capability.get('concept') in ASYNCHRONOUS_REFUSED)
    what, seals = ASYNCHRONOUS_REFUSED[concept]
    gcm = ', on which only AES-GCM seals and opens' if seals else ''
    have = have_list(data, family)
    title = family['title']
    return (f'webcpp::crypto: WebCrypto has no {title}: no form of {what}, synchronous or '
            f'asynchronous, runs on the browser\'s backend{gcm}. The backends that have it: '
            f'{have}.',
            f'webcpp::crypto: a backend that completes by itself has no {title}: no form of '
            f'{what}, synchronous or asynchronous, runs on it. The backends that have it: '
            f'{have}.')


def others_of(data: Data, family: Data, target: str, backend: str) -> List[str]:
    """The backends other than backend that have a family on a target when the program is built,
    in crypto.json's order of backends: a cell decided at run time is not one a program can be
    sure to get, and a cell that needs the family's default (`needs_default`, the browser's P-256,
    whose points BearSSL checks) is no way around linking it."""
    return [other for other in tags_of(data)
            if other != backend and other in family['backends']
            and family['backends'][other].get('runtime') is not True
            and not family['backends'][other].get('needs_default')
            and target in cell_targets(data, family, other)]


def needs(data: Data, family: Data, target: str, backend: str) -> str:
    """What a program that uses a family's default without linking it needs (design D32): the
    Jamfile line that links it, the family's alias /webcpp/crypto//<family>-default (which
    default_aliases writes), and, where another backend has the family on the target, the type
    that names the first of them (others_of) in the family's shown name, or, where the others there
    are no way around it (decided at run time, or needing the default), that none replaces it and
    the list that says why; then, as every message of a backend not linked, what a build without
    b2 defines and links. The text holds on every
    target where the default is that backend, so that one message test checks it on each."""
    facts = data['backends'][backend]
    head = (f'webcpp::crypto: {possessive(family["title"])} default backend on this target is '
            f'{facts["title"]}, which is not linked')
    alias = f'/webcpp/crypto//{family["name"]}-default'
    add = (f'Add {alias}, the default\'s library on every target, to the program\'s Jamfile, as '
           f'in: exe app : app.cpp /webcpp/crypto//crypto {alias} ;')
    without = (f'(without b2: define WEBCPP_CRYPTO_HAS_{backend.upper()}=1 and '
               f'{facts["without_b2"]})')
    others = others_of(data, family, target, backend)
    present = [other for other in family['backends']
               if other != backend and target in cell_targets(data, family, other)]
    if not others and not present:
        return f'{head}, and the one backend that has it there. {add} {without}'
    if not others:
        # Another backend has the family there, and none replaces the default: each is decided at
        # run time or needs the default linked beside it, which the list says.
        return (f'{head}, and no other backend there replaces it. {add} The backends that have '
                f'it: {have_list(data, family)}. {without}')
    shown = next(entry for entry in family['names'] if entry['name'] == family['shown'])
    named = shown['type'].replace('{backend}', f'backends::{others[0]}')
    return (f'{head}. {add} or name another backend in the type, as in {named}. The backends '
            f'that have it: {have_list(data, family)}. {without}')


def default_aliases(data: Data) -> str:
    """The block of build.jam that gives each family with a default the alias
    /webcpp/crypto//<family>-default, which links the library of its default on each target,
    as detail/defaults.hpp chooses it: one Jamfile line for a program built for every target."""
    out = [ALIASES_BEGIN,
           '# Generated by doc/tables/generate.py from doc/tables/crypto.json: run it',
           '# again, never edit this block. Each family with a default backend has the',
           '# alias /webcpp/crypto//<family>-default, which links the library of its',
           '# default on each target, the backend detail/defaults.hpp chooses there.']
    for family in data['families']:
        cases = [(target, default_on(family, target)) for target in data['targets']]
        if not any(backend for _, backend in cases):
            continue
        name = family['name']
        out += [f'rule {name}-default-linked ( properties * )', '{',
                '    switch [ webcpp-target.target-of $(properties) ]', '    {']
        out += [f'        case {target} : return <library>{data["backends"][backend]["jamfile"]} ;'
                for target, backend in cases if backend]
        out += ['    }', '}',
                f'alias {name}-default : : : : <conditional>@{name}-default-linked ;']
    out.append(ALIASES_END)
    return '\n'.join(out) + '\n'


def aliases_page(data: Data, cases: Dict[str, Tuple[List[str], Outcome]]) -> str:
    """The table of the aliases default_aliases writes: per family with a default, its alias
    /webcpp/crypto//<family>-default, the library it links on each target, and the fixture of the
    user's Jamfiles that builds and runs it, <family>_default, which must build and run on every
    target where the family has a default: a public name that no build reaches is a fault."""
    rows: List[List[str]] = []
    for family in data['families']:
        cases_of = [(target, default_on(family, target)) for target in data['targets']]
        if not any(backend for _, backend in cases_of):
            continue
        name = family['name']
        alias = f'/webcpp/crypto//{name}-default'
        fixture = f'{name}_default'
        if fixture not in cases or not cases[fixture][1].succeeds:
            raise Fault(f'the alias {alias} has no fixture {fixture} that builds it')
        missing = [target for target, backend in cases_of
                   if backend and target not in cases[fixture][1].targets]
        if missing:
            raise Fault(f'the fixture {fixture} does not run on {", ".join(missing)}, where '
                        f'{family["title"]} has a default')
        # The targets of each library, in the order of their first target: one cell that
        # says "on every target" when one library serves them all.
        grouped: Dict[str, List[str]] = {}
        for target, backend in cases_of:
            if backend:
                grouped.setdefault(data['backends'][backend]['jamfile'], []).append(target)
        links = '; '.join(
            f'{code(jamfile)} on '
            f'{"every target" if targets == data["targets"] else ", ".join(targets)}'
            for jamfile, targets in grouped.items())
        rows.append([code(alias), family['title'], links,
                     f'<<crypto-jamfile-cases,{code(fixture)}>>'])
    return table(['Alias', 'Family', 'Links', 'Fixture'], rows, 'cols="3,2,4,3",')


def with_aliases(text: str, block: str) -> str:
    """build.jam's text with its block of the defaults' aliases replaced by block."""
    lines = text.splitlines(keepends=True)
    try:
        begin = lines.index(ALIASES_BEGIN + '\n')
        end = lines.index(ALIASES_END + '\n')
    except ValueError:
        raise Fault(f'build.jam has no block between "{ALIASES_BEGIN}" and "{ALIASES_END}"') \
            from None
    return ''.join(lines[:begin]) + block + ''.join(lines[end + 1:])


def defaults_header(data: Data) -> str:
    """include/webcpp/crypto/detail/defaults.hpp: each family's default backend per target,
    chosen by the target alone (design D32), and the macro that tells the family's header which
    backend's header to include."""
    out = ['#ifndef WEBCPP_CRYPTO_DETAIL_DEFAULTS_HPP', '#define WEBCPP_CRYPTO_DETAIL_DEFAULTS_HPP',
           '', '#include <webcpp/crypto/config.hpp>', '',
           '#include <webcpp/crypto/detail/capabilities.hpp>', '',
           'namespace webcpp::crypto {', '',
           '/**',
           ' * The default backend of `Family` on the target being compiled, as its `type`.',
           ' *',
           ' * One per family and target, chosen by the target alone whatever the program links,',
           ' * for the reason doc/tables/crypto.json gives (the guide\'s "The default backend per',
           ' * target"). A family without a default has no `type`; a program names any other',
           ' * backend in the type.',
           ' *',
           ' * @tparam Family A family tag of `families`.',
           ' */',
           'template <class Family>', 'struct default_backend_of {};', '',
           '// Each family\'s default, on the targets where it is that backend.',
           '// clang-format off']
    for family in data['families']:
        groups: List[Tuple[str, List[str]]] = []
        for target in data['targets']:
            backend = default_on(family, target)
            if backend is None:
                continue
            for chosen, targets in groups:
                if chosen == backend:
                    targets.append(target)
                    break
            else:
                groups.append((backend, [target]))
        if not groups:
            continue
        conditional = len(groups) > 1 or len(groups[0][1]) < len(data['targets'])
        for index, (backend, targets) in enumerate(groups):
            title = data['backends'][backend]['title']
            if conditional:
                out.append(opening(targets, index == 0))
            out += doc_comment(f'Defined where {title} is the default of {family["title"]}.')
            out.append(f'#define WEBCPP_CRYPTO_DETAIL_DEFAULT_{family["name"].upper()}_'
                       f'{backend.upper()} 1')
            out += doc_comment(f'The default of {family["title"]} on {", ".join(targets)}: '
                               f'{title}.')
            out += ['template <>', f'struct default_backend_of<families::{family["name"]}> {{',
                    f'    /** `backends::{backend}`. */', f'    using type = backends::{backend};',
                    '};']
        if conditional:
            out.append('#endif')
    out += ['// clang-format on', '',
            '/**',
            ' * The default backend of `Family` on the target being compiled (see',
            ' * @ref default_backend_of).',
            ' *',
            ' * @tparam Family A family tag of `families` that has a default.',
            ' */',
            'template <class Family>',
            'using default_backend_t = default_backend_of<Family>::type;', '']
    if any(family['name'] == 'gcm' for family in data['families']):
        out += ['/**',
                ' * The default backend of AES-GCM, version 0.1\'s name, which `aes128_gcm` and',
                ' * `aes256_gcm` take: natively OpenSSL, on WebAssembly BearSSL.',
                ' *',
                ' * The AES block cipher has a default of its own,',
                ' * `default_backend_t<families::aes_block>`, which `aes256<>` names.',
                ' *',
                ' * @see "The default backend per target", in the guide.',
                ' */',
                'using default_backend = default_backend_t<families::gcm>;', '']
    out += ['}  // namespace webcpp::crypto', '',
            '#endif  // WEBCPP_CRYPTO_DETAIL_DEFAULTS_HPP', '']
    return '\n'.join(out)


def capabilities_test(data: Data) -> str:
    """test/capabilities_test.cpp: `supports_v` of every cell on the target being compiled, each
    present cell made through its family's own type where its backend is linked (a family of
    free functions, whose names give no `type`, has none to make), and each family's refusal
    parsed."""
    tags = tags_of(data)
    headers = sorted({family['header'] for family in data['families']}
                     | {'<webcpp/crypto/supports.hpp>', '<webcpp/test/exit_status.hpp>',
                        '<webcpp/crypto/detail/backend/concepts.hpp>',
                        '<webcpp/crypto/detail/capabilities.hpp>',
                        '<webcpp/crypto/detail/engines.hpp>'})
    out = ['// What doc/tables/crypto.json says of each cell of the capability table, on the',
           '// target being compiled: supports_v of each algorithm on each backend, true on the',
           '// cell\'s targets alone; each present cell made, where its backend is linked, through',
           '// the type a program names, which names its family and its algorithm as the table',
           '// does; and each family\'s refusal, parsed.', '']
    out += [f'#include {header}' for header in headers] + ['']
    for backend in tags:
        out += [f'#ifdef WEBCPP_CRYPTO_HAS_{backend.upper()}',
                f'#include {data["backends"][backend]["header"]}', '#endif']
    out += ['', '#include "support/capabilities.hpp"', '',
            '#include <boost/core/lightweight_test.hpp>', '', '#include <cstddef>', '']
    out += engines_check(data)
    out += ['namespace {', '',
            'namespace crypto = webcpp::crypto;',
            'namespace backends = webcpp::crypto::backends;',
            'namespace families = webcpp::crypto::families;']
    if any(entry['name'] != family['name'] for family in data['families']
           for entry in family['names']):
        out.append('namespace tags = webcpp::crypto::tags;')
    out += ['', '/** An algorithm of `Family` named `Name`, as `supports_v` reads one. */',
            'template <class Family, class Name>', 'struct algorithm {',
            '    /** The family. */', '    using family_type = Family;',
            '    /** The algorithm. */', '    using name_type = Name;', '};']
    for family in data['families']:
        out += ['', f'/** The refusals of {family["title"]}, parsed: nothing instantiates it. */',
                'template <class Backend>', f'struct refuses_{family["name"]} {{',
                f'    WEBCPP_CRYPTO_DETAIL_REFUSE_{family["name"].upper()}(Backend);', '};']
    out += ['', '}  // namespace', '', '// clang-format off']
    made: List[str] = []
    for family in data['families']:
        for backend in tags:
            present = backend in family['backends']
            targets = cell_targets(data, family, backend) if present else []
            out.append(f'// {family["title"]} on {backend}: {", ".join(targets) or "none"}.')
            if not present:
                out += capability_cells(family, backend, targets)
            for entry in family['names']:
                tag = tag_of(family, entry['name'])
                trait = (f'crypto::supports_v<algorithm<families::{family["name"]}, {tag}>, '
                         f'backends::{backend}>')
                if not present or entry['name'] not in cell_algorithms(family, backend):
                    out.append(f'static_assert(!{trait});')
                    continue
                out += [opening(targets), f'static_assert({trait});', '#else',
                        f'static_assert(!{trait});', '#endif']
                if 'type' not in entry:
                    # A family of free functions names no type a program makes.
                    continue
                algorithm = program_type(data, entry['type'], backend)
                made += [f'#if ({condition(targets)}) && defined(WEBCPP_CRYPTO_HAS_'
                         f'{backend.upper()})',
                         f'    BOOST_TEST((webcpp::test::made<{algorithm}, '
                         f'families::{family["name"]}, {tag}, backends::{backend}>()));',
                         '#endif']
            # A present cell's capabilities follow all of its names, whatever their order.
            if present:
                out += capability_cells(family, backend, targets)
    for backend in tags:
        for trait, _ in SECRET_KEY_TRAITS:
            value = '' if trait_of(data, backend, trait) else '!'
            out.append(f'static_assert({value}crypto::{trait}_v<backends::{backend}>);')
    # One check per cell, each a BOOST_TEST, which clang-tidy counts as a branch: main grows
    # with the table, so its complexity is the table's and not a function to split.
    out += ['// clang-format on', '',
            '// NOLINTNEXTLINE(readability-function-cognitive-complexity): one check per cell',
            'int main() {', '    // clang-format off']
    out += made
    out += ['    // clang-format on',
            '    return webcpp::test::exit_status(boost::report_errors());', '}', '']
    return '\n'.join(out)


def capability_cells(family: Data, backend: str, targets: List[str]) -> List[str]:
    """The test's lines that assert `supports_capability_v` of each capability of a family on a
    backend: true on the cell's targets where its cell lists it, false elsewhere."""
    out: List[str] = []
    listed = family['backends'].get(backend, {}).get('capabilities', [])
    for capability in family['capabilities']:
        trait = (f'crypto::supports_capability_v<crypto::capabilities::{capability["name"]}, '
                 f'backends::{backend}>')
        if capability['name'] not in listed:
            out.append(f'static_assert(!{trait});')
            continue
        out += [opening(targets), f'static_assert({trait});', '#else',
                f'static_assert(!{trait});', '#endif']
    return out


def engines_check(data: Data) -> List[str]:
    """The test's two-way check of the table against the engines (design D5, R7), over
    `detail::shipped_backends`, on each backend the target links: a capability's cell is present
    exactly where each of its engines is a specialisation (`specialized_engine_v`, which never
    instantiates a refusing primary) that meets its concept; and the backend's traits agree with
    its engines: none that exports no secret keys has an engine meeting an export concept, none
    that imports none one meeting an import concept, and a family's key that one may import or
    export has its import, or export, wherever it has its public key, or import."""
    out = ['namespace webcpp::crypto::detail::capability_check {', '', 'namespace {', '',
           '// Per capability: whether an engine meets its concept, asked only of a marked',
           '// engine (the primary false, the specialisation for a marked one reads the',
           '// concept), and how many of its engines on a backend do, one engine a line. The',
           '// formatter is off: an engine\'s type name, which the generator writes whole, makes',
           '// lines it cannot break.',
           '// clang-format off', '']
    for family in data['families']:
        for capability in family['capabilities']:
            name = capability['name']
            concept = concept_of(capability)
            engines = [engine.replace('{backend}', 'Backend') for engine in capability['engines']]
            arguments = ''.join(', ' + argument.replace('{backend}', 'Backend')
                                for argument in capability.get('arguments', []))
            out += doc_comment(f'Whether `Engine`, of `Backend`, is marked and meets '
                               f'`backend::{concept}`, for the capability `{name}`.')
            out += ['template <class Backend, class Engine, bool Marked = '
                    'specialized_engine_v<Engine>>',
                    f'constexpr bool meets_{name} = false;',
                    '/** A marked engine: its concept. */',
                    'template <class Backend, class Engine>',
                    f'constexpr bool meets_{name}<Backend, Engine, true> = '
                    f'backend::{concept}<Engine{arguments}>;', '']
            counted = ' +\n           '.join(f'(meets_{name}<Backend, {engine}> ? 1U : 0U)'
                                             for engine in engines)
            out += doc_comment(f'How many engines of the capability `{name}` on `Backend` are '
                               f'marked and meet `backend::{concept}`.')
            out += ['template <class Backend>', f'constexpr std::size_t {name}() {{',
                    f'    return {counted};', '}', '']
    out += ['// clang-format on', '']
    out += ['/**', ' * The table against `Backend`\'s engines, where the target links it: each',
            ' * assertion instantiates with the class, which the fold below does.', ' *',
            ' * @tparam Backend A backend tag of `detail::shipped_backends`.', ' */',
            'template <class Backend>', 'struct table_meets_engines {', '    // clang-format off']
    for family in data['families']:
        for capability in family['capabilities']:
            name = capability['name']
            count = len(capability['engines'])
            out += [f'    static_assert(!linked<Backend> || {name}<Backend>() ==',
                    f'                      (capability_supported<capabilities::{name}, Backend> '
                    f'? {count}U : 0U),',
                    f'                  "crypto.json\'s cell {name} disagrees with this backend\'s '
                    'engines: it is present exactly where each engine is specialised and meets '
                    f'backend::{concept_of(capability)} (design D5)");']
    for trait, kind in SECRET_KEY_TRAITS:
        governed = [capability['name'] for family in data['families']
                    for capability in family['capabilities'] if capability['kind'] == kind]
        total = ' + '.join(f'{name}<Backend>()' for name in governed)
        out += [f'    static_assert(!linked<Backend> || {trait}_v<Backend> ||',
                f'                      ({total}) == 0U,',
                f'                  "a backend whose {trait}_v is false has an engine that meets '
                f'a {kind} concept");']
        # What the trait, true, asks of each family's key: its import where it has its public
        # key, its exports where it has its import.
        given, wanted = ('import', 'export') if kind == 'export' else ('public', 'import')
        for family in data['families']:
            first = [c['name'] for c in family['capabilities'] if c['kind'] == given]
            then = [c for c in family['capabilities'] if c['kind'] == wanted]
            if not first or not then:
                continue
            needed = ' && '.join(f'{c["name"]}<Backend>() == {len(c["engines"])}U' for c in then)
            out += [f'    static_assert(!linked<Backend> || !{trait}_v<Backend> ||',
                    f'                      {first[0]}<Backend>() == 0U || ({needed}),',
                    f'                  "a backend whose {trait}_v is true lacks '
                    f'{family["title"]}\'s {wanted}, which its {given} asks");']
    out += ['    // clang-format on', '',
            '    /** Read by the fold below, which instantiates the class. */',
            '    static constexpr bool checked = true;', '};', '',
            '/**', ' * Checks the table against each shipped backend\'s engines.', ' *',
            ' * @tparam Backends The backends of `detail::shipped_backends`.', ' * @return True.',
            ' */', 'template <class... Backends>',
            'constexpr bool every_backend_checked(backend_list<Backends...> /*backends*/) {',
            '    return (table_meets_engines<Backends>::checked && ...);', '}', '',
            'static_assert(every_backend_checked(shipped_backends{}));', '',
            '}  // namespace', '',
            '}  // namespace webcpp::crypto::detail::capability_check', '']
    return out


def stale(files: Dict[Path, str]) -> List[Path]:
    """The files that differ from what generate.py writes, or that do not exist."""
    return sorted(path for path, text in files.items()
                  if not path.is_file() or path.read_text(encoding='utf-8') != text)


# A namespace table's column named by its names of code, then its plain name.
NAMED_COLUMN = re.compile(r'^((?:`[^`]+`(?:, )?)+): (.+)$')


def figure(value: float) -> str:
    """A median in microseconds to three significant figures, never in exponent form."""
    text = f'{value:.3g}'
    if 'e' in text:
        text = f'{value:.6f}'.rstrip('0').rstrip('.')
    return text


def speed_of(data: Data, family: str, performance: Data) -> str:
    """A comparison table's speed: per operation the family's measurements per target and
    backend, the median of doc/performance.json to three significant figures, dated and named by
    its machine, said to be under load where the machine was and provisional where the data is
    marked so (bench/collect.py --provisional), linked to the page that holds the
    spread; not measured yet where it holds none. A backend crypto.json does not list is a
    fault."""
    cases = [case for case in performance.get('cases', []) if case['family'] == family]
    if not cases:
        return NOT_MEASURED
    order = backend_order(data)
    for case in cases:
        if case['backend'] not in order:
            raise Fault(f'{PERFORMANCE} names the backend {case["backend"]}, which crypto.json '
                        'does not list')
    operations: List[str] = []
    for case in cases:
        if case['operation'] not in operations:
            operations.append(case['operation'])
    parts: List[str] = []
    for operation in operations:
        targets: List[str] = []
        for target in data['targets']:
            here = sorted((case for case in cases
                           if case['operation'] == operation and case['target'] == target),
                          key=lambda case: order.index(case['backend']))
            if here:
                targets.append(f'{target}, ' + ', '.join(
                    f'{data["backends"][case["backend"]]["title"]} {figure(case["median_us"])} µs'
                    for case in here))
        parts.append(f'{operation}: ' + '; '.join(targets))
    machine = performance['machine']
    loads = performance.get('load_average_before_after', [])
    loaded = ', under load: read the spread' if loads and 'cores' in machine and max(
        load[0] for load in loads) > machine['cores'] / 2 else ''
    provisional = ', provisional' if performance.get('provisional') else ''
    return (f'{"; ".join(parts)} ({performance["date"]}, {machine["cpu"]}{loaded}{provisional}; '
            '<<crypto-performance>>)')


def and_list(words: List[str]) -> str:
    """Words as a sentence lists them: a, b and c."""
    return words[0] if len(words) == 1 else f'{", ".join(words[:-1])} and {words[-1]}'


def finders(entry: Data, target: str) -> Optional[List[str]]:
    """The checkers a family's backend gives its finding on a target to: the one name, or the list
    of names, `constant_time_checker` has for that target; None where it has none, the finding
    then being every checker's of the target."""
    named = entry.get('constant_time_checker', {}).get(target)
    if named is None:
        return None
    return [named] if isinstance(named, str) else list(named)


def checker_note(entry: Data, checker: str) -> Optional[str]:
    """The note a family's backend gives one checker of its lane: its `lane_note` of that checker,
    where the note is per checker (an object); None otherwise."""
    note = entry.get('lane_note')
    return note.get(checker) if isinstance(note, dict) else None


def with_note(title: str, note: Optional[str], names_with: Any) -> str:
    """A checker's title with a note of its own: inside the title's closing parenthesis, where it
    has one, as in memcheck (Linux; note), otherwise after it in parentheses."""
    if note is None:
        return title
    if title.endswith(')'):
        return f'{title[:-1]}; {names_with(note)})'
    return f'{title} ({names_with(note)})'


def lane_text(data: Data, family: Data, cite_with: Any, names_with: Any = None) -> str:
    """What the constant-time lane covers of a family, per backend and target, from crypto.json's
    `lane` of each backend: the checkers on each target, then nothing found, or the family's
    measured `constant_time` there, given to the checkers `constant_time_checker` names, the others
    nothing found; a checker of `unjudged_checkers`, which prints and judges nothing, after them,
    with no result of its own; not measured yet on the targets the lane does not run; a
    backend's `lane_note` beside its name, or, a note of one checker, beside that checker's.
    Names between backticks are written by names_with, inline code by default; llms.txt keeps the
    backticks."""
    names_with = names_with or marked
    printing_only = data.get('unjudged_checkers', [])
    sentences: List[str] = []
    for backend, entry in family['backends'].items():
        title = data['backends'][backend]['title']
        if isinstance(entry.get('lane_note'), str):
            title += f' ({names_with(entry["lane_note"])})'
        lane = entry.get('lane', {})
        found = entry.get('constant_time', {})
        pieces: List[str] = []

        def titled(names: List[str]) -> str:
            return and_list([
                with_note(data['checkers'][name], checker_note(entry, name), names_with)
                for name in names])
        for target in data['targets']:
            if target in lane:
                # A checker that prints and judges nothing finds nothing: it follows the others,
                # and alone it has no result.
                unjudged = [name for name in lane[target] if name in printing_only]
                judging = [name for name in lane[target] if name not in unjudged]
                also = f', and {titled(unjudged)}' if unjudged else ''
                if not judging:
                    result = f': {cite_with(data, found[target])}' if target in found else ''
                    pieces.append(f'{target}, {titled(unjudged)}{result}')
                    continue
                found_by = finders(entry, target)
                others = [name for name in judging if name not in (found_by or [])]
                if target in found and found_by is not None and others:
                    # A finding of some checkers is theirs: the others found nothing.
                    pieces.append(f'{target}, {titled(others)}, nothing found, and '
                                  f'{titled(found_by)}: {cite_with(data, found[target])}{also}')
                    continue
                result = (f': {cite_with(data, found[target])}' if target in found
                          else ', nothing found')
                pieces.append(f'{target}, {titled(judging)}{result}{also}')
        rest = [target for target in cell_targets(data, family, backend) if target not in lane]
        if rest and pieces:
            pieces.append(f'not measured yet on {", ".join(rest)}')
        elif not pieces:
            pieces.append(NOT_MEASURED)
        sentences.append(f'{title}: {"; ".join(pieces)}')
    return '. '.join(sentences)


def constant_time_of(data: Data, family: str) -> str:
    """A comparison table's measured constant time: lane_text, linked to the lane's section, its
    bars escaped, as a finding's |t| would otherwise end the cell."""
    return (f'{cell(lane_text(data, family_of(data, family), cite))} '
            '(<<crypto-backends-constant-time>>)')


def measured_cell(data: Data, text: str, performance: Data) -> str:
    """A cell with its {speed:<family>} and {constant_time:<family>} written from the data."""
    def write(match: 're.Match[str]') -> str:
        kind, family = match.groups()
        if not any(entry['name'] == family for entry in data.get('families', [])):
            raise Fault(f'crypto.json: a comparison table names the family {family}, which '
                        'crypto.json does not list')
        if kind == 'speed':
            return speed_of(data, family, performance)
        return constant_time_of(data, family)
    return MEASURED.sub(write, text)


def namespace_page(data: Data, namespace: str, performance: Data) -> str:
    """A namespace's comparison table: a column per name it holds, a row per question asked of
    each, the question in the row's first cell, so that the many questions stack down the page
    rather than across it. A cell of a column the namespace lists as `cited`, a fact about the
    world, holds a source or begins with "none"; a measured cell is written from the data."""
    entry = data['namespaces'][namespace]
    for row in entry['rows']:
        for column in entry.get('cited', []):
            text = row[entry['columns'].index(column)]
            if not SOURCE.search(text) and not text.startswith('none'):
                raise Fault(f'crypto.json: the {namespace} table\'s row {row[0]} states '
                            f'"{column}" without a source: cite one, {{<source>}}, or begin it '
                            'with "none"')
    parts = entry.get('parts', [{'title': '', 'rows': list(range(len(entry['rows'])))}])
    held = sorted(index for part in parts for index in part['rows'])
    if held != list(range(len(entry['rows']))):
        raise Fault(f"crypto.json: the {namespace} table's parts hold its rows "
                    f"{', '.join(str(index) for index in held)} once each, not 0 to "
                    f"{len(entry['rows']) - 1}")
    tables: List[str] = []
    for part in parts:
        title = f'.{part["title"]}\n' if part['title'] else ''
        tables.append(title + comparison_table(data, entry, [entry['rows'][index]
                                                             for index in part['rows']],
                                               performance))
    return '\n'.join(tables)


def comparison_table(data: Data, entry: Data, chosen: List[List[str]], performance: Data) -> str:
    """A comparison table of the rows chosen, a column per name."""
    # A column named "`gcm`, `aes128_gcm`: AES-GCM" is headed by its plain name, AES-GCM, and
    # its names of code go to a row of their own: a phone's style labels each stacked cell with
    # its column's header as plain text, which would show the names of code as prose.
    headers: List[str] = []
    named: List[str] = []
    for row in chosen:
        found = NAMED_COLUMN.match(row[0])
        headers.append(found.group(2) if found else row[0])
        named.append(found.group(1) if found else '')
    columns = [entry['columns'][0]] + headers
    rows = [[entry['columns'][index]]
            + [cite(data, measured_cell(data, row[index], performance)) for row in chosen]
            for index in range(1, len(entry['columns']))]
    if any(named):
        rows.insert(0, ['Names'] + named)
    widths = ','.join(['2h'] + ['5'] * len(chosen))
    return table(columns, rows, f'cols="{widths}",')


def api_backends(data: Data, matrix: Matrix, operation: Data) -> str:
    """The backends that implement an operation, with their targets and Jamfile lines."""
    rows: List[List[str]] = []
    for backend in matrix.backends_of(operation['id']):
        facts = data['backends'][backend]
        # No backend has no header of its own: the operation's own header is the one to include.
        header = operation['header'] if backend == 'none' else facts['header']
        rows.append([facts['title'], code(facts['jamfile']), names(header),
                     matrix.describe(operation['id'], backend)])
    text = (f'The backends of {names(operation["api"])}, from the test programs that run it:\n\n'
            + table(['Backend', 'Jamfile', 'Header', 'Targets'], rows, 'cols="1,2,2,4",'))
    name = operation.get('family')
    if name is not None and not runs_on_no_backend(matrix, operation):
        family = family_of(data, name)
        defaults = [[target_label(data, entry), default_title(data, entry)]
                    for entry in family['default']]
        if 'default' in operation:
            lead = (f'{marked(operation["default"])} The default per target, whatever the '
                    'program links,')
        else:
            lead = ('A call that names no backend takes the family\'s default on each target, '
                    'whatever the program links,')
        text += (f'\n{lead} as <<crypto-backends-defaults>> gives it with its reasons and '
                 'tests:\n\n' + table(['Target', 'Default'], defaults, 'cols="1,1",'))
    return text


def matrix_page(data: Data, matrix: Matrix) -> str:
    """Each operation with each backend that implements or refuses it, then operations x
    targets."""
    rows: List[List[str]] = []
    for operation in data['operations']:
        for backend in matrix.backends_of(operation['id']):
            rows.append([names(operation['api']), data['backends'][backend]['title'],
                         matrix.targets(operation['id'], backend),
                         matrix.tests(operation['id'], backend)])
    text = table(['Operation', 'Backend', 'Targets', 'Tested by'], rows, 'cols="3,2,3,3",')
    by_target: List[List[str]] = []
    for operation in data['operations']:
        row = [names(operation['api'])]
        for target in data['targets']:
            titles = [data['backends'][backend]['title'] for backend in backend_order(data)
                      if target in matrix.supported.get((operation['id'], backend), [])]
            row.append(', '.join(titles) if titles else 'none')
        by_target.append(row)
    text += '\nThe same, by target: the backends each operation runs on.\n\n'
    text += table(['Operation'] + data['targets'], by_target)
    return text


def capabilities_page(data: Data) -> str:
    """The catalogue (design D4) as a program asks it: each family's capabilities, the family's
    title spanning its rows, each with its tag of `capabilities`, its kind, what it gives and the
    backends whose cell has it, with their targets where fewer than the backend's own."""
    lines = ['[cols="2h,3,1,4,3",options="header"]', '|===',
             '|Family |Capability |Kind |What it gives |Backends']
    for family in data['families']:
        capabilities = family['capabilities']
        for index, capability in enumerate(capabilities):
            having: List[str] = []
            for backend in backend_order(data):
                cells = family['backends'].get(backend)
                if cells is None or capability['name'] not in cells['capabilities']:
                    continue
                title = data['backends'][backend]['title']
                targets = cell_targets(data, family, backend)
                if targets != [target for target in data['targets']
                               if target in data['backends'][backend]['targets']]:
                    title += f" ({', '.join(targets)})"
                having.append(title)
            lines.append('')
            if index == 0:
                span = f'.{len(capabilities)}+' if len(capabilities) > 1 else ''
                lines.append(f"{span}|{cell(family['title'])}")
            lines.extend([f"|{code(capability['name'])}", f"|{capability['kind']}",
                          f"|{cell(marked(capability['text']))}",
                          f"|{', '.join(having) if having else 'none yet'}"])
    lines.append('|===')
    return '\n'.join(lines) + '\n'


def secret_key_traits_page(data: Data) -> str:
    """Each tag of `backends` with its secret-key traits (design D3's and D6's amendments):
    whether a secret key's bytes leave it and whether they enter it."""
    traits: List[List[str]] = []
    for backend in tags_of(data):
        traits.append([data['backends'][backend]['title'],
                       'yes' if trait_of(data, backend, 'exports_secret_keys') else 'no',
                       'yes' if trait_of(data, backend, 'imports_secret_keys') else 'no'])
    return table(['Backend', 'Secret keys leave it (`exports_secret_keys_v`)',
                  'Secret keys enter it (`imports_secret_keys_v`)'], traits)


def facts_page(data: Data, matrix: Matrix) -> str:
    """Each backend: how a program names it, its Jamfile line, header and targets; then what it
    is, its library, licence, own API and allocation. Two tables, each as wide as the page."""
    named: List[List[str]] = []
    rows: List[List[str]] = []
    suites: List[str] = []
    for backend in libraries(data):
        facts = data['backends'][backend]
        # A backend without a tested cell yet shows the targets its row declares, so that the
        # cell is never blank.
        targets = ', '.join(matrix.targets_of(backend)) or \
            ', '.join(facts['targets']) + ' (no operation yet)'
        named.append([facts['title'], code(facts['jamfile']), names(facts['header']), targets])
        rows.append([facts['title'], marked(facts['library']), facts['licence'],
                     marked(facts['own_api']), marked(cite(data, facts['allocation']))])
        if 'own_suite' in facts:
            suite = facts['own_suite']
            suites.append(f"{facts['title']}'s own test suite runs in {marked(suite['lane'])}: "
                          + ', '.join(code(name) for name in suite['programs']) + '.\n')
    return (table(['Backend', 'Jamfile', 'Header', 'Targets'], named, 'cols="1,2,3,2",')
            + '\nThe library behind each, and what it costs a program:\n\n'
            + table(['Backend', 'Library', 'Licence', 'Its own API, reachable', 'Allocation'],
                    rows, 'cols="1,2,1,2,3",')
            + ''.join(f'\n{suite}' for suite in suites))


def family_of(data: Data, name: str) -> Data:
    """The family of crypto.json named name."""
    for family in data['families']:
        if family['name'] == name:
            return family
    raise Fault(f'crypto.json names the family {name}, which it does not list')


def target_label(data: Data, entry: Data) -> str:
    """The targets of a default, and its compilers where it is some compilers' alone."""
    compilers = ' and '.join(data['compilers'][name] for name in entry.get('compilers', []))
    return ', '.join(entry['targets']) + (f', {compilers}' if compilers else '')


def default_title(data: Data, entry: Data) -> str:
    """The default backend's title, or none."""
    return data['backends'][entry['backend']]['title'] if entry['backend'] else 'none'


def defaults_page(data: Data) -> str:
    """The default backend of each family per target, whatever the program links, each with its
    reason and the tests that fix it (check_families has checked that they run there)."""
    rows: List[List[str]] = []
    for family in data['families']:
        for entry in family['default']:
            rows.append([family['title'], target_label(data, entry), default_title(data, entry),
                         cite(data, entry['why']),
                         ', '.join(code(name) for name in entry['tests'])])
    return table(['Family', 'Target', 'Default', 'Why', 'Tested by'], rows,
                 'cols="2,2,2,6,3",')


def constant_time_notes(data: Data) -> str:
    """What a family's backend measured on a target where it differs from the backend's design,
    crypto.json's per-target `constant_time` of a family, as a list after the table; nothing
    where no family states one."""
    notes: List[str] = []
    for family in data['families']:
        for backend, entry in family['backends'].items():
            for target, why in entry.get('constant_time', {}).items():
                notes.append(f"* {family['title']} on {data['backends'][backend]['title']}, "
                             f'{target}: {marked(cite(data, why))}')
    if not notes:
        return ''
    return ("\nMeasured where a family differs from its backend's design:\n\n"
            + '\n'.join(notes) + '\n')


def lane_cell(data: Data, backend: str, target: str) -> str:
    """The constant-time page's cell of a backend on a target: per checker of the lane, the
    families (and the backend's own `lane_paths`) it runs there, those with a measured finding
    marked; not measured yet where the lane runs none."""
    # Per checker, each family's title, its notes of that checker, and whether it measured
    # differently there; the backend's own paths have neither.
    by_checker: Dict[str, List[Tuple[str, List[str], bool]]] = {}
    for family in data.get('families', []):
        entry = family['backends'].get(backend, {})
        for checker in entry.get('lane', {}).get(target, []):
            note = entry.get('lane_note')
            notes = [marked(note)] if isinstance(note, str) else (
                [marked(note[checker])] if isinstance(note, dict) and checker in note else [])
            # A finding marks the checkers that measured it, where crypto.json names them
            # (`constant_time_checker`), otherwise every checker of the target.
            found_by = finders(entry, target) or [checker]
            by_checker.setdefault(checker, []).append(
                (family['title'], notes,
                 target in entry.get('constant_time', {}) and checker in found_by))
    for path in data['backends'][backend].get('lane_paths', []):
        for checker in path['lane'].get(target, []):
            by_checker.setdefault(checker, []).append((marked(path['what']), [], False))
    if not by_checker:
        return NOT_MEASURED

    def listed(items: List[Tuple[str, List[str], bool]]) -> str:
        # A finding's note names its family where the checker lists several, so that it reads as
        # that family's alone, and not where the family is the only one.
        written: List[str] = []
        for title, notes, differs in items:
            if differs:
                notes = notes + ['measured differently, below' if len(items) == 1
                                 else f'{title} measured differently, below']
            written.append(title + (f' ({"; ".join(notes)})' if notes else ''))
        return ', '.join(written)

    return '; '.join(f'{title}: {listed(by_checker[name])}'
                     for name, title in data['checkers'].items() if name in by_checker)


def constant_time_page(data: Data) -> str:
    """Constant time per backend: by its library's design, and per target what the lane runs,
    from the same `lane` entries as the comparison tables, each cell's bars escaped, as a
    finding's or a note's |t| would otherwise end the cell."""
    rows: List[List[str]] = []
    for backend in libraries(data):
        facts = data['backends'][backend]
        sources = ''.join(f'; {{{source}}}' for source in facts['constant_time_sources'])
        rows.append([facts['title'], cell(marked(cite(data, facts['constant_time'] + sources)))]
                    + [cell(lane_cell(data, backend, target)) for target in data['targets']])
    return table(['Backend', 'By design'] + [f'Measured, {target}' for target in data['targets']],
                 rows) + constant_time_notes(data)


def digest_of(sizes: Data) -> str:
    """The SHA-256 of sizes without its digest, as generate.py --sizes writes it."""
    rest = {key: value for key, value in sizes.items() if key != 'digest'}
    return hashlib.sha256(json.dumps(rest, sort_keys=True).encode('utf-8')).hexdigest()


def imported(tables: List[Data]) -> Data:
    """doc/tables/sizes.json from the tables the lane sizes wrote (webcpp.program-sizes's
    <name>.sizes.json, one per table and target), each dated by its build: a table not built at
    variant=release, one of no program, and a program two tables measure on one target are
    refused."""
    seen: Dict[Tuple[str, str], int] = {}
    for index, sized in enumerate(tables):
        lacking = [key for key in TABLE_KEYS if key not in sized]
        if lacking:
            raise Fault(f'a table of the lane sizes lacks {", ".join(lacking)}: run the lane '
                        'again, whose tools/variants/variants.py writes them')
        variant = sized.get('variant')
        if variant != RELEASE:
            raise Fault(f'a size table is built only from release builds, not variant={variant}: '
                        'the lane sizes builds its tables at variant=release')
        if not sized.get('programs'):
            raise Fault(f'a table of the lane sizes on {sized.get("target")} holds no program')
        for row in sized['programs']:
            key = (row['program'], sized['target'])
            if seen.setdefault(key, index) != index and row['program'] != sized['baseline']:
                raise Fault(f'the lane\'s tables measure {key[0]} on {key[1]} twice')
    ordered = sorted(tables, key=lambda t: (t['target'], t['programs'][-1]['program']))
    out: Data = {'about': SIZES_ABOUT, 'tables': ordered}
    out['digest'] = digest_of(out)
    return out


def sized_on(sizes: Data, program: str, target: str) -> Optional[Tuple[int, int, int, int]]:
    """What program measured on target: its raw and gzip -9n bytes, and their excess over the
    baseline, summed over its files (on emscripten its .wasm and its .js); None where no table of
    target holds it."""
    rows = [row for sized in sizes['tables'] if sized['target'] == target
            for row in sized['programs'] if row['program'] == program]
    if not rows:
        return None
    files = {row['file']: row for row in rows}
    return (sum(row['bytes'] for row in files.values()),
            sum(row['gzip'] for row in files.values()),
            sum(row['over_baseline'] for row in files.values()),
            sum(row['gzip_over_baseline'] for row in files.values()))


def size_rows(data: Data) -> List[Tuple[str, Data, str, str]]:
    """The rows of the size matrix after the baseline's, in crypto.json's order: per cell of a
    family, (family, backend), the program <family>_<backend> of the family's fixed operation,
    `measured`, then one <family>_<backend>_<operation> per entry of its `sized_operations`.
    Each is (program, family, backend, the operation's text), a cell's own `measured` and
    `sized_operations` replacing the family's texts where it measures another operation. A family
    without `measured`, a cell's text that is no text or that names an operation the family does
    not size, and two rows of one program name are faults."""
    rows: List[Tuple[str, Data, str, str]] = []
    for family in data['families']:
        if not isinstance(family.get('measured'), str):
            raise Fault(f'crypto.json: the family {family["name"]} has no measured, the text of '
                        'the fixed operation its sized programs call (test/sizes/Jamfile)')
        operations = family.get('sized_operations', {})
        if not isinstance(operations, dict) or not all(
                isinstance(text, str) for text in operations.values()):
            raise Fault(f'crypto.json: the family {family["name"]}\'s sized_operations is not an '
                        'object of operation names and their texts')
        for backend, entry in family['backends'].items():
            # A cell that refuses the family's fixed operation measures another, which it names
            # (the browser's P-256 signs a message: WebCrypto has no prehashed form).
            measured = entry.get('measured', family['measured'])
            if not isinstance(measured, str):
                raise Fault(f'crypto.json: the cell {family["name"]} on {backend} has a measured '
                            'that is no text')
            own = entry.get('sized_operations', {})
            unknown = [operation for operation in own if operation not in operations]
            if unknown:
                raise Fault(f'crypto.json: the cell {family["name"]} on {backend} names the sized '
                            f'operation {unknown[0]}, which the family does not size')
            cell = f'{family["name"]}_{backend}'
            rows.append((cell, family, backend, measured))
            for operation, text in operations.items():
                rows.append((f'{cell}_{operation}', family, backend, own.get(operation, text)))
    names = [row[0] for row in rows]
    for name in names:
        if names.count(name) > 1 or name == 'baseline':
            raise Fault(f'crypto.json: two rows of the size matrix are the program {name}')
    return rows


def sizes_lead(data: Data, sizes: Data) -> str:
    """The sentence above the size matrix: when the lane measured it and, per target, with what
    and which file; natively the host and the executable's format."""
    dates = sorted({sized['date'] for sized in sizes['tables']})
    when = ' to '.join(dict.fromkeys([dates[0], dates[-1]])) if dates else 'no date yet'
    parts = []
    for target in data['targets']:
        found = [sized for sized in sizes['tables'] if sized['target'] == target]
        if not found:
            continue
        sized = found[0]
        if target == 'native':
            what = (f'on {sized["host"]}, the {sized["format"]} executable stripped, whose '
                    'segments are page-aligned: a small cell can add fewer raw bytes than its '
                    'code, which its gzip -9n bytes show better')
        elif target == 'emscripten':
            what = 'the .wasm and its .js'
        else:
            what = 'the .wasm'
        parts.append(f'{target}, {sized["toolset"]} {what}' if target == 'native'
                     else f'{target}, {sized["toolset"]}, {what}')
    return (f'The lane sizes measured on {when}, at variant=release: '
            f'{"; ".join(parts) or "no target yet"}.\n\n')


def sizes_page(data: Data, sizes: Data) -> str:
    """The size matrix: per row of size_rows, what its program of test/sizes adds to the
    baseline on each target, raw and gzip -9n, as the lane sizes measured it from release builds
    (doc/tables/sizes.json); not measured yet where the lane has not built it, and not on this
    target where the backend does not have the family there. Under it, the size note of each
    backend of a row (crypto.json's backends[].size_note)."""
    if sizes.get('digest') != digest_of(sizes):
        raise Fault(f'{SIZES} is not what generate.py --sizes wrote: write it again from the '
                    'lane sizes\' tables, never by hand')
    for sized in sizes['tables']:
        lacking = [key for key in TABLE_KEYS if key not in sized]
        if lacking:
            raise Fault(f'{SIZES} holds a table that lacks {", ".join(lacking)}: run the lane '
                        'sizes again and generate.py --sizes')
        if sized.get('variant') != RELEASE:
            raise Fault(f'a size table is built only from release builds, not '
                        f'variant={sized.get("variant")}')
    matrix = size_rows(data)
    known = {'baseline'} | {row[0] for row in matrix}
    for sized in sizes['tables']:
        for row in sized['programs']:
            if row['program'] not in known:
                raise Fault(f'{SIZES} measures {row["program"]}, which is no program the lane '
                            'sizes declares: its programs are baseline, <family>_<backend> for a '
                            'cell of crypto.json\'s families, and <family>_<backend>_<operation> '
                            'for an operation of the family\'s sized_operations')
    rows: List[List[str]] = []
    base = ['The baseline: the harness of every sized program, calling nothing of crypto']
    for target in data['targets']:
        measured = sized_on(sizes, 'baseline', target)
        base.append(f'{measured[0]:,} B, gzip {measured[1]:,} B' if measured else NOT_MEASURED)
    rows.append(base)
    noted: List[str] = []
    for program, family, backend, text in matrix:
        row = [f'{family["title"]} on {data["backends"][backend]["title"]}: {text}']
        have = cell_targets(data, family, backend)
        for target in data['targets']:
            measured = sized_on(sizes, program, target)
            if target not in have:
                row.append('not on this target')
            elif measured is None:
                row.append(NOT_MEASURED)
            else:
                row.append(f'+{measured[2]:,} B, gzip +{measured[3]:,} B')
        rows.append(row)
        if backend not in noted:
            noted.append(backend)
    notes = ''.join(f'\n{data["backends"][backend]["title"]}: '
                    f'{cite(data, data["backends"][backend]["size_note"])}\n'
                    for backend in backend_order(data) if backend in noted
                    and 'size_note' in data['backends'][backend])
    return (sizes_lead(data, sizes)
            + table(['Program'] + [f'Size, {target}' for target in data['targets']], rows,
                    'cols="3,2,2,2,2",') + notes)


def ed25519_cases_page(data: Data, cases: Data) -> str:
    """The twelve Ed25519 edge cases of meta/ed25519_cases.json: a row per case, what it tests,
    then each backend's raw verdict and its verdict under `canonical`, then each outside view's,
    headed by the node and OpenSSL that gave it. A backend or an outside view the generator does
    not know, an outside view without its node and OpenSSL, a row whose length is not the cases'
    and a verdict other than accept or reject are faults."""
    columns = ['Case', 'What it tests']
    verdicts: List[List[str]] = []
    for backend in cases['backends']:
        if backend not in data['backends']:
            raise Fault(f'{ED25519_CASES} names the backend {backend}, which crypto.json does '
                        'not list')
    for backend in backend_order(data):
        rows = cases['backends'].get(backend)
        if rows is None:
            continue
        title = data['backends'][backend]['title']
        columns += [f'{title}, raw', f'{title}, canonical']
        verdicts += [rows['raw'], rows['canonical']]
    for name, view in cases['outside'].items():
        if name not in OUTSIDE_TITLES:
            raise Fault(f'{ED25519_CASES} names the outside view {name}, which generate.py does '
                        f'not know: {", ".join(OUTSIDE_TITLES)}')
        if not isinstance(view, dict) or not all(isinstance(view.get(key), str)
                                                 for key in ('node', 'openssl')):
            raise Fault(f'{ED25519_CASES}: the outside view {name} records no node and OpenSSL '
                        'versions')
        columns.append(OUTSIDE_TITLES[name].format(**view))
        verdicts.append(view.get('verdicts', []))
    for column, row in zip(columns[2:], verdicts):
        if len(row) != len(cases['cases']) or any(entry not in VERDICTS for entry in row):
            raise Fault(f'{ED25519_CASES}: the row {column} is not one verdict, accept or '
                        f'reject, per case: {row}')
    rows = [[str(index), marked(text)] + [row[index] for row in verdicts]
            for index, text in enumerate(cases['cases'])]
    widths = ','.join(['1', '5'] + ['2'] * len(verdicts))
    return table(columns, rows, f'cols="{widths}",')


# The library's one list of formats, detail::all_formats, as formats.hpp declares it: the formats
# table's columns are its formats, which crypto.json's `formats` list must name in its order.
FORMATS_HEADER = Path('include/webcpp/crypto/formats.hpp')
ALL_FORMATS = re.compile(r'using all_formats\s*=\s*codecs::format_list<(.*?)>;', re.S)
# A format of the list as formats.hpp writes it: `formats::raw_t<>`, `formats::pkcs8_t`,
# `formats::pem_t<formats::spki_t<>>`.
FORMAT_TYPE = re.compile(r'formats::([a-z0-9]+)_t(?:<>)?')
PEM_TYPE = re.compile(r'formats::pem_t<(.*)>')
# The formats a point form modifies, and the PEM of one of them (design D1): `raw(compressed)`,
# `spki(compressed)`, `pem(spki(compressed))`.
POINTED = ('raw', 'spki')
# A pair's spelling in crypto.json: a format of the list, or one with its point form.
PAIR = re.compile(r'(?P<pem>pem\()?(?P<base>[a-z0-9]+)(?:\((?P<form>[a-z0-9]+)\))?(?(pem)\))')
# RFC 7468's label of the PEM of each inner format (design D1).
PEM_LABELS = {'spki': 'PUBLIC KEY', 'pkcs8': 'PRIVATE KEY'}


def compiled_formats(header: Path) -> List[str]:
    """detail::all_formats as header (formats.hpp) declares it, each format named as crypto.json
    names it: `raw`, `spki`, `pkcs8`, `der`, `pem(spki)`, `pem(pkcs8)`. A header without the list,
    or a format the reader cannot name, is a fault."""
    found = ALL_FORMATS.search(header.read_text(encoding='utf-8'))
    if found is None:
        raise Fault(f'{header.name} declares no `using all_formats = codecs::format_list<...>;`')
    entries: List[str] = []
    depth, start = 0, 0
    text = found.group(1)
    for index, character in enumerate(text):
        depth += {'<': 1, '>': -1}.get(character, 0)
        if character == ',' and depth == 0:
            entries.append(text[start:index].strip())
            start = index + 1
    entries.append(text[start:].strip())

    def name(entry: str) -> str:
        pem = PEM_TYPE.fullmatch(entry)
        if pem:
            return f'pem({name(pem.group(1).strip())})'
        plain = FORMAT_TYPE.fullmatch(entry)
        if plain is None:
            raise Fault(f'{header.name}: detail::all_formats holds {entry}, which generate.py '
                        'cannot name')
        return plain.group(1)
    return [name(entry) for entry in entries]


def pem_size(der_size: int, label: str) -> int:
    """The characters of RFC 7468's PEM of der_size bytes under label: BEGIN's line, the base64 in
    lines of 64 characters, each ended by a line feed, and END's line."""
    characters = 4 * ((der_size + 2) // 3)
    lines = (characters + 63) // 64
    return len(f'-----BEGIN {label}-----\n') + characters + lines + len(f'-----END {label}-----\n')


def formats_page(data: Data, compiled: List[str]) -> str:
    """The table of the valid pairs (design D4), crypto.json's `formats`: a column per format of
    its `list`, which must be detail::all_formats's (compiled), each PEM beside its inner format,
    and a row per type, each cell the sizes of its pairs, the default form first, then each point
    form of `forms` (secret, or encode only, as the pair says); a PEM's size is RFC 7468's of its
    inner pair's. test/formats_table_test.cpp asserts the pairs themselves against codecs'
    concepts and crypto's check. A format of one list missing from the other, the two in another
    order, a pair of a format or a form the lists do not hold, and a PEM without its inner pair
    are faults."""
    section = data.get('formats')
    if section is None:
        raise Fault('crypto.json has no formats section, the table of detail::all_formats\'s '
                    'pairs')
    listed: List[str] = section['list']
    for name in compiled:
        if name not in listed:
            raise Fault(f'the format {name} of detail::all_formats is missing from crypto.json\'s '
                        'formats list')
    for name in listed:
        if name not in compiled:
            raise Fault(f'crypto.json\'s formats list names {name}, which detail::all_formats '
                        'does not hold')
    if listed != compiled:
        raise Fault('crypto.json\'s formats list is not in detail::all_formats\'s order: '
                    f'{", ".join(compiled)}')
    forms: List[str] = section['forms']
    columns = [name for name in listed if not name.startswith('pem(')]
    for name in listed:
        if name.startswith('pem('):
            columns.insert(columns.index(name[4:-1]) + 1, name)
    rows: List[List[str]] = []
    for entry in section['types']:
        kind = entry['type']
        cells: Dict[str, List[str]] = {column: [] for column in columns}
        ordered = []
        for spelling, pair in entry['pairs'].items():
            match = PAIR.fullmatch(spelling)
            base = match.group('base') if match else ''
            form: Optional[str] = match.group('form') if match else None
            pem = bool(match and match.group('pem'))
            column = f'pem({base})' if pem else base
            if (match is None or column not in listed or
                    (form is not None and (form not in forms or base not in POINTED))):
                raise Fault(f'crypto.json\'s formats: {kind} has the pair {spelling}, which is no '
                            'format of the list with a point form of its own')
            size = pair.get('size')
            if pem:
                inner = entry['pairs'].get(spelling[4:-1], {})
                if not isinstance(inner.get('size'), int):
                    raise Fault(f'crypto.json\'s formats: {kind} has {spelling} and no size of '
                                f'its inner pair {spelling[4:-1]}')
                size = pem_size(inner['size'], PEM_LABELS[base])
            text = str(size) if form is None else f'{code(form)} {size}'
            if pair.get('secret'):
                text += ', secret'
            if pair.get('encode_only'):
                text += ' (encode only)'
            order = 0 if form is None else 1 + forms.index(form)
            ordered.append((order, column, text))
        for _, column, text in sorted(ordered, key=lambda item: item[0]):
            cells[column].append(text)
        rows.append([code(kind)] + ['; '.join(cells[column]) or '-' for column in columns])
    return table(['Type'] + columns, rows)


def block(lines: List[str]) -> str:
    """A block of lines as they are, with no language: a Jamfile, which highlight.js does not
    know, or what a build prints."""
    return '[listing]\n----\n' + '\n'.join(lines) + '\n----'


def included(case: str, file: str, tag: str) -> str:
    """A block that includes a tagged region of a fixture's file, as the superproject tracks
    it."""
    return block([f'include::{{webcpp-root}}/{FIXTURES}/{case}/{file}[tag={tag}]'])


def printed(data: Data, outcome: Outcome) -> str:
    """What a failing fixture's build prints, as its outcome checks it: a list with an item per
    target and linker, which names it, and under it an item per text the output contains, as inline
    code, so that a long text breaks between its words as a sentence does rather than scroll."""
    labels: Dict[str, str] = data['outcome_sections']
    sections: List[str] = []
    for section, _ in outcome.contains:
        if section not in sections:
            sections.append(section)
    items: List[str] = []
    for section in sections:
        if section not in labels:
            raise Fault(f'a fixture\'s outcome has the section [{section}], which '
                        'crypto.json\'s outcome_sections does not name')
        texts = [code(text) for name, text in outcome.contains if name == section]
        label = labels[section]
        if section == 'all':
            label = ', '.join(outcome.targets) if outcome.targets else label
        items.append(f'* {label}:\n' + '\n'.join(f'** {text}' for text in texts))
    return '\n'.join(items)


def case_list(entries: List[Tuple[str, str, List[Tuple[str, str]]]]) -> str:
    """Cases as a list: each name with its description, then its blocks, each after the sentence
    that says what it is. A case's lines are as wide as its Jamfile and its build make them, so
    each block takes the page's width, rather than a column of a table that the widest line of
    any case would make wider than the page."""
    items: List[str] = []
    for term, description, blocks in entries:
        item = [f'{term}:: {description}']
        for caption, text in blocks:
            item += ['+', caption, '+', text]
        items.append('\n'.join(item))
    return '\n\n'.join(items) + '\n'


def jamfiles_page(data: Data, cases: Dict[str, Tuple[List[str], Outcome]]) -> str:
    """Every fixture that builds and runs: its Jamfile, its targets and what it prints."""
    entries: List[Tuple[str, str, List[Tuple[str, str]]]] = []
    for name, (_, outcome) in cases.items():
        if not outcome.succeeds or not outcome.runs:
            continue
        entries.append((code(name), marked(cite(data, data['fixtures'][name])), [
            (f'Its Jamfile, built and run on {", ".join(outcome.targets)}:',
             included(name, 'Jamfile', 'jamfile')),
            ('It prints:', included(name, f'{name}.outcome', 'output'))]))
    return case_list(entries)


def messages_page(data: Data, refusals: Dict[str, Tuple[List[str], List[str]]],
                  cases: Dict[str, Tuple[List[str], Outcome]], msvc: Dict[str, str],
                  twin_of: Optional[Dict[str, str]] = None) -> str:
    """Every message: the compiler's, checked by a message test; the build's, from a fixture."""
    fixes: Dict[str, str] = data['fixes']
    rows: List[List[str]] = []
    for name, (texts, targets) in refusals.items():
        if name not in fixes:
            raise Fault(f'the message test {name} has no fix in crypto.json')
        # The message as a sentence of code, which breaks between its words as the cell
        # does: one line of hundreds of characters would make the table scroll for all of it.
        # Its fix is the cell's second paragraph, so that the longest name of each does not
        # widen a column of its own. A test that pins several messages has a paragraph each.
        messages_text = '\n\n'.join(cell(code(text)) for text in texts)
        rows.append([code(name), ', '.join(targets),
                     f'{messages_text}\n\nThe fix: {marked(fixes[name])}'])
    text = ('At compile time, checked word for word by the message tests of `test/messages` '
            'with clang:\n\n')
    text += table(['Case', 'Checked on', 'The message, and its fix'], rows, 'cols="2,1,7",')
    entries: List[Tuple[str, str, List[Tuple[str, str]]]] = []
    for name, (_, outcome) in cases.items():
        if outcome.succeeds:
            continue
        if name not in fixes:
            raise Fault(f'the fixture {name} has no fix in crypto.json')
        entries.append((code(name),
                        f'{marked(cite(data, data["fixtures"][name]))} '
                        f'The fix: {marked(fixes[name])}', [
                            ('Its Jamfile:', included(name, 'Jamfile', 'jamfile')),
                            ('On each target, the build\'s output contains:',
                             printed(data, outcome))]))
    text += ('\nAt build and link time, from the fixtures of the user\'s Jamfiles, each built on '
             'a scratch superproject: the texts the build\'s output contains, per target and '
             'linker, as each fixture checks them.\n\n')
    text += case_list(entries)
    windows: List[List[str]] = []
    for name, stage in msvc.items():
        fix = (fixes.get(name) or fixes.get(f'{name}_msvc') or
               fixes.get((twin_of or {}).get(name, '')))
        if fix is None:
            raise Fault(f'the MSVC case {name} has no fix in crypto.json')
        windows.append([code(name), f'the {stage}', marked(fix)])
    text += ('\nOn MSVC, each case of `test/msvc` is proven to stop the build, at compile or '
             'at link time; its text is MSVC\'s own, the same instruction in MSVC\'s words, and '
             'two files compiled with different settings stop the link with LNK2038.\n\n')
    text += table(['Case', 'Stops', 'Fix'], windows, 'cols="1,1,4",')
    records = [(code(name), marked(cite(data, data['fixtures'][name])),
                [('Its Jamfile, which builds on ' + ', '.join(outcome.targets) + ':',
                  included(name, 'Jamfile', 'jamfile'))])
               for name, (_, outcome) in cases.items() if outcome.succeeds and not outcome.runs]
    if records:
        text += ('\nElsewhere than MSVC these mistakes build, and nothing stops them; the fixtures '
                 'record it:\n\n')
        text += case_list(records)
    return text


# The namespace every name of the decision table is in, which its cells leave out.
ROOT_NAMESPACE = 'webcpp::crypto'


def use_cases_page(data: Data, library: Path) -> str:
    """The decision table: what a program needs, and what to use. A name is written in the
    namespace under webcpp::crypto that holds it, so that no column is as wide as a namespace's
    full name."""
    rows: List[List[str]] = []
    ids = {operation['id'] for operation in data.get('operations', [])}
    for entry in data['use_cases']:
        unknown = [name for name in entry.get('operations', []) if name not in ids]
        if unknown:
            raise Fault(f'crypto.json: the use case "{entry["need"]}" names the operations '
                        f'{", ".join(unknown)}, which crypto.json does not describe')
        example = entry['example']
        if not example and entry['jamfile'] != 'none':
            raise Fault(f'crypto.json: the use case "{entry["need"]}" names no example: each '
                        'row a program can follow links one')
        if example and not (library / 'example' / f'{example}.cpp').is_file():
            raise Fault(f'crypto.json: the use case "{entry["need"]}" names the example '
                        f'{example}, which example/ does not hold')
        shown = (f'<<{entry["section"]},{kept(f"{example}.cpp")}>>' if example
                 else f'<<{entry["section"]}>>')
        namespace = entry['namespace']
        if namespace == ROOT_NAMESPACE:
            use = marked(entry['api'])
        elif namespace.startswith(f'{ROOT_NAMESPACE}::'):
            use = f'In {code(namespace[len(ROOT_NAMESPACE) + 2:])}: {marked(entry["api"])}'
        else:
            use = f'{namespace[:1].upper()}{namespace[1:]}: {marked(entry["api"])}'
        # Each target on a line of its own, a path that breaks after a / where the table does
        # not fit otherwise.
        if '`' in entry['jamfile']:
            jamfile = TICKED.sub(lambda match: code(match.group(1)), entry['jamfile'])
        elif entry['jamfile'] == 'none':
            jamfile = 'none'
        else:
            jamfile = ' +\n'.join(code(target) for target in entry['jamfile'].split())
        rows.append([entry['need'], use, entry['backend'], jamfile, shown])
    # key-column: the column a reader starts from, "I need to", keeps room for a few words a
    # line; where the table does not fit with its names whole, the names of "Use" break after
    # their :: and the targets after a /, and where it does not fit even so it stacks, its names
    # never broken at a _; examples' files stay whole, as a reader copies them
    # (tools/doc/docinfo.html).
    return table(['I need to', 'Use', 'Backend', 'Jamfile', 'Example'], rows,
                 '.key-column,cols="3,3,2,3,2",')


HEADER = re.compile(r'<(webcpp/crypto/[\w/]+\.hpp)>')
# A reference to a line of a header, "(`include/secp256k1.h:235-247`)": the headers' own
# business, and stale once the line moves, so llms.txt leaves it out.
LINE_REFERENCE = re.compile(r'\s*\(`[\w./-]+:\d+(?:-\d+)?`\)')
DOC_COMMENT = re.compile(r'/\*\*(.*?)\*/', re.S)


def class_body(text: str, name: str) -> str:
    """The body of the class or struct name that text defines, between its braces, or nothing
    when text defines none of that name."""
    found = re.search(rf'\b(?:class|struct)\s+{re.escape(name)}\b[^;{{]*\{{', text)
    if not found:
        return ''
    depth = 0
    for index in range(found.end() - 1, len(text)):
        depth += {'{': 1, '}': -1}.get(text[index], 0)
        if depth == 0:
            return text[found.end():index]
    return text[found.end():]


# A line that opens or closes a namespace, at the start of the line as clang-format writes it.
NAMESPACE_LINE = re.compile(r'^(?:namespace ([\w:]+) \{|\}  // namespace ([\w:]+))$', re.M)


def namespace_at(text: str) -> Callable[[int], str]:
    """The namespace that holds each offset of a header's text, under webcpp::crypto: '' for
    webcpp::crypto itself, 'single_use_key_authentication' for a namespace in it."""
    opened: List[Tuple[int, str]] = []
    stack: List[str] = []
    for line in NAMESPACE_LINE.finditer(text):
        if line.group(1):
            stack.append(line.group(1))
        elif stack:
            stack.pop()
        opened.append((line.end(), '::'.join(stack)))

    def at(offset: int) -> str:
        held = ''
        for end, name in opened:
            if end > offset:
                break
            held = name
        if held == ROOT_NAMESPACE:
            return ''
        return held[len(ROOT_NAMESPACE) + 2:] if held.startswith(f'{ROOT_NAMESPACE}::') else held
    return at


def declared_brief(library: Path, operation: Data, function: str) -> str:
    """The first sentence of the Doc Comment of a function an operation names, read from the
    operation's headers: the description llms.txt gives it. A function written `class::name` is
    read in that class's body alone, for a name that another class of the header declares first;
    one written `namespace::name`, where no class of that name is defined, is read in that
    namespace's own declarations alone (`crypto::name` in webcpp::crypto's, its nested namespaces
    left out), for a free function that another namespace of the header also declares. A plain
    name that free functions of two namespaces declare is a fault, which names them: the first
    is not necessarily the function meant. A function the operation's `function_headers` map to
    a header is read in that header instead of the operation's. A function the operation's
    `overloads` name is read in the first declaration that holds the text they give it, for a
    name another family's overload declares first; a function written `name(text)`, beside
    `name`, is read in the first declaration that holds text, so that each of a member's
    overloads has a line of its own. A function no header declares is a fault."""
    listed = function
    overload = operation.get('overloads', {}).get(function)
    if function.endswith(')') and '(' in function:
        function, _, overload = function[:-1].partition('(')
    scope, _, name = function.rpartition('::')
    if name == 'operator()':
        pattern = re.compile(r'\boperator\(\)\(')
    else:
        pattern = re.compile(rf'(?:\b{re.escape(name)}|\({re.escape(name)}\))\s*\(')
    # A function whose declaration is in another header than the operation's, such as a member of
    # the signature template, names it in `function_headers`.
    headers = operation.get('function_headers', {}).get(
        listed, operation.get('function_headers', {}).get(function, operation['header']))
    found_in: List[Tuple[str, str]] = []
    for header in HEADER.findall(headers):
        text = (library / 'include' / header).read_text(encoding='utf-8')
        in_namespace: Optional[str] = None
        if scope:
            body = class_body(text, scope)
            if body:
                text = body
            else:
                in_namespace = '' if scope == 'crypto' else scope
        namespace = namespace_at(text)
        for comment in DOC_COMMENT.finditer(text):
            rest = text[comment.end():]
            declaration = rest[:rest.find('{') if '{' in rest else len(rest)]
            declaration = declaration.split(';', 1)[0]
            declaration = '\n'.join(line.split('//', 1)[0] for line in declaration.splitlines())
            free = not declaration.lstrip('\n').startswith(' ')
            unscoped = not scope or in_namespace is not None
            if (operation.get('free') or in_namespace is not None) and not free and unscoped:
                continue
            held = namespace(comment.start())
            if in_namespace is not None and held != in_namespace and \
                    not held.endswith(f'::{in_namespace}'):
                continue
            if overload is not None and overload not in declaration:
                continue
            found = pattern.search(declaration)
            # The declared name: the first parenthesis of the declaration is its own.
            if found and '(' not in declaration[:found.start()] and '/*' not in declaration:
                words = ' '.join(line.strip().lstrip('*').strip()
                                 for line in comment.group(1).splitlines()).strip()
                words = LINE_REFERENCE.sub('', words.replace('@ref ', ''))
                found_in.append((held, re.split(r'(?<=\.)\s', words, maxsplit=1)[0]))
    if found_in:
        namespaces = list(dict.fromkeys(held for held, _ in found_in))
        if not scope and operation.get('free') and len(namespaces) > 1:
            named = ', '.join(held or 'crypto' for held in namespaces)
            raise Fault(f'crypto.json names {listed} of {operation["id"]}, which free functions of '
                        f'the namespaces {named} declare: write it namespace::{name}, '
                        f'crypto::{name} for webcpp::crypto\'s own')
        return found_in[0][1]
    held = f' with {overload} in its declaration' if overload is not None else ''
    raise Fault(f'crypto.json names {listed} of {operation["id"]}, which no Doc Comment of '
                f'{operation["header"]} declares{held}')


def llms_entry(library: Path, operation: Data, function: str) -> str:
    """The line of llms.txt that lists a function of an operation, under the operation's entry:
    its bare name, a function written `class::name` included, and its brief; `class::name` where
    another function of the operation has the same bare name (the members `encode` and `decode`
    of each of a curve's types), so that each line says whose it is; an overload written
    `name(text)` keeps its text."""
    def bare(listed: str) -> str:
        return listed.split('(', 1)[0].rpartition('::')[2]
    name = function.rpartition('::')[2] if '(' not in function else (
        bare(function) + function[function.index('('):])
    bare_names = [bare(listed) for listed in operation.get('functions', [])]
    if bare_names.count(bare(function)) > 1:
        name = function
    return f'  - {name}: {declared_brief(library, operation, function)}'


def first_comment(source: Path) -> str:
    """The comment that opens an example after its licence: what the program does."""
    lines = source.read_text(encoding='utf-8').splitlines()[6:]
    words: List[str] = []
    for line in lines:
        if not line.startswith('//') or line.startswith('// tag::'):
            break
        words.append(line[2:].strip())
    text = ' '.join(words).strip()
    if 'tag::' in text or 'end::' in text:
        raise Fault(f'{source.name}: the comment that opens the example holds an AsciiDoc tag '
                    f'directive (tag:: or end::), which reflowing joined into the description: '
                    f'keep "// tag::program[]" on its own line after a blank "//" line')
    return text


def runs_on_no_backend(matrix: Matrix, operation: Data) -> bool:
    """Whether an operation runs on no backend alone (a public key's RFC 8410 formats): it has no
    default to name, though its family has one for the family's other operations."""
    return set(matrix.backends_of(operation['id'])) == {'none'}


def llms_default(data: Data, matrix: Matrix, operation: Data) -> str:
    """An operation's default backend per target in llms.txt, from its own family's row ("none"
    where the family has none); nothing for an operation that runs on no backend."""
    name = operation.get('family')
    if name is None or runs_on_no_backend(matrix, operation):
        return ''
    defaults = [f'{default_title(data, entry)} on {target_label(data, entry)}'
                for entry in family_of(data, name)['default']]
    if not defaults:
        return ''
    return f' Default: {"; ".join(defaults)}.'


def llms_uses(data: Data, operation: Data) -> str:
    """The use cases of the decision table that an operation answers: of its section, or whose
    `answers` names it where the use case links a teaching chapter instead, naming one of its
    names; a use case that lists its `operations` answers those alone."""
    named = [part.rpartition('::')[2] for part in operation['api'].split(', ')]
    needs = [entry['need'][:1].lower() + entry['need'][1:] for entry in data['use_cases']
             if entry.get('answers', entry['section']) == operation['section']
             and operation.get('id') in entry.get('operations', [operation.get('id')])
             and any(re.search(rf'\b{re.escape(name)}\b', entry['api']) for name in named)]
    return f' Use it to: {"; ".join(needs)}.' if needs else ''


def llms(data: Data, matrix: Matrix, library: Path) -> str:
    """The index for LLMs, in the llms.txt form: what crypto offers, where, and for what."""
    page = data['page']
    out = ['# webcpp::crypto', '', f'> {data["llms"]}', '',
           f'Generated by doc/tables/generate.py with the page\'s tables. Page: {page}', '']
    for namespace, title in namespace_titles(data).items():
        out += [f'## {title}', '']
        for operation in data['operations']:
            if operation['namespace'] != namespace:
                continue
            backends = '; '.join(
                f'{data["backends"][backend]["title"]} ({data["backends"][backend]["jamfile"]}) '
                f'on {", ".join(matrix.supported[(operation["id"], backend)])}'
                f'{matrix.plain_note(operation["id"], backend)}'
                for backend in matrix.backends_of(operation['id'])
                if (operation['id'], backend) in matrix.supported)
            out.append(f'- [{operation["api"]}]({page}#{operation["section"]}): '
                       f'{operation["what"]} Header {operation["header"]}. Backends: {backends}.'
                       + llms_default(data, matrix, operation) + llms_uses(data, operation))
            out += [llms_entry(library, operation, function)
                    for function in operation['functions']]
        out.append('')
    out += ['## Default backend per family', '']
    for family in data['families']:
        for entry in family['default']:
            out.append(f'- {family["title"]}, {target_label(data, entry)}: '
                       f'{default_title(data, entry)}; {cite_markdown(data, entry["why"])}.')
    out += ['', '## Constant time, measured', '']
    out += [f'- {family["title"]}: {lane_text(data, family, cite_markdown, str)}.'
            for family in data['families']]
    out += ['', '## Rules of use', '']
    for rule in data['rules']:
        out.append(f'- [{rule["title"]}]({page}#{rule["section"]}): '
                   f'{cite_markdown(data, rule["text"])}')
    out += ['', '## Choose by use case', '']
    for entry in data['use_cases']:
        example = f' Example: example/{entry["example"]}.cpp.' if entry['example'] else ''
        out.append(f'- [{entry["need"]}]({page}#{entry["section"]}): {entry["api"]} '
                   f'({entry["namespace"]}); backend {entry["backend"]}; Jamfile '
                   f'{entry["jamfile"]}.{example}')
    out += ['', '## Examples', '']
    for source in sorted((library / 'example').glob('*.cpp')):
        out.append(f'- example/{source.name}: {first_comment(source)}')
    out += ['', '## Optional', '',
            f'- [Every message and its fix]({page}#crypto-jamfile-messages)',
            f'- [The backends]({page}#crypto-backends)',
            f'- [Reference]({page}#reference)', '']
    return '\n'.join(out)


def read_performance(library: Path) -> Data:
    """doc/performance.json, which bench/collect.py writes from release builds, or no
    measurement before it has run."""
    path = library / PERFORMANCE
    if not path.is_file():
        return {'cases': []}
    performance: Data = json.loads(path.read_text(encoding='utf-8'))
    if performance.get('build') != f'variant={RELEASE}':
        raise Fault(f'{PERFORMANCE} was built at {performance.get("build", "no variant")}, not '
                    f'variant={RELEASE}: measure again with bench/collect.py')
    return performance


def read_sizes(library: Path) -> Data:
    """doc/tables/sizes.json, or, before the lane has been read, sizes of no table."""
    path = library / SIZES
    if not path.is_file():
        return imported([])
    return json.loads(path.read_text(encoding='utf-8'))


def write_sizes(library: Path, files: List[Path]) -> None:
    """--sizes: writes doc/tables/sizes.json from the lane's <name>.sizes.json files."""
    tables = [json.loads(path.read_text(encoding='utf-8')) for path in files]
    sizes = imported(tables)
    (library / SIZES).write_text(json.dumps(sizes, indent=2) + '\n', encoding='utf-8')


def generate(root: Path, library: Path) -> Dict[Path, str]:
    """Every generated file, by its path, with its content."""
    data: Data = json.loads((HERE / 'crypto.json').read_text(encoding='utf-8'))
    declared = tests(library)
    refusals = messages(library)
    cases = fixtures(root)
    for name in cases:
        if name not in data['fixtures']:
            raise Fault(f'the fixture {name} names crypto and crypto.json does not describe it')
    for name in data['fixtures']:
        if name not in cases:
            raise Fault(f'crypto.json describes the fixture {name}, which the tree does not hold')
    matrix = Matrix(data, declared, refusals)
    check_families(data, declared)
    check_backend_sources(data, sorted(path.name for path in (library / 'src').glob('*.c')))
    check_projects_built(library)
    check_msvc_twins(library)
    check_user_globals(library)
    check_header_free(data, library)
    generated = DOC / 'generated'
    files: Dict[Path, str] = {}
    performance = read_performance(library)
    for namespace in namespace_titles(data):
        files[generated / f'namespace-{namespace}.adoc'] = namespace_page(data, namespace,
                                                                          performance)
    for operation in data['operations']:
        files[generated / f'backends-{operation["id"]}.adoc'] = api_backends(data, matrix,
                                                                             operation)
    files[generated / 'matrix.adoc'] = matrix_page(data, matrix)
    files[generated / 'backend-facts.adoc'] = facts_page(data, matrix)
    files[generated / 'capabilities.adoc'] = capabilities_page(data)
    files[generated / 'secret-key-traits.adoc'] = secret_key_traits_page(data)
    files[generated / 'defaults.adoc'] = defaults_page(data)
    files[generated / 'constant-time.adoc'] = constant_time_page(data)
    files[generated / 'sizes.adoc'] = sizes_page(data, read_sizes(library))
    files[generated / 'jamfiles.adoc'] = jamfiles_page(data, cases)
    files[generated / 'default-aliases.adoc'] = aliases_page(data, cases)
    files[generated / 'messages.adoc'] = messages_page(data, refusals, cases,
                                                       msvc_cases(library),
                                                       declared_twins(library))
    files[generated / 'use-cases.adoc'] = use_cases_page(data, library)
    files[generated / 'formats.adoc'] = formats_page(data, compiled_formats(library /
                                                                            FORMATS_HEADER))
    files[library / CAPABILITIES] = capabilities_header(data)
    files[library / CAPABILITIES_TEST] = capabilities_test(data)
    files[library / DEFAULTS] = defaults_header(data)
    for path in list(files):
        files[path] = NOTICE + files[path]
    cases_data: Data = json.loads((library / ED25519_CASES).read_text(encoding='utf-8'))
    files[generated / 'ed25519-cases.adoc'] = CASES_NOTICE + ed25519_cases_page(data, cases_data)
    files[DOC / 'llms.txt'] = llms(data, matrix, library)
    files[library / BUILD] = with_aliases((library / BUILD).read_text(encoding='utf-8'),
                                          default_aliases(data))
    return files


def checked(files: Dict[Path, str], library: Path, generated: Path) -> int:
    """--check: prints each file that differs from what generate.py writes, and each page of
    generated that it does not write, by its path in library. 1 when there is one, else 0."""
    differing = stale(files)
    extra = sorted(path for path in generated.glob('*.adoc') if path not in files)
    for path in differing:
        print(f'generate.py: {path.relative_to(library)} is not what crypto.json and the tree '
              'give: run python3 libs/crypto/doc/tables/generate.py', file=sys.stderr)
    for path in extra:
        print(f'generate.py: {path.relative_to(library)} is generated by nothing: remove it',
              file=sys.stderr)
    return 1 if differing or extra else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or '').split('\n', 1)[0])
    parser.add_argument('--check', action='store_true')
    parser.add_argument('--root', type=Path, default=LIBRARY.parent.parent)
    parser.add_argument('--sizes', type=Path, nargs='+', metavar='JSON',
                        help='the tables the lane sizes wrote, <name>.sizes.json, which it '
                        'writes into doc/tables/sizes.json before the pages')
    arguments = parser.parse_args()
    if arguments.check and arguments.sizes:
        parser.error('--check writes nothing, and --sizes writes doc/tables/sizes.json')
    try:
        if arguments.sizes:
            write_sizes(LIBRARY, arguments.sizes)
        files = generate(arguments.root.resolve(), LIBRARY)
    except Fault as fault:
        print(f'generate.py: {fault}', file=sys.stderr)
        return 1
    if arguments.check:
        return checked(files, LIBRARY, DOC / 'generated')
    differing = stale(files)
    extra = sorted(path for path in (DOC / 'generated').glob('*.adoc') if path not in files)
    for path in differing:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(files[path], encoding='utf-8')
    for path in extra:
        path.unlink()
    return 0


if __name__ == '__main__':
    sys.exit(main())
