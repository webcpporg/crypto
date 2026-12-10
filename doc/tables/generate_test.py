#!/usr/bin/env python3
# Copyright (c) 2026 WebCpp.org
#
# Distributed under the Boost Software License, Version 1.0. (See
# accompanying file LICENSE_1_0.txt or copy at
# https://www.boost.org/LICENSE_1_0.txt)

"""Checks generate.py's readers and writers on small fixtures of their own: the Jamfile reader (a
program inside an `if`, a rule's body, the targets a program inherits, the memory option's tests, a
name declared twice), a backend's reason for the targets an operation misses (OpenSSL's alone), the
outcome reader (each directive and section), the Doc Comment reader (a line reference left out, a
free function two namespaces declare), the writers whose output a reader of the page sees (inline
code that holds a `+` or a backtick, a failing fixture's output per target, a comparison table's
names of code, the decision table's Jamfile column, the table of Ed25519's edge cases, a family's
measured constant time per target, a lane note of one checker beside that checker alone, a
comparison table's columns, its measured cells and its refusal of a fact without a source, the
decision table's link to its example, llms.txt's entry of a function, every backend's facts and own
suite, every API page's default per target, the formats table's list read from formats.hpp, a format
missing from either list, its columns and its PEM sizes), and the capability table's: its checks of
crypto.json's families and their capability cells, the refusals, cells, capability cells and
traits of include/webcpp/crypto/detail/capabilities.hpp, the cells test/capabilities_test.cpp
asserts and its two-way check against the engines, and the comparison --check makes; and the size
matrix's: what each cell adds to the baseline per target, read from the lane sizes' tables
(generate.py --sizes), "not measured yet" where the lane has not built it, and the refusal of a
table not built at release, of a program measured twice or of no cell, and of
doc/tables/sizes.json edited by hand. generate.py --check proves only that the committed tables are
what generate.py writes now: a reader that regresses and is regenerated in the same change would
pass it, and fails here.

Usage: generate_test.py [<case>...]. The doc build runs it before generate.py --check
(doc/Jamfile). Exit 0, or 1 at the first failing case.
"""

from __future__ import annotations

import io
import json
import re
import sys
import tempfile
from contextlib import redirect_stderr
from collections.abc import Callable
from pathlib import Path
from typing import Optional

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import generate  # noqa: E402


def written(directory: Path, name: str, text: str) -> Path:
    """The file name in directory, holding text."""
    path = directory / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding='utf-8')
    return path


def test_a_rule_body_declares_nothing(scratch: Path) -> None:
    jamfile = written(scratch, 'Jamfile', '# A comment ; with { braces }\n'
                      'rule crypto-run ( name : sources * )\n{\n'
                      '    webcpp.run $(name) : $(sources) ;\n}\n'
                      'crypto-run a : a.cpp ;\n'
                      'webcpp.targets native wasip2 ;\n'
                      'crypto-run b : b.cpp ;\n'
                      'webcpp.run c : c.cpp : : emscripten ;\n')
    assert generate.programs(jamfile) == {'a': ['native'], 'b': ['native', 'wasip2'],
                                          'c': ['emscripten']}, generate.programs(jamfile)


def test_a_program_inside_an_if_is_a_fault(scratch: Path) -> None:
    jamfile = written(scratch, 'Jamfile', 'if $(x)\n{\n    crypto-run a : a.cpp ;\n}\n')
    try:
        generate.statements(jamfile)
    except generate.Fault as fault:
        assert 'inside a block' in str(fault), fault
    else:
        raise AssertionError('a program inside an if was read as declared everywhere')


def test_a_message_expected_more_than_once_is_read(scratch: Path) -> None:
    # clang's -verify counts a text that two calls raise: `expected-error@<file>:* 2 {{text}}`.
    # The case is a message test all the same, whose text the page lists and whose fix it needs.
    written(scratch, 'test/messages/twice/Jamfile',
            'webcpp.compile-diagnostic twice : twice.cpp : : native : alone ;\n')
    written(scratch, 'test/messages/twice/twice.cpp',
            '// expected-error@webcpp/crypto/signing.hpp:* 2 {{webcpp::crypto: refused.}}\n')
    found = generate.messages(scratch)
    assert found == {'twice': (['webcpp::crypto: refused.'], ['native'])}, found


def test_a_message_test_s_first_error_is_its_message(scratch: Path) -> None:
    # A removed name's alias stops the build, and every use of the alias adds clang's own
    # error after it: the page lists the first, and leaves out the one marked as a knock-on.
    written(scratch, 'test/messages/alias/Jamfile',
            'webcpp.compile-diagnostic alias : alias.cpp : : native : alone ;\n')
    written(scratch, 'test/messages/alias/alias.cpp', (
        "// expected-error@+1 {{no template named 'old' in namespace 'n'}}\n"
        'using cipher = n::old<int>;\n'
        "// expected-error@+1 {{use of undeclared identifier 'cipher'}} (knock-on)\n"
        'int x = cipher::size;\n'))
    found = generate.messages(scratch)
    assert found == {'alias': (["no template named 'old' in namespace 'n'"], ['native'])}, found


def test_a_directive_s_range_of_counts_is_read(scratch: Path) -> None:
    # A text that a range of counts states is listed as any other (`1+`), and a knock-on error that
    # one clang reports and another does not (`0-1`) is left out as any knock-on.
    written(scratch, 'test/messages/ranges/Jamfile',
            'webcpp.compile-diagnostic ranges : ranges.cpp : : native : alone ;\n')
    written(scratch, 'test/messages/ranges/ranges.cpp', (
        "// expected-error@+2 1+ {{no member named 'old' in namespace 'n'}}\n"
        "// expected-error@+1 0-1 {{no matching function for call to 'old'}} (knock-on)\n"
        'n::old(1);\n'))
    found = generate.messages(scratch)
    assert found == {'ranges': (["no member named 'old' in namespace 'n'"], ['native'])}, found


def test_a_test_of_several_removed_names_lists_each(scratch: Path) -> None:
    # A test that pins several removed names lists every one, in the source's order, each once.
    written(scratch, 'test/messages/names/Jamfile',
            'webcpp.compile-diagnostic names : names.cpp : : native wasip2 : alone ;\n')
    written(scratch, 'test/messages/names/names.cpp', (
        "// expected-error@+1 {{no member named 'a' in namespace 'n'}}\n"
        'using n::a;\n'
        "// expected-error@+1 {{no member named 'b' in namespace 'n'}}\n"
        'using n::b;\n'
        "// expected-error@+1 {{no member named 'a' in namespace 'n'}}\n"
        'using n::a;\n'))
    found = generate.messages(scratch)
    assert found == {'names': (["no member named 'a' in namespace 'n'",
                                "no member named 'b' in namespace 'n'"],
                               ['native', 'wasip2'])}, found
    page = generate.messages_page({'fixes': {'names': 'Name m.'}}, found, {}, {})
    assert "`+no member named 'a' in namespace 'n'+`\n\n`+no member named 'b'" in page, page


def test_the_memory_option_s_tests_are_declared(scratch: Path) -> None:
    # The OpenSSL memory option's programs live in test/openssl_memory, each through its own
    # rule; a name that two Jamfiles declare is a fault, since a table would cite one of them.
    written(scratch, 'test/Jamfile', 'webcpp.targets native wasip2 ;\ncrypto-run a : a.cpp ;\n')
    written(scratch, 'test/openssl_memory/Jamfile', (
        'webcpp.targets native ;\n'
        'rule memory-run ( name : sources + : requirements * )\n{\n'
        '    webcpp.run $(name) : $(sources) : $(requirements) ;\n}\n'
        'memory-run late : late_test.cpp : <threading>multi ;\n'))
    found = generate.tests(scratch)
    assert found == {'a': ['native', 'wasip2'], 'late': ['native']}, found
    written(scratch, 'test/openssl_memory/Jamfile', 'memory-run a : a_test.cpp ;\n')
    try:
        generate.tests(scratch)
    except generate.Fault as fault:
        assert 'a' in str(fault) and 'twice' in str(fault), fault
    else:
        raise AssertionError('a test declared twice was read as one')


def test_a_backend_says_why_it_is_missing_elsewhere(_: Path) -> None:
    # OpenSSL's operations are missing where /webcpp/crypto//openssl stops the build, unless
    # the operation names its own reason: the memory option is refused on every WebAssembly
    # target, wasip2 and wasip3 included, where OpenSSL itself builds.
    data = {'targets': ['native', 'wasip2', 'emscripten'],
            'elsewhere': {'openssl': 'the build stops', 'memory': 'config.hpp refuses it'},
            'operations': [
                {'id': 'gcm', 'backends': {'openssl': {'tests': ['g']}}},
                {'id': 'memory', 'backends': {'openssl': {'tests': ['m'],
                                                           'elsewhere': 'memory'}}}]}
    matrix = generate.Matrix(data, {'g': ['native', 'wasip2'], 'm': ['native']}, {})
    assert matrix.targets('gcm', 'openssl') == 'native, wasip2; not on emscripten: the build stops'
    assert matrix.targets('memory', 'openssl') == (
        'native; not on wasip2, emscripten: config.hpp refuses it'), matrix.targets('memory',
                                                                                   'openssl')


def test_a_backend_s_refused_parts_and_needs_are_written_on_its_row(_: Path) -> None:
    # A backend that runs an operation but refuses some of its parts at compile time (the
    # browser's secret(), its digest input), or needs another library linked beside it (the
    # browser's P-256 needs p256-default), says so on the row the pages, the matrix and llms.txt
    # show (review 7 I3); each part names the message test that refuses it.
    data = {'targets': ['native', 'emscripten'], 'elsewhere': {'refused': 'refused'},
            'families': [{'name': 'p256', 'default': [{'backend': 'bearssl',
                                                         'targets': ['native', 'emscripten']}]}],
            'operations': [{'id': 'keys', 'backends': {'browser': {
                'tests': ['k'], 'needs': {'alias': 'p256-default'},
                'refuses': [{'what': '`secret()`', 'test': 'secret_refused'},
                            {'what': 'the private encodes', 'test': 'encode_refused'}]}}}]}
    refusals = {'secret_refused': (['no'], ['emscripten']),
                'encode_refused': (['no'], ['emscripten'])}
    matrix = generate.Matrix(data, {'k': ['emscripten']}, refusals)
    words = ('; refused at compile time: `+secret()+` (`+secret_refused+`), the private encodes '
             '(`+encode_refused+`); needs `+/webcpp/crypto//p256-default+` linked')
    assert matrix.note('keys', 'browser') == words, matrix.note('keys', 'browser')
    assert matrix.targets('keys', 'browser') == 'emscripten' + words, matrix.targets('keys',
                                                                                     'browser')
    assert matrix.describe('keys', 'browser') == (
        'emscripten (tested by `+k+`)' + words), matrix.describe('keys', 'browser')
    # llms.txt says it with the names between backticks.
    assert matrix.plain_note('keys', 'browser') == (
        '; refused at compile time: `secret()` (`secret_refused`), the private encodes '
        '(`encode_refused`); needs `/webcpp/crypto//p256-default` linked'), matrix.plain_note(
            'keys', 'browser')
    assert matrix.note('keys', 'native') == ''
    # A library that some functions alone need names them after it, whatever their number (review
    # 7 fix n1: "the secret decodes needs" read wrong).
    for which in ('`from_secret`', 'the secret decodes'):
        data['operations'][0]['backends']['browser']['needs']['for'] = which
        matrix = generate.Matrix(data, {'k': ['emscripten']}, refusals)
        assert matrix.plain_note('keys', 'browser').endswith(
            f'; needs `/webcpp/crypto//p256-default` linked for {which}'), matrix.plain_note(
                'keys', 'browser')
    data['operations'][0]['backends']['browser']['refuses'][1]['test'] = 'unknown'
    try:
        generate.Matrix(data, {'k': ['emscripten']}, refusals)
    except generate.Fault as fault:
        assert 'keys on browser refuses the private encodes by unknown' in str(fault), fault
    else:
        raise AssertionError('a refused part whose test no message test declares was read')


def test_a_needed_library_is_a_default_s_alias(_: Path) -> None:
    # A backend's `needs` names an alias of build.jam's block of the defaults' aliases, one per
    # family with a default: a name that is none (a typo) is a fault, not a page that names a
    # target the build does not have (review 7 fix).
    data = {'targets': ['native', 'emscripten'], 'elsewhere': {},
            'families': [{'name': 'p256', 'default': [{'backend': 'bearssl',
                                                         'targets': ['native', 'emscripten']}]},
                         {'name': 'nothing', 'default': []}],
            'operations': [{'id': 'keys', 'backends': {'browser': {
                'tests': ['k'], 'needs': {'alias': 'p256-default'}}}}]}
    generate.Matrix(data, {'k': ['emscripten']}, {})
    for wrong in ('p265-default', 'nothing-default', 'p256'):
        data['operations'][0]['backends']['browser']['needs']['alias'] = wrong
        try:
            generate.Matrix(data, {'k': ['emscripten']}, {})
        except generate.Fault as fault:
            assert f'keys on browser needs /webcpp/crypto//{wrong}, which is no alias' in str(
                fault), fault
            assert 'p256-default' in str(fault), fault
        else:
            raise AssertionError(f'a needed library {wrong} that is no alias was read')


def test_a_reason_elsewhere_is_openssl_s_alone(_: Path) -> None:
    # Only OpenSSL's cells say why an operation is missing on a target; a reason on another
    # backend's entry would be read and never shown, so it is a fault.
    data = {'targets': ['native', 'wasip2'],
            'elsewhere': {'openssl': 'the build stops', 'memory': 'config.hpp refuses it'},
            'operations': [{'id': 'gcm', 'backends': {'bearssl': {'tests': ['g'],
                                                                  'elsewhere': 'memory'}}}]}
    try:
        generate.Matrix(data, {'g': ['native']}, {})
    except generate.Fault as fault:
        assert 'gcm on bearssl' in str(fault) and 'memory' in str(fault), fault
    else:
        raise AssertionError('a reason elsewhere on bearssl was read and never shown')


def test_an_outcome_reads_each_directive(scratch: Path) -> None:
    outcome = generate.Outcome(written(scratch, 'case.outcome', (
        '# A comment\n[all]\ntargets: native wasip2\nbuild: fails\n'
        '# tag::messages[]\n'
        '[native-linux]\ncontains: undefined reference\n'
        'not-contains: warning unless note\n'
        '[wasip2]\ncontains: wasm-ld: error:\n'
        '# end::messages[]\n')))
    assert outcome.targets == ['native', 'wasip2'], outcome.targets
    assert not outcome.succeeds
    assert outcome.contains == [('native-linux', 'undefined reference'),
                                ('wasip2', 'wasm-ld: error:')], outcome.contains
    assert outcome.absent == [('native-linux', 'warning unless note')], outcome.absent
    assert outcome.output == [], outcome.output
    ran = generate.Outcome(written(scratch, 'ran.outcome', (
        'targets: native\nbuild: succeeds\nrun: app\nhello\nworld\n')))
    assert ran.succeeds and ran.output == ['hello', 'world'], (ran.succeeds, ran.output)


def test_a_brief_leaves_out_a_line_reference(scratch: Path) -> None:
    written(scratch, 'include/webcpp/crypto/demo.hpp', (
        'namespace webcpp::crypto {\n'
        '/**\n * Signs a hash (`include/secp256k1.h:235-247`). Then more.\n *\n'
        ' * @return The signature.\n */\nint sign(int hash);\n}\n'))
    operation = {'id': 'demo', 'header': '<webcpp/crypto/demo.hpp>', 'free': True}
    brief = generate.declared_brief(scratch, operation, 'sign')
    assert brief == 'Signs a hash.', brief
    try:
        generate.declared_brief(scratch, operation, 'verify')
    except generate.Fault:
        pass
    else:
        raise AssertionError('a function no header declares was given a brief')


def test_a_qualified_function_is_read_in_its_class(scratch: Path) -> None:
    written(scratch, 'include/webcpp/crypto/two.hpp', (
        'namespace webcpp::crypto {\n'
        'class key {\npublic:\n    /** Signs a message. */\n    int sign(int message);\n};\n'
        'class signer {\n    struct inner {\n        /** Not this one. */\n'
        '        int other(int x);\n    };\n\npublic:\n'
        '    /** Signs the message given in pieces. */\n    int sign(int key);\n};\n}\n'))
    operation = {'id': 'two', 'header': '<webcpp/crypto/two.hpp>'}
    assert generate.declared_brief(scratch, operation, 'sign') == 'Signs a message.'
    brief = generate.declared_brief(scratch, operation, 'signer::sign')
    assert brief == 'Signs the message given in pieces.', brief
    try:
        generate.declared_brief(scratch, operation, 'nothing::sign')
    except generate.Fault:
        pass
    else:
        raise AssertionError('a function of a class no header defines was given a brief')


def test_an_index_entry_names_a_qualified_function_bare(scratch: Path) -> None:
    # llms.txt lists a class's functions under the class: `signer::sign` is read in its class
    # and written `sign`, as every other entry is, unless another function of the operation has
    # that bare name: then it is written whole.
    written(scratch, 'include/webcpp/crypto/two.hpp', (
        'namespace webcpp::crypto {\n'
        'class key {\npublic:\n    /** Signs a message. */\n    int sign(int message);\n};\n'
        'class signer {\npublic:\n'
        '    /** Signs the message given in pieces. */\n    int sign(int key);\n};\n}\n'))
    operation = {'id': 'two', 'header': '<webcpp/crypto/two.hpp>'}
    entry = generate.llms_entry(scratch, operation, 'signer::sign')
    assert entry == '  - sign: Signs the message given in pieces.', entry
    entry = generate.llms_entry(scratch, operation, 'sign')
    assert entry == '  - sign: Signs a message.', entry
    # Two functions of one bare name in the operation: each line names its class.
    listed: generate.Data = {**operation, 'functions': ['signer::sign', 'sign']}
    entry = generate.llms_entry(scratch, listed, 'signer::sign')
    assert entry == '  - signer::sign: Signs the message given in pieces.', entry


def test_the_edge_cases_table_has_a_row_per_case_and_a_column_per_verdict(_: Path) -> None:
    data = {'backends': {'sodium': {'title': 'libsodium'}}}
    cases = {'source': {'repository': 'novifinancial/ed25519-speccheck', 'commit': '65519336',
                        'file': 'cases.json'},
             'backends': {'sodium': {'raw': ['reject', 'accept'],
                                     'canonical': ['reject', 'accept']}},
             'outside': {'webcrypto-node': {'node': '26.13.0', 'openssl': '4.1.0',
                                            'verdicts': ['accept', 'accept']}},
             'cases': ['`S` = 0', '`A` non-canonical']}
    page = generate.ed25519_cases_page(data, cases)
    header = ('|Case |What it tests |libsodium, raw |libsodium, canonical '
              '|WebCrypto in node 26.13.0 (OpenSSL 4.1.0), outside view')
    assert header in page, page
    assert '\n|0\n|`+S+` = 0\n|reject\n|reject\n|accept\n' in page, page
    assert '\n|1\n|`+A+` non-canonical\n|accept\n|accept\n|accept\n' in page, page
    for broken in ({'raw': ['reject'], 'canonical': ['reject', 'accept']},
                   {'raw': ['reject', 'maybe'], 'canonical': ['reject', 'accept']}):
        try:
            generate.ed25519_cases_page(data, {**cases, 'backends': {'sodium': broken}})
        except generate.Fault:
            pass
        else:
            raise AssertionError(f'a row {broken} was written')


def test_an_edge_cases_key_the_generator_does_not_know_is_a_fault(_: Path) -> None:
    # A backend misnamed, an outside view without a title, or one whose node or OpenSSL is not
    # recorded would leave the page silently short of a row or of its provenance.
    data = {'backends': {'sodium': {'title': 'libsodium'}}}
    row = {'raw': ['reject'], 'canonical': ['reject']}
    view = {'node': '26.13.0', 'openssl': '4.1.0', 'verdicts': ['reject']}
    for backends, outside in (({'libsodium': row}, {'webcrypto-node': view}),
                              ({'sodium': row}, {'webcrypto-deno': view}),
                              ({'sodium': row}, {'webcrypto-node': {'verdicts': ['reject']}})):
        cases = {'backends': backends, 'outside': outside, 'cases': ['`S` = 0']}
        try:
            generate.ed25519_cases_page(data, cases)
        except generate.Fault:
            pass
        else:
            raise AssertionError(f'the keys {backends}, {outside} were written')


def test_code_that_holds_a_plus_is_one_span(_: Path) -> None:
    # `+em++: error:+` would be read as `+em+` and a stray rest: the text is a passthrough.
    assert generate.code('em++: error:') == '`pass:[em++: error:]`', generate.code('em++')
    assert generate.code('a[1]+<b>') == '`pass:[a[1\\]+&lt;b&gt;]`', generate.code('a[1]+<b>')
    # A backtick is the reference the page keeps for it: a literal one would read as two spans.
    assert generate.code("to `x'") == "`pass:[to &#96;x']`", generate.code("to `x'")
    assert generate.code('wasm-ld: error:') == '`+wasm-ld: error:+`'


def test_a_failing_fixture_lists_its_texts_per_target(scratch: Path) -> None:
    data = {'outcome_sections': {'all': 'every target', 'wasip2': 'wasip2',
                                 'native-linux': 'native, Linux'}}
    outcome = generate.Outcome(written(scratch, 'case.outcome', (
        'targets: native wasip2\nbuild: fails\n[native-linux]\ncontains: one\ncontains: two\n'
        '[wasip2]\ncontains: em++: error:\n')))
    assert generate.printed(data, outcome) == ('* native, Linux:\n** `+one+`\n** `+two+`\n'
                                               '* wasip2:\n** `pass:[em++: error:]`'), (
        generate.printed(data, outcome))
    every = generate.Outcome(written(scratch, 'every.outcome', (
        'targets: emscripten\nbuild: fails\ncontains: no backend\n')))
    assert generate.printed(data, every) == '* emscripten:\n** `+no backend+`', (
        generate.printed(data, every))
    unknown = generate.Outcome(written(scratch, 'unknown.outcome', (
        'build: fails\n[native-windows]\ncontains: LNK2001\n')))
    try:
        generate.printed(data, unknown)
    except generate.Fault as fault:
        assert 'native-windows' in str(fault), fault
    else:
        raise AssertionError('a section with no label was printed')


def test_a_fixture_that_builds_and_runs_nothing_is_a_record(scratch: Path) -> None:
    # A misuse that only MSVC's linker stops builds elsewhere: its fixture says build: succeeds
    # with no run:. It is no program of the Jamfiles page; the messages page lists it after
    # MSVC's cases, its Jamfile included, and needs no output region.
    data = {'outcome_sections': {'all': 'every target'}, 'sources': {}, 'fixes': {},
            'fixtures': {'program': 'A program.', 'record': 'Two files, one with an option.'}}
    program = generate.Outcome(written(scratch, 'program.outcome', (
        'targets: native\nbuild: succeeds\nrun: app\nhello\n')))
    record = generate.Outcome(written(scratch, 'record.outcome', (
        'targets: native\nbuild: succeeds\n')))
    assert program.runs and not record.runs, (program.runs, record.runs)
    cases = {'program': ([], program), 'record': ([], record)}
    programs = generate.jamfiles_page(data, cases)
    assert '`+program+`' in programs and 'record' not in programs, programs
    messages = generate.messages_page(data, {}, cases, {})
    assert '`+record+`:: Two files, one with an option.' in messages, messages
    assert 'record/Jamfile[tag=jamfile]' in messages and 'program' not in messages, messages


def test_a_comparison_column_is_headed_by_its_plain_name(_: Path) -> None:
    data = {'sources': {}, 'namespaces': {'ciphers': {
        'columns': ['Algorithm', 'AEAD'],
        'rows': [['`gcm`, `aes256_gcm`: AES-GCM', 'yes'], ['`aes256`', 'no']]}}}
    page = generate.namespace_page(data, 'ciphers', {'cases': []})
    assert '|Algorithm |AES-GCM |`aes256`\n' in page, page
    assert '|Names\n|`gcm`, `aes256_gcm`\n|\n' in page, page


def test_the_decision_table_writes_no_jamfile_as_prose(scratch: Path) -> None:
    written(scratch, 'example/app.cpp', '')
    entry = {'need': 'n', 'namespace': 'webcpp::crypto', 'api': '`f`', 'backend': 'b',
             'example': 'app', 'section': 's'}
    page = generate.use_cases_page({'use_cases': [
        dict(entry, jamfile='none'), dict(entry, jamfile='/webcpp/crypto//crypto'),
        dict(entry, jamfile='/webcpp/crypto//crypto /third_party//ctaes'),
        dict(entry, jamfile="`/webcpp/crypto//crypto` brings Boost's headers")]}, scratch)
    assert page.startswith('[.key-column,cols="3,3,2,3,2",options="header"]\n'), page
    assert '\n|none\n' in page, page
    # Each target on a line of its own, a path that breaks after a /, as a header's does, where
    # the table does not fit otherwise; an example's file, which a reader copies, stays whole
    # (the role keep). The other names of the table break after their :: first, then between
    # their parts.
    assert '\n|`+/webcpp/crypto//crypto+`\n' in page, page
    assert '\n|`+/webcpp/crypto//crypto+` +\n`+/third_party//ctaes+`\n' in page, page
    assert "\n|`+/webcpp/crypto//crypto+` brings Boost's headers\n" in page, page
    assert '\n|<<s,[.keep]`+app.cpp+`>>\n' in page, page


EVERY_TARGET = ['native', 'wasip2', 'wasip3', 'emscripten']


# The engine of the small table's capabilities.
ENGINE = 'ed25519_engine<families::ed25519, {backend}>'
# What a backend's cell of the small table lists: no generation of its own.
CELL = ['ed25519_import', 'ed25519_export', 'ed25519_signing']


def small_table() -> generate.Data:
    """A capability table of one family, Ed25519, on libsodium alone, beside BearSSL and a
    backend that is no tag of `backends` (the operating system's generator)."""
    def backend(title: str, name: str, jamfile: str) -> generate.Data:
        return {'title': title, 'jamfile': jamfile, 'without_b2': f'link {title}',
                'header': f'<webcpp/crypto/backends/{name}.hpp>', 'targets': EVERY_TARGET}
    return {
        'targets': EVERY_TARGET, 'sources': {'rfc8032': ['RFC 8032', 'https://example.org']},
        'compilers': {'clang': 'Clang', 'gcc': 'GCC', 'msvc': 'MSVC'},
        'backends': {'bearssl': backend('BearSSL', 'bearssl', '/third_party//bearssl'),
                     'sodium': backend('libsodium', 'sodium', '/third_party//sodium'),
                     'system': {'title': 'The system'}},
        'operations': [{'id': 'sign', 'family': 'ed25519',
                        'backends': {'sodium': {'tests': ['ed25519']}}}],
        'families': [{
            'name': 'ed25519', 'title': 'Ed25519', 'group': 'curves::ed25519', 'since': '0.2',
            'header': '<webcpp/crypto/curves/ed25519.hpp>',
            'names': [{'name': 'ed25519', 'title': 'Ed25519',
                       'type': 'curves::ed25519::basic_keypair<{backend}>'}],
            'default': [{'targets': EVERY_TARGET, 'backend': 'sodium', 'tests': ['ed25519'],
                         'why': 'the only backend ({rfc8032})'}],
            'capabilities': [
                {'name': 'ed25519_import', 'kind': 'import', 'text': '`from_secret`',
                 'engines': [ENGINE]},
                {'name': 'ed25519_generate', 'kind': 'generate', 'text': '`generate`',
                 'engines': [ENGINE]},
                {'name': 'ed25519_export', 'kind': 'export', 'text': '`secret()`',
                 'engines': [ENGINE]},
                {'name': 'ed25519_signing', 'kind': 'use', 'text': 'signing',
                 'engines': [ENGINE]}],
            'backends': {'sodium': {'capabilities': list(CELL), 'targets': 'all'}}}]}


def a_fault(data: generate.Data, declared: dict[str, list[str]], wanted: str) -> None:
    """Checks that the families of data are refused with a fault that says wanted."""
    try:
        generate.check_families(data, declared)
    except generate.Fault as fault:
        assert wanted in str(fault), fault
    else:
        raise AssertionError(f'no fault saying {wanted}')


def test_a_without_b2_text_names_every_c_file_of_the_backend(_: Path) -> None:
    sources = ['canary_bearssl.c', 'second_bearssl.c', 'canary_sodium.c']

    def refused(data: generate.Data, wanted: str) -> None:
        try:
            generate.check_backend_sources(data, sources)
        except generate.Fault as fault:
            assert wanted in str(fault), fault
        else:
            raise AssertionError(f'no fault saying {wanted}')

    data = small_table()
    data['backends']['bearssl']['without_b2'] = 'link BearSSL built with src/canary_bearssl.c'
    data['backends']['sodium']['without_b2'] = 'link libsodium built with src/canary_sodium.c'
    refused(data, 'the backend bearssl\'s without_b2 names no src/second_bearssl.c')
    data['backends']['bearssl']['without_b2'] = ('link BearSSL built with src/canary_bearssl.c '
                                                 'and src/second_bearssl.c')
    data['fixes'] = {'canary_without': 'Compile `src/canary_bearssl.c` with the library.'}
    refused(data, 'the fix canary_without names src/canary_bearssl.c and not '
                  'src/second_bearssl.c')
    data['fixes'] = {'canary_without': ('Compile `src/canary_bearssl.c` and '
                                        '`src/second_bearssl.c` with the library.')}
    generate.check_backend_sources(data, sources)


def a_library_fault(check, library: Path, wanted: str) -> None:
    """Checks that `check(library)` is a fault whose text holds `wanted`."""
    try:
        check(library)
    except generate.Fault as fault:
        assert wanted in str(fault), fault
    else:
        raise AssertionError(f'no fault: {wanted}')


def test_a_test_directory_its_parent_never_builds_is_refused(scratch: Path) -> None:
    # A directory of test/messages or test/msvc whose parent Jamfile names no build-project of
    # it is never built, its test never run: six message tests went unbuilt that way.
    written(scratch, 'test/messages/Jamfile', 'build-project a ;\n')
    written(scratch, 'test/messages/a/Jamfile', 'webcpp.compile a : a.cpp : : native ;\n')
    written(scratch, 'test/messages/b/Jamfile', 'webcpp.compile b : b.cpp : : native ;\n')
    written(scratch, 'test/msvc/Jamfile', '')
    a_library_fault(generate.check_projects_built, scratch,
                    'test/messages/b: no build-project b in test/messages/Jamfile')
    written(scratch, 'test/messages/Jamfile', 'build-project a ;\nbuild-project b ;\n')
    generate.check_projects_built(scratch)
    written(scratch, 'test/msvc/c/Jamfile', 'webcpp.compile-fail c : app.cpp : : native ;\n')
    a_library_fault(generate.check_projects_built, scratch,
                    'test/msvc/c: no build-project c in test/msvc/Jamfile')


def test_a_message_test_without_its_msvc_twin_is_refused(scratch: Path) -> None:
    diagnostic = 'import webcpp ;\nwebcpp.compile-diagnostic {0} : {0}.cpp : : native ;\n'
    written(scratch, 'test/messages/a/Jamfile', diagnostic.format('a'))
    written(scratch, 'test/messages/b/Jamfile', diagnostic.format('b'))
    written(scratch, 'test/messages/c/Jamfile', 'webcpp.compile c : c.cpp : : native ;\n')
    written(scratch, 'test/msvc/a/Jamfile', 'webcpp.compile-fail a : app.cpp : : native ;\n')
    # b has no twin, c is no message test.
    a_library_fault(generate.check_msvc_twins, scratch, 'the message test b has no MSVC twin')
    written(scratch, 'test/msvc/b_msvc/Jamfile',
            'webcpp.link-fail b_msvc : app.cpp : : native ;\n')
    generate.check_msvc_twins(scratch)
    written(scratch, 'test/messages/d/Jamfile', '# Not on MSVC: WebAssembly alone.\n' +
            diagnostic.format('d'))
    generate.check_msvc_twins(scratch)
    written(scratch, 'test/messages/e/Jamfile', '# Not on MSVC:\n' + diagnostic.format('e'))
    a_library_fault(generate.check_msvc_twins, scratch, 'the message test e has no MSVC twin')


def test_a_twin_whose_path_windows_refuses_is_refused_and_a_declared_name_counts(
        scratch: Path) -> None:
    long_name = 'async_verify_eddsa_prehashed_asynchronous_backend'
    diagnostic = 'webcpp.compile-diagnostic {0} : {0}.cpp : : native ;\n'
    written(scratch, f'test/messages/{long_name}/Jamfile', diagnostic.format(long_name))
    twin = written(scratch, f'test/msvc/{long_name}/Jamfile',
                   f'webcpp.compile-fail {long_name} : app.cpp : : native ;\n')
    # 261 characters on the CI's checkout, before the room for a property directory.
    assert generate.msvc_object_path_size(long_name, long_name) - generate.MSVC_PATH_ROOM == 261
    a_library_fault(generate.check_msvc_twins, scratch, 'past Windows')
    twin.unlink()
    twin.parent.rmdir()
    short = 'async_verify_ed25519ph_on_async_backend'
    written(scratch, f'test/msvc/{short}/Jamfile',
            f'webcpp.compile-fail {short} : app.cpp : : native ;\n')
    a_library_fault(generate.check_msvc_twins, scratch, f'the message test {long_name} has no')
    written(scratch, f'test/messages/{long_name}/Jamfile',
            f'# MSVC twin: {short}\n' + diagnostic.format(long_name))
    generate.check_msvc_twins(scratch)
    assert generate.declared_twins(scratch) == {short: long_name}
    written(scratch, f'test/messages/{long_name}/Jamfile',
            '# MSVC twin: gone\n' + diagnostic.format(long_name))
    a_library_fault(generate.check_msvc_twins, scratch, 'the MSVC twin gone it names')


def test_user_globals_includes_the_umbrella_but_its_formats_headers(scratch: Path) -> None:
    for header in ('formats.hpp', 'curves/p256/formats.hpp', 'curves/p256.hpp', 'signing.hpp',
                   'async.hpp'):
        written(scratch, f'include/webcpp/crypto/{header}', '')
    written(scratch, 'include/webcpp/crypto.hpp',
            '#include <webcpp/crypto/curves/p256.hpp>\n#include <webcpp/crypto/formats.hpp>\n'
            '#include <webcpp/crypto/curves/p256/formats.hpp>\n'
            '#include <webcpp/crypto/signing.hpp>\n')
    test = 'test/user_globals_test.cpp'
    written(scratch, test, '#include <webcpp/crypto/async.hpp>\n'
            '#include <webcpp/crypto/curves/p256.hpp>\n#include <webcpp/crypto/signing.hpp>\n')
    generate.check_user_globals(scratch)
    written(scratch, test, '#include <webcpp/crypto/curves/p256.hpp>\n')
    a_library_fault(generate.check_user_globals, scratch,
                    '<webcpp/crypto/signing.hpp>, which <webcpp/crypto.hpp> includes')
    written(scratch, test, '#include <webcpp/crypto/curves/p256.hpp>\n'
            '#include <webcpp/crypto/signing.hpp>\n#include <webcpp/crypto/formats.hpp>\n')
    a_library_fault(generate.check_user_globals, scratch, 'is a formats header')
    written(scratch, test, '#include <webcpp/crypto/curves/p256.hpp>\n'
            '#include <webcpp/crypto/signing.hpp>\n#include <webcpp/crypto/gone.hpp>\n')
    a_library_fault(generate.check_user_globals, scratch, 'is no header of include/')


def test_the_header_free_test_refuses_every_backend_s_header(scratch: Path) -> None:
    data = small_table()
    test = 'test/supports_header_free_test.cpp'
    written(scratch, test, '#if defined(WEBCPP_CRYPTO_BACKENDS_BEARSSL_HPP) || '
            'defined(WEBCPP_CRYPTO_BACKENDS_SODIUM_HPP)\n#error\n#endif\n')
    generate.check_header_free(data, scratch)
    written(scratch, test, '#if defined(WEBCPP_CRYPTO_BACKENDS_BEARSSL_HPP)\n#error\n#endif\n')
    a_library_fault(lambda library: generate.check_header_free(data, library), scratch,
                    'defined(WEBCPP_CRYPTO_BACKENDS_SODIUM_HPP) is not refused')
    # A guard named in a comment alone refuses nothing.
    written(scratch, test, '// defined(WEBCPP_CRYPTO_BACKENDS_SODIUM_HPP)\n/* also\n'
            'defined(WEBCPP_CRYPTO_BACKENDS_SODIUM_HPP) */\n'
            '#if defined(WEBCPP_CRYPTO_BACKENDS_BEARSSL_HPP)\n#error\n#endif\n')
    a_library_fault(lambda library: generate.check_header_free(data, library), scratch,
                    'defined(WEBCPP_CRYPTO_BACKENDS_SODIUM_HPP) is not refused')


def test_a_backend_without_a_family_is_refused_naming_those_that_have_it(_: Path) -> None:
    header = generate.capabilities_header(small_table())
    assert ('static_assert(!std::is_same_v<Backend, ::webcpp::crypto::backends::bearssl>, '
            '"webcpp::crypto: bearssl has no Ed25519. The backends that have it: sodium '
            '(native, wasip2, wasip3, emscripten).")') in header, header
    # A backend that has the family, whose header the program did not include, is told so; a
    # backend that is no tag of backends:: is never named; any other type is the last refusal.
    assert ('!::webcpp::crypto::detail::linked<::webcpp::crypto::backends::sodium>, '
            '"webcpp::crypto: sodium\'s Ed25519 is in <webcpp/crypto/backends/sodium.hpp>, '
            'which the program does not include. Include it, and add /third_party//sodium to the '
            'program\'s Jamfile.")') in header, header
    assert 'system' not in header, header
    assert ('static_assert(std::is_same_v<Backend, ::webcpp::crypto::backends::bearssl> || '
            'std::is_same_v<Backend, ::webcpp::crypto::backends::sodium>, '
            '"webcpp::crypto: Ed25519 has no backend of that name. The backends that have it: '
            'sodium (native, wasip2, wasip3, emscripten).")\n') in header, header
    assert '#define WEBCPP_CRYPTO_DETAIL_REFUSE_ED25519(Backend)' in header, header


def test_a_cell_decided_at_run_time_says_so(_: Path) -> None:
    data = small_table()
    data['families'][0]['backends']['sodium'] = {'capabilities': list(CELL),
                                                 'targets': ['native'], 'runtime': True}
    assert generate.refusal(data, data['families'][0], 'bearssl') == (
        'webcpp::crypto: bearssl has no Ed25519. The backends that have it: sodium (native, at '
        'run time).')


def test_each_cell_is_true_on_its_targets_alone(_: Path) -> None:
    data = small_table()
    data['families'][0]['backends']['sodium']['targets'] = ['native', 'wasip3']
    header = generate.capabilities_header(data)
    assert ('#if defined(WEBCPP_CRYPTO_DETAIL_TARGET_NATIVE) || defined(WEBCPP_TARGET_WASIP3)\n'
            'template <>\n'
            'inline constexpr bool supported<families::ed25519, families::ed25519, '
            'backends::sodium> = true;\n#endif\n') in header, header
    # A family of one name is its own name: no tag of tags:: is declared for it.
    assert 'struct ed25519;' in header and 'namespace webcpp::crypto::tags' not in header, header
    assert header.startswith('#ifndef WEBCPP_CRYPTO_DETAIL_CAPABILITIES_HPP\n'), header


def test_the_generated_test_asserts_every_cell(_: Path) -> None:
    test = generate.capabilities_test(small_table())
    present = ('crypto::supports_v<algorithm<families::ed25519, families::ed25519>, '
               'backends::sodium>')
    assert (f'#if defined(WEBCPP_CRYPTO_DETAIL_TARGET_NATIVE) || defined(WEBCPP_TARGET_WASIP2) '
            f'|| defined(WEBCPP_TARGET_WASIP3) || defined(WEBCPP_TARGET_EMSCRIPTEN)\n'
            f'static_assert({present});\n#else\nstatic_assert(!{present});\n#endif\n') in test, test
    assert ('static_assert(!crypto::supports_v<algorithm<families::ed25519, families::ed25519>, '
            'backends::bearssl>);\n') in test, test
    # Each present cell is made, where its backend is linked, through the family's own type.
    assert ('defined(WEBCPP_CRYPTO_HAS_SODIUM)\n    BOOST_TEST((webcpp::test::made<'
            'crypto::curves::ed25519::basic_keypair<backends::sodium>, families::ed25519, '
            'families::ed25519, backends::sodium>()));\n') in test, test
    assert '#include <webcpp/crypto/curves/ed25519.hpp>\n' in test, test
    assert '#ifdef WEBCPP_CRYPTO_HAS_SODIUM\n#include <webcpp/crypto/backends/sodium.hpp>\n' in (
        test), test
    # The refusal macro is parsed, in a template no one instantiates.
    assert 'WEBCPP_CRYPTO_DETAIL_REFUSE_ED25519(Backend);' in test, test


def test_a_family_s_capabilities_are_checked(_: Path) -> None:
    data = small_table()
    del data['families'][0]['capabilities']
    a_fault(data, {'ed25519': EVERY_TARGET}, 'the family ed25519 lists no capabilities')
    data = small_table()
    data['families'][0]['capabilities'][0]['kind'] = 'secret'
    a_fault(data, {'ed25519': EVERY_TARGET},
            'the capability ed25519_import of the family ed25519 is of the kind secret')
    data = small_table()
    data['families'][0]['capabilities'][0]['engines'] = ['ed25519_engine<families::ed25519>']
    a_fault(data, {'ed25519': EVERY_TARGET},
            'the capability ed25519_import of the family ed25519 names no engine, or one that')
    data = small_table()
    data['families'].append(dict(data['families'][0], name='x25519'))
    a_fault(data, {'ed25519': EVERY_TARGET},
            'the capability ed25519_import is listed by the families ed25519 and x25519')
    data = small_table()
    data['families'][0]['capabilities'][3]['names'] = ['ed25519ph']
    a_fault(data, {'ed25519': EVERY_TARGET},
            'the capability ed25519_signing of the family ed25519 is for ed25519ph, which is '
            'none of its algorithms')
    data = small_table()
    data['families'][0]['capabilities'][3]['kind'] = 'auxiliary'
    a_fault(data, {'ed25519': EVERY_TARGET},
            'the family ed25519 has no use capability for ed25519, which supports_v would count')
    data = small_table()
    del data['families'][0]['capabilities'][0]['text']
    a_fault(data, {'ed25519': EVERY_TARGET},
            'the capability ed25519_import of the family ed25519 has no text in a program\'s '
            'terms')
    for internal in ('the concept `detail::backend::x`', 'its `backend::x`',
                     'what its engine has', 'the `ed25519_import` concept',
                     'ed25519_import, its concept'):
        data = small_table()
        data['families'][0]['capabilities'][0]['text'] = internal
        a_fault(data, {'ed25519': EVERY_TARGET},
                'the capability ed25519_import of the family ed25519 has no text in a '
                'program\'s terms')


def test_a_cell_lists_known_capabilities_its_use_operations_among_them(_: Path) -> None:
    data = small_table()
    data['families'][0]['backends']['sodium']['capabilities'].append('ed25519_agreement')
    a_fault(data, {'ed25519': EVERY_TARGET},
            'the family ed25519 gives sodium the capability ed25519_agreement, which the family '
            'does not list')
    data = small_table()
    data['families'][0]['backends']['sodium']['capabilities'].append('ed25519_import')
    a_fault(data, {'ed25519': EVERY_TARGET},
            'the family ed25519 lists a capability of sodium twice')
    # A cell that lists some of an algorithm's uses and not the others is a fault: supports_v
    # would count the algorithm absent though the cell claims part of it.
    data = small_table()
    data['families'][0]['capabilities'].append(
        {'name': 'ed25519_verifying', 'kind': 'use', 'text': 'verifying', 'engines': [ENGINE]})
    data['families'][0]['backends']['sodium']['capabilities'].append('ed25519_verifying')
    data['families'][0]['backends']['sodium']['capabilities'].remove('ed25519_signing')
    a_fault(data, {'ed25519': EVERY_TARGET},
            'the family ed25519 claims sodium, whose cell has none of ed25519_signing: '
            'supports_v counts the use operations of ed25519')
    # A cell with no use of any of the family's algorithms claims nothing a program can use.
    data = small_table()
    data['families'][0]['backends']['sodium']['capabilities'].remove('ed25519_signing')
    a_fault(data, {'ed25519': EVERY_TARGET},
            'the family ed25519 claims sodium, whose cell has the use operations of none of its '
            'algorithms')


def prehashed() -> generate.Data:
    """The small table with a second algorithm, Ed25519ph, whose one use is its own, as
    crypto.json's Ed25519 family: libsodium's cell lists it, and a second backend, BearSSL, has
    Ed25519 alone, as the browser's WebCrypto lacks Ed25519ph."""
    data = small_table()
    family = data['families'][0]
    family['names'].append({'name': 'ed25519ph', 'title': 'Ed25519ph',
                            'type': 'curves::ed25519::prehashed_signer<{backend}>'})
    family['capabilities'][3]['names'] = ['ed25519']
    family['capabilities'].append(
        {'name': 'ed25519ph', 'kind': 'use', 'text': 'signing a digest', 'names': ['ed25519ph'],
         'engines': ['ed25519_engine<tags::ed25519ph, {backend}>']})
    family['backends']['sodium']['capabilities'].append('ed25519ph')
    family['backends']['bearssl'] = {'capabilities': list(CELL), 'targets': ['emscripten']}
    data['operations'][0]['backends']['bearssl'] = {'tests': ['ed25519']}
    family['shown'] = 'ed25519'
    return data


def test_a_cell_may_lack_an_algorithm_whose_uses_it_lists_none_of(_: Path) -> None:
    # A cell has the algorithms whose every use it lists: BearSSL's has Ed25519 and not
    # Ed25519ph, and the header and the generated test say so cell by cell.
    data = prehashed()
    family = data['families'][0]
    generate.check_capabilities(data)
    assert generate.cell_algorithms(family, 'sodium') == ['ed25519', 'ed25519ph']
    assert generate.cell_algorithms(family, 'bearssl') == ['ed25519']
    header = generate.capabilities_header(data)
    assert ('inline constexpr bool supported<families::ed25519, families::ed25519, '
            'backends::bearssl> = true;') in header, header
    assert 'supported<families::ed25519, tags::ed25519ph, backends::bearssl>' not in header, (
        header)
    assert ('inline constexpr bool supported<families::ed25519, tags::ed25519ph, '
            'backends::sodium> = true;') in header, header
    test = generate.capabilities_test(data)
    assert ('static_assert(!crypto::supports_v<algorithm<families::ed25519, tags::ed25519ph>, '
            'backends::bearssl>);\n') in test, test
    assert ('static_assert(crypto::supports_v<algorithm<families::ed25519, tags::ed25519ph>, '
            'backends::sodium>);\n') in test, test


def test_a_cell_s_run_time_names_its_own_algorithms(_: Path) -> None:
    # `runtime` is true, false, or the list of the cell's algorithms decided at run time (the
    # browser's AES-192), which a refusal names after the targets.
    data = prehashed()
    family = data['families'][0]
    family['backends']['sodium']['runtime'] = ['ed25519ph']
    generate.check_capabilities(data)
    assert generate.runtime_words(family['backends']['sodium']) == ', ed25519ph at run time'
    assert generate.runtime_words({'runtime': True}) == ', at run time'
    assert generate.runtime_words({'runtime': False}) == ''
    assert generate.runtime_words({}) == ''
    assert ('sodium (native, wasip2, wasip3, emscripten, ed25519ph at run time)'
            ) in generate.have_list(data, family), generate.have_list(data, family)
    for wrong in ([], ['ed448'], 'yes', 1):
        family['backends']['sodium']['runtime'] = wrong
        a_fault(data, {'ed25519': EVERY_TARGET},
                'the family ed25519 gives sodium a runtime that is neither true, false nor a '
                'list of the algorithms its cell has')
    # An algorithm the cell does not have is not one of its run-time algorithms.
    family['backends']['sodium']['runtime'] = False
    family['backends']['bearssl']['runtime'] = ['ed25519ph']
    a_fault(data, {'ed25519': EVERY_TARGET}, 'the family ed25519 gives bearssl a runtime that')


def test_a_cell_that_needs_the_default_is_never_offered_in_its_place(_: Path) -> None:
    # The browser's P-256 needs BearSSL's, the family's default, linked: a refusal of the default
    # never offers it in the default's place, as a cell at run time is never offered.
    data = two_backends()
    family = data['families'][0]
    family['backends'] = {'sodium': {'capabilities': list(CELL), 'targets': 'all'},
                          'bearssl': {'capabilities': list(CELL), 'targets': ['native'],
                                      'needs_default': True}}
    data['operations'][0]['backends']['bearssl'] = {'tests': ['ed25519']}
    assert generate.others_of(data, family, 'native', 'sodium') == [], (
        generate.others_of(data, family, 'native', 'sodium'))
    # It is named, with what it needs (review 7 I2, m3): the default is not the only backend there.
    text = generate.needs(data, family, 'native', 'sodium')
    assert 'one backend that has it' not in text, text
    assert ('which is not linked, and no other backend there replaces it. Add '
            '/webcpp/crypto//ed25519-default') in text, text
    assert ('The backends that have it: sodium (native, wasip2, wasip3, emscripten), bearssl '
            '(native, with sodium linked).') in text, text
    # Where the cell is not, the default is the one backend that has the family.
    assert 'and the one backend that has it there' in generate.needs(data, family, 'wasip2',
                                                                     'sodium')
    assert 'with sodium linked' in generate.have_list(data, family)
    family['backends']['bearssl']['needs_default'] = False
    assert generate.others_of(data, family, 'native', 'sodium') == ['bearssl']
    family['backends']['bearssl']['needs_default'] = 'yes'
    a_fault(data, {'ed25519': EVERY_TARGET},
            'the family ed25519 gives bearssl a needs_default that is neither true nor false')


def test_a_browser_test_is_a_program_and_its_asyncify_twin(scratch: Path) -> None:
    # browser-run declares a program on Emscripten and its Asyncify twin, whatever the Jamfile's
    # targets; a table may cite either.
    written(scratch, 'test/Jamfile', (
        'webcpp.targets native wasip2 ;\ncrypto-run a : a.cpp ;\n'
        'browser-run b : b_test.cpp : <library>/webcpp/crypto//browser ;\n'))
    found = generate.tests(scratch)
    assert found == {'a': ['native', 'wasip2'], 'b': ['emscripten'],
                     'b_asyncify': ['emscripten']}, found
    written(scratch, 'test/Jamfile', 'if $(x)\n{\n    browser-run b : b_test.cpp ;\n}\n')
    try:
        generate.tests(scratch)
    except generate.Fault as fault:
        assert 'browser-run' in str(fault) and 'inside a block' in str(fault), fault
    else:
        raise AssertionError('a browser test inside an if was read')


def two_forms() -> generate.Data:
    """The small table with Ed25519's signing and verifying each in a digest and a message form,
    as P-256's, and a cell of the digest forms."""
    data = small_table()
    capabilities = data['families'][0]['capabilities']
    capabilities[3].update(form='digest', either=['ed25519_message_signing'])
    capabilities += [
        {'name': 'ed25519_message_signing', 'kind': 'use', 'text': 'signing a message',
         'form': 'message', 'engines': [ENGINE], 'either': ['ed25519_signing']},
        {'name': 'ed25519_verifying', 'kind': 'use', 'text': 'verifying', 'form': 'digest',
         'engines': [ENGINE], 'either': ['ed25519_message_verifying']},
        {'name': 'ed25519_message_verifying', 'kind': 'use', 'text': 'verifying a message',
         'form': 'message', 'engines': [ENGINE], 'either': ['ed25519_verifying']}]
    data['families'][0]['backends']['sodium']['capabilities'].append('ed25519_verifying')
    return data


def test_a_use_in_either_form_satisfies_the_family_s_use(_: Path) -> None:
    data = two_forms()
    generate.check_capabilities(data)
    assert generate.uses_of(data['families'][0], 'ed25519') == [
        ['ed25519_message_signing', 'ed25519_signing'],
        ['ed25519_message_verifying', 'ed25519_verifying']]
    # The message forms alone satisfy the uses too.
    cell = data['families'][0]['backends']['sodium']['capabilities']
    cell.remove('ed25519_signing')
    cell.remove('ed25519_verifying')
    cell += ['ed25519_message_signing', 'ed25519_message_verifying']
    generate.check_capabilities(data)
    # Neither form of verifying is no use of the algorithm.
    cell.remove('ed25519_message_verifying')
    a_fault(data, {'ed25519': EVERY_TARGET},
            'the family ed25519 claims sodium, whose cell has none of ed25519_message_verifying, '
            'ed25519_verifying: supports_v counts the use operations of ed25519')
    data = two_forms()
    del data['families'][0]['capabilities'][3]['either']
    a_fault(data, {'ed25519': EVERY_TARGET},
            'the capability ed25519_message_signing of the family ed25519 may stand for '
            'ed25519_signing, which is no use capability of the family that may stand for it')


def test_a_cell_has_its_uses_in_one_form(_: Path) -> None:
    # Signing a digest and verifying a message alone: no one form has both.
    data = two_forms()
    cell = data['families'][0]['backends']['sodium']['capabilities']
    cell.remove('ed25519_verifying')
    cell.append('ed25519_message_verifying')
    a_fault(data, {'ed25519': EVERY_TARGET},
            'the family ed25519 gives sodium its uses in no one form')
    # Both forms of signing with one of verifying share that one.
    cell.append('ed25519_message_signing')
    generate.check_capabilities(data)
    # Partners name two forms.
    data = two_forms()
    data['families'][0]['capabilities'][4]['form'] = 'digest'
    a_fault(data, {'ed25519': EVERY_TARGET},
            'the capability ed25519_signing of the family ed25519 may stand for '
            'ed25519_message_signing, and the two do not name two forms')


def test_a_backend_s_traits_agree_with_its_cells(_: Path) -> None:
    data = small_table()
    data['backends']['sodium']['exports_secret_keys'] = False
    a_fault(data, {'ed25519': EVERY_TARGET},
            'sodium exports no secret keys, and its cell of the family ed25519 lists an export '
            'capability')
    data = small_table()
    data['backends']['sodium']['imports_secret_keys'] = False
    a_fault(data, {'ed25519': EVERY_TARGET},
            'sodium imports no secret keys, and its cell of the family ed25519 lists an import '
            'capability')
    data = small_table()
    data['backends']['sodium']['imports_secret_keys'] = False
    data['families'][0]['backends']['sodium']['capabilities'].remove('ed25519_import')
    a_fault(data, {'ed25519': EVERY_TARGET},
            'sodium imports no secret keys and does not generate the keys of the family ed25519: '
            'it has no way to make one')
    data['families'][0]['backends']['sodium']['capabilities'].append('ed25519_generate')
    generate.check_capabilities(data)
    header = generate.capabilities_header(data)
    assert ('inline constexpr bool imports_secret_keys_v = false;\ntemplate <>\n'
            'inline constexpr bool imports_secret_keys_v<backends::bearssl> = true;\n\n') in (
        header), header
    assert 'inline constexpr bool exports_secret_keys_v<backends::sodium> = true;\n' in header


def test_the_header_writes_each_capability_s_tag_and_cell(_: Path) -> None:
    data = small_table()
    data['families'][0]['backends']['sodium']['targets'] = ['native', 'wasip3']
    header = generate.capabilities_header(data)
    assert ('namespace webcpp::crypto::capabilities {\n\n/**\n * The capability `ed25519_import` '
            'of the family Ed25519, a key made from secret bytes the program\n * gives: '
            '`from_secret`.\n */\nstruct ed25519_import;\n') in header, header
    # The public tags' comments name no internal concept (design D10): the generated test alone
    # writes the concepts.
    tags = header[header.index('namespace webcpp::crypto::capabilities {'):
                  header.index('}  // namespace webcpp::crypto::capabilities')]
    assert 'detail::backend' not in tags and 'backend::' not in tags, tags
    assert ('#if defined(WEBCPP_CRYPTO_DETAIL_TARGET_NATIVE) || defined(WEBCPP_TARGET_WASIP3)\n'
            'template <>\ninline constexpr bool capability_supported<capabilities::ed25519_export,'
            ' backends::sodium> = true;\n#endif\n') in header, header
    # A capability the cell does not list has no cell.
    assert 'capability_supported<capabilities::ed25519_generate' not in header, header
    assert ('using shipped_backends = backend_list<backends::bearssl, backends::sodium>;\n'
            ) in header, header


def two_engines() -> generate.Data:
    """The small table whose signing has two engines."""
    data = small_table()
    data['families'][0]['capabilities'][3]['engines'].append(
        'ed25519ph_engine<tags::ed25519ph, {backend}>')
    return data


def test_the_generated_test_checks_the_engines_both_ways(_: Path) -> None:
    test = generate.capabilities_test(small_table())
    # Each capability asks its concept of a marked engine alone, and counts those that meet it.
    assert ('template <class Backend, class Engine, bool Marked = specialized_engine_v<Engine>>\n'
            'constexpr bool meets_ed25519_export = false;\n/** A marked engine: its concept. */\n'
            'template <class Backend, class Engine>\n'
            'constexpr bool meets_ed25519_export<Backend, Engine, true> = '
            'backend::ed25519_export<Engine>;\n') in test, test
    assert ('template <class Backend>\nconstexpr std::size_t ed25519_export() {\n    return '
            '(meets_ed25519_export<Backend, ed25519_engine<families::ed25519, Backend>> ? 1U : '
            '0U);\n}\n') in test, test
    # One engine a line where a capability has several.
    test_of_two = generate.capabilities_test(two_engines())
    assert ('    return (meets_ed25519_signing<Backend, ed25519_engine<families::ed25519, '
            'Backend>> ? 1U : 0U) +\n           (meets_ed25519_signing<Backend, '
            'ed25519ph_engine<tags::ed25519ph, Backend>> ? 1U : 0U);\n') in test_of_two, (
        test_of_two)
    assert 'engines of the capability `ed25519_signing`' in test_of_two, test_of_two
    # The cell is present exactly where they all do, on each backend the target links.
    assert ('static_assert(!linked<Backend> || ed25519_generate<Backend>() ==\n'
            '                      (capability_supported<capabilities::ed25519_generate, Backend> '
            '? 1U : 0U),\n                  "crypto.json\'s cell ed25519_generate disagrees'
            ) in test, test
    # The traits against the engines: none of the governed kind where false; a key's export
    # where it imports, its import where it has its public key, where true.
    assert ('static_assert(!linked<Backend> || exports_secret_keys_v<Backend> ||\n'
            '                      (ed25519_export<Backend>()) == 0U,\n') in test, test
    assert ('static_assert(!linked<Backend> || !exports_secret_keys_v<Backend> ||\n'
            '                      ed25519_import<Backend>() == 0U || '
            '(ed25519_export<Backend>() == 1U),\n') in test, test
    assert 'static_assert(every_backend_checked(shipped_backends{}));\n' in test, test
    # supports_capability_v of every capability on every backend, and the traits.
    assert ('static_assert(!crypto::supports_capability_v<crypto::capabilities::ed25519_generate'
            ', backends::sodium>);\n') in test, test
    assert ('static_assert(!crypto::supports_capability_v<crypto::capabilities::ed25519_import, '
            'backends::bearssl>);\n') in test, test
    assert 'static_assert(crypto::imports_secret_keys_v<backends::bearssl>);\n' in test, test


def test_a_family_that_names_an_unknown_backend_is_a_fault(_: Path) -> None:
    data = small_table()
    data['families'][0]['backends']['botan'] = {'targets': 'all'}
    a_fault(data, {'ed25519': EVERY_TARGET},
            'the family ed25519 names the backend botan, which is no tag of backends')
    data = small_table()
    data['families'][0]['backends']['system'] = {'targets': 'all'}
    a_fault(data, {'ed25519': EVERY_TARGET},
            'the family ed25519 names the backend system, which is no tag of backends')


def test_a_cell_claimed_where_no_test_runs_is_a_fault(_: Path) -> None:
    a_fault(small_table(), {'ed25519': ['native', 'wasip2', 'wasip3']},
            'the family ed25519 claims sodium on emscripten, where no test of its operations '
            'on sodium runs')
    data = small_table()
    data['backends']['sodium']['targets'] = ['native']
    data['families'][0]['backends']['sodium']['targets'] = ['native', 'wasip2']
    a_fault(data, {'ed25519': EVERY_TARGET},
            'the family ed25519 claims sodium on wasip2, where sodium is not built')


def a_default(targets: list[str], backend: Optional[str],
              compilers: Optional[list[str]] = None,
              tests: Optional[list[str]] = None) -> generate.Data:
    """A row of a family's defaults, on targets, for the compilers named, else for every one."""
    row: generate.Data = {'targets': targets, 'backend': backend,
                          'tests': ['ed25519'] if tests is None else tests, 'why': 'w'}
    if compilers is not None:
        row['compilers'] = compilers
    return row


def test_a_default_is_a_backend_of_the_family_its_tests_run_on(_: Path) -> None:
    data = small_table()
    every = {'ed25519': EVERY_TARGET, 'ed25519_native': ['native']}
    data['families'][0]['default'] = [a_default(['native'], 'sodium')]
    a_fault(data, every, 'the family ed25519 has no default on wasip2, wasip3, emscripten')
    data['families'][0]['default'] = [a_default(EVERY_TARGET, 'bearssl')]
    a_fault(data, every,
            'the family ed25519 defaults to bearssl on native, which does not have it there')
    data['families'][0]['default'] = [a_default(EVERY_TARGET, 'sodium'),
                                      a_default(['native'], 'sodium')]
    a_fault(data, every, 'the family ed25519 has two defaults on native')
    # A compiler's row restates its target's default with a reason of its own; it never changes
    # the backend, which the target alone chooses.
    wasm = ['wasip2', 'wasip3', 'emscripten']
    data['families'][0]['default'] = [a_default(wasm, 'sodium'),
                                      a_default(['native'], 'sodium', ['clang', 'gcc']),
                                      a_default(['native'], 'sodium', ['msvc'])]
    generate.check_families(data, every)
    data['families'][0]['default'] = [a_default(wasm, 'sodium'),
                                      a_default(['native'], 'sodium', ['clang', 'gcc']),
                                      a_default(['native'], None, ['msvc'])]
    a_fault(data, every, 'the family ed25519 has two default backends on native, sodium and '
            'none: the target alone chooses it')
    # The compilers are names of crypto.json's compilers, so that two rows cannot name one
    # compiler in two spellings: each compiler of a target has one row.
    data['families'][0]['default'] = [a_default(wasm, 'sodium'),
                                      a_default(['native'], 'sodium', ['Clang and GCC']),
                                      a_default(['native'], 'sodium', ['msvc'])]
    a_fault(data, every, 'the family ed25519\'s default on native names the compiler Clang and '
            'GCC, which crypto.json\'s compilers does not list')
    data['families'][0]['default'] = [a_default(wasm, 'sodium'),
                                      a_default(['native'], 'sodium', ['clang', 'gcc']),
                                      a_default(['native'], 'sodium', ['gcc', 'msvc'])]
    a_fault(data, every, 'the family ed25519 has two defaults on native with gcc')
    data['families'][0]['default'] = [a_default(EVERY_TARGET, 'sodium'),
                                      a_default(['native'], 'sodium', ['msvc'])]
    a_fault(data, every, 'the family ed25519 has two defaults on native with msvc')
    data['families'][0]['default'] = [a_default(wasm, 'sodium'),
                                      a_default(['native'], 'sodium', ['clang']),
                                      a_default(['native'], 'sodium', ['msvc'])]
    a_fault(data, every, 'the family ed25519 has no default on native with gcc')
    # A default is claimed only where a test that fixes it runs.
    data['families'][0]['default'] = [a_default(EVERY_TARGET, 'sodium',
                                                tests=['ed25519_native'])]
    a_fault(data, every, 'the family ed25519\'s default on wasip2 names the test ed25519_native, '
            'which does not run there')
    data['families'][0]['default'] = [a_default(EVERY_TARGET, 'sodium', tests=['absent'])]
    a_fault(data, every, 'the family ed25519\'s default on native names the test absent, which '
            'does not run there')
    data = small_table()
    data['operations'][0]['family'] = 'ed448'
    a_fault(data, {'ed25519': EVERY_TARGET},
            'the operation sign names the family ed448, which crypto.json does not list')


def two_backends() -> generate.Data:
    """small_table with BearSSL's Ed25519 on every target, and libsodium the default natively
    alone, BearSSL elsewhere."""
    data = small_table()
    family = data['families'][0]
    family['backends']['bearssl'] = {'capabilities': list(CELL), 'targets': 'all'}
    family['shown'] = 'ed25519'
    family['default'] = [a_default(['native'], 'sodium'),
                         a_default(['wasip2', 'wasip3', 'emscripten'], 'bearssl')]
    return data


def test_the_defaults_header_chooses_by_the_target_alone(_: Path) -> None:
    header = generate.defaults_header(two_backends())
    assert header.startswith('#ifndef WEBCPP_CRYPTO_DETAIL_DEFAULTS_HPP\n'), header
    assert '#include <webcpp/crypto/detail/capabilities.hpp>\n' in header, header
    assert ('template <class Family>\nstruct default_backend_of {};\n') in header, header
    assert ('#ifdef WEBCPP_CRYPTO_DETAIL_TARGET_NATIVE\n'
            '/** Defined where libsodium is the default of Ed25519. */\n'
            '#define WEBCPP_CRYPTO_DETAIL_DEFAULT_ED25519_SODIUM 1\n'
            '/** The default of Ed25519 on native: libsodium. */\n'
            'template <>\nstruct default_backend_of<families::ed25519> {\n'
            '    /** `backends::sodium`. */\n    using type = backends::sodium;\n};\n'
            '#elif defined(WEBCPP_TARGET_WASIP2) || defined(WEBCPP_TARGET_WASIP3) || '
            'defined(WEBCPP_TARGET_EMSCRIPTEN)\n') in header, header
    assert 'using type = backends::bearssl;\n};\n#endif\n' in header, header
    assert ('template <class Family>\n'
            'using default_backend_t = default_backend_of<Family>::type;\n') in header, header
    # AES-GCM's default keeps version 0.1's name, default_backend; a table without it has none.
    assert 'using default_backend =' not in header, header
    # A family whose default is the same on every target needs no condition.
    one = generate.defaults_header(small_table())
    assert ('#define WEBCPP_CRYPTO_DETAIL_DEFAULT_ED25519_SODIUM 1\n/** The default of Ed25519 '
            'on native, wasip2, wasip3, emscripten: libsodium. */\n') in one, one
    assert '#if' not in one.split('struct default_backend_of {};', 1)[1], one


def test_the_other_backend_a_refusal_names_is_chosen_as_stated(_: Path) -> None:
    # The other backend is the first of crypto.json's backends, not of the family's, that has
    # the family on the target when the program is built; the type is the family's shown name.
    data = two_backends()
    family = data['families'][0]
    family['backends'] = {'sodium': {'capabilities': list(CELL), 'targets': 'all'},
                          'bearssl': {'capabilities': list(CELL), 'targets': 'all'}}
    family['names'].append({'name': 'ed25519ph', 'title': 'Ed25519ph',
                            'type': 'curves::ed25519ph::keypair<{backend}>'})
    text = generate.needs(data, family, 'native', 'sodium')
    assert 'as in curves::ed25519::basic_keypair<backends::bearssl>.' in text, text
    # A backend that has the family only at run time is never offered in its place.
    family['backends']['bearssl'] = {'capabilities': list(CELL), 'targets': 'all', 'runtime': True}
    text = generate.needs(data, family, 'native', 'sodium')
    assert 'and no other backend there replaces it' in text, text
    assert 'bearssl (native, wasip2, wasip3, emscripten, at run time)' in text, text
    assert 'one backend that has it' not in text, text
    assert 'name another backend' not in text, text
    # A family whose default has another backend must say which name its refusal shows.
    family['backends']['bearssl'] = {'capabilities': list(CELL), 'targets': 'all'}
    data['operations'][0]['backends']['bearssl'] = {'tests': ['ed25519']}
    del family['shown']
    a_fault(data, {'ed25519': EVERY_TARGET}, 'the family ed25519 has no shown name, which its '
            'default\'s refusal names with another backend')
    family['shown'] = 'ed448'
    a_fault(data, {'ed25519': EVERY_TARGET}, 'the family ed25519 shows ed448, which is none of '
            'its names')


def test_a_row_of_some_compilers_is_labelled_with_their_names(_: Path) -> None:
    data = small_table()
    assert generate.target_label(data, a_default(['native'], 'sodium', ['clang', 'gcc'])) == (
        'native, Clang and GCC')
    assert generate.target_label(data, a_default(['native'], 'sodium', ['msvc'])) == (
        'native, MSVC')
    assert generate.target_label(data, a_default(['wasip2', 'wasip3'], 'sodium')) == (
        'wasip2, wasip3')


def test_each_family_s_default_has_an_alias_that_links_it_per_target(_: Path) -> None:
    block = generate.default_aliases(two_backends())
    assert block.startswith(generate.ALIASES_BEGIN + '\n'), block
    assert block.endswith(generate.ALIASES_END + '\n'), block
    assert ('rule ed25519-default-linked ( properties * )\n{\n'
            '    switch [ webcpp-target.target-of $(properties) ]\n    {\n'
            '        case native : return <library>/third_party//sodium ;\n'
            '        case wasip2 : return <library>/third_party//bearssl ;\n'
            '        case wasip3 : return <library>/third_party//bearssl ;\n'
            '        case emscripten : return <library>/third_party//bearssl ;\n'
            '    }\n}\n'
            'alias ed25519-default : : : : <conditional>@ed25519-default-linked ;\n') in block, (
        block)
    # A family without a default has no alias.
    data = small_table()
    data['families'][0]['default'] = [a_default(EVERY_TARGET, None)]
    assert 'rule' not in generate.default_aliases(data), generate.default_aliases(data)
    # The block replaces the one of build.jam, whose other lines stay as they are.
    old = f'head\n{generate.ALIASES_BEGIN}\nold\n{generate.ALIASES_END}\ntail\n'
    assert generate.with_aliases(old, block) == f'head\n{block}tail\n'
    try:
        generate.with_aliases('no block\n', block)
    except generate.Fault as fault:
        assert 'build.jam has no block' in str(fault), fault
    else:
        raise AssertionError('a build.jam without the block was accepted')


def test_each_alias_has_a_row_and_a_fixture_that_runs_it_where_its_family_has_a_default(
        scratch: Path) -> None:
    # The page's table of the aliases: per family with a default, its alias, the library it links
    # on each target and the fixture of the user's Jamfiles that builds and runs it,
    # <family>_default, which must build and run on every target where the family has a default.
    def outcome(name: str, text: str) -> generate.Outcome:
        return generate.Outcome(written(scratch, f'{name}.outcome', text))
    every = 'targets: native wasip2 wasip3 emscripten\nbuild: succeeds\nrun: app\nok\n'
    cases = {'ed25519_default': ([], outcome('every', every))}
    page = generate.aliases_page(two_backends(), cases)
    assert ('|`+/webcpp/crypto//ed25519-default+`\n|Ed25519\n|`+/third_party//sodium+` on '
            'native; `+/third_party//bearssl+` on wasip2, wasip3, emscripten\n'
            '|<<crypto-jamfile-cases,`+ed25519_default+`>>\n') in page, page
    # One library on every target is said so.
    one = generate.aliases_page(small_table(), cases)
    assert '|`+/third_party//sodium+` on every target\n' in one, one
    # A family without a default has no row.
    data = small_table()
    data['families'][0]['default'] = [a_default(EVERY_TARGET, None)]
    assert '|`+/webcpp' not in generate.aliases_page(data, {}), generate.aliases_page(data, {})
    # An alias without its fixture, with one that fails, or with one that leaves out a target
    # where its family has a default, is a fault.
    for broken, wanted in (
            ({}, 'has no fixture ed25519_default'),
            ({'ed25519_default': ([], outcome('fails', every.replace('succeeds', 'fails')))},
             'has no fixture ed25519_default'),
            ({'ed25519_default': ([], outcome('native', every.replace(' wasip2', '')))},
             'the fixture ed25519_default does not run on wasip2')):
        try:
            generate.aliases_page(two_backends(), broken)
        except generate.Fault as fault:
            assert wanted in str(fault), fault
        else:
            raise AssertionError(f'no fault saying {wanted}')


def test_a_family_without_a_default_has_no_type(_: Path) -> None:
    data = small_table()
    data['families'][0]['default'] = [a_default(EVERY_TARGET, None)]
    header = generate.defaults_header(data)
    assert 'default_backend_of<families::ed25519>' not in header, header
    assert 'WEBCPP_CRYPTO_DETAIL_DEFAULT_ED25519' not in header, header


def test_the_default_s_refusal_says_what_the_program_needs(_: Path) -> None:
    header = generate.capabilities_header(two_backends())
    native, rest = header.split('#elif defined(WEBCPP_TARGET_WASIP2)\n', 1)
    emscripten = rest.split('#elif defined(WEBCPP_TARGET_EMSCRIPTEN)\n', 1)[1].split('#endif')[0]
    sodium = '::webcpp::crypto::backends::sodium'
    # The default, not linked: what to add, and the type that names another backend.
    assert (f'static_assert(!std::is_same_v<Backend, {sodium}> || '
            f'::webcpp::crypto::detail::linked<{sodium}>, "webcpp::crypto: Ed25519\'s default '
            'backend on this target is libsodium, which is not linked. Add '
            '/webcpp/crypto//ed25519-default, the default\'s library on every target, to the '
            'program\'s Jamfile, as in: exe app : app.cpp /webcpp/crypto//crypto '
            '/webcpp/crypto//ed25519-default ; or name another backend in the type, as in '
            'curves::ed25519::basic_keypair<backends::bearssl>. The backends that have it: '
            'sodium (native, wasip2, wasip3, emscripten), bearssl (native, wasip2, wasip3, '
            'emscripten). (without b2: define WEBCPP_CRYPTO_HAS_SODIUM=1 and link '
            'libsodium)")') in native, native
    # The default, linked, whose header the program did not include.
    assert (f'static_assert(!std::is_same_v<Backend, {sodium}> || '
            f'!::webcpp::crypto::detail::linked<{sodium}>, "webcpp::crypto: sodium\'s Ed25519 '
            'is in <webcpp/crypto/backends/sodium.hpp>') in native, native
    # Where no other backend has the family, there is no other type to name.
    data = small_table()
    alone = generate.capabilities_header(data).split('#elif defined(WEBCPP_TARGET_EMSCRIPTEN)\n',
                                                     1)[1]
    assert ('"webcpp::crypto: Ed25519\'s default backend on this target is libsodium, which is '
            'not linked, and the one backend that has it there. Add '
            '/webcpp/crypto//ed25519-default, the default\'s library on every target, to the '
            'program\'s Jamfile, as in: exe app : app.cpp /webcpp/crypto//crypto '
            '/webcpp/crypto//ed25519-default ; (without b2: define WEBCPP_CRYPTO_HAS_SODIUM=1 and '
            'link libsodium)")') in alone, alone
    assert 'default backend on this target is BearSSL' in emscripten, emscripten
    # Any other type is refused as no backend of the family, and nothing else is.
    assert ('static_assert(std::is_same_v<Backend, ::webcpp::crypto::backends::bearssl> || '
            f'std::is_same_v<Backend, {sodium}>, "webcpp::crypto: Ed25519 has no backend of that '
            'name.') in native, native
    assert ('template <class Backend>\ninline constexpr bool linked = false;\n'
            '#ifdef WEBCPP_CRYPTO_HAS_BEARSSL\ntemplate <>\n'
            'inline constexpr bool linked<backends::bearssl> = true;\n#endif\n') in header, header


def test_a_refusal_holds_on_its_target(_: Path) -> None:
    data = small_table()
    data['families'][0]['backends']['sodium']['targets'] = ['native']
    header = generate.capabilities_header(data)
    native, rest = header.split('#elif defined(WEBCPP_TARGET_WASIP2)\n', 1)
    wasip2 = rest.split('#elif', 1)[0]
    # Natively sodium has Ed25519: a primary engine reached means its header is not included.
    assert 'sodium\'s Ed25519 is in <webcpp/crypto/backends/sodium.hpp>' in native, native
    # On wasip2 it has none, and is never told to include a header that would not give it.
    assert ('"webcpp::crypto: sodium has no Ed25519 on wasip2. The backends that have it: sodium '
            '(native).")') in wasip2, wasip2
    assert 'is in <webcpp/crypto/backends/sodium.hpp>' not in wasip2, wasip2
    assert '#ifdef WEBCPP_CRYPTO_DETAIL_TARGET_NATIVE\n' in native, native
    assert header.count('#define WEBCPP_CRYPTO_DETAIL_REFUSE_ED25519(Backend)') == 4, header


def test_a_type_names_only_crypto_s_namespaces_from_the_root(_: Path) -> None:
    data = small_table()
    data['families'][0]['names'][0]['type'] = 'curves::ed25519::basic<std::size_t{32}, {backend}>'
    test = generate.capabilities_test(data)
    assert 'crypto::curves::ed25519::basic<std::size_t{32}, backends::sodium>' in test, test


def test_a_family_of_functions_has_no_type_to_make(_: Path) -> None:
    # A family whose operations are free functions names no algorithm type: its cells are
    # asserted through the test's own `algorithm`, and nothing is made.
    data = small_table()
    del data['families'][0]['names'][0]['type']
    test = generate.capabilities_test(data)
    assert ('static_assert(crypto::supports_v<algorithm<families::ed25519, families::ed25519>, '
            'backends::sodium>);\n') in test, test
    assert 'webcpp::test::made<' not in test, test


def test_a_title_ending_in_s_takes_an_apostrophe_alone(_: Path) -> None:
    # "BIP 352 silent payments's" is not English: a title that ends in s is possessive with the
    # apostrophe alone, in the default's refusal and the primary engine's Doc Comment.
    data = small_table()
    family = data['families'][0]
    family['title'] = 'BIP 352 silent payments'
    text = generate.needs(data, family, 'native', 'sodium')
    assert "webcpp::crypto: BIP 352 silent payments' default backend" in text, text
    header = generate.capabilities_header(data)
    assert "The refusals of the family BIP 352 silent payments' primary engine" in header, header
    assert "payments's" not in header, header


def test_a_family_s_comment_names_the_namespace_of_its_header(_: Path) -> None:
    # A family of a module header (curves/secp256k1/ellswift.hpp) is of the namespace that
    # header's directory names, deeper than the plan's group `curves`; a family whose group is
    # already deeper than its header keeps its group.
    data = small_table()
    family = data['families'][0]
    family['group'] = 'curves'
    family['header'] = '<webcpp/crypto/curves/ed25519/module.hpp>'
    header = generate.capabilities_header(data)
    assert 'The family Ed25519, of `curves::ed25519`, also the tag' in header, header
    family['group'] = 'curves::ed25519'
    family['header'] = '<webcpp/crypto/curves/ed25519.hpp>'
    header = generate.capabilities_header(data)
    assert 'The family Ed25519, of `curves::ed25519`, also the tag' in header, header


def test_the_check_prints_each_file_that_differs(scratch: Path) -> None:
    files = {scratch / 'include/a.hpp': 'one\n', scratch / 'test/b.cpp': 'two\n'}
    generated = scratch / 'doc/generated'
    for path, text in files.items():
        written(path.parent, path.name, text)
    printed = io.StringIO()
    with redirect_stderr(printed):
        assert generate.checked(files, scratch, generated) == 0
    assert printed.getvalue() == '', printed.getvalue()
    written(scratch / 'test', 'b.cpp', 'twO\n')
    written(generated, 'old.adoc', '')
    with redirect_stderr(printed):
        assert generate.checked(files, scratch, generated) == 1
    assert printed.getvalue() == (
        'generate.py: test/b.cpp is not what crypto.json and the tree give: run python3 '
        'libs/crypto/doc/tables/generate.py\n'
        'generate.py: doc/generated/old.adoc is generated by nothing: remove it\n'), (
        printed.getvalue())


def test_the_check_names_a_file_that_differs(scratch: Path) -> None:
    files = {scratch / 'include/a.hpp': 'one\n', scratch / 'test/b.cpp': 'two\n'}
    for path, text in files.items():
        written(path.parent, path.name, text)
    assert generate.stale(files) == [], generate.stale(files)
    written(scratch / 'test', 'b.cpp', 'twO\n')
    assert generate.stale(files) == [scratch / 'test/b.cpp'], generate.stale(files)
    (scratch / 'include/a.hpp').unlink()
    assert generate.stale(files) == [scratch / 'include/a.hpp', scratch / 'test/b.cpp'], (
        generate.stale(files))


def lane_table(target: str, sizes: dict[str, int], variant: str = 'release',
               files: tuple[str, ...] = (), date: str = '2026-11-18') -> generate.Data:
    """A table the lane sizes writes (webcpp.program-sizes) on target, of the programs given with
    their bytes over the baseline, in the files given, else the target's own file."""
    kinds = files or (('executable',) if target == 'native' else ('wasm',))
    rows = [{'program': name, 'file': kind, 'bytes': 1000 + extra, 'gzip': 500 + extra // 2,
             'over_baseline': extra, 'gzip_over_baseline': extra // 2}
            for name, extra in sizes.items() for kind in kinds]
    return {'variant': variant, 'target': target, 'toolset': f'clang-{target}',
            'baseline': 'baseline', 'date': date, 'host': 'Darwin arm64',
            'format': 'Mach-O' if target == 'native' else 'WebAssembly', 'programs': rows}


def sized_table() -> generate.Data:
    """small_table's Ed25519 with the operation its lane programs measure."""
    data = small_table()
    data['families'][0]['measured'] = 'signature of a 32-byte message'
    return data


def test_the_size_matrix_reads_the_lane_s_tables(_: Path) -> None:
    sizes = generate.imported([lane_table('native', {'baseline': 0, 'ed25519_sodium': 2048}),
                               lane_table('emscripten', {'baseline': 0, 'ed25519_sodium': 4096},
                                          files=('js', 'wasm'), date='2026-11-17')])
    page = generate.sizes_page(sized_table(), sizes)
    # A cell is what its program adds to the baseline, raw and gzip -9n; on emscripten its .wasm
    # and .js together; a cell the lane has not built is not measured yet.
    assert ('|Ed25519 on libsodium: signature of a 32-byte message\n'
            '|+2,048 B, gzip +1,024 B\n'
            '|not measured yet\n'
            '|not measured yet\n'
            '|+8,192 B, gzip +4,096 B\n') in page, page
    assert ('|The baseline: the harness of every sized program, calling nothing of crypto\n'
            '|1,000 B, gzip 500 B\n'
            '|not measured yet\n'
            '|not measured yet\n'
            '|2,000 B, gzip 1,000 B\n') in page, page
    # Dated by the builds that measured it, each target with its toolset; natively the host and
    # the executable's format, which another host's native toolchain would not give.
    assert ('The lane sizes measured on 2026-11-17 to 2026-11-18, at variant=release: native, '
            'clang-native on Darwin arm64, the Mach-O executable stripped, whose segments are '
            'page-aligned: a small cell can add fewer raw bytes than its code, which its gzip -9n '
            'bytes show better; emscripten, '
            'clang-emscripten, the .wasm and its .js.') in page, page


def test_a_cell_the_backend_does_not_have_says_so(_: Path) -> None:
    data = sized_table()
    data['families'][0]['backends']['sodium'] = {'capabilities': list(CELL), 'targets': ['native']}
    sizes = generate.imported([lane_table('native', {'baseline': 0, 'ed25519_sodium': 1})])
    page = generate.sizes_page(data, sizes)
    assert ('|+1 B, gzip +0 B\n'
            '|not on this target\n'
            '|not on this target\n'
            '|not on this target\n') in page, page


def test_a_cell_s_own_measured_operation_replaces_the_family_s(_: Path) -> None:
    # A backend that refuses the family's fixed operation measures another, which its cell names:
    # the browser's P-256 signs a message, since WebCrypto has no prehashed form, where BearSSL's
    # signs a digest. A cell's own text replaces the family's, for its fixed operation and for
    # each of its sized operations; another cell keeps the family's. A cell's text that is not a
    # string, or that names an operation the family does not size, is a fault.
    data = sized_table()
    family = data['families'][0]
    family['sized_operations'] = {'verify': 'verification of a 32-byte message'}
    family['backends']['sodium']['measured'] = 'signature of a 64-byte message'
    family['backends']['sodium']['sized_operations'] = {
        'verify': 'verification of a 64-byte message'}
    rows = generate.size_rows(data)
    assert ('ed25519_sodium', family, 'sodium', 'signature of a 64-byte message') in rows, rows
    assert ('ed25519_sodium_verify', family, 'sodium',
            'verification of a 64-byte message') in rows, rows
    family['backends']['sodium']['sized_operations'] = {'other': 'what no program measures'}
    a_sizes_fault('crypto.json: the cell ed25519 on sodium names the sized operation other, '
                  'which the family does not size', [lane_table('native', {'baseline': 0})], data)
    family['backends']['sodium']['sized_operations'] = {}
    family['backends']['sodium']['measured'] = 7
    a_sizes_fault('crypto.json: the cell ed25519 on sodium has a measured that is no text',
                  [lane_table('native', {'baseline': 0})], data)


def a_sizes_fault(wanted: str, tables: list[generate.Data],
                  data: Optional[generate.Data] = None) -> None:
    """Checks that importing tables, or rendering them on data, is refused saying wanted."""
    try:
        generate.sizes_page(data or sized_table(), generate.imported(tables))
    except generate.Fault as fault:
        assert wanted in str(fault), fault
    else:
        raise AssertionError(f'no fault saying {wanted}')


def test_a_size_table_not_built_at_release_is_refused(_: Path) -> None:
    a_sizes_fault('a size table is built only from release builds, not variant=debug',
                  [lane_table('native', {'baseline': 0}, variant='debug')])
    a_sizes_fault('measure ed25519_sodium on native twice',
                  [lane_table('native', {'baseline': 0, 'ed25519_sodium': 1}),
                   lane_table('native', {'baseline': 0, 'ed25519_sodium': 2})])
    a_sizes_fault('measures gcm_bearssl, which is no program the lane sizes declares',
                  [lane_table('native', {'baseline': 0, 'gcm_bearssl': 1})])


def test_sizes_edited_by_hand_are_a_fault(_: Path) -> None:
    sizes = generate.imported([lane_table('native', {'baseline': 0, 'ed25519_sodium': 1})])
    sizes['tables'][0]['programs'][1]['over_baseline'] = 0
    try:
        generate.sizes_page(sized_table(), sizes)
    except generate.Fault as fault:
        assert 'doc/tables/sizes.json is not what generate.py --sizes wrote' in str(fault), fault
    else:
        raise AssertionError('a size edited by hand was taken')


def test_a_named_operation_is_a_row_under_its_cell(_: Path) -> None:
    # A family may size more operations of a cell than its fixed one: the program
    # <family>_<backend>_<operation>, whose text is the family's sized_operations entry, is a row
    # of its own after the cell's.
    data = sized_table()
    data['families'][0]['sized_operations'] = {'ph': 'Ed25519ph signature of a 32-byte message'}
    sizes = generate.imported([lane_table('native', {'baseline': 0, 'ed25519_sodium': 1,
                                                     'ed25519_sodium_ph': 7})])
    page = generate.sizes_page(data, sizes)
    assert ('|Ed25519 on libsodium: signature of a 32-byte message\n|+1 B, gzip +0 B\n'
            '|not measured yet\n|not measured yet\n|not measured yet\n\n'
            '|Ed25519 on libsodium: Ed25519ph signature of a 32-byte message\n'
            '|+7 B, gzip +3 B\n') in page, page


def test_what_the_size_matrix_cannot_read_is_a_fault(_: Path) -> None:
    # A program of no name form, a family without its measured operation and a table of no
    # program are faults that say what to write, never a KeyError or an IndexError.
    a_sizes_fault('measures ed25519_sodium_other, which is no program the lane sizes declares: '
                  'its programs are baseline, <family>_<backend> for a cell of crypto.json\'s '
                  'families, and <family>_<backend>_<operation> for an operation of the '
                  'family\'s sized_operations',
                  [lane_table('native', {'baseline': 0, 'ed25519_sodium_other': 1})])
    data = sized_table()
    del data['families'][0]['measured']
    a_sizes_fault('crypto.json: the family ed25519 has no measured, the text of the fixed '
                  'operation its sized programs call', [lane_table('native', {'baseline': 0})],
                  data)
    empty = lane_table('native', {})
    a_sizes_fault('a table of the lane sizes on native holds no program', [empty])
    undated = lane_table('native', {'baseline': 0})
    del undated['date']
    a_sizes_fault('a table of the lane sizes lacks date: run the lane again', [undated])


def test_a_backend_s_size_note_is_written_under_the_table(_: Path) -> None:
    data = sized_table()
    data['backends']['sodium']['size_note'] = 'libsodium is one library.'
    page = generate.sizes_page(data, generate.imported([lane_table('native', {'baseline': 0})]))
    assert page.endswith('|===\n\nlibsodium: libsodium is one library.\n'), page


def test_a_family_s_measured_constant_time_is_written_per_target(_: Path) -> None:
    data = small_table()
    data['families'][0]['backends']['sodium']['constant_time'] = {
        'wasip2': 'measured over the threshold ({rfc8032})'}
    notes = generate.constant_time_notes(data)
    assert notes == ('\nMeasured where a family differs from its backend\'s design:\n\n'
                     '* Ed25519 on libsodium, wasip2: measured over the threshold '
                     '(link:https://example.org[RFC 8032])\n'), notes
    assert generate.constant_time_notes(small_table()) == '', 'no entry, no list'


def test_a_measured_cell_escapes_the_bars_of_its_finding(_: Path) -> None:
    data = two_ciphers()
    entry = data['families'][0]['backends']['sodium']
    entry['constant_time'] = {'wasip2': 'dudect times it at |t| 13 ({rfc8439})'}
    text = generate.constant_time_of(data, 'chacha20_poly1305')
    # A bar in a table's cell ends the cell: |t| would split the finding over two cells.
    assert 'at \\|t\\| 13 (link:https://example.org/rfc8439[RFC 8439])' in text, text
    notes = generate.constant_time_notes(data)
    assert 'at |t| 13' in notes, 'a list item keeps its bars'


def two_ciphers() -> generate.Data:
    """A comparison table of two ciphers with D19's columns, the world's facts cited."""
    return {
        'sources': {'rfc8439': ['RFC 8439', 'https://example.org/rfc8439'],
                    'wireguard': ['WireGuard', 'https://example.org/wireguard']},
        'namespaces': {'ciphers': {
            'title': 'webcpp::crypto::ciphers',
            'columns': ['Algorithm', 'AEAD', 'Key', 'Nonce (IV)', 'Nonce misuse',
                        'Speed, with and without hardware support',
                        'Constant time, by design', 'Constant time, measured', 'Standards',
                        'Where it is used', "Browsers' WebCrypto", 'Choose it when'],
            'cited': ['Standards', 'Where it is used'],
            'rows': [['`chacha20_poly1305`: ChaCha20-Poly1305', 'yes', '32 bytes', '12 bytes',
                      'not resistant', '{speed:chacha20_poly1305}', 'yes',
                      '{constant_time:chacha20_poly1305}', '{rfc8439}',
                      'WireGuard ({wireguard})', 'no', 'a protocol names it'],
                     ['`aes256`: AES block cipher', 'no', '32 bytes', 'none',
                      'not applicable', 'not measured yet', 'yes', 'not measured yet',
                      '{rfc8439}', 'none on its own: every mode is built on it', 'no',
                      'one block']]}},
        'families': [{'name': 'chacha20_poly1305', 'title': 'ChaCha20-Poly1305',
                      'backends': {
                          'sodium': {'targets': 'all',
                                     'lane': {'native': ['memcheck', 'dudect'],
                                              'wasip2': ['dudect']},
                                     'constant_time': {
                                         'wasip2': 'over the threshold ({rfc8439})'}},
                          'bearssl': {'targets': 'all'}}}],
        'checkers': {'memcheck': 'memcheck (Linux)', 'dudect': 'dudect'},
        'backends': {'sodium': {'title': 'libsodium', 'targets': EVERY_TARGET},
                     'bearssl': {'title': 'BearSSL', 'targets': EVERY_TARGET}},
        'targets': EVERY_TARGET}


def measured(median: float, load: float = 1.0) -> generate.Data:
    """doc/performance.json's form, one case: ChaCha20-Poly1305 on libsodium, natively, on a
    machine of 18 cores whose 1-minute load was `load`."""
    return {'date': '2026-11-18', 'build': 'variant=release',
            'machine': {'cpu': 'Apple M5 Max', 'cores': 18},
            'load_average_before_after': [[load, 1.0, 1.0], [1.0, 1.0, 1.0]], 'cases': [
                {'family': 'chacha20_poly1305', 'backend': 'sodium', 'target': 'native',
                 'operation': 'seal of 16 KiB, 256-bit key', 'median_us': median}]}


def test_the_ciphers_table_has_the_columns_of_d19(_: Path) -> None:
    page = generate.namespace_page(two_ciphers(), 'ciphers', measured(22.5))
    for question in ('AEAD', 'Key', 'Nonce (IV)', 'Nonce misuse',
                     'Speed, with and without hardware support', 'Constant time, by design',
                     'Constant time, measured', 'Standards', 'Where it is used',
                     "Browsers' WebCrypto", 'Choose it when'):
        assert f'\n|{question}\n' in page, (question, page)
    # The speed is the measurement's, never typed: per target, each backend's median to three
    # significant figures, dated.
    assert ('|seal of 16 KiB, 256-bit key: native, libsodium 22.5 µs (2026-11-18, Apple M5 Max; '
            '<<crypto-performance>>)\n') in page, page
    # The measured constant time is what the lane covers, per backend and target, with the
    # family's finding where it has one, and not measured yet elsewhere.
    assert ('|libsodium: native, memcheck (Linux) and dudect, nothing found; wasip2, dudect: '
            'over the threshold (link:https://example.org/rfc8439[RFC 8439]); not measured yet '
            'on wasip3, emscripten. BearSSL: not measured yet '
            '(<<crypto-backends-constant-time>>)\n') in page, page
    # A machine loaded beyond half its cores is said so beside the figure.
    loaded = generate.namespace_page(two_ciphers(), 'ciphers', measured(22.5, load=89.6))
    assert '(2026-11-18, Apple M5 Max, under load: read the spread; <<crypto-performance>>)' in (
        loaded), loaded
    # A provisional measurement is said so beside the figure, as the throughput page says it.
    provisional = dict(measured(22.5, load=89.6), provisional=True)
    marked = generate.namespace_page(two_ciphers(), 'ciphers', provisional)
    assert ('(2026-11-18, Apple M5 Max, under load: read the spread, provisional; '
            '<<crypto-performance>>)') in marked, marked
    try:
        data = two_ciphers()
        data['namespaces']['ciphers']['rows'][0][5] = '{speed:aegis}'
        generate.namespace_page(data, 'ciphers', measured(22.5))
    except generate.Fault as fault:
        assert 'names the family aegis' in str(fault), fault
    else:
        raise AssertionError('a measurement of a family crypto.json does not list was written')


def test_a_world_fact_without_a_source_is_refused_naming_the_row(_: Path) -> None:
    data = two_ciphers()
    data['namespaces']['ciphers']['rows'][0][9] = 'WireGuard'
    try:
        generate.namespace_page(data, 'ciphers', measured(22.5))
    except generate.Fault as fault:
        assert str(fault) == ('crypto.json: the ciphers table\'s row `chacha20_poly1305`: '
                              'ChaCha20-Poly1305 states "Where it is used" without a source: '
                              'cite one, {<source>}, or begin it with "none"'), fault
    else:
        raise AssertionError('a world fact without a source was written')


def test_the_check_fails_after_a_measurement_changes(_: Path) -> None:
    before = generate.namespace_page(two_ciphers(), 'ciphers', measured(22.5))
    after = generate.namespace_page(two_ciphers(), 'ciphers', measured(23.0))
    assert before != after and 'libsodium 23 µs' in after, after


def test_the_decision_table_s_row_links_its_example(scratch: Path) -> None:
    written(scratch, 'example/xchacha_seal.cpp', '')
    entry = {'need': 'encrypt messages in a chat app', 'namespace': 'webcpp::crypto::ciphers',
             'api': '`xchacha20_poly1305`', 'backend': 'libsodium',
             'jamfile': '/webcpp/crypto//crypto', 'example': 'xchacha_seal',
             'section': 'crypto-chacha'}
    page = generate.use_cases_page({'use_cases': [entry]}, scratch)
    assert '\n|<<crypto-chacha,[.keep]`+xchacha_seal.cpp+`>>\n' in page, page
    try:
        generate.use_cases_page({'use_cases': [dict(entry, example='')]}, scratch)
    except generate.Fault as fault:
        assert str(fault) == ('crypto.json: the use case "encrypt messages in a chat app" names '
                              'no example: each row a program can follow links one'), fault
    else:
        raise AssertionError('a row without an example was written')
    # A row of what this version does not offer links none.
    page = generate.use_cases_page({'use_cases': [dict(entry, example='', jamfile='none')]},
                                   scratch)
    assert '\n|<<crypto-chacha>>\n' in page, page


def test_an_example_s_description_holding_a_tag_directive_is_a_fault(scratch: Path) -> None:
    licence = '// Copyright\n' * 6
    source = written(scratch, 'example/app.cpp',
                     licence + '// Does a thing. tag::program[]\n#include <a>\n')
    try:
        generate.first_comment(source)
    except generate.Fault as fault:
        assert 'app.cpp' in str(fault), fault
        assert 'tag::' in str(fault), fault
    else:
        raise AssertionError('a description with a tag directive was read')
    ended = written(scratch, 'example/ended.cpp', licence + '// Does a thing. end::program[]\n')
    try:
        generate.first_comment(ended)
    except generate.Fault as fault:
        assert 'ended.cpp' in str(fault), fault
    else:
        raise AssertionError('a description with an end directive was read')
    kept_apart = written(scratch, 'example/ok.cpp',
                         licence + '// Does a thing.\n//\n// tag::program[]\n#include <a>\n')
    assert generate.first_comment(kept_apart) == 'Does a thing.', generate.first_comment(kept_apart)


# The library's list as formats.hpp declares it, the shape the reader takes.
ALL_FORMATS_TEXT = (
    '/** The library\'s one list of formats. */\nusing all_formats =\n'
    '    codecs::format_list<formats::raw_t<>, formats::spki_t<>, formats::pkcs8_t,\n'
    '                        formats::der_t, formats::pem_t<formats::spki_t<>>,\n'
    '                        formats::pem_t<formats::pkcs8_t>>;\n')
COMPILED = ['raw', 'spki', 'pkcs8', 'der', 'pem(spki)', 'pem(pkcs8)']


def small_formats() -> generate.Data:
    """crypto.json's formats section for two types: an Ed25519 public key and a P-256 ECDSA
    signature."""
    return {'list': list(COMPILED), 'forms': ['compressed', 'uncompressed', 'xonly'],
            'types': [{'type': 'ed25519::public_key',
                       'pairs': {'raw': {'size': 32}, 'spki': {'size': 44}, 'pem(spki)': {}}},
                      {'type': 'p256::basic_public_key<B>',
                       'pairs': {'raw': {'size': 65}, 'raw(compressed)': {'size': 33},
                                 'spki': {'size': 91}, 'spki(compressed)': {'size': 59},
                                 'pem(spki)': {}, 'pem(spki(compressed))': {}}},
                      {'type': 'p256::basic_keypair<B>',
                       'pairs': {'raw': {'size': 32, 'secret': True},
                                 'pkcs8': {'size': 138, 'secret': True},
                                 'pem(pkcs8)': {'secret': True}}},
                      {'type': 'secp256k1::public_key',
                       'pairs': {'raw(xonly)': {'size': 32, 'encode_only': True}}},
                      {'type': 'p256::ecdsa_signature',
                       'pairs': {'raw': {'size': 64}, 'der': {'size': '8 to 72'}}}]}


def test_the_compiled_list_is_read_from_formats_hpp(scratch: Path) -> None:
    header = written(scratch, 'include/webcpp/crypto/formats.hpp', ALL_FORMATS_TEXT)
    assert generate.compiled_formats(header) == COMPILED, generate.compiled_formats(header)
    unknown = written(scratch, 'other.hpp', ALL_FORMATS_TEXT.replace('formats::der_t',
                                                                       'formats::jwk<int>'))
    try:
        generate.compiled_formats(unknown)
    except generate.Fault as fault:
        assert 'formats::jwk<int>' in str(fault), fault
    else:
        raise AssertionError('a format the reader cannot name was read')
    none = written(scratch, 'none.hpp', 'using all_formats = format_list<formats::raw_t<>>;\n')
    try:
        generate.compiled_formats(none)
    except generate.Fault as fault:
        assert 'all_formats' in str(fault), fault
    else:
        raise AssertionError('a header without the list was read')


def test_a_format_missing_from_the_compiled_list_fails_with_its_name(_: Path) -> None:
    # crypto.json's list is detail::all_formats's: a format the header lists and crypto.json
    # does not is named, as is one crypto.json lists and the header does not, and a pair of a
    # format or a point form the list does not hold.
    data = small_formats()
    data['list'].remove('der')
    try:
        generate.formats_page({'formats': data}, COMPILED)
    except generate.Fault as fault:
        assert 'der' in str(fault) and 'all_formats' in str(fault), fault
    else:
        raise AssertionError('a crypto.json without der was read against a list that has it')
    data = small_formats()
    data['list'].append('jwk')
    try:
        generate.formats_page({'formats': data}, COMPILED)
    except generate.Fault as fault:
        assert 'jwk' in str(fault), fault
    else:
        raise AssertionError('a format the compiled list does not hold was read')
    data = small_formats()
    data['list'] = ['spki'] + [name for name in COMPILED if name != 'spki']
    try:
        generate.formats_page({'formats': data}, COMPILED)
    except generate.Fault as fault:
        assert 'order' in str(fault), fault
    else:
        raise AssertionError('a list in another order was read')
    for spelling in ('jwk', 'raw(hybrid)', 'der(compressed)', 'pem(der)'):
        data = small_formats()
        data['types'][0]['pairs'][spelling] = {'size': 1}
        try:
            generate.formats_page({'formats': data}, COMPILED)
        except generate.Fault as fault:
            assert spelling in str(fault) and 'ed25519::public_key' in str(fault), fault
        else:
            raise AssertionError(f'the pair {spelling} was read')


def test_the_formats_table_has_a_row_per_type_and_the_pem_sizes_of_rfc_7468(_: Path) -> None:
    page = generate.formats_page({'formats': small_formats()}, COMPILED)
    lines = page.splitlines()
    # A column per format, each PEM beside its inner format.
    assert '|Type |raw |spki |pem(spki) |pkcs8 |pem(pkcs8) |der' in lines, page
    rows = page.split('\n\n')
    ed25519 = next(row for row in rows if 'ed25519::public_key' in row)
    # RFC 7468: 44 bytes are 60 characters on one line, 27 before and 25 after: 113.
    assert ed25519.splitlines()[1:] == ['|32', '|44', '|113', '|-', '|-', '|-'], ed25519
    p256 = next(row for row in rows if 'p256::basic_public_key' in row)
    # 91 bytes are 124 characters in 2 lines: 178; 59 are 80 in 2: 134.
    assert p256.splitlines()[1:4] == ['|65; `+compressed+` 33', '|91; `+compressed+` 59',
                                     '|178; `+compressed+` 134'], p256
    keypair = next(row for row in rows if 'p256::basic_keypair' in row)
    # 138 bytes are 184 characters in 3 lines, 28 before and 26 after: 241.
    assert keypair.splitlines()[1:] == ['|32, secret', '|-', '|-', '|138, secret',
                                        '|241, secret', '|-'], keypair
    xonly = next(row for row in rows if 'secp256k1::public_key' in row)
    assert xonly.splitlines()[1] == '|`+xonly+` 32 (encode only)', xonly
    signature = next(row for row in rows if 'ecdsa_signature' in row)
    assert signature.splitlines()[-2:] == ['|8 to 72', '|==='], signature
    data = small_formats()
    del data['types'][0]['pairs']['spki']
    try:
        generate.formats_page({'formats': data}, COMPILED)
    except generate.Fault as fault:
        assert 'pem(spki)' in str(fault) and 'ed25519::public_key' in str(fault), fault
    else:
        raise AssertionError('a PEM without its inner pair was given a size')


def test_llms_lists_a_function_with_its_use_case_and_backends(scratch: Path) -> None:
    written(scratch, 'include/webcpp/crypto/ciphers/x.hpp',
            '/** Seals data in place. */\nint seal(int);\n')
    data = small_table()
    data.update({'page': 'https://example.org/crypto.html', 'rules': [], 'llms': 'Summary.',
                 'namespaces': {'ciphers': {'title': 'webcpp::crypto::ciphers'}}})
    data['operations'] = [{'id': 'seal', 'family': 'ed25519', 'namespace': 'ciphers',
                           'api': 'ciphers::x', 'functions': ['seal'],
                           'header': '<webcpp/crypto/ciphers/x.hpp>', 'what': 'Seals.',
                           'section': 'crypto-x', 'backends': {'sodium': {'tests': ['t']}}}]
    data['families'][0]['backends']['sodium']['constant_time'] = {'wasip2': 'an open finding'}
    data['families'][0]['backends']['sodium']['lane'] = {'wasip2': ['dudect']}
    data['checkers'] = {'dudect': 'dudect'}
    data['use_cases'] = [{'need': 'encrypt a chat message', 'namespace': 'webcpp::crypto::ciphers',
                          'api': '`x`', 'backend': 'libsodium', 'jamfile': 'j', 'example': '',
                          'section': 'crypto-x'}]
    matrix = generate.Matrix(data, {'t': ['native', 'wasip2']}, {})
    text = generate.llms(data, matrix, scratch)
    assert text.startswith('# webcpp::crypto\n\n> Summary.\n'), text
    assert ('- [ciphers::x](https://example.org/crypto.html#crypto-x): Seals. Header '
            '<webcpp/crypto/ciphers/x.hpp>. Backends: libsodium (/third_party//sodium) on '
            'native, wasip2. Default: libsodium on native, wasip2, wasip3, emscripten. Use it '
            'to: encrypt a chat message.\n  - seal: Seals data in place.\n') in text, text
    assert ('## Constant time, measured\n\n- Ed25519: libsodium: wasip2, dudect: an open '
            'finding; not measured yet on native, wasip3, emscripten.\n') in text, text


def test_every_backend_s_facts_and_design_are_written_with_its_own_suite(_: Path) -> None:
    data = small_table()
    for name in ('bearssl', 'sodium'):
        data['backends'][name].update({
            'library': f"{data['backends'][name]['title']} 1.0", 'licence': 'ISC',
            'own_api': '`<x.h>`',
            'allocation': 'none ({rfc8032})', 'constant_time': 'by design ({rfc8032})',
            'constant_time_sources': []})
    data['backends']['sodium']['own_suite'] = {
        'lane': "webcpp::hash's own lane `c-suites`", 'programs': ['sign', 'box']}
    matrix = generate.Matrix(data, {'ed25519': EVERY_TARGET}, {})
    facts = generate.facts_page(data, matrix)
    assert '\n|libsodium\n|libsodium 1.0\n|ISC\n' in facts, facts
    # A fact of a backend's cites its source as the tables' facts do.
    assert '|none (link:https://example.org[RFC 8032])\n' in facts, facts
    assert ('libsodium\'s own test suite runs in webcpp::hash\'s own lane `+c-suites+`: '
            '`+sign+`, `+box+`.\n') in facts, facts
    page = generate.constant_time_page(data)
    assert '\n|libsodium\n|by design (link:https://example.org[RFC 8032])\n' in page, page
    # The system's generator, with no library of its own, has no row.
    assert 'The system' not in facts and 'The system' not in page, (facts, page)


def test_the_catalogue_names_each_capability_and_its_backends(_: Path) -> None:
    data = small_table()
    data['backends']['bearssl']['imports_secret_keys'] = False
    family = data['families'][0]
    family['backends']['bearssl'] = {'capabilities': ['ed25519_signing'],
                                     'targets': ['native', 'wasip2']}
    page = generate.capabilities_page(data)
    # A capability a cell lists names its backends, with the cell's targets where they are fewer
    # than the backend's own; one no cell lists says so. Each is named by its tag of
    # `capabilities`, which the page's text names once.
    # The family's title spans its rows.
    assert '\n.4+|Ed25519\n|`+ed25519_import+`\n|import\n' in page, page
    assert ('\n|`+ed25519_signing+`\n|use\n|signing\n'
            '|BearSSL (native, wasip2), libsodium\n') in page, page
    assert '\n|`+ed25519_generate+`\n|generate\n|`+generate+`\n|none yet\n' in page, page
    # The catalogue is one table; the traits are a page of their own.
    assert page.count('|===') == 2 and 'imports_secret_keys' not in page, page
    traits = generate.secret_key_traits_page(data)
    # Each tag of `backends` has its traits, true unless its row says false; the system's
    # generator, no tag, has none.
    assert '\n|BearSSL\n|yes\n|no\n' in traits and '\n|libsodium\n|yes\n|yes\n' in traits, traits
    assert 'The system' not in traits, traits


def test_the_namespaces_and_backends_come_from_the_data(_: Path) -> None:
    data = {'namespaces': {'pq': {'title': 'webcpp::crypto::post_quantum'}},
            'backends': {'zeta': {}, 'alpha': {}}}
    assert generate.namespace_titles(data) == {'pq': 'webcpp::crypto::post_quantum'}
    assert generate.backend_order(data) == ['zeta', 'alpha'], generate.backend_order(data)


def test_every_api_page_lists_its_default_per_target(_: Path) -> None:
    data = small_table()
    data['operations'][0].update({'api': 'curves::ed25519::sign'})
    matrix = generate.Matrix(data, {'ed25519': EVERY_TARGET}, {})
    page = generate.api_backends(data, matrix, data['operations'][0])
    assert ('A call that names no backend takes the family\'s default on each target, '
            'whatever the program links, as <<crypto-backends-defaults>> gives it with its '
            'reasons and tests:\n') in page, page
    assert '|native, wasip2, wasip3, emscripten\n|libsodium\n' in page, page


def test_a_use_case_joins_the_operation_it_names(_: Path) -> None:
    data = {'use_cases': [
        {'need': 'Encrypt chat messages', 'api': '`xchacha20_poly1305<>`', 'section': 's'},
        {'need': 'Speak TLS 1.3', 'api': '`chacha20_poly1305<>`', 'section': 's'}]}
    assert generate.llms_uses(data, {'api': 'ciphers::chacha20_poly1305', 'section': 's'}) == (
        ' Use it to: speak TLS 1.3.')
    assert generate.llms_uses(data, {'api': 'ciphers::xchacha20_poly1305', 'section': 's'}) == (
        ' Use it to: encrypt chat messages.')


def test_a_use_case_that_links_a_teaching_section_joins_the_operation_it_answers(_: Path) -> None:
    data = {'use_cases': [
        {'need': 'Find who signed a message', 'api': '`recover`', 'section': 'teaching',
         'answers': 'reference'},
        {'need': 'Recover elsewhere', 'api': '`recover`', 'section': 'teaching'}]}
    assert generate.llms_uses(data, {'api': 'curves::secp256k1::recover',
                                     'section': 'reference'}) == (
        ' Use it to: find who signed a message.')


def test_a_use_case_that_lists_its_operations_joins_those_alone(_: Path) -> None:
    data = {'use_cases': [
        {'need': 'Sign with Ed25519', 'api': '`async_sign`', 'section': 's',
         'operations': ['ed']},
        {'need': 'Seal a record', 'api': '`async_seal`', 'section': 's'}]}
    assert generate.llms_uses(data, {'id': 'ed', 'api': 'async_sign', 'section': 's'}) == (
        ' Use it to: sign with Ed25519.')
    assert generate.llms_uses(data, {'id': 'p', 'api': 'async_sign', 'section': 's'}) == ''


def test_a_use_case_listing_an_unknown_operation_is_a_fault(scratch: Path) -> None:
    data = {'operations': [{'id': 'ed'}], 'use_cases': [
        {'need': 'Sign with Ed25519', 'namespace': 'webcpp::crypto', 'api': '`async_sign`',
         'backend': 'b', 'jamfile': 'none', 'example': '', 'section': 's',
         'operations': ['nothing']}]}
    try:
        generate.use_cases_page(data, scratch)
    except generate.Fault as fault:
        assert 'nothing' in str(fault), fault
    else:
        raise AssertionError('a use case naming an unknown operation was accepted')


def test_a_function_is_read_in_the_header_the_operation_maps_it_to(scratch: Path) -> None:
    written(scratch, 'include/webcpp/crypto/own.hpp', (
        'namespace webcpp::crypto {\n/** Its own. */\nint low_s();\n}\n'))
    written(scratch, 'include/webcpp/crypto/detail/sig.hpp', (
        'namespace webcpp::crypto::detail {\n'
        'class basic_signature {\npublic:\n/** Whether it is low. */\nbool is_low_s() const;\n};\n'
        '}\n'))
    operation = {'id': 'e', 'header': '<webcpp/crypto/own.hpp>', 'free': True,
                 'function_headers': {
                     'basic_signature::is_low_s': '<webcpp/crypto/detail/sig.hpp>'}}
    brief = generate.declared_brief(scratch, operation, 'basic_signature::is_low_s')
    assert brief == 'Whether it is low.', brief
    try:
        generate.declared_brief(scratch, dict(operation, function_headers={}),
                                'basic_signature::is_low_s')
    except generate.Fault as fault:
        assert 'basic_signature::is_low_s' in str(fault), fault
    else:
        raise AssertionError('a member no header of the operation declares was given a brief')


def test_an_overload_is_read_in_the_declaration_that_holds_its_text(scratch: Path) -> None:
    written(scratch, 'include/webcpp/crypto/over.hpp', (
        'namespace webcpp::crypto {\n'
        '/** Verifies an Ed25519 signature. */\nint verify(span key, int signature);\n'
        '/** Verifies a P-256 signature. */\nint verify(p256::basic_public_key const& key);\n}\n'))
    plain = {'id': 'ed', 'header': '<webcpp/crypto/over.hpp>', 'free': True}
    assert generate.declared_brief(scratch, plain, 'verify') == 'Verifies an Ed25519 signature.'
    chosen = dict(plain, id='p', overloads={'verify': 'p256::basic_public_key'})
    brief = generate.declared_brief(scratch, chosen, 'verify')
    assert brief == 'Verifies a P-256 signature.', brief
    missing = dict(plain, id='q', overloads={'verify': 'p384::basic_public_key'})
    try:
        generate.declared_brief(scratch, missing, 'verify')
    except generate.Fault as fault:
        assert 'p384::basic_public_key' in str(fault), fault
    else:
        raise AssertionError('an overload no declaration holds was given a brief')


def test_a_free_function_two_namespaces_declare_is_read_in_the_namespace_named(
        scratch: Path) -> None:
    # The free async_verify of a namespace declared first does not give its brief to
    # webcpp::crypto's own: a plain name two namespaces declare is a fault naming them, and
    # `namespace::name` (`crypto::name` for webcpp::crypto's own) reads that namespace alone.
    written(scratch, 'include/webcpp/crypto/spaces.hpp', (
        'namespace webcpp::crypto {\n\n'
        'namespace single_use_key_authentication {\n'
        '/** Verifies a tag. */\nint async_verify(int key, int tag);\n'
        '}  // namespace single_use_key_authentication\n\n'
        '/** Verifies an Ed25519 signature. */\nint async_verify(int scheme, int signature);\n'
        '}  // namespace webcpp::crypto\n'))
    operation = {'id': 'spaces', 'header': '<webcpp/crypto/spaces.hpp>', 'free': True}
    try:
        generate.declared_brief(scratch, operation, 'async_verify')
    except generate.Fault as fault:
        assert 'single_use_key_authentication, crypto' in str(fault), fault
    else:
        raise AssertionError('a plain name two namespaces declare was given a brief')
    brief = generate.declared_brief(scratch, operation, 'crypto::async_verify')
    assert brief == 'Verifies an Ed25519 signature.', brief
    brief = generate.declared_brief(scratch, operation,
                                    'single_use_key_authentication::async_verify')
    assert brief == 'Verifies a tag.', brief
    line = generate.llms_entry(scratch, dict(operation, functions=['crypto::async_verify']),
                               'crypto::async_verify')
    assert line == '  - async_verify: Verifies an Ed25519 signature.', line
    try:
        generate.declared_brief(scratch, operation, 'unauthenticated_encryption::async_verify')
    except generate.Fault:
        pass
    else:
        raise AssertionError('a function of a namespace that declares none was given a brief')


def test_a_function_listed_with_a_text_is_its_overload_of_its_own_line(scratch: Path) -> None:
    # A member with two overloads gets a line each: `class::name(text)` is the declaration that
    # holds text, its line named as listed; the plain name is the first declaration.
    written(scratch, 'include/webcpp/crypto/pair.hpp', (
        'class basic_keypair {\npublic:\n'
        '    /** Decodes a key pair. */\n    static auto decode(int format, int input);\n'
        '    /** Decodes a key pair into a resource. */\n'
        '    static auto decode(int format, int input, std::pmr::memory_resource* resource);\n'
        '};\n'))
    operation = {'id': 'pair', 'header': '<webcpp/crypto/pair.hpp>',
                 'functions': ['basic_keypair::decode',
                               'basic_keypair::decode(std::pmr::memory_resource)']}
    lines = [generate.llms_entry(scratch, operation, function)
             for function in operation['functions']]
    assert lines == ['  - basic_keypair::decode: Decodes a key pair.',
                     '  - basic_keypair::decode(std::pmr::memory_resource): Decodes a key pair '
                     'into a resource.'], lines


def test_a_measurement_not_built_at_release_is_refused(scratch: Path) -> None:
    import json
    written(scratch, 'doc/performance.json', json.dumps(measured(22.5)))
    assert generate.read_performance(scratch)['cases'], 'the measurement was not read'
    written(scratch, 'doc/performance.json', json.dumps(dict(measured(22.5), build='debug')))
    try:
        generate.read_performance(scratch)
    except generate.Fault as fault:
        assert str(fault) == ('doc/performance.json was built at debug, not variant=release: '
                              'measure again with bench/collect.py'), fault
    else:
        raise AssertionError('a measurement not built at release was read')


def test_a_speed_cell_names_each_operation_and_refuses_an_unknown_backend(_: Path) -> None:
    performance = measured(22.5)
    performance['cases'].append(dict(performance['cases'][0], operation='open of 16 KiB',
                                     median_us=0.012345))
    cell = generate.speed_of(two_ciphers(), 'chacha20_poly1305', performance)
    assert cell == ('seal of 16 KiB, 256-bit key: native, libsodium 22.5 µs; open of 16 KiB: '
                    'native, libsodium 0.0123 µs (2026-11-18, Apple M5 Max; '
                    '<<crypto-performance>>)'), cell
    performance['cases'][0]['backend'] = 'aegis_lib'
    try:
        generate.speed_of(two_ciphers(), 'chacha20_poly1305', performance)
    except generate.Fault as fault:
        assert 'names the backend aegis_lib' in str(fault), fault
    else:
        raise AssertionError('a measurement of an unknown backend was written')


def test_the_constant_time_page_fills_each_target_from_the_lane(_: Path) -> None:
    data = two_ciphers()
    for backend in data['backends'].values():
        backend.update({'library': 'l', 'constant_time': 'by design', 'constant_time_sources': []})
    data['backends']['none'] = {'title': 'no backend', 'library': 'own', 'constant_time': 'yes',
                                'constant_time_sources': [], 'lane_paths': [
                                    {'what': '`constant_time_equal`',
                                     'lane': {'native': ['memcheck']}}]}
    page = generate.constant_time_page(data)
    assert ('|libsodium\n|by design\n|memcheck (Linux): ChaCha20-Poly1305; dudect: '
            'ChaCha20-Poly1305\n|dudect: ChaCha20-Poly1305 (measured differently, below)\n'
            '|not measured yet\n|not measured yet\n') in page, page
    assert ('|no backend\n|yes\n|memcheck (Linux): `+constant_time_equal+`\n'
            '|not measured yet\n') in page, page


def test_the_constant_time_page_escapes_the_bars_of_a_lane_note(_: Path) -> None:
    data = two_ciphers()
    for backend in data['backends'].values():
        backend.update({'library': 'l', 'constant_time': 'by design, |t| below 10',
                        'constant_time_sources': []})
    entry = data['families'][0]['backends']['sodium']
    entry['lane_note'] = {'dudect': 'judged constant time, |t| 1.70'}
    page = generate.constant_time_page(data)
    # A bar in a table's cell ends the cell: |t| would split the note over two cells, and
    # Asciidoctor then drops the incomplete row.
    assert ('|by design, \\|t\\| below 10\n'
            '|memcheck (Linux): ChaCha20-Poly1305; dudect: ChaCha20-Poly1305 (judged constant '
            'time, \\|t\\| 1.70)\n'
            '|dudect: ChaCha20-Poly1305 (judged constant time, \\|t\\| 1.70; measured '
            'differently, below)\n') in page, page


def test_a_note_on_one_family_of_a_cell_names_that_family(_: Path) -> None:
    data = two_ciphers()
    for backend in data['backends'].values():
        backend.update({'library': 'l', 'constant_time': 'by design', 'constant_time_sources': []})
    data['families'].insert(0, {'name': 'ed25519', 'title': 'Ed25519', 'backends': {
        'sodium': {'targets': 'all', 'lane': {'wasip2': ['dudect']}}}})
    page = generate.constant_time_page(data)
    assert ('|dudect: Ed25519, ChaCha20-Poly1305 (ChaCha20-Poly1305 measured differently, '
            'below)\n') in page, page


def test_a_finding_of_one_checker_marks_that_checker_alone(_: Path) -> None:
    data = two_ciphers()
    for backend in data['backends'].values():
        backend.update({'library': 'l', 'constant_time': 'by design', 'constant_time_sources': []})
    entry = data['families'][0]['backends']['sodium']
    entry['constant_time'] = {'native': 'nothing found with DIT set'}
    # Without a checker, the finding marks every checker of the target.
    page = generate.constant_time_page(data)
    assert ('|memcheck (Linux): ChaCha20-Poly1305 (measured differently, below); dudect: '
            'ChaCha20-Poly1305 (measured differently, below)\n') in page, page
    entry['constant_time_checker'] = {'native': 'dudect'}
    page = generate.constant_time_page(data)
    assert ('|memcheck (Linux): ChaCha20-Poly1305; dudect: ChaCha20-Poly1305 (measured '
            'differently, below)\n') in page, page
    # The comparison tables' text gives the finding to its checker alone, as the page's cell.
    text = generate.lane_text(data, data['families'][0], generate.cite)
    assert text.startswith('libsodium: native, memcheck (Linux), nothing found, and dudect: '
                           'nothing found with DIT set; wasip2, dudect, nothing found'), text
    # With every checker of the target named, or none, the finding is the target's.
    entry['lane']['native'] = ['dudect']
    text = generate.lane_text(data, data['families'][0], generate.cite)
    assert text.startswith('libsodium: native, dudect: nothing found with DIT set; wasip2'), text
    del entry['constant_time_checker']
    entry['lane']['native'] = ['memcheck', 'dudect']
    text = generate.lane_text(data, data['families'][0], generate.cite)
    assert text.startswith('libsodium: native, memcheck (Linux) and dudect: nothing found with '
                           'DIT set'), text


def test_a_finding_of_some_checkers_marks_those_checkers_alone(_: Path) -> None:
    data = two_ciphers()
    data['checkers'] = {'memcheck': 'memcheck (Linux)', 'msan': 'MemorySanitizer',
                        'dudect': 'dudect'}
    for backend in data['backends'].values():
        backend.update({'library': 'l', 'constant_time': 'by design', 'constant_time_sources': []})
    entry = data['families'][0]['backends']['sodium']
    entry['lane']['native'] = ['memcheck', 'msan', 'dudect']
    entry['constant_time'] = {'native': 'a branch on the nonce\'s length'}
    entry['constant_time_checker'] = {'native': ['memcheck', 'msan']}
    page = generate.constant_time_page(data)
    assert ('|memcheck (Linux): ChaCha20-Poly1305 (measured differently, below); '
            'MemorySanitizer: ChaCha20-Poly1305 (measured differently, below); dudect: '
            'ChaCha20-Poly1305\n') in page, page
    text = generate.lane_text(data, data['families'][0], generate.cite)
    assert text.startswith('libsodium: native, dudect, nothing found, and memcheck (Linux) and '
                           'MemorySanitizer: a branch on the nonce\'s length; wasip2'), text


def test_a_finding_s_checker_must_measure_it_there(_: Path) -> None:
    data = small_table()
    data['checkers'] = {'memcheck': 'memcheck (Linux)', 'dudect': 'dudect'}
    entry = data['families'][0]['backends']['sodium']
    entry['lane'] = {'native': ['memcheck', 'dudect']}
    entry['constant_time'] = {'native': 'nothing found with DIT set'}
    entry['constant_time_checker'] = {'native': 'msan'}
    a_fault(data, {'ed25519': EVERY_TARGET},
            'names msan as the checker of its finding for sodium on native, which its lane '
            'does not run there')
    entry['constant_time_checker'] = {'native': ['memcheck', 'msan']}
    a_fault(data, {'ed25519': EVERY_TARGET},
            'names msan as the checker of its finding for sodium on native, which its lane '
            'does not run there')
    entry['constant_time_checker'] = {'wasip2': 'dudect'}
    a_fault(data, {'ed25519': EVERY_TARGET},
            'names dudect as the checker of its finding for sodium on wasip2, which its lane '
            'does not run there')
    entry['lane'] = {'native': ['memcheck', 'dudect'], 'wasip2': ['dudect']}
    a_fault(data, {'ed25519': EVERY_TARGET},
            'names dudect as the checker of a finding for sodium on wasip2, where it states none')


def test_a_lane_note_of_one_checker_is_written_beside_that_checker_alone(_: Path) -> None:
    data = two_ciphers()
    for backend in data['backends'].values():
        backend.update({'library': 'l', 'constant_time': 'by design', 'constant_time_sources': []})
    entry = data['families'][0]['backends']['sodium']
    del entry['constant_time']
    entry['lane_note'] = {'dudect': 'seal alone'}
    page = generate.constant_time_page(data)
    assert ('|libsodium\n|by design\n|memcheck (Linux): ChaCha20-Poly1305; dudect: '
            'ChaCha20-Poly1305 (seal alone)\n|dudect: ChaCha20-Poly1305 (seal alone)\n'
            ) in page, page
    text = generate.lane_text(data, data['families'][0], generate.cite)
    assert text.startswith('libsodium: native, memcheck (Linux) and dudect (seal alone), nothing '
                           'found; wasip2, dudect (seal alone), nothing found'), text
    # A checker whose name ends in its own parenthesis takes the note inside it.
    entry['lane_note'] = {'memcheck': 'seal alone'}
    text = generate.lane_text(data, data['families'][0], generate.cite)
    assert text.startswith('libsodium: native, memcheck (Linux; seal alone) and dudect, nothing '
                           'found; wasip2, dudect, nothing found'), text
    # A note of every checker stays beside the backend's name.
    entry['lane_note'] = 'its own tests'
    text = generate.lane_text(data, data['families'][0], generate.cite)
    assert text.startswith('libsodium (its own tests): native, memcheck (Linux) and dudect'), text


def test_an_unjudged_checker_is_written_with_no_result(_: Path) -> None:
    data = two_ciphers()
    data['checkers']['printed'] = 'dudect (printed, not judged)'
    data['unjudged_checkers'] = ['printed']
    for backend in data['backends'].values():
        backend.update({'library': 'l', 'constant_time': 'by design', 'constant_time_sources': []})
    entry = data['families'][0]['backends']['sodium']
    del entry['constant_time']
    entry['lane'] = {'native': ['memcheck', 'printed'], 'wasip2': ['printed']}
    text = generate.lane_text(data, data['families'][0], generate.cite)
    # Alone it has no result; beside a judging checker, nothing found is that checker's alone.
    assert text.startswith('libsodium: native, memcheck (Linux), nothing found, and dudect '
                           '(printed, not judged); wasip2, dudect (printed, not judged); not '
                           'measured yet on wasip3'), text
    page = generate.constant_time_page(data)
    assert '|dudect (printed, not judged): ChaCha20-Poly1305\n' in page, page
    # A finding stays its own where the only checker prints.
    entry['constant_time'] = {'wasip2': 'over the threshold ({rfc8439})'}
    text = generate.lane_text(data, data['families'][0], generate.cite)
    assert 'wasip2, dudect (printed, not judged): over the threshold' in text, text


def test_an_unjudged_checker_must_be_a_checker(_: Path) -> None:
    data = small_table()
    data['checkers'] = {'dudect': 'dudect'}
    data['unjudged_checkers'] = ['printed']
    a_fault(data, {'ed25519': EVERY_TARGET},
            'unjudged_checkers names the checker printed, which checkers does not list')


def test_a_lane_note_of_a_checker_the_lane_does_not_run_is_a_fault(_: Path) -> None:
    data = small_table()
    data['checkers'] = {'memcheck': 'memcheck (Linux)', 'dudect': 'dudect'}
    entry = data['families'][0]['backends']['sodium']
    entry['lane'] = {'native': ['memcheck']}
    entry['lane_note'] = {'dudect': 'seal alone'}
    a_fault(data, {'ed25519': EVERY_TARGET},
            'gives sodium a lane note for dudect, which its lane does not run')
    entry['lane_note'] = {'msan': 'seal alone'}
    a_fault(data, {'ed25519': EVERY_TARGET},
            'gives sodium a lane note for msan, which its lane does not run')


def test_a_lane_entry_the_family_does_not_claim_is_a_fault(_: Path) -> None:
    data = small_table()
    data['checkers'] = {'dudect': 'dudect'}
    entry = data['families'][0]['backends']['sodium']
    entry['lane'] = {'wasip2': ['valgrind']}
    a_fault(data, {'ed25519': EVERY_TARGET}, 'names the checker valgrind')
    entry['lane'] = {'native': ['dudect']}
    entry['constant_time'] = {'wasip2': 'a finding'}
    a_fault(data, {'ed25519': EVERY_TARGET},
            'states constant time for sodium on wasip2, where the lane does not run it')


def test_llms_gives_no_default_where_the_family_has_none(_: Path) -> None:
    data = small_table()
    data['families'][0]['default'] = [{'targets': EVERY_TARGET, 'backend': None, 'tests': [],
                                       'why': 'none'}]
    operation = dict(data['operations'][0], default='`x<>` names the default.')
    matrix = generate.Matrix(data, {'ed25519': EVERY_TARGET}, {})
    assert generate.llms_default(data, matrix, operation) == (
        ' Default: none on native, wasip2, wasip3, emscripten.')


def test_an_operation_on_no_backend_names_no_default_and_its_own_header(_: Path) -> None:
    data = small_table()
    data['backends']['none'] = {'title': 'no backend', 'jamfile': '/webcpp/crypto//crypto',
                                'header': '<webcpp/crypto/error.hpp>', 'targets': EVERY_TARGET}
    data['operations'].append({'id': 'public_formats', 'family': 'ed25519',
                               'api': 'curves::ed25519::public_key::encode',
                               'header': '<webcpp/crypto/curves/ed25519/formats.hpp>',
                               'backends': {'none': {'tests': ['rfc8410_no_backend']}}})
    matrix = generate.Matrix(
        data, {'ed25519': EVERY_TARGET, 'rfc8410_no_backend': EVERY_TARGET}, {})
    operation = data['operations'][1]
    assert generate.llms_default(data, matrix, operation) == ''
    assert generate.llms_default(data, matrix, data['operations'][0]) == (
        ' Default: libsodium on native, wasip2, wasip3, emscripten.')
    page = generate.api_backends(data, matrix, operation)
    assert '<webcpp/crypto/curves/ed25519/formats.hpp>' in page, page
    assert '<webcpp/crypto/error.hpp>' not in page, page
    assert 'takes the family\'s default' not in page, page


def block_and_gcm() -> generate.Data:
    """A table of AES-GCM and the AES block cipher it is built on, each with its own default:
    OpenSSL natively for both, then BearSSL for AES-GCM and ctaes for the block cipher on
    WebAssembly."""
    def backend(title: str, name: str, jamfile: str) -> generate.Data:
        return {'title': title, 'jamfile': jamfile, 'without_b2': f'link {title}',
                'header': f'<webcpp/crypto/backends/{name}.hpp>', 'targets': EVERY_TARGET}
    wasm = ['wasip2', 'wasip3', 'emscripten']
    def family(name: str, title: str, wasm_backend: str, shown: str) -> generate.Data:
        return {'name': name, 'title': title, 'group': 'ciphers', 'since': '0.1',
                'header': '<webcpp/crypto/ciphers/aes.hpp>', 'shown': shown,
                'names': [{'name': shown, 'title': title,
                           'type': f'ciphers::{shown}<{{backend}}>'}],
                'default': [{'targets': ['native'], 'backend': 'openssl', 'tests': ['t'],
                             'why': 'w'},
                            {'targets': wasm, 'backend': wasm_backend, 'tests': ['t'],
                             'why': 'w'}],
                'capabilities': [{'name': name, 'kind': 'use', 'text': title,
                                  'engines': [f'{name}<{{backend}}>']}],
                'backends': {'openssl': {'capabilities': [name], 'targets': 'all'},
                             wasm_backend: {'capabilities': [name], 'targets': 'all'}}}
    return {
        'targets': EVERY_TARGET, 'sources': {},
        'compilers': {'clang': 'Clang', 'gcc': 'GCC', 'msvc': 'MSVC'},
        'backends': {'bearssl': backend('BearSSL', 'bearssl', '/third_party//bearssl'),
                     'openssl': backend('OpenSSL', 'openssl', '/webcpp/crypto//openssl'),
                     'ctaes': backend('ctaes', 'ctaes', '/third_party//ctaes')},
        'operations': [
            {'id': 'gcm', 'family': 'gcm', 'api': 'ciphers::gcm',
             'default': '`aes256_gcm` names the default backend.',
             'backends': {'openssl': {'tests': ['t']}, 'bearssl': {'tests': ['t']}}},
            {'id': 'aes_block', 'family': 'aes_block', 'api': 'ciphers::aes256',
             'default': '`aes256<>` names the default backend.',
             'backends': {'openssl': {'tests': ['t']}, 'ctaes': {'tests': ['t']}}}],
        'families': [family('gcm', 'AES-GCM', 'bearssl', 'aes256_gcm'),
                     family('aes_block', 'AES block cipher', 'ctaes', 'aes256')]}


def test_a_cipher_has_its_own_default_apart_from_the_mode_built_on_it(_: Path) -> None:
    # The AES block cipher's default differs on WebAssembly from AES-GCM's (design D3): each
    # family's header, alias, refusal and page gives its own, never the other's.
    data = block_and_gcm()
    declared = {'t': EVERY_TARGET}
    generate.check_families(data, declared)
    header = generate.defaults_header(data)
    assert ('#elif defined(WEBCPP_TARGET_WASIP2) || defined(WEBCPP_TARGET_WASIP3) || '
            'defined(WEBCPP_TARGET_EMSCRIPTEN)\n'
            '/** Defined where ctaes is the default of AES block cipher. */\n'
            '#define WEBCPP_CRYPTO_DETAIL_DEFAULT_AES_BLOCK_CTAES 1\n') in header, header
    assert '#define WEBCPP_CRYPTO_DETAIL_DEFAULT_AES_BLOCK_OPENSSL 1\n' in header, header
    assert '#define WEBCPP_CRYPTO_DETAIL_DEFAULT_GCM_BEARSSL 1\n' in header, header
    # AES-GCM's version 0.1 name is its own: the block cipher's aes256<> no longer takes it.
    assert ' * The default backend of AES-GCM, version 0.1\'s name, which `aes128_gcm` and\n' in (
        header), header
    assert ('`aes256_gcm` take: natively OpenSSL, on WebAssembly BearSSL.\n *\n'
            ' * The AES block cipher has a default of its own,\n'
            ' * `default_backend_t<families::aes_block>`, which `aes256<>` names.\n') in (
        header), header
    aliases = generate.default_aliases(data)
    assert ('rule aes_block-default-linked ( properties * )\n{\n'
            '    switch [ webcpp-target.target-of $(properties) ]\n    {\n'
            '        case native : return <library>/webcpp/crypto//openssl ;\n'
            '        case wasip2 : return <library>/third_party//ctaes ;\n') in aliases, aliases
    assert 'case wasip2 : return <library>/third_party//bearssl ;' in aliases, aliases
    text = generate.needs(data, data['families'][1], 'wasip2', 'ctaes')
    assert text.startswith('webcpp::crypto: AES block cipher\'s default backend on this target '
                           'is ctaes, which is not linked. Add /webcpp/crypto//aes_block-default'
                           ), text
    assert 'as in ciphers::aes256<backends::openssl>.' in text, text
    matrix = generate.Matrix(data, declared, {})
    page = generate.api_backends(data, matrix, data['operations'][1])
    assert ('`+aes256<>+` names the default backend. The default per target, whatever the '
            'program links,') in page, page
    assert '|wasip2, wasip3, emscripten\n|ctaes\n' in page, page
    assert 'BearSSL\n' not in page.split('reasons and tests:', 1)[1], page
    assert generate.llms_default(data, matrix, data['operations'][1]) == (
        ' Default: OpenSSL on native; ctaes on wasip2, wasip3, emscripten.')


def test_a_namespace_table_is_split_into_its_parts(_: Path) -> None:
    data = two_ciphers()
    data['namespaces']['ciphers']['parts'] = [{'title': 'ChaCha', 'rows': [0]},
                                              {'title': 'AES', 'rows': [1]}]
    page = generate.namespace_page(data, 'ciphers', measured(22.5))
    assert page.startswith('.ChaCha\n[cols="2h,5",options="header"]\n|===\n'
                           '|Algorithm |ChaCha20-Poly1305\n'), page
    assert '\n.AES\n[cols="2h,5",options="header"]\n|===\n|Algorithm |AES block cipher\n' in (
        page), page
    data['namespaces']['ciphers']['parts'] = [{'title': 'ChaCha', 'rows': [0]}]
    try:
        generate.namespace_page(data, 'ciphers', measured(22.5))
    except generate.Fault as fault:
        assert str(fault) == ("crypto.json: the ciphers table's parts hold its rows 0 once each, "
                              'not 0 to 1'), fault
    else:
        raise AssertionError('a row left out of every part was written')


def unlisted_cases(names: dict[str, object],
                   cases: list[Callable[[Path], None]]) -> list[str]:
    """The cases a module defines and does not list: they would never run."""
    return sorted(name for name, value in names.items()
                  if name.startswith('test_') and callable(value) and value not in cases)


def test_a_case_defined_and_not_listed_is_found(_: Path) -> None:
    def test_listed(_: Path) -> None:
        pass

    def test_forgotten(_: Path) -> None:
        pass

    names = {'test_listed': test_listed, 'test_forgotten': test_forgotten,
             'test_data': 'not a case', 'helper': test_forgotten}
    assert unlisted_cases(names, [test_listed]) == ['test_forgotten']
    assert unlisted_cases(names, [test_listed, test_forgotten]) == []


def test_an_asynchronous_refusal_names_the_list_the_browser_s_refusal_names(_: Path) -> None:
    # T106: the refusal of a construction on a backend that completes by itself names the backends
    # that have the family, the same list as the family's own refusal of the browser in the
    # primary engine's refusals, both read back from the header generate.py writes.
    data = json.loads((HERE / 'crypto.json').read_text(encoding='utf-8'))
    header = generate.capabilities_header(data)
    families = generate.asynchronous_refusals(data)
    assert {'chacha20_poly1305', 'chacha20', 'poly1305', 'secretbox_xsalsa20poly1305',
            'box_xsalsa20poly1305'} <= set(families), families
    # The sealed box has no asynchronous form: its primary engine's refusal speaks (review 11 M2).
    assert 'sealed_box' not in families, families
    browser = '::webcpp::crypto::backends::browser'
    for name in families:
        start = header.index(f'struct asynchronous_refusal<families::{name}, Backend> {{')
        body = header[start:header.index('};', start)]
        texts = re.findall(r'"(webcpp::crypto: [^"]*)"', body)
        assert len(texts) == 2, (name, texts)
        # The family's primary macro alone: from its #define to its first line that does not
        # continue, so that no other family's macro or this family's asynchronous refusal, further
        # down, is ever read in its place.
        primary = header.index(f'#define WEBCPP_CRYPTO_DETAIL_REFUSE_{name.upper()}(Backend)')
        lines = header[primary:].split('\n')
        macro = '\n'.join(lines[:next(index for index, line in enumerate(lines)
                                      if not line.endswith('\\')) + 1])
        refusal = re.search(rf'static_assert\(!std::is_same_v<Backend, {re.escape(browser)}>, '
                            r'"(webcpp::crypto: [^"]*)"\)', macro)
        assert refusal, (name, macro)
        listed = refusal.group(1).split('The backends that have it: ')[1]
        for text in texts:
            assert text.split('The backends that have it: ')[1] == listed, (name, text, listed)


def test_what_webcrypto_lacks_within_an_algorithm_names_the_backends_that_have_it(_: Path) -> None:
    # T108: Ed25519ph, P-256's prehashed input, AES-GCM's incremental open and ChaCha20-Poly1305
    # as an HPKE suite's cipher, each refused on the browser's backend with the backends that have
    # it, read from crypto.json, never the browser itself.
    data = json.loads((HERE / 'crypto.json').read_text(encoding='utf-8'))
    header = generate.capabilities_header(data)
    texts = dict(re.findall(r'#define WEBCPP_CRYPTO_DETAIL_([A-Z0-9_]+) "([^"]*)"', header))
    expected = {
        'BROWSER_LACKS_ED25519PH': generate.operation_have_list(data, 'ed25519ph'),
        'ASYNCHRONOUS_LACKS_ED25519PH': generate.operation_have_list(data, 'ed25519ph'),
        'BROWSER_LACKS_PREHASHED_ECDSA': generate.operation_have_list(data, 'p256_ecdsa'),
        'ASYNCHRONOUS_LACKS_PREHASHED_ECDSA': generate.operation_have_list(data, 'p256_ecdsa'),
    }
    for name, listed in expected.items():
        assert texts[name].endswith(f'The backends that have it: {listed}.'), (name, texts[name])
        assert 'browser (' not in listed, (name, listed)
    assert expected['BROWSER_LACKS_ED25519PH'].startswith('sodium ('), expected
    assert expected['BROWSER_LACKS_PREHASHED_ECDSA'].startswith('bearssl ('), expected
    # An Ed25519 public key's conversion to X25519: ed25519_to_x25519's backends, libsodium.
    converted = texts['BROWSER_LACKS_ED25519_PUBLIC_KEY_TO_X25519'].split(
        'The backends that have it: ')[1]
    assert re.findall(r'(\w+) \(', converted) == ['sodium'], converted
    # AES-GCM's incremental open: the gcm capability's backends, BearSSL and OpenSSL.
    incremental = texts['BROWSER_LACKS_GCM_INCREMENTAL'].split('The backends that have it: ')[1]
    assert re.findall(r'(\w+) \(', incremental) == ['bearssl', 'openssl'], incremental
    # The cipher's backends: those of ChaCha20-Poly1305 that run HPKE, libsodium and BearSSL.
    cipher = texts['BROWSER_LACKS_HPKE_CHACHA20_POLY1305'].split('The backends that have it: ')[1]
    assert re.findall(r'(\w+) \(', cipher) == ['sodium', 'bearssl'], cipher


def test_each_key_pair_family_webcrypto_lacks_defers_to_its_refusal(_: Path) -> None:
    # Review 11 fixes N3, 3 (C1) and 4: family_refuses_backend_v is generated for every key-pair
    # family without the browser in crypto.json, from family_lacks_backend_v, the one predicate
    # its key pair's class refuses on, so that the trait is true only where naming the key pair
    # gives the family's refusal: never a silent asynchronous call on a backend without it.
    data = json.loads((HERE / 'crypto.json').read_text(encoding='utf-8'))
    header = generate.capabilities_header(data)
    assert ('inline constexpr bool family_lacks_backend_v = !supported<Family, Family, Backend>;'
            in header), 'no family_lacks_backend_v'
    for family, namespace, name in generate.refused_keypair_families(data):
        family_name = family['name']
        assert (f'inline constexpr bool family_refuses_backend_v<{namespace}::{name}<Backend>> =\n'
                f'    family_lacks_backend_v<families::{family_name}, Backend>;') in header
        # The class refuses where it is named on the predicate itself, and its header names the
        # refusal's type, keypair_refusal, which an asynchronous function instantiates too, so
        # that it refuses even if the class stopped (review 11 fix 4, m2 and m3).
        declaring = (HERE.parent.parent / 'include' / family['header'].strip('<>')).read_text(
            encoding='utf-8')
        assert f'family_lacks_backend_v<families::{family_name}, Backend>' in declaring, (
            family_name)
        assert f'struct keypair_refusal<{namespace}::{name}<Backend>>' in declaring, family_name
    assert [entry[0]['name'] for entry in generate.refused_keypair_families(data)] == [
        'secp256k1', 'kx'], generate.refused_keypair_families(data)
    data['families'].append({'name': 'ed448', 'title': 'Ed448', 'backends': {'openssl': {}},
                             'names': [{'name': 'ed448', 'title': 'Ed448',
                                        'type': 'curves::ed448::basic_keypair<{backend}>'},
                                       {'name': 'ed448', 'title': 'Ed448 again',
                                        'type': 'curves::ed448::basic_keypair<{backend}>'}]})
    found = [(family['name'], namespace, name)
             for family, namespace, name in generate.refused_keypair_families(data)]
    # A family that names one template twice gets one specialisation (review 11 fix 3, m1).
    assert found.count(('ed448', 'curves::ed448', 'basic_keypair')) == 1, found
    assert not any(name in ('ed25519', 'x25519', 'p256') for name, _, _ in found), found


CASES: list[Callable[[Path], None]] = [
    test_a_rule_body_declares_nothing,
    test_a_program_inside_an_if_is_a_fault,
    test_the_memory_option_s_tests_are_declared,
    test_a_message_expected_more_than_once_is_read,
    test_a_message_test_s_first_error_is_its_message,
    test_a_directive_s_range_of_counts_is_read,
    test_a_test_of_several_removed_names_lists_each,
    test_a_function_is_read_in_the_header_the_operation_maps_it_to,
    test_a_backend_says_why_it_is_missing_elsewhere,
    test_an_asynchronous_refusal_names_the_list_the_browser_s_refusal_names,
    test_what_webcrypto_lacks_within_an_algorithm_names_the_backends_that_have_it,
    test_each_key_pair_family_webcrypto_lacks_defers_to_its_refusal,
    test_a_backend_s_refused_parts_and_needs_are_written_on_its_row,
    test_a_needed_library_is_a_default_s_alias,
    test_a_reason_elsewhere_is_openssl_s_alone,
    test_an_outcome_reads_each_directive,
    test_a_brief_leaves_out_a_line_reference,
    test_a_qualified_function_is_read_in_its_class,
    test_an_index_entry_names_a_qualified_function_bare,
    test_the_edge_cases_table_has_a_row_per_case_and_a_column_per_verdict,
    test_an_edge_cases_key_the_generator_does_not_know_is_a_fault,
    test_code_that_holds_a_plus_is_one_span,
    test_a_failing_fixture_lists_its_texts_per_target,
    test_a_fixture_that_builds_and_runs_nothing_is_a_record,
    test_a_comparison_column_is_headed_by_its_plain_name,
    test_the_decision_table_writes_no_jamfile_as_prose,
    test_a_backend_without_a_family_is_refused_naming_those_that_have_it,
    test_a_cell_decided_at_run_time_says_so,
    test_each_cell_is_true_on_its_targets_alone,
    test_the_generated_test_asserts_every_cell,
    test_a_family_s_capabilities_are_checked,
    test_a_cell_lists_known_capabilities_its_use_operations_among_them,
    test_a_cell_may_lack_an_algorithm_whose_uses_it_lists_none_of,
    test_a_cell_s_run_time_names_its_own_algorithms,
    test_a_cell_that_needs_the_default_is_never_offered_in_its_place,
    test_a_browser_test_is_a_program_and_its_asyncify_twin,
    test_a_use_in_either_form_satisfies_the_family_s_use,
    test_a_cell_has_its_uses_in_one_form,
    test_a_backend_s_traits_agree_with_its_cells,
    test_the_header_writes_each_capability_s_tag_and_cell,
    test_the_generated_test_checks_the_engines_both_ways,
    test_a_family_that_names_an_unknown_backend_is_a_fault,
    test_a_cell_claimed_where_no_test_runs_is_a_fault,
    test_a_default_is_a_backend_of_the_family_its_tests_run_on,
    test_the_defaults_header_chooses_by_the_target_alone,
    test_a_row_of_some_compilers_is_labelled_with_their_names,
    test_the_other_backend_a_refusal_names_is_chosen_as_stated,
    test_a_family_without_a_default_has_no_type,
    test_each_family_s_default_has_an_alias_that_links_it_per_target,
    test_each_alias_has_a_row_and_a_fixture_that_runs_it_where_its_family_has_a_default,
    test_the_default_s_refusal_says_what_the_program_needs,
    test_a_refusal_holds_on_its_target,
    test_a_type_names_only_crypto_s_namespaces_from_the_root,
    test_a_family_of_functions_has_no_type_to_make,
    test_a_title_ending_in_s_takes_an_apostrophe_alone,
    test_a_family_s_comment_names_the_namespace_of_its_header,
    test_the_check_prints_each_file_that_differs,
    test_the_check_names_a_file_that_differs,
    test_the_size_matrix_reads_the_lane_s_tables,
    test_a_cell_the_backend_does_not_have_says_so,
    test_a_size_table_not_built_at_release_is_refused,
    test_sizes_edited_by_hand_are_a_fault,
    test_a_named_operation_is_a_row_under_its_cell,
    test_what_the_size_matrix_cannot_read_is_a_fault,
    test_a_cell_s_own_measured_operation_replaces_the_family_s,
    test_a_backend_s_size_note_is_written_under_the_table,
    test_a_family_s_measured_constant_time_is_written_per_target,
    test_the_ciphers_table_has_the_columns_of_d19,
    test_a_world_fact_without_a_source_is_refused_naming_the_row,
    test_the_check_fails_after_a_measurement_changes,
    test_the_decision_table_s_row_links_its_example,
    test_an_example_s_description_holding_a_tag_directive_is_a_fault,
    test_the_compiled_list_is_read_from_formats_hpp,
    test_a_format_missing_from_the_compiled_list_fails_with_its_name,
    test_the_formats_table_has_a_row_per_type_and_the_pem_sizes_of_rfc_7468,
    test_llms_lists_a_function_with_its_use_case_and_backends,
    test_every_backend_s_facts_and_design_are_written_with_its_own_suite,
    test_the_catalogue_names_each_capability_and_its_backends,
    test_the_namespaces_and_backends_come_from_the_data,
    test_every_api_page_lists_its_default_per_target,
    test_a_use_case_joins_the_operation_it_names,
    test_a_use_case_that_links_a_teaching_section_joins_the_operation_it_answers,
    test_a_use_case_that_lists_its_operations_joins_those_alone,
    test_a_use_case_listing_an_unknown_operation_is_a_fault,
    test_an_overload_is_read_in_the_declaration_that_holds_its_text,
    test_a_free_function_two_namespaces_declare_is_read_in_the_namespace_named,
    test_a_function_listed_with_a_text_is_its_overload_of_its_own_line,
    test_a_measurement_not_built_at_release_is_refused,
    test_a_speed_cell_names_each_operation_and_refuses_an_unknown_backend,
    test_a_measured_cell_escapes_the_bars_of_its_finding,
    test_the_constant_time_page_fills_each_target_from_the_lane,
    test_the_constant_time_page_escapes_the_bars_of_a_lane_note,
    test_a_note_on_one_family_of_a_cell_names_that_family,
    test_a_lane_entry_the_family_does_not_claim_is_a_fault,
    test_a_finding_of_one_checker_marks_that_checker_alone,
    test_a_finding_of_some_checkers_marks_those_checkers_alone,
    test_a_finding_s_checker_must_measure_it_there,
    test_a_lane_note_of_one_checker_is_written_beside_that_checker_alone,
    test_a_lane_note_of_a_checker_the_lane_does_not_run_is_a_fault,
    test_an_unjudged_checker_is_written_with_no_result,
    test_an_unjudged_checker_must_be_a_checker,
    test_llms_gives_no_default_where_the_family_has_none,
    test_an_operation_on_no_backend_names_no_default_and_its_own_header,
    test_a_cipher_has_its_own_default_apart_from_the_mode_built_on_it,
    test_a_namespace_table_is_split_into_its_parts,
    test_a_without_b2_text_names_every_c_file_of_the_backend,
    test_a_test_directory_its_parent_never_builds_is_refused,
    test_a_message_test_without_its_msvc_twin_is_refused,
    test_a_twin_whose_path_windows_refuses_is_refused_and_a_declared_name_counts,
    test_user_globals_includes_the_umbrella_but_its_formats_headers,
    test_the_header_free_test_refuses_every_backend_s_header,
    test_a_case_defined_and_not_listed_is_found,
]


def main(argv: list[str]) -> int:
    # A case defined and not listed would never run: refuse it.
    unlisted = unlisted_cases(globals(), CASES)
    if unlisted:
        print(f'generate_test: cases not in CASES: {", ".join(unlisted)}', file=sys.stderr)
        return 2
    unknown = set(argv) - {case.__name__ for case in CASES}
    if unknown:
        print(f'generate_test: no case named {", ".join(sorted(unknown))}', file=sys.stderr)
        return 2
    for case in CASES:
        if argv and case.__name__ not in argv:
            continue
        with tempfile.TemporaryDirectory(prefix='generate test ') as scratch:
            case(Path(scratch))
        print(f'{case.__name__}: ok')
    print('generate_test: ok')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
