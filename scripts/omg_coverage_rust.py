"""Rust tokenization, construct identity and boolean call sites used by coverage comparisons."""
import bisect
from dataclasses import dataclass
import hashlib
import re

from omg_coverage_evidence import _construct_charge


@dataclass(frozen=True)
class _ScopeTokens:
    braces: tuple
    functions: tuple
    non_token_chars: int
    ambiguous_numbers: bool


@dataclass(frozen=True)
class _BooleanSource:
    text: str
    words: list
    starts: list
    ends: list
    parents: list
    pairs: dict
    offsets: list
    module_tokens: tuple
    scope_tokens: _ScopeTokens | None = None

    def has_module_token(self, start, end, work):
        _construct_charge(work, len(self.module_tokens).bit_length() + 1)
        index = bisect.bisect_left(self.module_tokens, start)
        return index < len(self.module_tokens) and self.module_tokens[index] < end

    def position(self, offset):
        line = bisect.bisect_right(self.offsets, offset) - 1
        return line + 1, len(self.text[self.offsets[line]:offset].encode()) + 1

    def region(self, first, last):
        return (*self.position(self.starts[first]), *self.position(self.ends[last]))

    def ancestors(self, index):
        result = []
        parent = self.parents[index]
        while parent is not None:
            result.append(parent)
            parent = self.parents[parent]
        return result


def _boolean_source(source):
    """Bounded Rust token boundaries, retaining every delimiter and source byte."""
    text = '\n'.join(source)
    if len(text.encode()) > 1024 * 1024:
        return None
    words = []; starts = []; ends = []; parents = []; pairs = {}; stack = []; at = 0
    module_tokens = []; brace_tokens = []; function_tokens = []
    token_chars = 0; ambiguous_numbers = False
    raw_literal = re.compile(r'(?:br|cr|r)(#*)"')
    token = re.compile(r'''(?:[bc]?"(?:\\[\s\S]|[^"\\])*"|'(?:[^'\\\n]|\\(?:[\\'"nrt0]|x[\da-fA-F]{2}|u\{[\da-fA-F_]+\}))'|'[A-Za-z_]\w*|(?:r\#)?[A-Za-z_]\w*|[0-9][A-Za-z_0-9.]*|::|->|=>|&&|\|\||[^\s])''')
    while at < len(text):
        if text[at].isspace():
            at += 1; continue
        if text.startswith('//', at):
            end = text.find('\n', at)
            at = len(text) if end < 0 else end + 1
            continue
        if text.startswith('/*', at):
            depth = 1; at += 2
            while depth and at < len(text):
                if text.startswith('/*', at):
                    depth += 1; at += 2
                    if depth > 32:
                        return None
                elif text.startswith('*/', at):
                    depth -= 1; at += 2
                else:
                    at += 1
            if depth:
                return None
            continue
        raw = raw_literal.match(text, at)
        if raw:
            end = text.find('"' + raw[1], at + len(raw[0]))
            if end < 0:
                return None
            end += len(raw[1]) + 1
        else:
            match = token.match(text, at)
            if match is None:
                return None
            end = match.end()
        word = text[at:end]
        if word in ('"', "'"):
            return None
        if re.fullmatch(r'r#[A-Za-z_]\w*', word):
            word = word[2:]
        index = len(words)
        words.append(word); starts.append(at); ends.append(end)
        parents.append(stack[-1] if stack else None)
        token_chars += end - at
        if word == 'mod':
            module_tokens.append(index)
        elif word == 'fn':
            function_tokens.append(index)
        elif word in ('(', '[', '{'):
            stack.append(index)
            if word == '{':
                brace_tokens.append(index)
            if len(stack) > 32:
                return None
        elif word in (')', ']', '}'):
            if not stack or words[stack[-1]] != {')': '(', ']': '[', '}': '{'}[word]:
                return None
            opening = stack.pop(); pairs[opening] = index; pairs[index] = opening
        elif word[0].isdigit() and ('fn' in word or 'mod' in word):
            ambiguous_numbers = True
        if len(words) > 131072:
            return None
        at = end
    if stack:
        return None
    offsets = [0]
    for line in source[:-1]:
        offsets.append(offsets[-1] + len(line) + 1)
    scope = _ScopeTokens(tuple(brace_tokens), tuple(function_tokens), len(text) - token_chars, ambiguous_numbers)
    return _BooleanSource(text, words, starts, ends, parents, pairs, offsets, tuple(module_tokens), scope)


def _construct_ancestors(code, index, work):
    _construct_charge(work, 32)
    if type(index) is not int or not 0 <= index < len(code.words):
        raise ValueError('Invalid construct ancestry index')
    result = []; visited = set(); parent = code.parents[index]
    while parent is not None:
        if (type(parent) is not int or not 0 <= parent < len(code.words)
                or parent in visited or len(result) == 32):
            raise ValueError('Invalid or excessive construct ancestry')
        visited.add(parent); result.append(parent); parent = code.parents[parent]
    return result


def construct_token_digests(words, work):
    """Keep the tuple fingerprint while serializing each token once per file."""
    if len(words) < 256:
        def digest_small(first, last):
            _construct_charge(work, last - first + 1)
            return hashlib.sha256(repr(tuple(words[first:last + 1])).encode()).hexdigest()
        return digest_small

    offsets = []
    serialized = bytearray()
    for word in words:
        # Each repr has fixed per-token work and a native scan of its contents.
        _construct_charge(work, 1 + len(word) // 16)
        offsets.append(len(serialized))
        serialized.extend(repr(word).encode())
        serialized.extend(b', ')
    offsets.append(len(serialized))
    data = memoryview(serialized)

    def digest(first, last):
        if not 0 <= first <= last < len(words):
            raise ValueError('Invalid source construct token range')
        start, end = offsets[first], offsets[last + 1] - 2
        # SHA-256 compresses 64-byte blocks. The fixed charge includes the
        # framing, padding and Python calls before OpenSSL reads the slice.
        _construct_charge(work, (end - start) // 64 + 5)
        fingerprint = hashlib.sha256(b'(')
        fingerprint.update(data[start:end])
        fingerprint.update(b',)' if first == last else b')')
        return fingerprint.hexdigest()

    return digest


def _construct_inventory(source, work):
    _construct_charge(work, len(source) + 1)
    code = _boolean_source(source)
    if code is None:
        return None
    _construct_charge(work, len(code.words) + len(code.module_tokens))
    siblings = {}
    for i, word in enumerate(code.words):
        parent = code.parents[code.pairs[i]] if word in (')', ']', '}') else code.parents[i]
        siblings.setdefault(parent, []).append(i)
    boundaries = {parent: [i for i in indices if code.words[i] == ';' or code.words[i] == '}'
                          and (i + 1 == len(code.words) or code.words[i + 1] not in (';', ')', ']', '?', '.', ',', 'else'))]
                  for parent, indices in siblings.items()}
    def beginning(index, parent):
        rows = boundaries.get(parent, [])
        at = bisect.bisect_left(rows, index)
        return rows[at - 1] + 1 if at else (parent + 1 if parent is not None else 0)

    digest = construct_token_digests(code.words, work)
    def index_statement(row, first, last):
        _construct_charge(work, last - first + 1)
        for line in range(first, last + 1):
            statements.setdefault(line, []).append(row)
    constructs = []; endings = {}; statements = {}; bodies = set(); statement_hashes = set()
    for i, word in enumerate(code.words):
        if word != '{':
            continue
        parent = code.parents[i]; first = beginning(i, parent); end = code.pairs[i]
        _construct_charge(work, i - first)
        prefix = code.words[first:i]
        kind = next((word for word in ('fn', 'struct', 'enum', 'impl', 'trait', 'mod', 'if', 'for', 'while', 'loop', 'match')
                     if word in prefix), 'expression')
        complete = digest(first, end)
        row = dict(first=first, opening=i, end=end, kind=kind, header=tuple(prefix),
                   digest=complete, body=complete if first == i else digest(i, end), supported='#' not in prefix)
        bodies.add(row['body']); constructs.append(row)
        line = code.position(code.starts[end])[0]
        endings.setdefault(line, []).append(row)
        if kind == 'match' and prefix[-2:] == ['.', 'await'] and prefix[0] == 'match':
            expression = dict(first=first + 1, opening=None, end=i - 1, kind='statement',
                              digest=digest(first + 1, i - 1), body=None, supported='#' not in prefix)
            constructs.append(expression); statement_hashes.add(expression['digest'])
            index_statement(expression, code.position(code.starts[first + 1])[0],
                            code.position(code.starts[i - 1])[0])
    for parent, indices in siblings.items():
        if parent is None or code.words[parent] != '{':
            continue
        _construct_charge(work, 2 * len(indices))
        terminal = code.pairs[parent]
        ends = [(end, end) for end in indices if code.words[end] == ';']
        if beginning(terminal, parent) < terminal:
            ends.append((terminal, terminal - 1))
        for boundary, end in ends:
            first = beginning(boundary, parent)
            if first >= end:
                continue
            row = dict(first=first, opening=None, end=end, kind='statement',
                       digest=digest(first, end), body=None, supported='#' not in code.words[first:end])
            constructs.append(row); statement_hashes.add(row['digest'])
            index_statement(row, code.position(code.starts[first])[0], code.position(code.starts[end])[0])
    return code, constructs, endings, statements, bodies, statement_hashes


def _boolean_attributes(code, index):
    attributes = []
    cursor = index - 1
    while cursor >= 0 and code.words[cursor] == ']':
        opening = code.pairs[cursor]
        if opening == 0 or code.words[opening - 1] != '#':
            return None
        attributes.append(code.words[opening + 1:cursor])
        cursor = opening - 2
    if cursor >= 0 and code.words[cursor] not in (';', '}', '{'):
        return None
    return attributes


def _boolean_items(code):
    items = []
    for index, word in enumerate(code.words[:-2]):
        if word != 'fn' or not re.fullmatch(r'[A-Za-z_]\w*', code.words[index + 1]) or code.words[index + 2] != '(':
            continue
        args_end = code.pairs[index + 2]
        cursor = args_end + 1
        while cursor < len(code.words) and code.words[cursor] not in ('{', ';', '}'):
            cursor += 1
        if (cursor == len(code.words) or code.words[cursor] != '{'
                or len(code.text[code.starts[index]:code.ends[cursor]].encode()) > 4096):
            continue
        end = code.pairs[cursor]
        if len(code.text[code.starts[index]:code.ends[end]].encode()) > 64 * 1024:
            continue
        items.append(dict(name=code.words[index + 1], start=index, body=cursor, end=end,
                          arguments=(index + 2, args_end), parent=code.parents[index],
                          span=(code.position(code.starts[index])[0], code.position(code.ends[end])[0])))
    return items


def _boolean_module(code, item):
    path = []; gates = []; scopes = []
    for opening in reversed(code.ancestors(item['start'])):
        if opening < 2 or code.words[opening - 2] != 'mod' or not re.fullmatch(r'[A-Za-z_]\w*', code.words[opening - 1]):
            return None
        attributes = _boolean_attributes(code, opening - 2)
        if attributes is None or any(attribute != ['cfg', '(', 'test', ')'] for attribute in attributes):
            return None
        path.append(code.words[opening - 1]); scopes.append(opening)
        if attributes:
            gates.append('::'.join(path))
    return path, gates, scopes


def _boolean_arguments(code, opening):
    end = code.pairs[opening]; cursor = opening + 1; start = cursor; result = []
    while cursor < end:
        if code.words[cursor] == ',' and code.parents[cursor] == opening:
            if cursor == start:
                return None
            result.append((start, cursor)); start = cursor + 1
        if code.words[cursor] in ('(', '[', '{'):
            cursor = code.pairs[cursor]
        cursor += 1
    if start < end:
        result.append((start, end))
    return result if result and len(result) <= 32 else None


def _boolean_leaf(words):
    keywords = {'as', 'async', 'await', 'break', 'const', 'continue', 'else', 'enum', 'extern', 'fn',
                'for', 'if', 'impl', 'in', 'let', 'loop', 'match', 'mod', 'move', 'mut', 'pub',
                'ref', 'return', 'static', 'struct', 'trait', 'type', 'unsafe', 'use', 'where', 'yield'}
    if len(words) == 1:
        return words[0] not in keywords and bool(re.fullmatch(
            r'(?:[A-Za-z_]\w*|[0-9]+|"(?:\\.|[^"\\])*")', words[0]))
    return (len(words) % 2 == 1 and words[1::2] == ['::'] * (len(words) // 2)
            and all(word not in keywords and re.fullmatch(r'[A-Za-z_]\w*', word) for word in words[::2]))


def _boolean_call_context(code, line, head):
    literal = re.fullmatch(r'\s*(true|false)\s*,?\s*', code.text.splitlines()[line - 1])
    if literal is None:
        return None
    tokens = [i for i, word in enumerate(code.words) if word == literal[1] and code.position(code.starts[i])[0] == line]
    items = _boolean_items(code)
    callers = [item for item in items if tokens and item['body'] < tokens[0] < item['end']]
    if len(tokens) != 1 or len(callers) != 1:
        return None
    caller = callers[0]; token = tokens[0]; opening = code.parents[token]
    if opening is None or code.words[opening] != '(' or opening == 0:
        return None
    call = opening - 1; name = code.words[call]
    definitions = [item for item in items if item['name'] == name]
    if len(definitions) != 1 or not re.fullmatch(r'[A-Za-z_]\w*', name):
        return None
    callee = definitions[0]
    module = _boolean_module(code, caller)
    if (module is None or _boolean_module(code, callee) != module or callee['parent'] != caller['parent']
            or _boolean_attributes(code, callee['start']) != []
            or _boolean_attributes(code, caller['start']) not in ([], [['test']])):
        return None
    parameters = _boolean_arguments(code, callee['arguments'][0])
    arguments = _boolean_arguments(code, opening)
    if parameters is None or arguments is None or len(parameters) != len(arguments):
        return None
    ordinals = [i for i, (start, end) in enumerate(arguments) if (start, end) == (token, token + 1)]
    if len(ordinals) != 1:
        return None
    ordinal = ordinals[0]
    # Local items shadow module globs. Explicit imports/declarations of this
    # name, and generators at the module boundary, still make proof impossible.
    module_parent = caller['parent']
    item_bodies = {item['body'] for item in items}
    for index, word in enumerate(code.words):
        enclosing = code.ancestors(index)
        at_module = code.parents[index] == module_parent
        inside_item = any(opening in item_bodies for opening in enclosing)
        in_module = (module_parent is None or module_parent in enclosing)
        if in_module and not inside_item and word == name and index != callee['start'] + 1:
            return None
        if at_module and word == '!':
            return None
        if at_module and word == '#' and index + 1 < len(code.words) and code.words[index + 1] == '[':
            attr = code.words[index + 2:code.pairs[index + 1]]
            if not attr or attr[0] not in ('cfg', 'test'):
                return None
    occurrences = []; selected = None
    enclosing_blocks = {i for i in code.ancestors(call) if code.words[i] == '{'}
    for ancestor in code.ancestors(call):
        if ancestor > 0 and code.words[ancestor - 1] == '!':
            if head or ancestor < 2 or code.words[ancestor - 2] not in ('assert', 'assert_eq', 'assert_ne'):
                return None
    for index in range(caller['start'], caller['end']):
        word = code.words[index]
        if (index != caller['start'] and code.parents[index] in enclosing_blocks
                and word in ('use', 'extern', 'mod', 'struct', 'enum', 'union', 'type', 'static', 'const', 'fn', '#')):
            return None
        if word in ('|', '||', 'async', 'await'):
            return None
        if word == '!' and code.parents[index] in enclosing_blocks:
            # Only the base's assertion macro is supported; its execution is
            # established separately by the literal's ordinary region.
            if head or index == 0 or code.words[index - 1] not in ('assert', 'assert_eq', 'assert_ne'):
                return None
        if word != name:
            continue
        if (index + 1 >= len(code.words) or code.words[index + 1] != '('
                or index > 0 and code.words[index - 1] in ('.', '::', 'fn')):
            return None
        args = _boolean_arguments(code, index + 1)
        if args is None or len(code.text[code.starts[index]:code.ends[code.pairs[index + 1]]].encode()) > 4096:
            return None
        leaves = all(_boolean_leaf(code.words[a:b]) for a, b in args)
        eligible = (leaves and len(args) == len(arguments)
                    and code.words[args[ordinal][0]:args[ordinal][1]] == [literal[1]])
        occurrences.append(dict(region=list(code.region(index, code.pairs[index + 1])), eligible=eligible,
                                reason='safe leaves' if leaves else 'non-leaf argument'))
        if eligible:
            selected = index
        if len(occurrences) > 256:
            return None
    if sum(row['eligible'] for row in occurrences) != 1 or selected != call:
        return None
    continuation = None
    if head:
        # The call is the first statement of the function or of each enclosing
        # ordinary for body. This excludes labels, joins, lazy scopes and bypasses.
        blocks = list(reversed([i for i in code.ancestors(call) if code.words[i] == '{']))
        if caller['body'] not in blocks:
            return None
        blocks = blocks[blocks.index(caller['body']):]
        boundary = caller['body'] + 1
        for block in blocks[1:]:
            if (code.words[boundary] != 'for' or not re.fullmatch(r'[A-Za-z_]\w*', code.words[boundary + 1])
                    or code.words[boundary + 2] != 'in' or code.words[boundary + 3] != '['
                    or code.pairs[boundary + 3] != block - 1):
                return None
            boundary = block + 1
        prefix = code.words[boundary:call]
        if not (len(prefix) in (3, 4) and prefix[0] == 'let' and prefix[-1] == '='
                and re.fullmatch(r'[A-Za-z_]\w*', prefix[-2])
                and (len(prefix) == 3 or prefix[1] == 'mut')):
            return None
        end = code.pairs[opening]
        tail = code.words[end + 1:]
        if (len(tail) < 6 or tail[0:2] != [';', 'for']
                or not re.fullmatch(r'[A-Za-z_]\w*', tail[2]) or tail[3:5] != ['in', '[']):
            return None
        iterator = end + 5; iterator_end = code.pairs[iterator]
        if code.words[iterator_end + 1] != '{' or code.parents[iterator] != code.parents[call]:
            return None
        if any(word in ('!', '|', '||', 'async', 'await', 'return', 'break', 'continue', 'if', 'match', '?')
               for word in code.words[iterator:iterator_end + 1]):
            return None
        continuation = code.region(iterator, iterator_end)
    return dict(caller=caller, callee=callee, module=module, ordinal=ordinal, arity=len(arguments),
                occurrences=occurrences, literal=code.region(token, token),
                call=code.region(call, call), continuation=continuation, arguments=arguments)
