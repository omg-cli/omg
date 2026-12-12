"""Bounded Rust v0 symbol matching for covered function and callback copies."""

from dataclasses import dataclass
from functools import lru_cache
import hashlib
from pathlib import Path
import re
import shutil
import subprocess


def compiled_hit_state_matching(before, after, copy_identities=None):
    """Assign each complete base hit vector to a distinct dominating head vector."""
    if len(before) != len(after):
        return None
    fixed_before = fixed_after = None
    if copy_identities is not None:
        shared = set(copy_identities[0]) & set(copy_identities[1])
        if shared:
            ordered = [sorted(zip(map(tuple, rows), keys, strict=True), key=lambda pair: pair[0])
                       for rows, keys in zip((before, after), copy_identities, strict=True)]
            fixed_before, fixed_after = [[key if key in shared else None for _, key in rows]
                                         for rows in ordered]
    before, after = sorted(map(tuple, before)), sorted(map(tuple, after))
    if before == after and fixed_before == fixed_after:
        return list(range(len(before)))
    width = max((len(row) for row in before), default=0)
    if len(before) * len(after) * max(width, 1) > 2**20:
        return None
    edges = [[index for index, candidate in enumerate(after)
              if (fixed_before is None or fixed_before[base_index] == fixed_after[index])
              and len(row) == len(candidate) and all(a <= b for a, b in zip(row, candidate))]
             for base_index, row in enumerate(before)]
    owners = [None] * len(after)
    work = 0
    for start in range(len(before)):
        pending, visited, previous = [start], {start}, {}
        found = False
        for row in pending:
            for target in edges[row]:
                work += 1
                if work > 2**20:
                    return None
                owner = owners[target]
                if owner is None:
                    while True:
                        owners[target] = row
                        if row == start:
                            break
                        row, target = previous[row]
                    found = True
                    break
                if owner not in visited:
                    visited.add(owner)
                    previous[owner] = row, target
                    pending.append(owner)
            if found:
                break
        if not found:
            return None
    matching = [None] * len(before)
    for target, row in enumerate(owners):
        matching[row] = target
    return matching


@dataclass(frozen=True)
class RustFunctionPath:
    modules: int
    identifiers: tuple[str, ...]
    disambiguators: tuple[str, ...]

    @property
    def identity(self):
        return tuple(zip(self.identifiers, self.disambiguators))


def plain_rust_function_symbol(symbol):
    """Recognize only complete ASCII v0 free-function paths without instantiating suffixes."""
    if type(symbol) is not str or len(symbol) > 4096:
        return None
    prefix = re.match(r'_RNv((?:Nt){0,16})C(?:s[0-9A-Za-z]{0,32}_)?', symbol)
    if prefix is None:
        return None
    modules = len(prefix[1]) // 2
    at = prefix.end(); identifiers = []; disambiguators = []
    for index in range(modules + 2):
        discriminator = re.match(r's[0-9A-Za-z]{0,32}_', symbol[at:]) if index else None
        disambiguators.append(discriminator[0] if discriminator else '')
        if discriminator:
            at += len(discriminator[0])
        length = re.match(r'[1-9][0-9]{0,3}', symbol[at:])
        if length is None:
            return None
        size = int(length[0]); at += len(length[0])
        if size > 1024:
            return None
        if symbol[at:at + 1] == '_':
            at += 1
        value = symbol[at:at + size]
        if len(value) != size or re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', value) is None:
            return None
        identifiers.append(value); at += size
    if at != len(symbol):
        return None
    return RustFunctionPath(modules, tuple(identifiers), tuple(disambiguators))


def rust_same_crate_backref(modules, depth):
    # Each NC adds two bytes; the crate backreference encodes its offset minus one.
    # https://doc.rust-lang.org/stable/rustc/symbol-mangling/v0.html#backref
    return 'B' + '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'[1 + 2 * depth + 2 * modules] + '_'


def direct_rust_callback_symbol(child, parent, modules, depth=1):
    if type(child) is not str or len(child) > 4096 or not 1 <= depth <= 8:
        return False
    backref = rust_same_crate_backref(modules,depth)
    return re.fullmatch(re.escape('_R' + 'NC' * depth + parent[2:])
                        + r'(?:(?:s[0-9A-Za-z]{0,32}_)?0){' + str(depth) + '}'
                        + '(?:' + backref + ')?', child) is not None


@lru_cache(maxsize=64)
def demangle_plain_rust_callbacks(symbols):
    if (len(symbols) > 256 or len(set(symbols)) != len(symbols)
            or any(type(symbol) is not str or len(symbol) > 4096 for symbol in symbols)):
        raise ValueError('Unsupported callback symbol inventory')
    if sum(len(symbol) + 1 for symbol in symbols) > 64 * 1024:
        raise ValueError('Nested callback symbol inventory exceeds bound')
    parents = {symbol: plain_rust_function_symbol(symbol) for symbol in symbols}
    parents = {symbol: shape for symbol, shape in parents.items() if shape is not None}
    if not parents or any(symbol not in parents and sum(
            direct_rust_callback_symbol(symbol, parent, shape.modules)
            for parent, shape in parents.items()) != 1 for symbol in symbols):
        raise ValueError('Unsupported raw Rust callback context')
    return demangle_rust_symbols(symbols)


def demangle_rust_symbols(symbols):
    if (not 1 <= len(symbols) <= 256 or len(set(symbols)) != len(symbols)
            or any(type(symbol) is not str or re.fullmatch(r'_R[A-Za-z0-9_]{1,4094}', symbol) is None
                   for symbol in symbols)):
        raise ValueError('Unsupported raw Rust symbols')
    payload = ('\n'.join(symbols) + '\n').encode('ascii')
    if len(payload) > 64 * 1024:
        raise ValueError('Nested callback symbol inventory exceeds bound')
    executable = shutil.which('c++filt')
    if executable is None:
        raise ValueError('Nested callback ownership requires GNU c++filt with Rust support')
    executable = str(Path(executable).resolve())
    try:
        version = subprocess.run([executable, '--version'], stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=5, check=True).stdout
        result = subprocess.run([executable, '--format=rust', '--no-strip-underscore'],
            input=payload, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5, check=True)
    except (OSError, subprocess.SubprocessError) as error:
        raise ValueError('GNU Rust callback symbol decoding failed') from error
    if (len(result.stdout) > 256 * 1024 or len(version) > 4096
            or not version.startswith(b'GNU c++filt')):
        raise ValueError('Unsupported GNU callback symbol decoder output')
    try:
        decoded = result.stdout.decode('ascii').splitlines()
    except UnicodeDecodeError as error:
        raise ValueError('Unsupported non-ASCII callback identity') from error
    if len(decoded) != len(symbols) or any(raw == value for raw, value in zip(symbols, decoded)):
        raise ValueError('Unparsed Rust callback symbol inventory')
    return dict(zip(symbols, decoded)), dict(program=executable,
        program_sha256=hashlib.sha256(Path(executable).read_bytes()).hexdigest(),
        version=version.decode('ascii').splitlines()[0])


@dataclass(frozen=True)
class RustNominalMethodPath:
    impl_scope: str
    namespace: tuple
    self_type: tuple
    trait: tuple | None
    method: tuple[str, str]
    callbacks: tuple[str, ...]
    kind: str
    crate_graph: tuple[tuple[str, str], ...]
    instantiating_crate: tuple[str, str]
    type_argument: tuple | None = None

    @property
    def parent_scope(self):
        return self.kind, self.impl_scope, self.namespace, self.self_type, self.trait

    @property
    def copy_identity(self):
        return self.parent_scope, self.method, self.crate_graph, self.instantiating_crate, self.type_argument


_NOMINAL_METHOD_PREFIX = re.compile(r'_R((?:NC){0,8})Nv([MXY])')
_PATH_REFERENCE_METHOD_PREFIX = re.compile(r'_RI()Nv(M)')
_LOCAL_MEMBER_FUNCTION_PREFIX = re.compile(r'_R()NvNv(M)')
_NOMINAL_METHOD_PREFIX_WORK = len('_R' + 'NC' * 8 + 'NvX') + 1


@lru_cache(maxsize=4096)
def nominal_method_path(symbol, *, inventory=False, path_reference=False, local_scope=False, local_function=False, core_default_impl=False):
    """Decode bounded nominal v0 inherent, trait-impl and default-trait methods.

    Replacement identity omits crate disambiguators; callback ownership retains
    every crate copy and the instantiating crate. Backreferences require a complete earlier path.
    Inventory mode includes suffixes conservatively, never for execution proof.
    """
    if type(symbol) is not str or len(symbol) > 4096:
        return None
    if local_function and (inventory or path_reference or local_scope):
        return None
    pattern = (_LOCAL_MEMBER_FUNCTION_PREFIX if local_function else
               _PATH_REFERENCE_METHOD_PREFIX if path_reference else _NOMINAL_METHOD_PREFIX)
    prefix = pattern.match(symbol)
    if prefix is None:
        return None
    depth = len(prefix[1]) // 2
    kind = prefix[2]
    if core_default_impl and (kind!='X' or depth or inventory or path_reference or local_scope or local_function):
        return None
    at = prefix.end(); paths = {}; work = 256; crate = None; crates = {}
    def disambiguator():
        nonlocal at
        match = re.match(r's[0-9A-Za-z]{0,32}_', symbol[at:])
        if match:
            at += len(match[0])
        return match[0] if match else ''
    def identifier():
        nonlocal at
        scope = disambiguator()
        length = re.match(r'[1-9][0-9]{0,3}', symbol[at:])
        if length is None:
            raise ValueError('missing identifier length')
        size = int(length[0]); at += len(length[0])
        if size > 1024:
            raise ValueError('identifier exceeds bound')
        if symbol[at:at + 1] == '_':
            at += 1
        value = symbol[at:at + size]; at += size
        if len(value) != size or re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', value) is None:
            raise ValueError('unsupported identifier')
        return value, scope
    def path(depth=0, *, external=False):
        nonlocal at, work, crate
        work -= 1
        if depth > 16 or work < 0 or at >= len(symbol):
            raise ValueError('path exceeds bound')
        first = at; tag = symbol[at]; at += 1
        if tag == 'C':
            value, scope = identifier()
            if crate is None:
                crate = value, scope
            elif kind != 'Y' and not external and crate != (value, scope):
                raise ValueError('external crate identity is unsupported')
            if value in crates and crates[value] != scope:
                raise ValueError('ambiguous nominal crate copy')
            crates[value] = scope
            result = ('crate', value)
        elif tag == 'N' and symbol[at:at + 1] == 't':
            at += 1
            parent = path(depth + 1, external=external)
            result = ('type', parent, identifier())
        elif local_scope and tag == 'N' and symbol[at:at+1] in ('v','C'):
            namespace = symbol[at]; at += 1
            parent = path(depth+1,external=external)
            if namespace == 'v':
                result = ('value',parent,identifier())
            else:
                scope = disambiguator()
                if symbol[at:at+1] != '0':
                    raise ValueError('unsupported local closure identifier')
                at += 1
                result = ('closure',parent,scope)
        elif tag == 'B':
            encoded = re.match(r'([0-9A-Za-z]{0,4})_', symbol[at:])
            if encoded is None:
                raise ValueError('invalid backreference')
            offset = 0
            for digit in encoded[1]:
                offset = offset * 62 + '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'.index(digit)
            offset = (offset + 1 if encoded[1] else 0) + 2
            at += len(encoded[0])
            if offset >= first or offset not in paths:
                raise ValueError('backreference is not a complete earlier path')
            result = paths[offset]
        else:
            raise ValueError('unsupported nominal path')
        paths[first] = result
        return result
    try:
        if kind == 'Y':
            impl_scope = ''; namespace = ()
            self_type = path(); trait = path()
        else:
            impl_scope = disambiguator()
            namespace = path(); self_type = path()
            trait = path(external=core_default_impl) if kind == 'X' else None
        if core_default_impl and trait!=('type',('type',('crate','core'),('default','')),('Default','')):
            return None
        method, item_scope = identifier()
        local = identifier() if local_function else None
        callbacks = []
        for _ in range(depth):
            callbacks.append(disambiguator())
            if symbol[at:at + 1] != '0':
                return None
            at += 1
        argument = None
        if path_reference:
            tag = symbol[at:at + 1]
            at += 1
            if tag == 'R':
                reference = path(external=True)
                if reference not in (('type', ('type', ('crate', 'std'), ('path', '')), (item, ''))
                                     for item in ('Path', 'PathBuf')):
                    return None
                argument = ('reference', reference[-1][0], crates['std'])
            elif tag == 'p':
                argument = ('placeholder',)
            else:
                return None
            if symbol[at:at + 1] != 'E':
                return None
            at += 1
        instance = None
        if (path_reference or depth and symbol[at:at + 1] == 'B'
                or kind == 'Y' and symbol[at:at + 1] in ('B', 'C')):
            root = path(external=path_reference)
            if root[0] != 'crate':
                return None
            instance = root[1], crates[root[1]]
        if path_reference and (argument == ('placeholder',) and instance != crate or instance[0] == 'std'):
            return None
        if kind == 'Y' and len(crates) > 1 and instance is None and not inventory:
            return None
        if not inventory and at != len(symbol):
            return None
        shape = RustNominalMethodPath(impl_scope, namespace, self_type, trait,
            (method, item_scope), tuple(callbacks), kind,
            tuple(sorted(crates.items())), instance or crate, argument)
        return (shape,local) if local_function else shape
    except ValueError:
        return None


def nominal_method_parent(symbol, declaration=None, *, inventory=False):
    shape = nominal_method_path(symbol, inventory=inventory)
    if (shape is None or not inventory and shape.callbacks
            or declaration is not None and shape.method[0] != declaration):
        return None
    return ('method:' + repr((*shape.parent_scope, shape.method[1])), 'method:' + repr(shape.parent_scope))
