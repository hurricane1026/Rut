"""Per-command results, local success cache and SARIF output for safecpp."""

from collections import Counter
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from urllib.parse import quote


def write_atomic(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    stream = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    temporary = Path(stream.name)
    try:
        with stream:
            stream.write(data)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def file_digest(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


class SuccessCache:
    """Only reuse a fully checked command with no gate findings or compiler errors."""

    def __init__(self, directory, compiler, plugin):
        self.directory = directory
        binary = shutil.which(compiler)
        if not binary:
            raise ValueError(f'compiler not found: {compiler}')
        files = (binary, plugin, __file__, Path(__file__).with_name('safecpp_cli.py'))
        self.tools = [file_digest(path) for path in files]
        self.env = sorted(os.environ.items())

    def lookup(self, cwd, source, command, flags):
        volatile = re.compile(r'__(?:TIME|DATE|TIMESTAMP)__')
        for index, flag in enumerate(flags):
            definition = flag
            if flag == '-D' and index + 1 < len(flags):
                definition = f'-D{flags[index + 1]}'
            if definition.startswith('-D') and volatile.search(definition):
                return None, None
        # Re-resolve includes on every run, including newly shadowed headers.
        # Opaque compiler inputs cannot be fingerprinted by rewriting includes.
        opaque_prefixes = ('@', '-include', '-imacros', '--config', '-fmodule',
                           '-fprebuilt-module-path', '-ivfsoverlay', '-Xclang',
                           '-fplugin', '-Wp,', '-M', '-P', '-o')
        if any(f.startswith(opaque_prefixes) for f in flags):
            return None, None
        scan = subprocess.run([command[0], *flags, '-E', '-frewrite-includes'],
                              cwd=cwd, capture_output=True)
        if (scan.returncode or not scan.stdout or
                re.search(rb'__(TIME|DATE|TIMESTAMP)__', scan.stdout)):
            return None, None
        # Treat any embed token as opaque; conservative false cache misses are
        # preferable to missing bytes hidden by comments, digraphs, or embeds.
        if re.search(rb'\b(?:embed|__has_embed|__pp_embed)\b', scan.stdout):
            return None, None
        identity = json.dumps([str(cwd), str(source), list(map(str, command)),
                               self.tools, self.env]).encode()
        key = hashlib.sha256(identity).hexdigest()
        path = self.directory / key
        digest = hashlib.sha256(scan.stdout).hexdigest()
        try:
            record = json.loads(path.read_bytes())
            if (isinstance(record, list) and len(record) == 2 and record[0] == digest and
                    isinstance(record[1], list) and all(isinstance(line, str) for line in record[1])):
                return None, record[1]
        except (FileNotFoundError, ValueError):
            pass
        return (path, digest), None

    @staticmethod
    def save(receipt, lines):
        path, digest = receipt
        write_atomic(path, json.dumps([digest, lines]).encode())


@dataclass
class Result:
    cwd: Path
    source: Path
    lines: list
    counts: dict
    returncode: int = 0
    cached: bool = False

    @property
    def failed(self):
        return bool(self.returncode or any(self.counts.values()))


DIAGNOSTIC = re.compile(r'^(.+?):(\d+):(\d+): (warning|(?:fatal )?error): (.+)$')


def findings(result):
    # Share the exact messages used by the repository inventory. Never treat
    # unrelated compiler warnings as lifetime findings.
    from check_ast_gates import UAF_MESSAGE_GATE

    seen = Counter()
    error = False
    for line in result.lines:
        match = DIAGNOSTIC.match(line)
        if not match:
            continue
        filename, row, column, severity, message = match.groups()
        gate = UAF_MESSAGE_GATE.get(message)
        if message.startswith(("read before definite initialization of '",
                               "constructor may leave field '",
                               "incomplete definite initialization analysis")):
            gate = 'init'
        elif message.startswith('[reset] '):
            gate = 'reset'
        elif message.startswith('[lifetime] '):
            gate = 'lifetime'
        elif message.startswith('[shard] '):
            gate = 'shard'
        elif message.startswith('[sensitive] '):
            gate = 'sensitive'
        elif message.startswith('[cstring] '):
            gate = 'cstring'
        if gate:
            seen[gate] += 1
        elif severity == 'warning':
            continue
        if severity != 'warning':
            error = True
        if not gate and message.startswith(('borrowed view escapes', 'asynchronous operation retains',
                                            'asynchronous retention must', 'a parameter cannot be both')):
            gate = 'borrow'
        if not gate and message.startswith(('returned view borrows', 'resource contract',
                                            'view source must', 'view requires', 'incomplete UAF CFG',
                                            'SAFECPP_NO_REENTER')):
            gate = 'cfg'
        yield gate or 'clang', message, (result.cwd / filename).resolve(), int(row), int(column)
    for gate, count in result.counts.items():
        missing = count - seen[gate]
        if missing > 0:
            yield gate, f'{missing} {gate} findings without diagnostic locations', result.source, None, None
    if result.returncode and not error:
        yield 'clang', f'Clang failed ({result.returncode})', result.source, None, None


def write_sarif(path, results, root, failure=None):
    rules = {}
    entries = []
    emitted = set()
    for result in results:
        if not result.failed:
            continue
        for finding in findings(result):
            if finding in emitted:
                continue
            emitted.add(finding)
            gate, message, filename, line, column = finding
            rule = f'safecpp/{gate}'
            rules[rule] = {'id': rule}
            uri = (quote(filename.relative_to(root).as_posix()) if root in filename.parents
                   else filename.as_uri())
            location = {'artifactLocation': {'uri': uri}}
            if line:
                location['region'] = {'startLine': line, 'startColumn': max(1, column)}
            entries.append({'ruleId': rule, 'level': 'error', 'message': {'text': message},
                            'locations': [{'physicalLocation': location}]})
    driver = {'name': 'safecpp', 'rules': list(rules.values())}
    invocation = {'executionSuccessful': not failure and not any(r.returncode for r in results)}
    if failure:
        invocation['toolExecutionNotifications'] = [{'level': 'error', 'message': {'text': failure}}]
    run = {'tool': {'driver': driver}, 'results': entries, 'invocations': [invocation]}
    report = {'version': '2.1.0', 'runs': [run]}
    write_atomic(path, (json.dumps(report, indent=2) + '\n').encode())
