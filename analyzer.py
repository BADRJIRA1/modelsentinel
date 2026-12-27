"""Static analysis of model files.

Nothing here ever unpickles, imports or executes repository content: pickles are
read opcode by opcode with pickletools, Python sources are only parsed with ast.
Anything that cannot be fully analysed is reported as REVIEW, never as PASS.
"""
import ast
import io
import json
import math
import pickletools
import re
import zipfile

from config import MAX_MEMBER, MAX_PICKLE_OPS, MAX_SOURCE

PASS, INFO, REVIEW, DANGER = "PASS", "INFO", "REVIEW", "DANGER"
RANK = {PASS: 0, INFO: 1, REVIEW: 2, DANGER: 3}

TORCH_MAGIC = 0x1950A86A20F9469CFC6C


class LimitExceeded(Exception):
    """A size, time or complexity limit stopped the analysis."""


class Report:
    def __init__(self, kind):
        self.kind, self.state, self.findings = kind, PASS, []

    def add(self, state, message):
        if RANK[state] > RANK[self.state]:
            self.state = state
        if message not in self.findings:
            self.findings.append(message)

    def as_dict(self, path, limit=30):
        return {"path": path, "kind": self.kind, "state": self.state, "findings": self.findings[:limit]}


# --- pickle -----------------------------------------------------------------

DANGEROUS_ROOTS = set(
    "os posix nt subprocess sys socket shutil ctypes _ctypes runpy pty commands importlib imp "
    "pickle _pickle cPickle marshal webbrowser urllib urllib2 requests http httpx aiohttp ftplib "
    "smtplib asyncio multiprocessing code codeop types pip pkgutil zipimport pdb bdb timeit "
    "cProfile profile trace pydoc doctest signal platform linecache tempfile".split())
DANGEROUS_BUILTINS = set(
    "eval exec execfile compile open getattr setattr delattr __import__ globals locals vars "
    "breakpoint input apply".split())
DANGEROUS_NAMES = {"system", "popen", "Popen", "eval", "exec", "runstring", "check_output",
                   "__import__", "import_module", "_load_from_bytes"}
DANGEROUS_EXACT = {("operator", "attrgetter"), ("operator", "methodcaller"),
                   ("_operator", "attrgetter"), ("_operator", "methodcaller")}

SAFE_BUILTINS = set("set frozenset list dict tuple int float complex bool str unicode long bytes "
                    "bytearray slice range xrange object".split())
SAFE_GLOBALS = {
    "collections": {"OrderedDict", "defaultdict", "Counter", "deque"},
    "_codecs": {"encode"},
    "copyreg": {"_reconstructor"},
    "copy_reg": {"_reconstructor"},
    "argparse": {"Namespace"},
    "datetime": {"datetime", "date", "time", "timedelta", "timezone"},
    "torch": {"Size", "device", "Tensor", "float16", "float32", "float64", "bfloat16", "half",
              "float", "double", "int8", "int16", "int32", "int64", "uint8", "bool", "long", "int"},
    "torch._utils": {"_rebuild_tensor", "_rebuild_tensor_v2", "_rebuild_tensor_v3",
                     "_rebuild_parameter", "_rebuild_sparse_tensor", "_rebuild_qtensor"},
    "torch.storage": {"UntypedStorage", "TypedStorage"},
    "torch.nn.parameter": {"Parameter"},
    "numpy": {"ndarray", "dtype", "float16", "float32", "float64", "int8", "int16", "int32",
              "int64", "uint8", "bool_"},
    "numpy.core.multiarray": {"_reconstruct", "scalar"},
    "numpy._core.multiarray": {"_reconstruct", "scalar"},
}


def classify_global(module, name):
    if module in ("builtins", "__builtin__", "__builtins__"):
        if name in SAFE_BUILTINS:
            return PASS
        return DANGER if name.split(".")[0] in DANGEROUS_BUILTINS else REVIEW
    if name in SAFE_GLOBALS.get(module, ()):
        return PASS
    if module == "torch" and re.fullmatch(r"[A-Z][A-Za-z0-9]*Storage", name):
        return PASS
    if (module.split(".")[0] in DANGEROUS_ROOTS or (module, name) in DANGEROUS_EXACT
            or DANGEROUS_NAMES & set(name.split("."))):
        return DANGER
    return REVIEW


_MARK = object()


class PickleTrace:
    """Follow one pickle symbolically: only strings are tracked, everything else is None."""

    def __init__(self):
        self.globals, self.unresolved, self.extensions = set(), 0, 0
        self.ops, self.error, self.first_value = 0, None, None

    def run(self, stream):
        stack, memo = [], {}

        def pop():
            return stack.pop() if stack else None

        try:
            for op, arg, _pos in pickletools.genops(stream):
                self.ops += 1
                if self.ops > MAX_PICKLE_OPS:
                    raise LimitExceeded("too many pickle operations")
                name = op.name
                if name in ("GET", "BINGET", "LONG_BINGET"):
                    stack.append(memo.get(arg))
                elif name in ("PUT", "BINPUT", "LONG_BINPUT"):
                    memo[arg] = stack[-1] if stack else None
                elif name == "MEMOIZE":
                    memo[len(memo)] = stack[-1] if stack else None
                elif name == "DUP":
                    stack.append(stack[-1] if stack else None)
                elif name == "MARK":
                    stack.append(_MARK)
                elif name == "POP":
                    pop()
                elif name == "STACK_GLOBAL":
                    attr, module = pop(), pop()
                    if isinstance(attr, str) and isinstance(module, str):
                        self.globals.add((module, attr))
                    else:
                        self.unresolved += 1
                    stack.append(None)
                else:
                    if name in ("GLOBAL", "INST"):
                        module, _, attr = arg.partition(" ")
                        self.globals.add((module, attr))
                    elif name.startswith("EXT"):
                        self.extensions += 1
                    self._generic(op, arg, stack, pop)
                if self.ops == 1 and name == "PROTO":
                    self.first_value = None
                elif self.first_value is None and name.startswith("LONG"):
                    self.first_value = arg
        except (LimitExceeded, OSError):
            raise
        except Exception as exc:  # malformed input: loaders still run everything before the error
            self.error = f"{type(exc).__name__}: {exc}"[:160]
        return self

    @staticmethod
    def _generic(op, arg, stack, pop):
        before = op.stack_before
        if pickletools.markobject in before:
            while stack and stack.pop() is not _MARK:
                pass
            for _ in range(before.index(pickletools.markobject)):
                pop()
        else:
            for _ in before:
                pop()
        is_string = isinstance(arg, str) and not before and op.name not in ("PERSID", "GLOBAL", "INST")
        for _ in op.stack_after:
            stack.append(arg if is_string else None)

    def report_to(self, report, where=""):
        for module, name in sorted(self.globals):
            state = classify_global(module, name)
            if state == DANGER:
                report.add(DANGER, f"{where}Pickle references dangerous callable {module}.{name}")
            elif state == REVIEW:
                report.add(REVIEW, f"{where}Pickle references unlisted object {module}.{name}")
        if self.unresolved:
            report.add(DANGER, f"{where}Pickle hides the name of an imported object")
        if self.extensions:
            report.add(REVIEW, f"{where}Pickle uses extension registry opcodes")
        if self.error:
            report.add(REVIEW, f"{where}Pickle is malformed or truncated ({self.error})")


COMPRESSED = (b"\x1f\x8b", b"BZh", b"\xfd7zXZ", b"\x78\x01", b"\x78\x5e", b"\x78\x9c", b"\x78\xda",
              b"7z\xbc\xaf", b"Rar!", b"\x04\x22\x4d\x18", b"\x28\xb5\x2f\xfd")


def analyze_pickle_file(stream):
    head = stream.read(265)
    stream.seek(0)
    if head.startswith(b"PK"):
        return analyze_torch_zip(stream)
    report = Report("pickle")
    if head.startswith(COMPRESSED):
        report.kind = "compressed archive"
        report.add(REVIEW, "Compressed container; content was not analysed")
        return report
    if head[257:262] == b"ustar":
        report.kind = "tar archive"
        report.add(REVIEW, "Tar container; content was not analysed")
        return report

    first = PickleTrace().run(stream)
    if first.ops == 0 and first.error:
        report.kind = "not a pickle"
        report.add(INFO, "Not in pickle format; a pickle loader would reject it")
        return report
    first.report_to(report)
    if first.error:
        return report

    if first.first_value == TORCH_MAGIC:
        # Legacy torch.save: magic, protocol, sys_info, object, storage keys, then raw tensors.
        report.kind = "PyTorch (legacy pickle)"
        for _ in range(4):
            trace = PickleTrace().run(stream)
            trace.report_to(report)
            if trace.error:
                break
    else:
        for _ in range(100):
            if not stream.read(1):
                break
            stream.seek(-1, io.SEEK_CUR)
            trace = PickleTrace().run(stream)
            trace.report_to(report, "Trailing data: ")
            if trace.error:
                break
        else:
            report.add(REVIEW, "Too many concatenated pickles; the rest was not analysed")
    return report


def analyze_torch_zip(stream):
    report = Report("PyTorch (zip)")
    try:
        with zipfile.ZipFile(stream) as archive:
            infos = archive.infolist()
            names = [i.filename.lower() for i in infos]
            if len(set(names)) != len(names):
                report.add(REVIEW, "Archive contains duplicate entry names")
            if any("/code/" in "/" + n for n in names):
                report.kind = "TorchScript"
                report.add(REVIEW, "TorchScript archive embeds code that was not analysed")
            pickles = [i for i in infos if i.filename.lower().endswith((".pkl", ".pickle"))]
            if not pickles:
                report.add(REVIEW, "No pickle entry found in archive")
            for info in pickles[:50]:
                where = f"{info.filename}: "
                if info.file_size > MAX_MEMBER:
                    report.add(REVIEW, where + "too large to analyse")
                    continue
                with archive.open(info) as member:
                    PickleTrace().run(member).report_to(report, where)
            if len(pickles) > 50:
                report.add(REVIEW, "Too many pickle entries; the rest was not analysed")
    except (LimitExceeded, OSError):
        raise
    except Exception as exc:
        report.add(REVIEW, f"Archive is malformed; loaders may still accept it ({type(exc).__name__}: {exc})"[:220])
    return report


# --- safetensors ------------------------------------------------------------

DTYPE_BITS = {"BOOL": 8, "U8": 8, "I8": 8, "F8_E5M2": 8, "F8_E4M3": 8, "I16": 16, "U16": 16,
              "F16": 16, "BF16": 16, "I32": 32, "U32": 32, "F32": 32, "F64": 64, "I64": 64,
              "U64": 64, "C64": 64}


def _unique_keys(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate keys in header")
    return result


def analyze_safetensors(stream, size):
    report = Report("safetensors")
    try:
        length = int.from_bytes(stream.read(8), "little")
        if size < 8 or length > size - 8 or length > 100_000_000:
            raise ValueError("invalid header length")
        header = json.loads(stream.read(length).decode("utf-8"), object_pairs_hook=_unique_keys)
        if not isinstance(header, dict):
            raise ValueError("header is not an object")
        header.pop("__metadata__", None)
        spans = []
        for name, info in header.items():
            begin, end = info["data_offsets"]
            shape, dtype = info["shape"], info["dtype"]
            if not all(type(v) is int and v >= 0 for v in [begin, end, *shape]) or end < begin:
                raise ValueError(f"invalid shape or offsets for {name[:80]}")
            if dtype not in DTYPE_BITS:
                report.add(REVIEW, f"Unknown tensor type {str(dtype)[:30]}")
            elif math.prod(shape) * DTYPE_BITS[dtype] != (end - begin) * 8:
                raise ValueError(f"size mismatch for {name[:80]}")
            spans.append((begin, end))
        position = 0
        for begin, end in sorted(spans):
            if begin != position:
                raise ValueError("tensors overlap or leave a gap")
            position = end
        if position != size - 8 - length:
            raise ValueError("data does not match file size")
    except (LimitExceeded, OSError):
        raise
    except Exception as exc:
        report.add(REVIEW, f"Invalid safetensors structure ({type(exc).__name__}: {exc})"[:220])
    return report


# --- Python source ----------------------------------------------------------

SOURCE_CALLS = {"eval", "exec", "compile", "__import__", "importlib.import_module",
                "pickle.load", "pickle.loads", "marshal.loads", "dill.load", "joblib.load"}
SOURCE_CALL_PREFIXES = ("subprocess.", "os.system", "os.popen", "os.exec", "os.spawn", "ctypes.",
                        "socket.", "requests.", "urllib.request.", "httpx.", "pty.", "shutil.rmtree")


def analyze_python(source):
    report = Report("Python source")
    try:
        tree = ast.parse(source)
        aliases = {}
        nodes = list(ast.walk(tree))
        for node in nodes:
            if isinstance(node, ast.Import):
                for a in node.names:
                    aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                for a in node.names:
                    aliases[a.asname or a.name] = f"{node.module}.{a.name}"
        for node in nodes:
            if not isinstance(node, ast.Call):
                continue
            parts, func = [], node.func
            while isinstance(func, ast.Attribute):
                parts.append(func.attr)
                func = func.value
            if not isinstance(func, ast.Name):
                continue
            parts.append(aliases.get(func.id, func.id))
            called = ".".join(reversed(parts)).removeprefix("builtins.")
            if called in SOURCE_CALLS or called.startswith(SOURCE_CALL_PREFIXES):
                report.add(REVIEW, f"Line {node.lineno}: calls {called}")
            elif called == "torch.load" and not any(
                    k.arg == "weights_only" and isinstance(k.value, ast.Constant) and k.value.value is True
                    for k in node.keywords):
                report.add(REVIEW, f"Line {node.lineno}: calls torch.load without weights_only=True")
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        report.add(REVIEW, f"Source could not be parsed ({type(exc).__name__})")
    return report


# --- dispatch ---------------------------------------------------------------

PICKLE_EXT = (".pkl", ".pickle", ".pt", ".pth", ".th", ".bin", ".ckpt", ".joblib", ".dill", ".pdparams")
UNSUPPORTED_EXT = (".h5", ".hdf5", ".keras", ".npy", ".npz", ".pb", ".nemo", ".tar", ".gz", ".tgz",
                   ".zip", ".7z", ".rar", ".gguf", ".onnx", ".tflite", ".msgpack", ".llamafile",
                   ".exe", ".dll", ".so", ".sh", ".bat", ".ps1", ".ipynb", ".mar")


# Formats expected to be plain data; reported only if their content turns out to be a pickle or zip.
PLAIN_EXT = (".txt", ".md", ".json", ".jsonl", ".yaml", ".yml", ".csv", ".tsv", ".toml", ".cfg", ".ini",
             ".jinja", ".model", ".tiktoken", ".vocab", ".merges", ".bpe", ".xml", ".pdf", ".png", ".jpg",
             ".jpeg", ".gif", ".svg", ".webp", ".wav", ".mp3", ".flac", ".mp4", ".gitattributes",
             ".gitignore", "license", "notice", "readme")


def is_dependency_file(path):
    folder, _, name = path.lower().rpartition("/")
    return name == "pyproject.toml" or (name.endswith(".txt") and (
        "requirements" in name or folder.rpartition("/")[2] == "requirements"))


def file_type(path):
    """Return 'dependencies', 'pickle', 'python', 'safetensors', 'unsupported' or 'other' (identified by content)."""
    if is_dependency_file(path):
        return "dependencies"
    lower = path.lower()
    for kind, ext in (("pickle", PICKLE_EXT), ("python", ".py"), ("safetensors", ".safetensors"),
                      ("unsupported", UNSUPPORTED_EXT)):
        if lower.endswith(ext):
            return kind
    return "other"


def analyze_other(path, stream):
    """Pickles can hide behind any extension, so look at the first bytes."""
    head = stream.read(4)
    stream.seek(0)
    if re.match(rb"\x80[\x02-\x05]|PK\x03\x04", head):
        report = analyze_pickle_file(stream)
        report.add(REVIEW, "Pickle or zip content behind an unexpected file extension")
        return report
    report = Report("unrecognised")
    name = path.lower().rpartition("/")[2]
    plain = name.endswith(PLAIN_EXT) or ".tfevents." in name or re.fullmatch(r"(license|notice|readme)[\w-]*", name)
    if head and not plain:
        report.add(REVIEW, "Unrecognised format; content was not analysed")
    return report


def analyze(path, stream, size):
    """Return a result dict, or None for ordinary data files with nothing to report."""
    kind = file_type(path)
    try:
        if kind == "pickle":
            report = analyze_pickle_file(stream)
        elif kind == "safetensors":
            report = analyze_safetensors(stream, size)
        elif kind == "other":
            report = analyze_other(path, stream)
            if report.state == PASS:
                return None
        elif size > MAX_SOURCE:
            raise LimitExceeded("source file too large")
        else:
            report = analyze_python(stream.read(size))
    except (LimitExceeded, OSError, MemoryError) as exc:
        report = Report(kind)
        report.add(REVIEW, f"Analysis incomplete: {exc or type(exc).__name__}"[:220])
    return report.as_dict(path)
