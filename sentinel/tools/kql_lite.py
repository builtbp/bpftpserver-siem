"""A small interpreter for the KQL in this folder, so that the tests can run the published queries.

This is not a Kusto engine. It knows the operators and functions below, with the behaviour that
Microsoft's KQL reference describes, and raises KqlError for anything else. A query that uses
something new therefore fails its test instead of passing untested. Passing here does not prove
that a query works in Microsoft Sentinel.

    workspace = Workspace({"Event": Table(columns, rows)}, now=datetime(...))
    workspace.add_function("BPFTPEvents", "()", text)
    table = workspace.query("BPFTPEvents | where EventID == 2003")

A row can hold the key INGESTED (its ingestion time). ingestion_time() reads it, and raises an
error once "project" or "summarize" has dropped it: in Kusto the function then returns null.
"""

import datetime as dt
import functools
import json
import math
import re
import zoneinfo

INGESTED = "$ingested"
PREVIOUS = "$previous"
UTC = dt.timezone.utc
EPOCH = dt.datetime(1970, 1, 1, tzinfo=UTC)


class KqlError(Exception):
    pass


class NoTable(KqlError):
    """No table has a name that fits. "union isfuzzy=true" goes on without it."""


class Table:
    """Rows as dictionaries. "types" is known for a datatable only: column -> type."""

    def __init__(self, columns, rows, ordered=False, types=None):
        self.columns, self.rows, self.ordered, self.types = list(columns), list(rows), ordered, types or {}

    def column(self, name):
        if name not in self.columns:
            raise KqlError("no column " + name)
        return [row[name] for row in self.rows]


class Function:
    """A lambda or a saved function: its parameters, its body and the names it can see."""

    def __init__(self, params, body, env):
        self.params, self.body, self.env = params, body, env


# --- Reading the text ---------------------------------------------------------------------------

TOKEN = re.compile(r"""
    (?P<space>(?:\s+|//[^\n]*)+)
  | (?P<verbatim>@"(?:[^"]|"")*"|@'(?:[^']|'')*')
  | (?P<string>"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')
  | (?P<timespan>\d+(?:\.\d+)?(?:ms|d|h|m|s)\b)
  | (?P<real>\d+\.\d+)
  | (?P<int>\d+)
  | (?P<name>[A-Za-z_][A-Za-z0-9_]*)
  | (?P<op>==|!=|<=|>=|=~|!~|[-+*/%<>=!~|()\[\]{},;:.])
""", re.VERBOSE)
UNITS = {"d": "days", "h": "hours", "m": "minutes", "s": "seconds", "ms": "milliseconds"}
ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"', "'": "'"}
COMPARISONS = ("==", "!=", "<", ">", "<=", ">=", "=~", "!~")
TEXT_OPERATORS = ("has", "contains", "startswith", "endswith")
AGGREGATES = ("count", "countif", "count_distinct", "count_distinctif", "sum", "sumif", "min", "max", "make_set", "take_any", "percentile")


def unescape(body):
    def one(match):
        if match.group(1) not in ESCAPES:
            raise KqlError("unknown escape " + match.group(0))
        return ESCAPES[match.group(1)]
    return re.sub(r"\\(.)", one, body)


def tokenize(text):
    tokens, at = [], 0
    while at < len(text):
        match = TOKEN.match(text, at)
        if not match:
            raise KqlError("cannot read: " + text[at:at + 40])
        kind, value, at = match.lastgroup, match.group(), match.end()
        if kind == "space":
            continue
        if kind == "verbatim":
            kind, value = "literal", value[2:-1].replace(value[1] * 2, value[1])
        elif kind == "string":
            kind, value = "literal", unescape(value[1:-1])
        elif kind == "timespan":
            number, unit = re.fullmatch(r"([\d.]+)([a-z]+)", value).groups()
            kind, value = "literal", dt.timedelta(**{UNITS[unit]: float(number)})
        elif kind in ("int", "real"):
            kind, value = "literal", int(value) if kind == "int" else float(value)
        tokens.append((kind, value))
    return tokens + [("end", "")]


class Parser:
    """Turns tokens into nested tuples. The first item of each tuple names the node."""

    def __init__(self, text):
        self.tokens, self.at = tokenize(text), 0

    def peek(self, offset=0):
        return self.tokens[min(self.at + offset, len(self.tokens) - 1)]

    def sees(self, value, offset=0):
        kind, found = self.peek(offset)
        return kind in ("op", "name") and found == value

    def skip(self, value):
        found = self.sees(value)
        self.at += found
        return found

    def take(self, value):
        if not self.skip(value):
            self.fail(value)

    def take_kind(self, kind):
        found, value = self.peek()
        if found != kind:
            self.fail(kind)
        self.at += 1
        return value

    def fail(self, wanted):
        near = " ".join(str(value) for _, value in self.tokens[max(0, self.at - 8):self.at + 3])
        raise KqlError("expected %s, found %r, near: %s" % (wanted, self.peek()[1], near))

    def list_of(self, item):
        items = [item()]
        while self.skip(","):
            items.append(item())
        return items

    # Statements

    def program(self, closer=""):
        lets = []
        while self.skip("let"):
            name = self.take_kind("name")
            self.take("=")
            lets.append((name, self.let_value()))
            self.take(";")
        result = self.expression()
        self.skip(";")
        if self.peek()[1] != closer:
            self.fail(closer or "the end")
        return ("program", lets, result)

    def let_value(self):
        is_lambda = self.sees("(") and (self.sees(")", 1) or (self.peek(1)[0] == "name" and self.sees(":", 2)))
        if not is_lambda:
            return self.expression()
        params = self.parameters()
        self.take("{")
        body = self.program("}")
        self.take("}")
        return ("lambda", params, body)

    def parameters(self):
        params = []
        self.take("(")
        while not self.skip(")"):
            name = self.take_kind("name")
            self.take(":")
            self.take_kind("name")
            params.append((name, self.expression() if self.skip("=") else None))
            self.skip(",")
        return params

    # Expressions, from the loosest binding to the tightest

    def expression(self):
        node, steps = self.scalar(), []
        while self.skip("|"):
            steps.append(self.operator())
        return ("pipe", node, steps) if steps else node

    def scalar(self):
        node = self.conjunction()
        while self.skip("or"):
            node = ("or", node, self.conjunction())
        return node

    def conjunction(self):
        node = self.comparison()
        while self.skip("and"):
            node = ("and", node, self.comparison())
        return node

    def comparison(self):
        left = self.addition()
        negate = self.sees("!") and self.peek(1)[0] == "name"
        self.at += negate
        kind, word = self.peek()
        if kind == "op" and word in COMPARISONS:
            self.at += 1
            node = ("compare", word, left, self.addition())
        elif kind == "name" and word in TEXT_OPERATORS:
            self.at += 1
            node = ("text", word, left, self.addition())
        elif self.skip("matches"):
            self.take("regex")
            node = ("text", "matches regex", left, self.addition())
        elif self.sees("in") or self.sees("has_any"):
            self.at += 1
            fold = word == "in" and self.skip("~")
            self.take("(")
            node = (word, fold, left, self.list_of(self.scalar))
            self.take(")")
        elif negate:
            self.fail("an operator")
        else:
            return left
        return ("not", node) if negate else node

    def addition(self):
        node = self.product()
        while self.sees("+") or self.sees("-"):
            node = ("math", self.take_kind("op"), node, self.product())
        return node

    def product(self):
        node = self.unary()
        while self.sees("*") or self.sees("/") or self.sees("%"):
            node = ("math", self.take_kind("op"), node, self.unary())
        return node

    def unary(self):
        if self.skip("-"):
            return ("math", "-", ("literal", 0), self.unary())
        node = self.primary()
        while self.sees("[") or self.sees("."):
            if self.skip("."):
                node = ("index", node, ("literal", self.take_kind("name")))
            else:
                self.take("[")
                node = ("index", node, self.scalar())
                self.take("]")
        return node

    def primary(self):
        kind, value = self.peek()
        if kind == "literal":
            self.at += 1
            return ("literal", value)
        if self.skip("("):
            node = self.expression()
            self.take(")")
            return node
        if self.skip("["):  # A name in brackets and quotes, such as ['time'].
            node = ("name", self.take_kind("literal"))
            self.take("]")
            return node
        name = self.take_kind("name")
        if name in ("true", "false"):
            return ("literal", name == "true")
        if name == "union":
            return self.union()
        if not self.skip("("):
            return ("name", name)
        if name == "datatable":
            return self.datatable()
        if name == "dynamic":
            node = ("literal", self.json_value())
            self.take(")")
            return node
        if name == "datetime":
            return ("literal", self.datetime_value())
        if name == "time":
            hours = self.take_kind("literal")
            self.take(":")
            minutes = self.take_kind("literal")
            self.take(")")
            if not (0 <= hours < 24 and 0 <= minutes < 60):
                raise KqlError("time(%s:%s) is not a time of day" % (hours, minutes))
            return ("literal", dt.timedelta(hours=hours, minutes=minutes))
        if name == "toscalar":
            node = self.expression()
            self.take(")")
            return ("toscalar", node)
        args = []
        while not self.skip(")"):
            label = None
            if self.peek()[0] == "name" and self.sees("=", 1):
                label = self.take_kind("name")
                self.take("=")
            args.append((label, ("all",) if self.skip("*") else self.scalar()))
            self.skip(",")
        return ("call", name, args)

    def union(self):
        fuzzy = self.skip("isfuzzy")
        if fuzzy:
            self.take("=")
            self.take("true")
        return ("union", fuzzy, self.list_of(self.union_part))

    def union_part(self):
        if not self.sees("*", 1):
            return self.primary()
        pattern = self.take_kind("name")
        while self.skip("*"):
            pattern += "*" + (self.take_kind("name") if self.peek()[0] == "name" else "")
        return ("tables", pattern)

    def json_value(self):
        if self.skip("["):
            items = []
            while not self.skip("]"):
                items.append(self.json_value())
                self.skip(",")
            return items
        if self.skip("null"):
            return None
        return self.take_kind("literal")

    def datetime_value(self):
        text = ""
        while not self.skip(")"):
            value = self.peek()[1]
            text += "%02d" % value if isinstance(value, int) else str(value)
            self.at += 1
        if text == "null":
            return None
        found = re.fullmatch(r"(\d+)-(\d+)-(\d+)", text)
        if not found:
            raise KqlError("cannot read datetime(%s)" % text)
        return dt.datetime(*map(int, found.groups()), tzinfo=UTC)

    def datatable(self):
        columns, cells, types = [], [], {}
        while not self.skip(")"):
            columns.append(self.take_kind("name"))
            self.take(":")
            types[columns[-1]] = self.take_kind("name")
            self.skip(",")
        self.take("[")
        while not self.skip("]"):
            cells.append(self.take_kind("literal"))
            self.skip(",")
        if len(cells) % len(columns):
            raise KqlError("datatable: a row is incomplete")
        starts = range(0, len(cells), len(columns))
        return ("literal", Table(columns, [dict(zip(columns, cells[i:i + len(columns)])) for i in starts], types=types))

    # Tabular operators

    def named(self):
        if self.peek()[0] == "name" and self.sees("=", 1):
            name = self.take_kind("name")
            self.take("=")
            return (name, self.scalar())
        node = self.scalar()
        if node[0] == "name":
            return (node[1], node)
        if node[:2] in (("call", "arg_max"), ("call", "arg_min")):
            return ("", node)  # Its columns keep their own names.
        raise KqlError("give this expression a name: %r" % (node,))

    def ordering(self):
        node = self.scalar()
        ascending = self.skip("asc")
        if not ascending:
            self.skip("desc")
        return (node, not ascending)

    def operator(self):
        word = self.take_kind("name")
        if word == "project" and self.skip("-"):
            word += "_" + self.take_kind("name")
        if word == "where":
            return ("where", self.scalar())
        if word in ("extend", "project", "project_rename"):
            return (word, self.list_of(self.named))
        if word == "project_away":
            return (word, self.list_of(lambda: self.take_kind("name")))
        if word == "lookup":
            self.take("kind")
            self.take("=")
            self.take("leftouter")
            right = self.primary()
            self.take("on")
            return ("lookup", right, self.take_kind("name"))
        if word == "join":
            self.take("kind")
            self.take("=")
            self.take("inner")
            right = self.primary()
            self.take("on")
            return ("join", right, self.list_of(lambda: self.take_kind("name")))
        if word == "invoke":
            return ("invoke", self.primary())
        if word == "summarize":
            aggregates = [] if self.sees("by") else self.list_of(self.named)
            return ("summarize", aggregates, self.list_of(self.named) if self.skip("by") else [])
        if word in ("order", "sort"):
            self.take("by")
            return ("sort", self.list_of(self.ordering))
        if word == "top":
            limit = self.addition()
            self.take("by")
            return ("top", limit, self.ordering())
        if word == "take":
            return ("take", self.addition())
        raise KqlError("operator not supported: " + word)


# --- Functions ------------------------------------------------------------------------------------

def regex(pattern):
    if re.search(r"\(\?(?:[=!>]|<[=!])|(?<!\\)\\[1-9]|[*+?}]\+|(?<!\\)\[\[|&&|--|~~", pattern):
        raise KqlError("Kusto may read this regular expression differently: " + pattern)
    if pattern.endswith("$") and not pattern.endswith(r"\$"):
        pattern = pattern[:-1] + r"\Z"  # In Kusto, $ is the end of the text only.
    return re.compile(pattern)


def text_of(value):
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, dt.datetime):
        return value.strftime("%Y-%m-%dT%H:%M:%S.") + "%06d0Z" % value.microsecond
    if isinstance(value, (list, dict)):
        return json.dumps(value, separators=(",", ":"), ensure_ascii=False)
    return str(value)


def whole_number(value):
    if isinstance(value, str):
        return int(value) if re.fullmatch(r"\s*[-+]?\d+\s*", value) else None
    return None if value is None else int(value)


def has(text, term):
    """True when the text holds the term and the term is not part of a longer run of letters and digits."""
    text, term = text.lower(), term.lower()
    at = text.find(term)
    while at >= 0:
        end = at + len(term)
        starts = at == 0 or not term[:1].isalnum() or not text[at - 1].isalnum()
        ends = end == len(text) or not term[-1:].isalnum() or not text[end].isalnum()
        if starts and ends:
            return True
        at = text.find(term, at + 1)
    return False


def has_any_ipv4_prefix(text, prefixes):
    wanted = [p for p in prefixes if re.fullmatch(r"(?:\d{1,3}\.){1,3}|(?:\d{1,3}\.){3}\d{1,3}", p)]
    found = re.findall(r"(?<![0-9A-Za-z])\d{1,3}(?:\.\d{1,3}){3}(?![0-9A-Za-z])", text)
    return any(ip == p or (p.endswith(".") and ip.startswith(p)) for ip in found for p in wanted)


def extract(pattern, group, text):
    match = regex(pattern).search(text)
    return (match.group(group) or "") if match else ""


def extract_all(pattern, text):
    compiled = regex(pattern)
    if compiled.groups != 1:
        raise KqlError("extract_all is supported with one group only")
    return compiled.findall(text) or None


def replace_strings(text, lookups, rewrites):
    if len(lookups) != len(rewrites):
        raise KqlError("replace_strings: the two lists differ in length")
    table = dict(zip(lookups, rewrites))
    return re.sub("|".join(re.escape(k) for k in lookups), lambda match: table[match.group()], text)


def replace_regex(text, pattern, rewrite):
    if "\\" in rewrite:
        raise KqlError("replace_regex is supported without groups in the new text")
    return regex(pattern).sub(rewrite, text)


@functools.lru_cache(maxsize=None)
def time_zone(name):
    return zoneinfo.ZoneInfo(name) if name in zoneinfo.available_timezones() else None


def datetime_utc_to_local(when, name):
    """The time on the clock there. Like every time in Kusto, the result does not say which time zone it is in."""
    if when is None or time_zone(name) is None:
        return None
    return when.astimezone(time_zone(name)).replace(tzinfo=UTC)


def format_datetime(when, form):
    if when is None:
        return ""
    codes = {"yyyy": "%Y", "MM": "%m", "dd": "%d", "HH": "%H", "mm": "%M", "ss": "%S"}
    return when.strftime(re.sub("[A-Za-z]+", lambda match: codes[match.group()], form))


def floor(value, step):
    if value is None:
        return None
    return EPOCH + (value - EPOCH) // step * step if isinstance(value, dt.datetime) else value // step * step


SCALARS = {
    "array_length": lambda v: len(v) if isinstance(v, list) else None,
    "array_sort_asc": sorted,
    "bag_pack": lambda *a: dict(zip(a[0::2], a[1::2])),
    "bin": floor,
    "coalesce": lambda *a: next((v for v in a if v is not None and v != ""), a[-1]),
    "datetime_utc_to_local": datetime_utc_to_local,
    "dayofweek": lambda v: None if v is None else dt.timedelta(days=v.isoweekday() % 7),  # The time since Sunday.
    "extract": extract,
    "extract_all": extract_all,
    "format_datetime": format_datetime,
    "has_any_ipv4_prefix": has_any_ipv4_prefix,
    "indexof": lambda text, term: text.find(term),
    "int": whole_number,
    "isempty": lambda v: v is None or v == "",
    "isnotempty": lambda v: v is not None and v != "",
    "isnull": lambda v: v is None,
    "long": whole_number,
    "max_of": lambda *a: max((v for v in a if v is not None), default=None),
    "min_of": lambda *a: min((v for v in a if v is not None), default=None),
    "not": lambda v: None if v is None else not v,
    "replace_regex": replace_regex,
    "replace_strings": replace_strings,
    "split": lambda text, delimiter: text.split(delimiter),
    "startofday": lambda v: None if v is None else v.replace(hour=0, minute=0, second=0, microsecond=0),
    "strcat": lambda *a: "".join(text_of(v) for v in a),
    "strcat_array": lambda v, delimiter: delimiter.join(text_of(i) for i in v),
    "substring": lambda text, start, length=None: text[start:] if length is None else text[start:start + length],
    "toint": whole_number,
    "tolong": whole_number,
    "tolower": lambda text: text.lower(),
    "tostring": text_of,
}


# --- Running --------------------------------------------------------------------------------------

class Workspace:
    """Tables, saved functions and the time that now() returns.

    "env" below is a list of name -> value dictionaries, the innermost first.
    """

    def __init__(self, tables, now=None):
        self.now, self.globals = now, dict(tables)

    def add_function(self, name, params, body):
        """A saved function. "params" is KQL text, for example "(disabled: bool=false)"."""
        self.globals[name] = Function(Parser(params).parameters(), Parser(body).program(), [self.globals])

    def add_python(self, name, function):
        """A stand-in for a built-in function that a workspace already has."""
        self.globals[name] = function

    def query(self, text):
        return self.run(Parser(text).program(), [self.globals], None)

    def run(self, node, env, row):
        kind = node[0]
        if kind == "literal":
            return node[1]
        if kind == "name":
            return self.name(node[1], env, row)
        if kind == "call":
            return self.call(node[1], node[2], env, row)
        if kind == "program":
            env = [{}] + env
            for name, value in node[1]:
                env[0][name] = Function(value[1], value[2], list(env)) if value[0] == "lambda" else \
                    self.run(value, env, None)
            return self.run(node[2], env, None)
        if kind == "pipe":
            table = self.run(node[1], env, None)
            for step in node[2]:
                table = getattr(self, "do_" + step[0])(table, env, *step[1:])
            return table
        if kind == "tables":
            return self.tables(node[1])
        if kind == "union":
            return self.union(node[1], node[2], env)
        if kind == "toscalar":
            table = self.run(node[1], env, None)
            return table.rows[0][table.columns[0]] if table.rows else None
        if kind in ("and", "or"):
            left = self.run(node[1], env, row)
            if left is (kind == "or"):
                return left
            right = self.run(node[2], env, row)
            return right if right is (kind == "or") or left is not None else None
        if kind == "not":
            return SCALARS["not"](self.run(node[1], env, row))
        if kind == "compare":
            return self.compare(node[1], self.run(node[2], env, row), self.run(node[3], env, row))
        if kind == "text":
            return self.text(node[1], self.run(node[2], env, row), self.run(node[3], env, row))
        if kind in ("in", "has_any"):
            items = [self.run(item, env, row) for item in node[3]]
            items = items[0] if len(items) == 1 and isinstance(items[0], list) else items
            value = self.run(node[2], env, row)
            if kind == "has_any":
                return any(has(value, text_of(item)) for item in items)
            return value.lower() in [item.lower() for item in items] if node[1] else value in items
        if kind == "math":
            return self.math(node[1], self.run(node[2], env, row), self.run(node[3], env, row))
        if kind == "index":
            value, key = self.run(node[1], env, row), self.run(node[2], env, row)
            if isinstance(key, str):
                return value.get(key) if isinstance(value, dict) else None
            return value[key] if isinstance(value, list) and -len(value) <= key < len(value) else None
        raise KqlError("cannot run " + kind)

    def name(self, name, env, row):
        if row is not None and name in row:
            return row[name]
        for scope in env:
            if name in scope:
                # A saved function without parameters is called without parentheses.
                return self.apply(scope[name], []) if isinstance(scope[name], Function) else scope[name]
        raise KqlError("unknown name " + name)

    def call(self, name, args, env, row):
        if name in ("iff", "case"):
            nodes = [node for _, node in args]
            if len(nodes) % 2 == 0 or (name == "iff" and len(nodes) != 3):
                raise KqlError(name + ": wrong number of arguments")
            for test, value in zip(nodes[0:-1:2], nodes[1::2]):
                if self.run(test, env, row) is True:
                    return self.run(value, env, row)
            return self.run(nodes[-1], env, row)
        if name == "ingestion_time":
            if row is None or INGESTED not in row:
                raise KqlError("ingestion_time() is used after the table's own rows are gone")
            return row[INGESTED]
        if name == "prev":
            if not env or PREVIOUS not in env[0]:
                raise KqlError("prev() is supported in an extend that follows order by, and nowhere else")
            before, column = env[0][PREVIOUS], args[0][1][1]
            return before[column] if before else "" if isinstance(row[column], str) else None
        if name in ("long", "int", "timespan") and args == [(None, ("name", "null"))]:
            return None
        values = [(label, self.run(node, env, row)) for label, node in args]
        if name in ("now", "ago"):
            return self.now - values[0][1] if name == "ago" else self.now
        for scope in env:
            if isinstance(scope.get(name), Function):
                return self.apply(scope[name], values)
        function = self.globals.get(name) or SCALARS.get(name)
        if not callable(function):
            raise KqlError("function not supported: " + name)
        return function(*(value for _, value in values))

    def apply(self, function, args):
        names, values = [name for name, _ in function.params], {}
        for position, (label, value) in enumerate(args):
            label = label or names[position]
            if label not in names:
                raise KqlError("no parameter " + label)
            values[label] = value
        for name, default in function.params:
            if name not in values:
                if default is None:
                    raise KqlError("missing argument " + name)
                values[name] = self.run(default, function.env, None)
        return self.run(function.body, [values] + function.env, None)

    @staticmethod
    def compare(operator, left, right):
        if left is None or right is None:
            return None
        if isinstance(left, str) != isinstance(right, str):
            raise KqlError("comparing %r with %r" % (left, right))
        if operator in ("=~", "!~"):
            return (left.lower() == right.lower()) is (operator == "=~")
        if operator in ("==", "!="):
            return (left == right) is (operator == "==")
        return {"<": left < right, ">": left > right, "<=": left <= right, ">=": left >= right}[operator]

    @staticmethod
    def text(operator, left, right):
        if not isinstance(left, str) or not isinstance(right, str):
            raise KqlError("%s needs strings, found %r and %r" % (operator, left, right))
        if operator == "matches regex":
            return regex(right).search(left) is not None
        if operator == "has":
            return has(left, right)
        left, right = left.lower(), right.lower()
        return {"contains": right in left, "startswith": left.startswith(right), "endswith": left.endswith(right)}[operator]

    @staticmethod
    def math(operator, left, right):
        if left is None or right is None:
            return None
        if isinstance(left, str) or isinstance(right, str):
            raise KqlError("arithmetic on a string")
        if operator == "+":
            return left + right
        if operator == "-":
            return left - right
        if operator == "*":
            return left * right
        return (left // right if isinstance(left, int) else left / right) if operator == "/" else left % right

    def tables(self, pattern):
        """All tables with a name that fits, such as BPFTPServer*_CL."""
        fits = re.compile(re.escape(pattern).replace(r"\*", ".*"))
        found = [value for name, value in self.globals.items() if isinstance(value, Table) and fits.fullmatch(name)]
        if not found:
            raise NoTable("no table fits " + pattern)
        return self.append(found)

    def union(self, fuzzy, parts, env):
        found = []
        for part in parts:
            try:
                found.append(self.run(part, env, None))
            except NoTable:
                if not fuzzy:
                    raise
        if not found:
            raise NoTable("union: no part has a table")
        return self.append(found)

    @staticmethod
    def append(tables):
        """The rows of these tables. Where a table does not have a column, the value is empty.

        The kind of "empty" depends on the type. Without a type the column is left out, so that a query that uses it fails.
        """
        columns, types = list(dict.fromkeys(name for table in tables for name in table.columns)), {}
        for name, kind in (item for table in tables for item in table.types.items()):
            if types.setdefault(name, kind) != kind:
                raise KqlError("union: Kusto makes two columns of %s, because it has two types" % name)
        columns = [name for name in columns if name in types or all(name in table.columns for table in tables if table.rows)]
        blank = {name: "" if types.get(name) == "string" else None for name in columns}
        rows = [{**blank, **{name: value for name, value in row.items() if name in blank or name == INGESTED}} for table in tables for row in table.rows]
        for name in columns:
            if types.get(name) != "dynamic" and len({type(row[name]) for row in rows} - {type(None)}) > 1:
                raise KqlError("union: Kusto makes two columns of %s, because it has two types" % name)
        return Table(columns, rows, types=types)

    # Tabular operators

    def do_where(self, table, env, test):
        return Table(table.columns, [r for r in table.rows if self.run(test, env, r) is True])

    def do_extend(self, table, env, items):
        columns = table.columns + [name for name, _ in items if name not in table.columns]
        rows = []
        for r, before in zip(table.rows, [None] + table.rows):
            scope = [{PREVIOUS: before}] + env if table.ordered else env
            rows.append({**r, **{name: self.run(node, scope, r) for name, node in items}})
        return Table(columns, rows, ordered=table.ordered)

    def do_project(self, table, env, items):
        self.need(table, [node[1] for _, node in items if node[0] == "name"])
        return Table([name for name, _ in items],
                     [{name: self.run(node, env, r) for name, node in items} for r in table.rows])

    def do_project_away(self, table, env, names):
        self.need(table, names)
        return Table([c for c in table.columns if c not in names],
                     [{k: v for k, v in r.items() if k not in names} for r in table.rows])

    def do_project_rename(self, table, env, items):
        new = {node[1]: name for name, node in items}
        self.need(table, new)
        return Table([new.get(c, c) for c in table.columns],
                     [{new.get(k, k): v for k, v in r.items()} for r in table.rows])

    def do_lookup(self, table, env, right, key):
        right = self.run(right, env, None)
        self.need(table, [key])
        rows = {r[key]: r for r in right.rows}
        if len(rows) != len(right.rows):
            raise KqlError("lookup: the key is not unique, so it would add rows")
        added = [c for c in right.columns if c != key]
        blank = {c: "" if right.rows and isinstance(right.rows[0][c], str) else None for c in added}
        return Table([c for c in table.columns if c not in added] + added,
                     [{**r, **{c: rows.get(r[key], blank)[c] for c in added}} for r in table.rows])

    def do_join(self, table, env, right, keys):
        right = self.run(right, env, None)
        for side in (table, right):
            self.need(side, keys)
        # A column that both sides have gets a 1 on the right side, the keys too.
        new = {c: c + "1" if c in table.columns else c for c in right.columns}
        rows = [{**{c: a[c] for c in table.columns}, **{new[c]: b[c] for c in right.columns}}
                for a in table.rows for b in right.rows if all(a[k] == b[k] for k in keys)]
        return Table(table.columns + list(new.values()), rows)

    def do_invoke(self, table, env, call):
        function = self.globals.get(call[1])
        if not callable(function):
            raise KqlError("function not supported: " + call[1])
        return function(table, *(self.run(node, env, None) for _, node in call[2]))

    def do_take(self, table, env, limit):
        return Table(table.columns, table.rows[:self.run(limit, env, None)])

    def do_sort(self, table, env, keys):
        rows = list(table.rows)
        for node, descending in reversed(keys):
            def key(row, node=node):
                value = self.run(node, env, row)
                return (value is not None, value if value is not None else 0)
            rows.sort(key=key, reverse=descending)
        return Table(table.columns, rows, ordered=True)

    def do_top(self, table, env, limit, key):
        return self.do_take(self.do_sort(table, env, [key]), env, limit)

    def do_summarize(self, table, env, aggregates, by):
        groups = {}
        for r in table.rows:
            values = {name: self.run(node, env, r) for name, node in by}
            groups.setdefault(tuple(text_of(v) for v in values.values()), (values, []))[1].append(r)
        if not by and not groups:
            groups[()] = ({}, [])
        columns = [name for name, _ in by]
        for name, node in aggregates:
            columns += [name] if name else self.kept(node, table, by)
        rows = []
        for values, members in groups.values():
            for name, node in aggregates:
                if name:
                    values[name] = self.aggregate(node, env, members)
                else:
                    keys = self.kept(node, table, by)
                    self.need(table, keys)
                    found = (max if node[1] == "arg_max" else min)(members, key=lambda r: r[keys[0]])
                    values.update({key: found[key] for key in keys})
            rows.append(values)
        return Table(columns, rows)

    @staticmethod
    def kept(node, table, by):
        """The columns that arg_max or arg_min returns. "*" is every column that is not named elsewhere."""
        first, *rest = [argument for _, argument in node[2]]
        if ("all",) not in rest:
            return [first[1]] + [argument[1] for argument in rest]
        if len(rest) > 1 or any(item != ("name", name) for name, item in by):
            raise KqlError("%s with * is supported alone, and by plain columns only" % node[1])
        return [first[1]] + [name for name in table.columns if name != first[1] and name not in dict(by)]

    def aggregate(self, node, env, rows):
        if node[0] != "call" or node[1] not in AGGREGATES:
            raise KqlError("not an aggregate: %r" % (node,))
        name, args = node[1], [argument for _, argument in node[2]]
        if name.endswith("if"):
            name = name[:-2]
            test = args.pop()
            rows = [r for r in rows if self.run(test, env, r) is True]
        if name == "count":
            return len(rows)
        values = [v for v in (self.run(args[0], env, r) for r in rows) if v is not None]
        if name == "count_distinct":
            return len(set(values))
        if name == "sum":
            return sum(values)
        if name == "percentile":  # The nearest rank, as in Kusto.
            return sorted(values)[max(math.ceil(self.run(args[1], env, None) / 100 * len(values)), 1) - 1] if values else None
        if name == "make_set":
            return list(dict.fromkeys(values))[:self.run(args[1], env, None) if len(args) > 1 else None]
        return {"min": min, "max": max, "take_any": lambda v: v[0]}[name](values) if values else None

    @staticmethod
    def need(table, names):
        for name in names:
            if name not in table.columns:
                raise KqlError("no column " + name)
