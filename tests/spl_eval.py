"""Works out a Splunk eval expression without Splunk.

Knows only the operators and functions that the add-on's props.conf uses, and stops on any
other. A field that is missing is NULL (None here), with Splunk's rules for it: a comparison
with NULL is NULL, and if() and case() treat a NULL condition as false.
"""

import json
import re

TOKEN = re.compile(r'\s*(?:(?P<text>"(?:[^"\\]|\\.)*")|(?P<number>\d+)|(?P<word>[A-Za-z_]\w*)|(?P<sign>==|!=|[(),.]))')


class Parser:
    """Reads an expression into nested tuples: (operator or function name, operands)."""

    def __init__(self, source):
        source = source.strip()
        self.tokens, self.at, start = [], 0, 0
        while start < len(source):
            m = TOKEN.match(source, start)
            if not m:
                raise ValueError("cannot read: " + source[start:start + 40])
            self.tokens.append((m.lastgroup, m.group(m.lastgroup)))
            start = m.end()
        self.tree = self.any_of()
        if self.at != len(self.tokens):
            raise ValueError("cannot read: %s" % (self.tokens[self.at:],))

    def next_is(self, *values):
        return self.at < len(self.tokens) and self.tokens[self.at][0] != "text" and self.tokens[self.at][1] in values

    def take(self, expected=None):
        kind, value = self.tokens[self.at]
        if expected and value != expected:
            raise ValueError("%s expected, not %s" % (expected, value))
        self.at += 1
        return kind, value

    def chain(self, operator, operand):
        left = operand()
        while self.next_is(operator):
            self.take()
            left = (operator, left, operand())
        return left

    def any_of(self):
        return self.chain("OR", self.all_of)

    def all_of(self):
        return self.chain("AND", self.negated)

    def negated(self):
        if self.next_is("NOT"):
            self.take()
            return ("NOT", self.negated())
        left = self.joined()
        if self.next_is("==", "!="):
            return (self.take()[1], left, self.joined())
        return left

    def joined(self):
        return self.chain(".", self.single)

    def single(self):
        kind, value = self.take()
        if kind == "text":
            return ("value", re.sub(r'\\(["\\])', r"\1", value[1:-1]))
        if kind == "number":
            return ("value", int(value))
        if value == "(":
            inner = self.any_of()
            self.take(")")
            return inner
        if not self.next_is("("):
            return ("field", value)
        self.take()
        arguments = []
        while not self.next_is(")"):
            arguments.append(self.any_of())
            if self.next_is(","):
                self.take()
        self.take(")")
        return (value + "()", *arguments)


def json_extract(text, path):
    """The value at a path such as data.user_hash. NULL when it is not there, or when the text is not JSON."""
    try:
        value = json.loads(text)
        for name in path.split("."):
            value = value[name]
    except (ValueError, KeyError, TypeError):
        return None
    return value


def evaluate(tree, fields):
    kind, *operands = tree
    if kind == "value":
        return operands[0]
    if kind == "field":
        return fields.get(operands[0])
    if kind == "if()":
        return evaluate(operands[1 if evaluate(operands[0], fields) else 2], fields)
    if kind == "case()":
        for condition, result in zip(operands[::2], operands[1::2]):
            if evaluate(condition, fields):
                return evaluate(result, fields)
        return None
    values = [evaluate(o, fields) for o in operands]
    if kind == "AND":
        return False if False in values else None if None in values else True
    if kind == "OR":
        return True if True in values else None if None in values else False
    if kind == "null()":
        return None
    if kind == "true()":
        return True
    if kind == "isnotnull()":
        return values[0] is not None
    if kind == "coalesce()":
        return next((value for value in values if value is not None), None)
    if None in values:
        return None
    if kind == "NOT":
        return not values[0]
    if kind == "==":
        return values[0] == values[1]
    if kind == "!=":
        return values[0] != values[1]
    if kind == ".":
        return values[0] + values[1]
    if kind == "in()":
        return values[0] in values[1:]
    if kind == "match()":
        return re.search(values[1], values[0]) is not None
    if kind == "replace()":
        return re.sub(values[1], values[2], values[0])
    if kind == "split()":
        return values[0].split(values[1])
    if kind == "mvindex()":
        return values[0][values[1]] if values[1] < len(values[0]) else None
    if kind == "nullif()":
        return None if values[0] == values[1] else values[0]
    if kind == "json_extract()":
        return json_extract(*values)
    if kind == "tonumber()":
        return int(values[0]) if re.fullmatch(r"-?\d+", values[0]) else None
    raise ValueError("unknown function: " + kind)
