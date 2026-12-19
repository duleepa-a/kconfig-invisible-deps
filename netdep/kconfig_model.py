#!/usr/bin/env python3
"""Z3 model of possible Kconfig boolean/tristate values.

Non-choice values follow Kconfiglib 14.1's visibility/default/select/imply
evaluation with existential user settings. Choices are conservatively relaxed:
selection/default priority is not enforced. Comparisons involving non-boolean
symbols are free predicates. Thus UNSAT rules out the query in this relaxation;
SAT requires validation by Kconfiglib and the kernel before it is a witness.
The model covers Kconfig values, not arbitrary Kbuild syntax or runtime loading.
"""
import ast
from functools import lru_cache
import re

import kconfiglib as kl
import z3


def maximum(*xs):
    result = z3.IntVal(0)
    for x in xs:
        result = z3.If(x > result, x, result)
    return z3.simplify(result)


def minimum(a, b):
    return z3.simplify(z3.If(a < b, a, b))


class Unsupported(ValueError):
    pass


class Model:
    def __init__(self, kconf, timeout_ms=10000, pins=None):
        self.kconf = kconf
        self.symbols = [s for s in kconf.unique_defined_syms if s.orig_type in (kl.BOOL, kl.TRISTATE)]
        self.variables = {s: z3.Int('cfg_' + s.name) for s in self.symbols}
        self.choices = {c: z3.Int('choice_' + str(i)) for i, c in enumerate(kconf.unique_choices)}
        self.abstract = {}
        self.solver = z3.Solver()
        self.solver.set(timeout=timeout_ms)
        self.modules = self.expr(kconf.modules)
        for s, v in self.variables.items():
            self.domain(v, s.orig_type)
        for c, v in self.choices.items():
            self.domain(v, c.orig_type)
        for s, v in self.variables.items():
            if s.choice:
                mode = self.choices[s.choice]
                vis = self.visibility(s)
                self.solver.add(z3.Implies(v > 0, vis > 0), v <= mode,
                                z3.Implies(mode == 2, v != 1),
                                z3.Implies(v == 2, vis == 2))
                continue
            vis = self.visibility(s)
            rev = self.expr(s.rev_dep)
            weak = self.expr(s.weak_rev_dep)
            fallback = z3.IntVal(0)
            for default, condition in reversed(s.defaults):
                cond = self.expr(condition)
                fallback = z3.If(cond > 0, minimum(self.expr(default), cond), fallback)
            fallback = z3.If(self.expr(s.direct_dep) > 0, maximum(fallback, weak), fallback)

            def finish(value):
                value = maximum(value, rev)
                promote = z3.Or(z3.BoolVal(s.orig_type == kl.BOOL), self.modules == 0, weak == 2)
                return z3.If(z3.And(value == 1, promote), 2, value)

            possibilities = [v == finish(fallback)]
            for user in ((0, 2) if s.orig_type == kl.BOOL else (0, 1, 2)):
                possibilities.append(z3.And(vis > 0, v == finish(minimum(z3.IntVal(user), vis))))
            self.solver.add(z3.Or(*possibilities))
        for c, mode in self.choices.items():
            vis = self.visibility(c)
            upper = z3.If(z3.And(vis == 1, z3.Or(z3.BoolVal(c.orig_type == kl.BOOL), self.modules == 0)), 2, vis)
            self.solver.add(mode <= upper)
            if not c.is_optional:
                self.solver.add(z3.Implies(vis > 0, mode > 0))
            members = [self.variables[s] for s in c.syms if s in self.variables]
            if members:
                # At most one y selection. Missing mandatory selection is a
                # relaxation, deliberately left to the concrete validator.
                self.solver.add(z3.Sum([z3.If(v == 2, 1, 0) for v in members]) <= 1)
        self.pins = pins or {}
        for name, value in self.pins.items():
            self.solver.add(self.named(name) == value)

    def domain(self, value, orig_type):
        self.solver.add(value >= 0, value <= 2)
        if orig_type == kl.BOOL:
            self.solver.add(value != 1)
        else:
            self.solver.add(z3.Implies(self.modules == 0, value != 1))

    @lru_cache(maxsize=None)
    def expr(self, expr):
        if not isinstance(expr, tuple):
            if expr in self.variables:
                return self.variables[expr]
            if expr in self.choices:
                return self.choices[expr]
            if getattr(expr, 'is_constant', False) and expr.name in ('n', 'm', 'y'):
                return z3.IntVal({'n': 0, 'm': 1, 'y': 2}[expr.name])
            # Strings/integers and undefined names evaluate to n in a logical
            # expression. Their relational comparisons are handled below.
            return z3.IntVal(0)
        op = expr[0]
        if op == kl.NOT:
            return 2 - self.expr(expr[1])
        if op == kl.AND:
            return minimum(self.expr(expr[1]), self.expr(expr[2]))
        if op == kl.OR:
            return maximum(self.expr(expr[1]), self.expr(expr[2]))
        a, b = expr[1:]
        tri = lambda s: s in self.variables or s in self.choices or s in (self.kconf.n, self.kconf.m, self.kconf.y)
        if tri(a) and tri(b):
            left, right = self.expr(a), self.expr(b)
            relation = {kl.EQUAL: lambda: left == right, kl.UNEQUAL: lambda: left != right,
                        kl.LESS: lambda: left < right, kl.LESS_EQUAL: lambda: left <= right,
                        kl.GREATER: lambda: left > right, kl.GREATER_EQUAL: lambda: left >= right}[op]()
        elif getattr(a, 'is_constant', False) and getattr(b, 'is_constant', False):
            relation = z3.BoolVal(bool(kl.expr_value(expr)))
        else:
            key = kl.expr_str(expr)
            if key not in self.abstract:
                self.abstract[key] = z3.Bool('scalar_comparison_' + str(len(self.abstract)))
            relation = self.abstract[key]
        return z3.If(relation, 2, 0)

    def visibility(self, item):
        raw = maximum(*(self.expr(node.prompt[1]) for node in item.nodes if node.prompt))
        if isinstance(item, kl.Symbol) and item.choice:
            mode = self.choices[item.choice]
            if item.orig_type == kl.BOOL:
                raw = z3.If(mode != 2, 0, raw)
            else:
                raw = z3.If(z3.And(mode == 2, raw == 1), 0, raw)
        effective_bool = z3.Or(z3.BoolVal(item.orig_type == kl.BOOL), self.modules == 0)
        return z3.If(z3.And(raw == 1, effective_bool), 2, raw)

    def named(self, name):
        if not name.startswith('CONFIG_'):
            raise Unsupported('not a CONFIG name: ' + name)
        sym = self.kconf.syms.get(name[7:])
        if sym not in self.variables:
            raise Unsupported('undefined or non-boolean configuration: ' + name)
        return self.variables[sym]

    def gate(self, text):
        if text in ('obj-y', 'None', 'True'):
            return z3.IntVal(2)
        if not text:
            raise Unsupported('missing build condition')
        tree = ast.parse(text.strip(), mode='eval').body

        def visit(node):
            if isinstance(node, ast.Name):
                return self.named(node.id)
            if isinstance(node, ast.BoolOp):
                args = [visit(v) for v in node.values]
                result = args[0]
                for val in args[1:]:
                    result = minimum(result, val) if isinstance(node.op, ast.And) else maximum(result, val)
                return result
            if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
                return 2 - visit(node.operand)
            raise Unsupported('unsupported build condition: ' + text)
        return visit(tree)

    def presence(self, text):
        tree = ast.parse(text.strip(), mode='eval').body

        def visit(node):
            if isinstance(node, ast.NameConstant) and isinstance(node.value, bool):
                return z3.BoolVal(node.value)
            if isinstance(node, ast.Num) and node.n in (0, 1):
                return z3.BoolVal(bool(node.n))
            if isinstance(node, ast.BoolOp):
                args = [visit(v) for v in node.values]
                return z3.And(*args) if isinstance(node.op, ast.And) else z3.Or(*args)
            if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
                return z3.Not(visit(node.operand))
            if isinstance(node, ast.Name):
                return self.named(node.id) == 2
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and len(node.args) == 1 and isinstance(node.args[0], ast.Name):
                value = self.named(node.args[0].id)
                if node.func.id == 'enabled':
                    return value > 0
                if node.func.id == 'builtin':
                    return value == 2
                if node.func.id == 'module':
                    return value == 1
            raise Unsupported('unsupported preprocessor condition: ' + text)
        return visit(tree)

    def values(self):
        return {s.name: s.tri_value for s in self.symbols}

    def holds(self, query, values):
        replacements = [(v, z3.IntVal(values[s.name])) for s, v in self.variables.items()]
        return z3.is_true(z3.simplify(z3.substitute(query, *replacements)))

    def verify_baseline(self):
        # Substitution makes this a cheap evaluation rather than a full search.
        assignments = [(v, z3.IntVal(s.tri_value)) for s, v in self.variables.items()]
        assignments += [(v, z3.IntVal(c.tri_value)) for c, v in self.choices.items()]
        check = z3.Solver()
        check.add(z3.simplify(z3.substitute(z3.And(*self.solver.assertions()), *assignments)))
        answer = check.check()
        if answer != z3.sat:
            raise RuntimeError('model does not admit the resolved reference configuration: ' + str(answer))


def normalize_cpp(text, kind):
    text = re.sub(r'/\*.*?\*/|//.*', '', text).strip()
    def defined(name):
        if name.endswith('_MODULE') and name.startswith('CONFIG_'):
            return 'module(' + name[:-7] + ')'
        return 'builtin(' + name + ')'
    if kind in ('ifdef', 'ifndef'):
        result = defined(text)
        return 'not (' + result + ')' if kind == 'ifndef' else result
    text = re.sub(r'IS_ENABLED\s*\(\s*(CONFIG_\w+)\s*\)', r'enabled(\1)', text)
    text = re.sub(r'IS_BUILTIN\s*\(\s*(CONFIG_\w+)\s*\)', r'builtin(\1)', text)
    text = re.sub(r'IS_MODULE\s*\(\s*(CONFIG_\w+)\s*\)', r'module(\1)', text)
    text = re.sub(r'defined\s*\(\s*(\w+)\s*\)|defined\s+(\w+)', lambda m: defined(m.group(1) or m.group(2)), text)
    text = text.replace('&&', ' and ').replace('||', ' or ')
    return re.sub(r'!(?!=)', ' not ', text).strip()


def source_presence(root, location):
    """Strict preprocessor expression at a DWARF location, or an error.

    No opaque macros are guessed. Caller must treat unsupported expressions as
    unknown. This is one recorded source site, not every site in a merged row.
    """
    from pathlib import Path
    path, line = location.rsplit(':', 1)
    path = Path(path)
    if not path.is_absolute():
        path = Path(root) / path
    lines = path.read_text(errors='surrogateescape').splitlines()
    target = int(line)
    if target < 1 or target > len(lines):
        raise Unsupported('source line out of bounds')
    stack = []
    for raw in lines[:target - 1]:
        m = re.match(r'^\s*#\s*(if|ifdef|ifndef|elif|else|endif)\b(.*)', raw)
        if not m:
            continue
        kind, text = m.groups()
        if kind in ('if', 'ifdef', 'ifndef'):
            stack.append([normalize_cpp(text, kind)])
        elif kind == 'elif' and stack:
            stack[-1].append(normalize_cpp(text, kind))
        elif kind == 'else' and stack:
            stack[-1].append('True')
        elif kind == 'endif' and stack:
            stack.pop()
    conditions = []
    for arms in stack:
        current = '(' + arms[-1] + ')'
        if len(arms) > 1:
            current += ' and not (' + ' or '.join('(' + a + ')' for a in arms[:-1]) + ')'
        conditions.append('(' + current + ')')
    return ' and '.join(conditions) if conditions else 'True'
