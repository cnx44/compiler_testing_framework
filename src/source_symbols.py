from dataclasses import dataclass
from importlib import import_module
from pathlib import Path

FUNCTION_NODES = {"function_definition", "function_item"}
SCOPED_NODES = {
    "namespace_definition", "class_specifier", "struct_specifier",
    "impl_item", "trait_item", "mod_item", "template_declaration",
}
NESTED_FUNCTION_NODES = FUNCTION_NODES | {"lambda_expression", "closure_expression"}


class SourceAnalysisError(ValueError):
    pass


@dataclass(frozen=True)
class FunctionSymbols:
    name: str
    line: int
    variables: tuple[str, ...]


@dataclass(frozen=True)
class SourceSymbols:
    functions: tuple[FunctionSymbols, ...]
    globals: tuple[str, ...]
    warnings: tuple[str, ...]


def _walk(node, skip_children_of=()):
    yield node
    if node.type in skip_children_of:
        return
    for child in node.named_children:
        yield from _walk(child, skip_children_of)


def _name(node):
    while node is not None:
        if node.type == "identifier":
            return node.text.decode("utf-8")
        node = node.child_by_field_name("declarator")
    return None


def _bindings(node, rust):
    if rust:
        if node.type not in {"let_declaration", "parameter", "static_item", "const_item"}:
            return []
        pattern = node.child_by_field_name("pattern") or node.child_by_field_name("name")
        # Complex destructuring is deliberately left to manual input.
        if pattern and pattern.type == "identifier":
            return [pattern.text.decode()]
        return []
    if node.type not in {"declaration", "parameter_declaration"}:
        return []
    names = []
    for declarator in node.children_by_field_name("declarator"):
        if any(n.type == "function_declarator" for n in _walk(declarator)):
            continue
        name = _name(declarator)
        if name:
            names.append(name)
    return names


def analyze_source(path: str | Path) -> SourceSymbols:
    path = Path(path)
    language = {".c": "c", ".cpp": "cpp", ".rs": "rust"}.get(path.suffix.lower())
    if language is None:
        raise SourceAnalysisError(f"Unsupported source: {path}")
    try:
        from tree_sitter import Language, Parser
        grammar = import_module(f"tree_sitter_{language}")
        tree = Parser(Language(grammar.language())).parse(path.read_bytes())
    except (ImportError, OSError, ValueError, TypeError) as error:
        raise SourceAnalysisError(f"Cannot analyze {path}: {error}. Install requirements.txt or use manual input.") from error
    if tree.root_node.has_error:
        raise SourceAnalysisError(f"Syntax errors or unsupported syntax in {path}; use manual input.")
    rust = language == "rust"
    name_field = "name" if rust else "declarator"
    functions = []
    globals_ = []
    warnings = []
    counts = {}

    scope_boundaries = FUNCTION_NODES | SCOPED_NODES
    for node in _walk(tree.root_node, scope_boundaries):
        if node.type not in scope_boundaries:
            globals_.extend(_bindings(node, rust))
            continue

        line = node.start_point.row + 1
        if node.type in SCOPED_NODES:
            warnings.append(f"Scoped or generic symbols at line {line} omitted; use manual input.")
            continue

        name = _name(node.child_by_field_name(name_field))
        if not name:
            warnings.append(f"Qualified/complex function at line {line}: manual input required.")
            continue

        variables = []
        for child in node.named_children:
            for part in _walk(child, NESTED_FUNCTION_NODES):
                variables.extend(_bindings(part, rust))
        functions.append(FunctionSymbols(name, line, tuple(dict.fromkeys(variables))))
        counts[name] = counts.get(name, 0) + 1

    unique_functions = [function for function in functions if counts[function.name] == 1]
    if len(unique_functions) != len(functions):
        warnings.append("Overloaded function names omitted: debugger signatures require manual configuration.")
    return SourceSymbols(
        tuple(unique_functions),
        tuple(dict.fromkeys(globals_)),
        tuple(dict.fromkeys(warnings)),
    )
