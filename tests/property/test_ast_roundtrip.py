"""Property test: AffectedAST JSON round-trip and order-insensitivity."""
import random

from hypothesis import given, settings, strategies as st

from cve_sentinel.versioning.ast import AffectedAST, ast_from_json, ast_to_json

from .ast_strategies import asts


def _shuffled(ast: AffectedAST, seed: int) -> AffectedAST:
    rnd = random.Random(seed)
    nodes = []
    for n in ast.nodes:
        cons, fps = list(n.constraints), list(n.fingerprints)
        rnd.shuffle(cons)
        rnd.shuffle(fps)
        nodes.append(n.model_copy(update={"constraints": cons, "fingerprints": fps}))
    rnd.shuffle(nodes)
    discs = list(ast.discrepancies)
    rnd.shuffle(discs)
    return ast.model_copy(update={"nodes": nodes, "discrepancies": discs})


# Feature: cve-sentinel, Property 15: AffectedAST JSON round-trip
# **Validates: Requirements 5.8**
@settings(max_examples=100, deadline=None)
@given(ast=asts, seed=st.integers(0, 2**16))
def test_affected_ast_json_roundtrip(ast, seed):
    first = ast_to_json(ast)
    assert ast_to_json(ast_from_json(first)) == first
    # Order-insensitive canonical form.
    assert ast_to_json(_shuffled(ast, seed)) == first
