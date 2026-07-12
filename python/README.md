# heuricore-research

Offline analysis, weight tuning, and rule authoring for the
[heuricore](../README.md) engine. Pure standard library; optional `[ml]` extras
add numpy/scikit-learn/pandas for larger datasets.

## Modules

| Module        | Purpose |
|---------------|---------|
| `entropy`     | Shannon entropy: whole-file, sliding-window, and per-PE-section. |
| `features`    | Extract per-analyzer feature vectors by driving the Rust `heuricore --json` CLI. |
| `logreg`      | Dependency-free logistic regression (batch GD + L2). |
| `tune`        | Fit a model on labeled clean/malicious dirs → normalized engine weights. |
| `authoring`   | Suggest discriminative signature strings and draft engine-compatible YAML rules. |

## CLI

```sh
python3 -m heuricore_research entropy <file>
python3 -m heuricore_research tune --clean <dir> --malicious <dir> --rules <dir>
python3 -m heuricore_research suggest --malicious <dir> [--clean <dir>] --name <RuleName>
```

## Tests

```sh
pip install .[test] && pytest        # or, dependency-free:
python3 -c "import tests.test_research as t, inspect; \
[f() for n,f in inspect.getmembers(t, inspect.isfunction) if n.startswith('test_')]"
```
