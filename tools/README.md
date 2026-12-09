# Tools

## attack_layer.py — MITRE ATT&CK Navigator layer from the rule packs

Builds a Navigator layer JSON from the `**MITRE ATT&CK:**` lines in `rules/*.md`:
colour = number of rules per technique (documented coverage, not deployed coverage).

```bash
python3 tools/attack_layer.py . > coverage-layer.json
# ATT&CK Navigator -> Open Existing Layer -> Upload from local
```

Layer-format version should be checked against the current Navigator release
(verify current). Sub-technique scores do not roll up to parents automatically.
