---
name: ui-recovery
description: Carry retail UI evidence through the existing generator into Bevy.
---

# Recover UI into Bevy

From `decomp/`, inspect the target resource with `just ui-resource-show FILE:VIEW_ID`, for example
`just ui-resource-show Startup.rsrc:1500`. Update the committed Mac View IR or the Windows inputs in
`config/ui_factory_windows_views.yml` and `config/ui_platform_deltas.yml`. Leave gaps in the evidence
explicit. Regenerate and check the output from the same directory.

```sh
uv run python -m tools.ui_rust_codegen --write
just ui-codegen-check
```

Wire the generated Bevy scene into the existing screen route in `imperialism-app` and bind interactions
to typed simulation operations. Test the affected generator or interaction. Use a runtime comparison with
the original executable for claims about live retail behavior.
