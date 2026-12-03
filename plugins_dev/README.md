# Plugins under development

Each check family develops its plugins in `plugins_dev/<family>/` and tests
them in the lab with
`sussus scan --plugin-dir /plugins_dev/<family> --trust-plugin-code` (Python
plugins need the flag; see `docs/plugins.md`). When a family is done they move
to `src/sussus/plugins_builtin/`.
