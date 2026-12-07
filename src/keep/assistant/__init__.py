"""The Keep assistant in the Product API (REV-79; keep-design specs/spec-assistant.md).

- ``runtime``: per-process state built in the lifespan (model client, admission, metrics).
- ``providers``: the OpenAI and Anthropic model clients behind one ``ModelClient``.
- ``routes``: the HTTP contract; ``turn`` streams one message and its reply;
  ``approval`` approves, cancels, prepares again and undoes proposals.
- ``tools``: the closed tool set; ``operations``: the proposal framework and the
  change operations (see its docstring for how to add one).
- ``store``, ``views``, ``blocks``, ``prompt``: storage, response shapes, answer
  blocks and the system prompt.
"""
