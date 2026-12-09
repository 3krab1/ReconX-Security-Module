# Tool integration guide

## Layers

Each tool can have up to three layers:

1. **Engine** (`core/<tool>_scan.py`): command builder, async execution
   through `utils.tool_runner.py`, parser, and a narrow public function.
2. **Adapter** (`adapters/<tool>.py`): availability/version probe,
   dry-run command preview, uniform `ExecutionRecord`, and parser reuse.
3. **Orchestration** (`core/orchestrator.py`): decides when the engine
   runs, records `ToolExecutionStatus`, and normalizes results.

Adapters are optional for orchestration, but every new tool should have
a safe engine and tests. Register a new adapter in
`adapters/registry.py`.

## Adding a tool

1. Add binary/timeout settings to `config.py` and a `RECONX_<TOOL>_BIN`
   override.
2. Write `core/<tool>_scan.py`:
   - pure `build_<tool>_command()` that accepts an already-validated
     host/URL;
   - async `run` using `run_tool` with a finite timeout;
   - tolerant parser that skips malformed lines instead of crashing.
3. Add `adapters/<tool>.py`:
   - `name`, `category`, `binary_candidates`, `default_timeout`,
     `version_args`;
   - `build_command()` delegates to the engine builder;
   - `parse()` delegates to the engine parser;
   - override `validate_input()` when the tool needs a domain, URL, or
     specific input shape.
4. Register the adapter.
5. Add normalization in `core/normalization.py` and a canonical key in
   `core/dedup.py` if the tool introduces a new finding type.
6. Add orchestration with `_stage()`, a `ToolExecutionStatus`, and
   normalization.
7. Add fixture-backed tests:
   - command golden test (adapter == engine builder);
   - parser test with realistic output;
   - normalization/dedup test;
   - missing-binary / timeout test if relevant.

## Safety checklist

- [ ] Target is validated before command construction.
- [ ] No shell string concatenation; argv list only.
- [ ] Nmap-style tools get `--` before the target.
- [ ] Timeout is finite and positive.
- [ ] Output size is bounded by the shared runner.
- [ ] Missing binary is reported as `NOT INSTALLED`.
- [ ] Non-zero exit with useful stdout is tolerated.
- [ ] Parser never raises on malformed input.
- [ ] Potential findings are marked `verification_status="potential"`.
- [ ] No public target is used in tests.
