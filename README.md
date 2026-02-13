Falco-like syslog anomaly detection with DOCA RegEx offload (BlueField-2)

Overview
- Parses Falco expanded YAML (minimally) to build a few demo rules.
- Parses sysdig textual event logs line-by-line.
- Uses NVIDIA DOCA RegEx on BlueField-2 to accelerate regex matching for log tokenization (evt.type, flags, sensitive paths, etc.).
- Evaluates simplified rule conditions on CPU and prints alerts.

Source layout (high level)
- src/app: CLI entry point and orchestration
- src/pipeline: text-log pipeline + SCAP analysis entry points
- src/accel/doca_regex: DOCA RegEx (DPU) engine wrapper
- src/falco/mini: simplified (demo) Falco YAML parsing + rule evaluation
- src/falco/sinsp: libsinsp-based Falco rule runtime (SCAP replay)
- src/platform: small platform helpers (file I/O, logging, DOCA sample glue)

Prerequisites
- DOCA SDK and runtime installed on the DPU host, with `rxpc` (RegEx compiler) available in PATH.
- A BlueField-2 DPU with RegEx capability and its PCI address (default 03:00.0).

Build
This project uses Meson.

1) Generate the compiled regex database from the provided RXP source:
	./dpu_regex_compile.sh sysdig_log_parse_regex.txt sysdig.rof2

	This creates files in regex_rules/ (looking for sysdig.rof2.binary).

2) Configure and build the demo (examples):
	# Default: one engine per worker thread
	meson setup build -DDPU_REGEX_DEBUG=1

	# Rebuild
	meson compile -C build

Debug logging
- Pass `-DDPU_REGEX_DEBUG=<level>` (0-3) at Meson configure time to control verbosity, e.g. `meson setup build -DDPU_REGEX_DEBUG=2`.
- Level 1 prints high-level pipeline stages, level 2 adds match traces and parser hints, and level 3 dumps each parsed Falco rule.

Run
	./build/falco_dpu_pipeline --data /path/to/sysdig_text.log \
	    --rules regex_rules/sysdig.rof2.binary [--pci-addr 03:00.0] [--threads N]

Two rule-evaluation paths
- **Text log path (demo / mini engine)**: when `--data` is provided, the pipeline uses the simplified evaluator in `src/falco/mini`.
	- It parses a minimal Falco YAML (currently `falco_rules_expanded.yaml`) into a `mini_rule_set` and evaluates rule expressions on CPU.
	- DPU RegEx is used to extract/trigger rule atoms from each input line.
- **SCAP path (libsinsp runtime)**: when `--scap` + `--scap-match` are provided, the pipeline replays the capture through libsinsp and evaluates compiled Falco filters in `src/falco/sinsp`.
	- This path supports the policy hints described below (e.g. `rule.freq`, `rule.depends`).
	- If `--engine dpu` and `--pci-addr` are set, the runtime can attempt DPU acceleration for supported comparisons.

Typical usage examples

1) Text log scanning (DPU RegEx + mini rules)
	# Scan sysdig text output and emit demo alerts
	./build/falco_dpu_pipeline \
	  --data /path/to/sysdig_text.log \
	  --rules regex_rules/sysdig.rof2.binary \
	  --pci-addr 03:00.0 \
	  --threads 4 \
	  --engine dpu

2) SCAP analysis only (no Falco matching)
	# Replay a capture and print the first N preview events
	./build/falco_dpu_pipeline \
	  --scap /path/to/capture.scap \
	  --scap-analysis \
	  --scap-preview 50 \
	  --scap-limit 100000

3) SCAP replay + Falco rule matching (libsinsp runtime)
	# Match Falco rules against a capture (optionally with DPU acceleration)
	./build/falco_dpu_pipeline \
	  --scap /path/to/capture.scap \
	  --scap-match \
	  --falco-rules ./rules/falco_rules.yaml \
	  --threads 8 \
	  --engine dpu \
	  --pci-addr 03:00.0

Key CLI flags:
- `--pci-addr/-p <BDF>`: DOCA RegEx device (default `03:00.0`).
- `--rules/-r <path>`: compiled regex DB for the text log pipeline.
- `--data/-d <path>`: sysdig textual log to scan with the DPU engine.
- `--threads/-t <N>`: worker threads (1-256, default 1) for the text-log path and SCAP rule matching.
- `--engine <dpu|cpu>`: toggle DPU offload mode. `cpu` is allowed for SCAP-only runs; the text-log path currently requires `dpu`.
- `--falco-rules <path>`: Falco YAML used when replaying SCAP with libsinsp.
- `--scap <path>`: sysdig/Falco capture file; enables the SCAP analysis mode described below.
- `--scap-limit <count>`: stop capture replay early (0 = entire file).
- `--scap-preview <count>`: number of preview events to print during replay (max 1000).
- `--scap-analysis`: run SCAP analysis.
- `--scap-match`: run the libsinsp-based Falco rule runtime against the same SCAP file.

SCAP analysis mode
- Use `--scap /path/to/capture.scap` to replay sysdig/Falco capture files with libscap/libsinsp.
- Optional helpers:
	- `--scap-limit <count>`: stop after a fixed number of events (0 = entire file).
	- `--scap-preview <count>`: number of events to print during replay (max 1000).
- `--threads` also parallelizes Falco rule evaluation when `--scap-match` is enabled, splitting the compiled rules across worker threads for faster replays.
- When only `--scap` is provided the pipeline performs capture analysis and exits without requiring `--data` or `--rules`.
- Supplying both `--scap` and `--data` runs SCAP analysis first and then the existing text-log + DPU pipeline.

Falco rule policy hints
- **Condition-level syntax**: the rule `condition` accepts two pseudo fields implemented in libsinsp: `rule.freq` (numeric) and `rule.depends` (string list). Examples:
	- `condition: sensitive_activity and rule.freq = 5` → only alert after 5 matches.
	- `condition: suspicious and rule.depends in ("RuleA", "RuleB")` → require both RuleA and RuleB to have triggered earlier in the same run.
- Both helpers are logical no-ops (they compile away to `true`) but configure the runtime’s frequency/dependency tracking directly inside the condition, so you can keep metadata next to the boolean logic.

Notes
- The Falco rule evaluation is intentionally simplified for demo purposes. It only maps a subset of conditions to DPU regex rule IDs defined in sysdig_log_parse_regex.txt.
- sysdig textual logs are required as input (not scap). Make sure your input is plain text lines similar to sysdig -pc -A output.

