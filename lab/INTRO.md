# Intro Demo: Capability Boundary in Five Steps

This is the simplest walkthrough in the lab. It uses `SYN-FILE-001`, an inert module with two mocked host imports.

The goal is to show how analysis moves from static declaration to observed behavior to a detection decision.

## Steps

Run:

```bash
./intro_demo.sh
```

The script does the following:

1. Builds one WAT source into a WASM binary.
2. Shows the declared imports with `wasm-objdump -x`.
3. Runs the module in the instrumented host.
4. Prints the observed boundary calls from the trace.
5. Runs the rule baseline and shows the decision for this sample.

## What to notice

The module declares `lab.canary_read` and `lab.log_event`. Static analysis shows what capabilities are available. The trace shows that both calls actually happen, in that order. The detector then treats the file probe as suspicious in this controlled corpus.

One capability alone is weak evidence. The value comes from combining declaration, observation, order, and explanation. This is the core idea behind the capability-boundary method.

This demo uses inert mocks only. It is not real malware and it does not contact any external system.
