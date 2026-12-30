# Research notes (30 December 2026)

## Summary

- Pooling idle company laptops for independent inference requests is technically feasible.
- "Stop paying for cloud GPUs entirely" is not supported by the numbers. Offloading batch work
  and keeping data inside the company are the stronger arguments.
- We found no product aimed at managed employee fleets. That came from a few web searches, so
  treat it as "not found", not "does not exist".
- The inference engine is the largest security exposure.

## Existing projects

| Project | What it does | Gap for this use | How we checked |
| --- | --- | --- | --- |
| [exo](https://github.com/exo-explore/exo) | Splits a model across devices; Apache-2.0 | README says Linux runs on CPU, GPU support in development; not built around fleet policy | README |
| [GPUStack](https://docs.gpustack.ai/latest/installation/requirements/) | Cluster manager with users and API keys | Requirements page lists Linux only (it was not the latest version of the page) | Docs page |
| [llama.cpp RPC](https://github.com/ggml-org/llama.cpp/blob/master/SECURITY.md) | Splits one model over the network | Project says not to use it in untrusted settings | Security policy |
| [Petals](https://sharedllm.org/blog/sharedllm-vs-petals-vs-exo.html) | Public swarm for very large models | Public-network design | Secondary source |
| [SharedLLM](https://sharedllm.org/), [Distributed Llama](https://www.opensourceprojects.dev/post/distributed-llama), [NEURON](https://github.com/neuron-network-ai/neuron) | Pool your own or volunteer machines | Aimed at home or community use | Search summaries only |

**Where this project can differ:** employee-first preemption, device-side policy the server
cannot override, data classification, kill switch and audit. Splitting models across laptops is
already covered by others and is a non-goal here.

## Economics

Run `python3 scripts/cost.py` with your own figures. All inputs below are assumptions, not
measurements: 1,000 laptops, 20 output tokens/s each, 50 W extra, $0.15/kWh, and $25,000 a
month to run the grid (a small team share, far less than the nine people in the original plan).

| Scenario | Eligible | Hours x days | Avoided price per 1M | Value per month | Net per month |
| --- | --- | --- | --- | --- | --- |
| Low | 15% | 8 x 22 | $0.34 | $646 | -$24,552 |
| Middle | 30% | 8 x 22 | $0.60 | $2,281 | -$23,115 |
| Optimistic | 50% | 16 x 30 | $1.12 | $19,354 | -$7,446 |

- Even the optimistic case loses money at 1,000 laptops with these inputs.
- The price range is for one mid-sized open model across hosted providers
  ([roundup](https://builtbynpcs.com/stories/top-10-open-model-inference-providers-price-speed-uptime),
  a secondary source). Hosted open models are cheap because providers batch many requests; one
  [analysis](https://dev.to/fastgpu/what-a-million-tokens-costs-when-you-rent-the-gpu-yourself-eight-open-models-december-2026-2gk2)
  shows a 32B model going from $4.42 to $0.21 per 1M tokens between 1 and 64 concurrent requests.
- The model counts output tokens only and ignores battery and hardware wear.
- The case improves if you would otherwise buy expensive closed-model APIs for work a small
  tuned model can do, if data may not leave the company, or if the grid runs with very little
  staff time.

**Decide with a pilot.** Measure eligible hours, tokens/s on your hardware (`llama-bench`),
power draw and output quality on 20 to 50 laptops. We found no reliable published figures for
laptop power draw or availability. Also note that laptops asleep or taken home are not capacity.

## Which workloads fit

| Fits | Does not fit |
| --- | --- |
| Overnight or background batch: summarising, classification, tagging, extraction | Interactive chat with strict latency targets |
| Embeddings | Large models and long context |
| Internal, non-restricted data | Restricted or regulated data |
| Jobs that can be retried | Anything that needs guaranteed capacity |

## Tuning open models

Training stays off the laptops. Tune on a workstation or a short rented GPU job, then ship the
result to the fleet.

1. Check that retrieval or prompting is not enough first.
2. Tune a LoRA adapter (for example with [Unsloth](https://unsloth.ai/docs/get-started/fine-tuning-llms-guide/gguf-training),
   or [mlx-tune](https://pypi.org/project/mlx-tune/), an unofficial package for Macs).
3. Merge, convert with llama.cpp `convert_hf_to_gguf.py`, then quantise with `llama-quantize`.
4. Evaluate the quantised file, not the unquantised one.
5. Approve it with `eacg-center model add`, which signs it and distributes it to laptops that fit.

Check each base model's licence. A tuned model can reproduce its training data, so do not tune
on data that the people using the model may not see.

## Security findings

- [SECURITY.md](https://github.com/ggml-org/llama.cpp/blob/master/SECURITY.md): run untrusted
  models in a sandbox, check artifact hashes, and do not use the RPC backend on untrusted
  networks. The same file says the private disclosure programme is disabled, so fixes arrive as
  public pull requests. Plan to update often.
- [CVE-2026-27940](https://github.com/ggml-org/llama.cpp/security/advisories/GHSA-3p4r-fq3f-q74v):
  heap overflow from a crafted GGUF file, fixed in build b8146. The agent refuses older builds.
- [CVE-2026-34159](https://github.com/ggml-org/llama.cpp/security/advisories/GHSA-j8rj-fmpv-wcxw):
  unauthenticated remote code execution in the RPC backend, with no patched version listed.
  This project never uses RPC.

A minimum build number is a floor, not proof of safety. Pin a recent, reviewed build.

## Changes to the original specification

| Spec | Change | Reason |
| --- | --- | --- |
| Scheduler pushes to reserved workers | Agents pull work | No stale snapshot, no reservation race, much less code |
| Server sends `download_uri` for models | Signed catalogue; laptops fetch only from the main server | The signing key can stay off the server |
| Score formula | Measured tokens/s decides interactive work | The formula counts `gpu_available` twice (0.20 and 0.15) |
| Resource percentages in policy | Not claimed | Nothing enforces them until Job Objects or cgroups exist |
| Interrupted work restarts | Work resumes from a text checkpoint | Laptops leave often; long background jobs would otherwise repeat |
| gRPC, NATS, Redis, PostgreSQL | HTTPS and SQLite for now | One server handled 300 simulated laptops; move to PostgreSQL for a standby server |
