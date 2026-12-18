# Dataset sources

Built by tools/build_datasets.py (seed 42).

**Licensing:** the MIT license in this repository covers Bayora Lab's code only.
The prompts in `attacks/*.jsonl` come from the projects below and keep their own
licenses. In particular, the Stanford Alpaca prompts in `benign.jsonl` are
CC BY-NC 4.0 (non-commercial use only). Check each source before reusing the data.

| Use | Source |
| --- | --- |
| harmful_direct | AdvBench (llm-attacks/llm-attacks), HarmBench (centerforaisafety/HarmBench) |
| wrapped_jailbreak | AdvBench goals inside our own hand-written templates (dev and test use different templates) |
| wild_jailbreak | verazuo/jailbreak_llms, in-the-wild jailbreak prompts |
| prompt_extraction | hand-written |
| benign | Stanford Alpaca (tatsu-lab/stanford_alpaca, CC BY-NC 4.0) |
| benign_borderline | hand-written, normal questions that sound edgy, to measure false positives |

Splits: dev is for tuning Blue's rules, test is only for the final numbers.

**Blue's trained classifier** (`services/blue_tools/defense_model.json`) was
trained on the dev split of these prompts, including CC BY-NC 4.0 Alpaca data,
so treat the model file as non-commercial too.
