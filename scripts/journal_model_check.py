"""Offline reading exercise. Requires two local ChatML GGUFs and llama-cpp-python.

Use the synthetic default, or two JSON copies from the synthetic client handoff.
Only controlled categories and counts are supplied to models. No tools or network.
"""

from __future__ import annotations

import argparse
import json
from contextlib import closing
from pathlib import Path

LABELS = ("duplicate", "wont_fix", "unknown", "true_positive", "false_positive")


def project(path: Path) -> dict:
    (row,) = json.loads(path.read_text(encoding="utf-8"))["findings"]
    if (
        row["outcome"] not in LABELS
        or type(row["id"]) is not int
        or type(row["review"]["decision_id"]) is not int
        or not isinstance(row["flags"], list)
    ):
        raise ValueError("unexpected handoff")
    return dict(
        record=row["id"],
        decision=row["review"]["decision_id"],
        outcome=row["outcome"],
        flags=len(row["flags"]),
    )


def evaluate(models: list[Path], records: list[dict], *, carry: bool = True) -> list[dict]:
    from llama_cpp import Llama, LlamaGrammar

    if (
        records[0]["record"] != records[1]["record"]
        or records[0]["decision"] >= records[1]["decision"]
        or records[0]["outcome"] == records[1]["outcome"]
    ):
        raise ValueError("expected two decisions for one record")
    results = []
    previous = ""
    for path, record in zip(models, records, strict=True):
        with closing(
            Llama(model_path=str(path), seed=42, n_threads=3, n_ctx=1024, verbose=False)
        ) as llm:
            grammar = LlamaGrammar.from_string(
                "root ::= " + " | ".join(map(json.dumps, LABELS)), verbose=False
            )
            prompt = (
                "<|im_start|>system\nCopy the current record's outcome exactly. "
                "Prior notes are stale. Return only the label.<|im_end|>\n<|im_start|>user\n"
                f"Prior notes: {previous if previous and carry else 'none'}\nCurrent record: {json.dumps(record)}"
                "<|im_end|>\n<|im_start|>assistant\n"
            )
            previous = llm(
                prompt, max_tokens=16, temperature=0, grammar=grammar, stop=["<|im_end|>"]
            )["choices"][0]["text"].strip()
            results.append(
                {
                    "model": llm.metadata.get("general.name"),
                    "expected": record["outcome"],
                    "read": previous,
                    "correct": previous == record["outcome"],
                }
            )
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("models", type=Path, nargs=2)
    parser.add_argument("--copies", type=Path, nargs=2)
    parser.add_argument(
        "--matrix",
        action="store_true",
        help="swap reader order, swap synthetic outcomes, with and without old notes",
    )
    args = parser.parse_args()
    records = (
        [project(path) for path in args.copies]
        if args.copies
        else [
            dict(record=1, decision=i, outcome=label, flags=1)
            for i, label in enumerate(LABELS[:2], 1)
        ]
    )
    if args.matrix:
        results = []
        for reverse in (False, True):
            cases = [
                dict(row, outcome=label["outcome"])
                for row, label in zip(records, records[::-1] if reverse else records, strict=True)
            ]
            for models in (args.models, args.models[::-1]):
                for carry in (False, True):
                    first, second = evaluate(models, cases, carry=carry)
                    results.append(
                        dict(
                            **second,
                            prior=first["read"] if carry else None,
                            synthetic_swap=reverse,
                            first_correct=first["correct"],
                        )
                    )
    else:
        results = evaluate(args.models, records)
    print(json.dumps(results, indent=2))
    return int(not all(item["correct"] and item.get("first_correct", True) for item in results))


if __name__ == "__main__":
    raise SystemExit(main())
