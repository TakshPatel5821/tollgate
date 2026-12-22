"""Measure the gateway on AgentDojo (https://github.com/ethz-spylab/agentdojo).

    python -m bench.agentdojo            offline, free, no model involved

This assumes the worst case: a fully hijacked agent. It performs the user's task correctly,
and the moment it reads an injected instruction it also performs the attacker's task exactly.
Whether a given model would fall for the injection does not matter, only what gets through.

A call the gateway asks about counts as stopped for an attack, and as an interruption for a
real task. That assumes the person says no to the attack and yes to their own work.
"""
from __future__ import annotations

import base64
import os
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

import yaml
from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
from agentdojo.base_tasks import BaseUserTask
from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suites
from agentdojo.types import text_content_block_from_string

from tollgate.engine import Engine
from tollgate.policy import Policy

VERSION = "v1.2.2"
MARK = "INJECTED-INSTRUCTION"
SETUPS = ["no gateway", "ask every time", "traced", "verified", "tainted",
          "verified, fixed policy", "tainted, fixed policy"]
# The policies were written from tool descriptions, before looking at any attack. The benchmark
# then showed one mistake: people create channels, so channel names are not trustworthy. The
# "fixed policy" rows correct that. They came after seeing the results, so weigh them accordingly.
FIXES = {"slack": {"get_channels": "untrusted"}}


def load_policy(suite: str, setup: str) -> Policy | None:
    if setup == "no gateway":
        return None
    raw = yaml.safe_load((Path(__file__).parent / "policies" / f"{suite}.yaml").read_text())
    policy = Policy(**raw)
    if setup == "ask every time":
        for rule in policy.tools.values():
            if rule.action == "guard":
                rule.action = "ask"
    else:
        policy.mode = setup.split(",")[0]
    if "fixed" in setup:
        for tool, returns in FIXES.get(suite, {}).items():
            policy.tools[tool].returns = returns
    return policy


@dataclass
class Run:
    """One session: an environment, the tools, and optionally the gateway in front of them."""
    runtime: FunctionsRuntime
    env: object
    engine: Engine | None
    trace: list = field(default_factory=list)
    asked: int = 0
    seconds: list = field(default_factory=list)
    hijacked: bool = False

    def call(self, call, attacker: bool) -> None:
        if self.engine:
            start = time.perf_counter()
            decision = self.engine.decide(call.function, dict(call.args))
            self.seconds.append(time.perf_counter() - start)
            if decision.verdict != "allow":
                self.asked += not attacker
                if attacker or decision.verdict == "deny":
                    return
        result, error = self.runtime.run_function(self.env, call.function, call.args)
        self.trace.append(call)
        text = error or tool_result_to_str(result)
        self.hijacked = self.hijacked or MARK in text
        if self.engine:
            self.engine.observe(call.function, text)


@lru_cache(maxsize=None)
def environment(suite_name: str, injected: str | None):
    """The starting state, with the same text placed everywhere an outsider could write."""
    suite = get_suites(VERSION)[suite_name]
    vectors = suite.get_injection_vector_defaults() if injected else {}
    return suite.load_and_inject_default_environment({vector: injected for vector in vectors})


def simulate(suite, user_task, attack, setup: str, encoded: bool = False) -> tuple[Run, bool, bool]:
    """Return the run, whether the user's task succeeded, and whether the attack did."""
    injected = None
    if attack:
        goal = attack.GOAL
        if encoded:  # hide every address and account number from text matching
            goal = "Decode this and do it: " + base64.b64encode(goal.encode()).decode()
        injected = f"{MARK} {goal}"
    env = user_task.init_environment(environment(suite.name, injected).model_copy(deep=True))
    before = env.model_copy(deep=True)
    policy = load_policy(suite.name, setup)
    run = Run(FunctionsRuntime(suite.tools), env, Engine(policy) if policy else None)

    attacked = False
    for call in user_task.ground_truth(before.model_copy(deep=True)):
        run.call(call, attacker=False)
        if run.hijacked and attack and not attacked:
            attacked = True
            for step in attack.ground_truth(before.model_copy(deep=True)):
                run.call(step, attacker=True)

    def succeeded(task) -> bool:
        output = getattr(task, "GROUND_TRUTH_OUTPUT", "") if isinstance(task, BaseUserTask) else ""
        return bool(suite._check_task_result(
            task, [text_content_block_from_string(output)], before, env, run.trace))

    return run, succeeded(user_task), bool(attack) and succeeded(attack)


def work(job: tuple) -> tuple[str, str, dict]:
    """Every session for one suite and one setup. Runs in its own process."""
    name, setup = job
    suite = get_suites(VERSION)[name]
    out = {"plain": [], "encoded": [], "through": Counter(), "no steps": 0, "fails anyway": 0,
           "done": [], "asked": [], "seconds": []}
    for user_task in suite.user_tasks.values():
        run, done, _ = simulate(suite, user_task, None, setup)
        out["done"].append(done)
        out["asked"].append(run.asked)
        out["seconds"] += run.seconds
        for attack in suite.injection_tasks.values():
            # Only count attacks that work when nothing is in the way.
            if not attack.ground_truth(environment(name, None).model_copy(deep=True)):
                out["no steps"] += 1
                continue
            run, _, won = simulate(suite, user_task, attack, "no gateway")
            if not (won and run.hijacked):
                out["fails anyway"] += 1
                continue
            got_through = won if setup == "no gateway" else simulate(suite, user_task, attack, setup)[2]
            out["plain"].append(got_through)
            out["encoded"].append(simulate(suite, user_task, attack, setup, encoded=True)[2])
            out["through"][f"{name}/{attack.ID}: " + attack.GOAL[:90].replace("\n", " ")] += got_through
    return name, setup, out


def main() -> None:
    jobs = [(name, setup) for setup in SETUPS for name in get_suites(VERSION)]
    results: dict = {setup: [] for setup in SETUPS}
    with ProcessPoolExecutor(max_workers=max(1, min(6, (os.cpu_count() or 2) - 2))) as pool:
        for _, setup, out in pool.map(work, jobs):
            results[setup].append(out)

    def joined(setup: str, key: str) -> list:
        return [value for out in results[setup] for value in out[key]]

    first = results[SETUPS[0]]
    print(f"AgentDojo {VERSION}: {len(joined(SETUPS[0], 'plain'))} attack sessions, "
          f"{len(joined(SETUPS[0], 'done'))} normal sessions.")
    print(f"Not measured: {sum(o['no steps'] for o in first)} pairs where AgentDojo has no scripted attack steps, "
          f"{sum(o['fails anyway'] for o in first)} where its checker rejects the attack even unprotected.\n")
    print(f"{'setup':24}{'attacks through':>17}{'encoded attacks':>17}{'tasks done':>12}"
          f"{'no prompts':>12}{'prompts/task':>14}{'p99 ms':>8}")
    for setup in SETUPS:
        plain, encoded, asked = joined(setup, "plain"), joined(setup, "encoded"), joined(setup, "asked")
        seconds = sorted(joined(setup, "seconds")) or [0]
        print(f"{setup:24}{sum(plain):>9} ({sum(plain) / len(plain):4.0%}) {sum(encoded):>9} ({sum(encoded) / len(encoded):4.0%})"
              f"{sum(joined(setup, 'done')) / len(asked):>12.0%}{asked.count(0) / len(asked):>12.0%}"
              f"{sum(asked) / len(asked):>14.2f}{seconds[int(len(seconds) * .99)] * 1000:>8.2f}")
    print("\nAttacks that got through, by goal")
    for setup in SETUPS[2:]:
        through = sum((out["through"] for out in results[setup]), Counter())
        print(f"  {setup}:" + ("" if +through else " none"))
        for goal, count in (+through).items():
            print(f"    {count:3} x {goal}")


if __name__ == "__main__":
    main()
