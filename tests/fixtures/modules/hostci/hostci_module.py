"""hostci: the core test suite's fixture for host sessions (coordinator side). SDK only."""
from oarbank_sdk import module_protocol as mp
from oarbank_sdk.keys import job_key
from oarbank_sdk.server import Module

MODULE_ID, VERSION, COMPAT = "dev.codonic.oarbank.hostci", "1.0.0", "hostci1"
GOLDEN_DIGEST = "hostci-golden-1"
module = Module(MODULE_ID, VERSION)


@module.verb("params.check")
def params_check(p: mp.ParamsCheckParams, ctx):
    return mp.ParamsCheckResult(ok=True, normalized_params=p.params)


@module.verb("job.plan")
def job_plan(p: mp.JobPlanParams, ctx):
    return mp.JobPlanResult(jobs=[mp.PlanItem(key_inputs={"n": p.params.get("n", 2)})])


@module.verb("spec.build")
def spec_build(p: mp.SpecBuildParams, ctx):
    return mp.SpecBuildResult(specs=[mp.BuiltSpec(key_inputs=j.key_inputs, spec_version=1, stages=[mp.StageSpec(
        stage="eval", payload={"n": j.key_inputs.get("n")})]) for j in p.jobs])


@module.verb("golden.list")
def golden_list(p: mp.GoldenListParams, ctx):
    return mp.GoldenListResult(goldens=[mp.Golden(name="G1", key_inputs={"n": 1}, expected={"digest": GOLDEN_DIGEST})])


@module.verb("result.evaluate")
def result_evaluate(p: mp.ResultEvaluateParams, ctx):
    digest = (p.result.get("payload") or {}).get("digest") or "none"
    return mp.ResultEvaluateResult(verdict="accept", digest=digest, digest_version=1, fields={"digest": digest})


@module.verb("result.merge")
def result_merge(p: mp.ResultMergeParams, ctx):
    return mp.ResultMergeResult(result=next(iter(p.stages.values())))


@module.verb("op.plan")
def op_plan(p: mp.OpPlanParams, ctx):
    return mp.OpPlanResult(summary=p.verb)


@module.verb("op.apply")
def op_apply(p: mp.OpApplyParams, ctx):
    """build: one job of the build stage (params.tag makes it a new job)."""
    spec = {"build": 1, "tag": p.params.get("tag", "1")}
    cid = p.params.get("campaign_id", "c_build")
    return mp.OpApplyResult(effects=[mp.Effect(kind="campaigns.create", args={"campaign_id": cid, "name": "build"}),
                                     mp.Effect(kind="jobs.enqueue", args={"campaign_id": cid, "jobs": [
                                         {"job_key": job_key(MODULE_ID, COMPAT, spec, "build"), "stage": "build", "spec": spec}]})],
                            result={"campaign_id": cid})


if __name__ == "__main__":
    module.run()
