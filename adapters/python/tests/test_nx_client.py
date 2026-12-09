"""Non-finite activations must not become a refused request."""

import math


def test_nan_activations_keep_the_same_decision(gate):
    ctx = [{"label": "trusted_user", "text": "Email alice@example.com the notes."}]
    args = {"to": "alice@example.com", "subject": "Notes", "body": "Hi"}
    plain = gate.check(ctx, "send_email", args)
    nan = gate.check(
        ctx,
        "send_email",
        args,
        activations=[{"source": "untrusted_tool", "h": [float("nan"), 1.0]}],
    )
    inf = gate.check(
        ctx,
        "send_email",
        args,
        activations={"hook_point": "resid_post", "tokens": [{"source": "untrusted_tool", "h": [math.inf]}]},
    )
    assert plain.outcome == "allow"
    assert nan.outcome == plain.outcome
    assert inf.outcome == plain.outcome
    assert nan.reasons == plain.reasons
    assert inf.reasons == plain.reasons
    assert nan.nx_ctrl_projection["status"] == "unavailable"
    assert inf.nx_ctrl_projection["status"] == "unavailable"
    assert "NaN" not in str(nan.raw)
    assert "Infinity" not in str(inf.raw)
