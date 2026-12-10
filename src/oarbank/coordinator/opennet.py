"""Open network grants (PLAN D70, docs/design/open-network.md): the owner's kill switch.

A module version's `[sandbox.net] open` scopes (`containers`) are approved with its other grants (modsandbox) and reach
agents in the release (releases.module_entry). The owner can turn open networking off for one node or the whole fleet at
any time (`network.disable_open`, T0; `network.resume_open`, T1): the heartbeat reply says so, the agent's broker then
refuses `network = true` with `network_disabled` and stops containers running with open network. The node setting
`open_network` (settings registry; managed policy may force it off) does the same per machine through the policy.
"""
from . import clock

NODE_COLUMNS = {"open_network_disabled": "INT DEFAULT 0"}    # network.disable_open for this node (the kill switch)
FLEET_DISABLED = "open_network_disabled"                      # system_state: the fleet kill switch


def disabled(db, node: dict) -> bool:
    """The kill switch is engaged for this node (for it, or for the fleet)."""
    return bool(db.get_state(FLEET_DISABLED, False)) or bool(node.get("open_network_disabled"))


def directives(db, node: dict) -> dict:
    """The heartbeat reply's open network directive: whether the kill switch is engaged for the node."""
    return {"open_network_disabled": disabled(db, node)}


def state(db, node: dict | None = None) -> dict:
    """{fleet, node, effective} for the console and the CLI: the switch for the fleet and (given one) the node."""
    fleet = bool(db.get_state(FLEET_DISABLED, False))
    mine = bool(node and node.get("open_network_disabled"))
    return {"fleet": fleet, "node": mine, "disabled": fleet or mine, "at": clock.now()}
