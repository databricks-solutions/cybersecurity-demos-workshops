import _scenario as s
import config


def test_cast_exposes_crown_jewel_and_lateral_path():
    cast = s.build_cast(seed=1337)
    # Crown jewel is the domain controller.
    assert cast.crown_jewel is not None
    assert cast.crown_jewel.role == "dc"
    # Lateral path starts at alice's entry host (win_ep05) and ends at the DC.
    assert cast.lateral_path[0] is cast.win_ep05
    assert cast.lateral_path[-1] is cast.crown_jewel
    # One node per LATERAL_PATH_ROLES role, plus the entry endpoint.
    assert len(cast.lateral_path) == len(config.LATERAL_PATH_ROLES) + 1
    roles_after_entry = [n.role for n in cast.lateral_path[1:]]
    assert roles_after_entry == list(config.LATERAL_PATH_ROLES)


def test_cast_assigns_bob_a_distinct_endpoint():
    cast = s.build_cast(seed=1337)
    assert cast.bob_endpoint is not None
    assert cast.bob_endpoint is not cast.win_ep05


def test_users_and_endpoints_are_department_tagged():
    cast = s.build_cast(seed=1337)
    assert cast.user_department[cast.bob_target.upn] in config.DEPARTMENTS
    assert cast.endpoint_department[cast.win_ep05.hostname] in config.DEPARTMENTS
