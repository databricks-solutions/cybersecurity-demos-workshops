import _scenario as s


def test_identity_graph_has_nested_path_to_global_admin():
    cast = s.build_cast(seed=1337)
    ig = s.build_identity_graph(cast)
    # Nested chain Helpdesk -> IT-Support -> Server-Admins exists.
    assert ("Helpdesk", "IT-Support") in ig.nested
    assert ("IT-Support", "Server-Admins") in ig.nested
    # Role assignments: Server-Admins is privileged; Tier0-Admins is Global Admin.
    assert ("Server-Admins", "Privileged Role Administrator") in ig.role_assignments
    assert ("Tier0-Admins", "Global Administrator") in ig.role_assignments
    # bob.target stands in Helpdesk (the unintended transitive path).
    assert (cast.bob_target.upn, "Helpdesk") in [(u.upn, g) for u, g in ig.memberships]


def test_identity_graph_escalation_is_alice_adds_bob_to_tier0():
    cast = s.build_cast(seed=1337)
    ig = s.build_identity_graph(cast)
    assert ig.escalation.actor is cast.alice_suspect
    assert ig.escalation.target is cast.bob_target
    assert ig.escalation.group == "Tier0-Admins"
    assert ig.escalation.role == "Global Administrator"


def test_group_ids_are_stable_well_known_guids():
    # Cross-source consistency: Windows 4728 and Entra audit must agree on IDs.
    assert s.GROUP_IDS["Tier0-Admins"] == "44444444-4444-4444-4444-444444444444"
    assert s.DIRECTORY_ROLE_IDS["Global Administrator"] == "62e90394-69f5-4237-9190-012177145e10"
