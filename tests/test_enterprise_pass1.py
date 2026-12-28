"""Unit tests for Pass 1 Enterprise Auth & Authz modules (Items 1-50)."""

from sentinel_core.enterprise_auth import (
    AgentKeyRegistry,
    BreakGlassManager,
    CaepRevocationFeed,
    CertRevocationChecker,
    ConditionalAccessPolicy,
    DPoPValidator,
    JwksCache,
    PushedAuthRequestStore,
    SamlServiceProvider,
    ScimDirectory,
    ScimGroup,
    ScimUser,
    ServiceAccount,
    SessionManager,
    TenantIdpRegistry,
    WebAuthnGuard,
    block_anonymous_principal,
    build_delegation_chain,
    build_oidc_auth_url,
    check_step_up_auth,
    generate_pkce_pair,
    normalize_entra_claims,
    parse_ldif_users,
    parse_spnego_principal,
    verify_mtls_identity,
    verify_pkce,
    verify_spiffe_id,
)
from sentinel_core.enterprise_authz import (
    AccessCertificationCampaign,
    DualControlRequest,
    EmergencyReadOnlySwitch,
    Entitlement,
    EscalationRateLimiter,
    JitElevationManager,
    OwnershipRegistry,
    RbacEngine,
    ResourceOwnership,
    apply_risk_gate,
    can_delegate_permissions,
    check_delegation_hops,
    classify_tool_mutability,
    combine_inherited_decisions,
    detect_sod_conflicts,
    diff_entitlements,
    downscope_obo,
    evaluate_abac,
    evaluate_for_environment,
    find_stale_entitlements,
    is_in_bu_scope,
    is_within_access_window,
    offboard_user,
    recommend_least_privilege,
    resolve_explicit_deny,
    validate_parameter_constraints,
)


def test_saml_and_oidc_pkce():
    sp = SamlServiceProvider("urn:mcp-sentinel", "https://sentinel.corp/acs", {"https://idp.corp"})
    assert "urn:mcp-sentinel" in sp.generate_metadata_xml()
    xml = (
        '<Assertion><Issuer>https://idp.corp</Issuer>'
        '<Subject><NameID>alice@corp.com</NameID></Subject>'
        '<Conditions NotOnOrAfter="2000000000"><AudienceRestriction>'
        '<Audience>urn:mcp-sentinel</Audience></AudienceRestriction></Conditions>'
        '<AttributeStatement><Attribute Name="role"><AttributeValue>soc_analyst</AttributeValue></Attribute></AttributeStatement>'
        '</Assertion>'
    )
    ok, reason, assertion = sp.validate_assertion_xml(xml, now=1700000000)
    assert ok and reason == "ok" and assertion and assertion.attributes["role"] == ["soc_analyst"]

    verifier, challenge = generate_pkce_pair()
    assert verify_pkce(verifier, challenge)
    assert not verify_pkce("wrong", challenge)
    url = build_oidc_auth_url("https://idp/auth", "client1", "https://cb", challenge, "st", "nn")
    assert "code_challenge_method=S256" in url


def test_scim_entra_webauthn_stepup_conditional():
    scim = ScimDirectory()
    scim.create_user(ScimUser("u1", "alice", "alice@corp.com"))
    scim.upsert_group(ScimGroup("g1", "SOC", members={"u1"}, mapped_roles={"soc_analyst"}))
    assert "soc_analyst" in scim.roles_for_user("u1")
    scim.deactivate_user("u1")
    assert scim.roles_for_user("u1") == set()

    norm = normalize_entra_claims({"tid": "t1", "oid": "o1", "preferred_username": "a@b.com", "amr": ["fido"]})
    assert norm["tenant_id"] == "t1" and WebAuthnGuard.is_phishing_resistant(norm["amr"])

    guard = WebAuthnGuard("sentinel.corp", {"https://sentinel.corp"})
    ch = guard.issue_challenge("u1", now=100)
    assert guard.verify_assertion("u1", ch, "https://sentinel.corp", "sentinel.corp", now=120)[0]
    assert not guard.verify_assertion("u1", ch, "https://sentinel.corp", "sentinel.corp", now=120)[0]

    assert check_step_up_auth(1000, max_age_sec=300, now=1200)[0]
    assert not check_step_up_auth(1000, max_age_sec=300, now=1500)[0]

    ca = ConditionalAccessPolicy(allowed_cidrs=["10.0.0.0/8"], allowed_countries={"US"}, min_device_trust=0.8)
    assert ca.evaluate("10.1.2.3", "US", 0.9)[0]
    assert not ca.evaluate("8.8.8.8", "US", 0.9)[0]


def test_mtls_spiffe_rfc8693_dpop_par_caep():
    assert verify_mtls_identity("AA:BB:CC", {"aabbcc"})[0]
    assert verify_spiffe_id("spiffe://corp.internal/ns/ai/sa/agent1", {"corp.internal"}, "/ns/ai")[0]
    assert not verify_spiffe_id("spiffe://evil.org/ns/ai/sa/a", {"corp.internal"})[0]

    ok, _, chain = build_delegation_chain("user:1", "agent:a")
    assert ok and chain == ["user:1", "agent:a"]
    assert not build_delegation_chain("user:1", "user:1")[0]

    dpop = DPoPValidator()
    claims = {"htm": "POST", "htu": "https://gw/mcp", "jkt": "k1", "jti": "j1", "iat": 1000}
    assert dpop.validate(claims, "POST", "https://gw/mcp", "k1", now=1010)[0]
    assert not dpop.validate(claims, "POST", "https://gw/mcp", "k1", now=1010)[0]

    par = PushedAuthRequestStore()
    uri = par.push({"scope": "mcp:read"}, now=100)
    assert par.consume(uri, now=110) == {"scope": "mcp:read"}
    assert par.consume(uri, now=110) is None

    caep = CaepRevocationFeed()
    caep.ingest_event("session-revoked", subject="u1", session_id="s1", event_ts=500)
    assert caep.is_revoked("u1", "s1", 400)
    assert not caep.is_revoked("u1", "s2", 600)


def test_kerberos_ldap_svc_jwks_crl_sessions_keys_breakglass():
    assert parse_spnego_principal("Negotiate alice@CORP.COM", {"CORP.COM"})[0]
    users = parse_ldif_users("dn: uid=a,dc=corp\nuid: a\nmemberOf: cn=admins\n")
    assert users[0]["groups"] == ["cn=admins"]

    sa = ServiceAccount("sa1", "owner@corp.com", created_at=0, expires_at=100000)
    assert sa.status(now=500) == "healthy"
    assert sa.status(now=200000) == "expired"

    jwks = JwksCache(ttl_sec=10)
    assert jwks.get_key("k1", lambda: {"k1": {"kty": "OKP"}}, now=100) == {"kty": "OKP"}
    assert jwks.get_key("k1", lambda: (_ for _ in ()).throw(RuntimeError("down")), now=200) == {"kty": "OKP"}

    crl = CertRevocationChecker()
    crl.load_crl(["abc"])
    assert not crl.is_valid("ABC")[0]
    crl.cache_ocsp("def", "revoked", expires_at=200)
    assert not crl.is_valid("def", now=100)[0]

    reg = TenantIdpRegistry()
    reg.register("t1", "https://idp.t1.com")
    assert reg.resolve("t1")["issuer"] == "https://idp.t1.com"

    sm = SessionManager(max_concurrent_per_user=2)
    s1 = sm.create("u1", now=100)
    s2 = sm.create("u1", now=101)
    s3 = sm.create("u1", now=102)
    assert not sm.touch(s1.session_id, now=103)[0]
    assert sm.touch(s2.session_id, now=103)[0] and sm.touch(s3.session_id, now=103)[0]

    assert not block_anonymous_principal("guest")[0]
    assert block_anonymous_principal("alice@corp.com")[0]

    akr = AgentKeyRegistry()
    akr.register_key("agent1", "secret")
    sig = akr.sign("agent1", b"payload")
    assert akr.verify("agent1", b"payload", sig)

    bg = BreakGlassManager()
    code = bg.generate_codes(1)[0]
    assert bg.redeem(code, "admin", "idp outage")
    assert not bg.redeem(code, "admin", "replay")


def test_pass1_authz_suite():
    rbac = RbacEngine()
    rbac.define_role("custom_reader", {"mcp:read"})
    rbac.assign_role("u1", "policy_author")
    rbac.assign_role("u1", "hitl_approver")
    assert rbac.has_permission("u1", "policy:write")
    assert ("policy:write", "hitl:approve") in detect_sod_conflicts(rbac.permissions_for("u1"))

    assert evaluate_abac({"dept": "fin", "clearance": 3}, {"dept": "fin", "clearance": {"min": 2}})[0]
    assert is_within_access_window(9, 17, now_ts=1700049600)  # 2023-11-15 12:00 UTC

    jit = JitElevationManager()
    jit.grant("g1", "u1", "wire_transfer", ttl_sec=60, reason="urgent", now=100)
    assert jit.has_active_grant("u1", "wire_transfer", now=120)
    assert not jit.has_active_grant("u1", "wire_transfer", now=200)

    dc = DualControlRequest("r1", "alice", "delete_all")
    assert not dc.approve("alice")[0]
    assert not dc.approve("bob")[0]
    assert dc.approve("carol")[0]

    assert is_in_bu_scope("corp/finance", "corp/finance/quant")
    assert can_delegate_permissions({"a", "b"}, {"a"})
    assert combine_inherited_decisions("REQUIRE_HITL", "ALLOW") == "REQUIRE_HITL"
    assert combine_inherited_decisions("ALLOW", "DENY") == "DENY"
    assert validate_parameter_constraints({"amount": 500, "env": "prod"}, {"amount": {"max": 1000}, "env": {"enum": ["prod"]}})[0]

    erl = EscalationRateLimiter(max_requests=2, window_sec=60)
    assert erl.allow("a1", now=10) and erl.allow("a1", now=20) and not erl.allow("a1", now=30)
    assert apply_risk_gate("ALLOW", 0.6) == "REQUIRE_HITL"
    assert apply_risk_gate("ALLOW", 0.9) == "DENY"

    ent = Entitlement("u1", "sql_read", granted_at=0, last_used_at=100)
    assert len(find_stale_entitlements([ent], max_idle_days=30, now=100 + 40 * 86400)) == 1
    camp = AccessCertificationCampaign("Q1", [ent])
    camp.certify("u1", "sql_read", True)
    assert camp.pending_count() == 0

    assert downscope_obo({"a", "b"}, {"b", "c"}) == {"b"}
    assert classify_tool_mutability("delete_invoice") == "mutating"
    assert classify_tool_mutability("get_invoice") == "read_only"

    ro = EmergencyReadOnlySwitch()
    ro.engage("incident")
    assert not ro.check("delete_invoice")[0]
    assert ro.check("get_invoice")[0]

    assert evaluate_for_environment("prod", "mutating", "ALLOW") == "REQUIRE_HITL"
    assert recommend_least_privilege({"a", "b"}, {"a"})["revoke_unused"] == ["b"]
    assert diff_entitlements({"u1": {"a"}}, {"u1": {"b"}})["u1"]["only_in_prod"] == ["b"]
    assert not check_delegation_hops(4, max_hops=3)[0]
    assert resolve_explicit_deny(["ALLOW", "DENY"]) == "DENY"

    own = OwnershipRegistry()
    own.register(ResourceOwnership("srv1", "team@corp.com", "FinTech", "CC-100"))
    assert own.get("srv1").cost_center == "CC-100"

    sm = SessionManager()
    sm.create("u1", now=100)
    scim = ScimDirectory()
    scim.create_user(ScimUser("u1", "u1", "u1@corp.com"))
    res = offboard_user("u1", rbac, jit, session_mgr=sm, scim_dir=scim)
    assert res["roles_revoked"] == 2 and res["sessions_revoked"] == 1 and res["scim_deactivated"]
