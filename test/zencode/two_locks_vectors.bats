load ../bats_setup

# PROSUME two-lock signature sets: conformance of es256, es384 and
# qp's mldsa65 / mldsa87 against the vectors. The vectors are a copy of
# spec/two-locks/vectors/two-locks-v1.json in prosume-solutions/prosume-platform.
#
# Kept in the zencode suite, not in test/lua/crypto.bats: the lua suite
# also runs under check-rs, whose executor is the crates.io `zenroom`
# 0.3.2 binding (Zenroom 3.0.0), which has none of these modules. The
# zencode suite runs on every native build and on the WASM build.
@test "PROSUME two-lock signature sets (ES256, ES384, ML-DSA-65/87)" {
    run $ZENROOM_EXECUTABLE -a "$TR/vectors/two-locks-v1.json" "$TR/lua/two_locks.lua"
    assert_success
    assert_output --partial 'two-lock conformance: 31 passed, 0 failed'
}
