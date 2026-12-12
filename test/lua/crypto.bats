load ../bats_setup

@test "Lua crypto primitives tests" {
    Z octet.lua
    Z octet_conversion.lua
    Z multiformat.lua
    Z varint.lua
    Z big_arithmetics.lua
    Z hash.lua
    Z json_error_calls.lua
    Z load_scenario_error.lua
    Z ecdh.lua
    Z ecdsa_p256.lua
    Z x509.lua
    Z x509_regression.lua
    Z dh_session.lua
    Z ecp_generic.lua
    Z elgamal.lua
    Z elgah.lua
    Z lagrange.lua
    Z bls_pairing.lua
    Z coconut_test.lua
    Z crypto_credential.lua
    Z mnemonic_encoding.lua
    Z qp.lua
    Z hash_ripemd160.lua
    Z hdwallet.lua
    Z hdwallet_invalid.lua
    Z pbkdf2.lua
    Z rlp_encoding.lua
    Z satoshibtc.lua
    Z bech32.lua
    Z schnorr.lua
    Z schnorr_invalid.lua
    Z w3c-vc.lua
    Z coconut_preference.lua
    Z ethereum.lua
    Z bbs.lua
    Z zcash.lua
    Z hkdf.lua
    Z fsp.lua
    Z ulid_time.lua
    Z uuid.lua
    Z guard_precedence.lua
    Z time_big_regression.lua
    Z parse_regression.lua
    Z ownership_regression.lua
    Z crypto_loader.lua
    Z longfellow_guards.lua
    Z sfpool_regression.lua
}

@test "PROSUME two-lock signature sets (ES256, ES384, ML-DSA-65/87)" {
    # vectors: copy of spec/two-locks/vectors/two-locks-v1.json in
    # prosume-solutions/prosume-platform
    # The vectors are inlined as DATA at the top of the script, because
    # not every test executor passes -a (the Rust one ignores it).
    script="$BATS_TEST_TMPDIR/two_locks_with_vectors.lua"
    { printf 'DATA = [==['; cat "$TR/vectors/two-locks-v1.json"; printf ']==]\n'
      cat "$T/two_locks.lua"; } > "$script"
    run Z "$script"
    assert_success
    assert_output --partial 'two-lock conformance: 31 passed, 0 failed'
}
