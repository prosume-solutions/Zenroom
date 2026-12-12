load ../bats_setup
load ../bats_zencode
SUBDOC=es384

@test "Generate asymmetric keys for Alice and Bob" {
    cat <<EOF | rngzexe keygen.zen
Scenario es384
Given I am known as 'Alice'
When I create the keyring
and I create the es384 key
Then print my 'keyring'
EOF
    save_output alice_keys.json
    cat << EOF | zexe pubkey.zen alice_keys.json
Scenario es384
Given I am known as 'Alice'
Given I have my 'keyring'
When I create the es384 public key
Then print my 'es384 public key'
EOF
    save_output alice_pubkey.json
    cat <<EOF | rngzexe keygen.zen
Scenario es384
Given I am known as 'Bob'
When I create the keyring
and I create the es384 key
Then print my 'keyring'
EOF
    save_output bob_keys.json
    cat << EOF | zexe pubkey.zen bob_keys.json
Scenario es384
Given I am known as 'Bob'
Given I have my 'keyring'
When I create the es384 public key
Then print my 'es384 public key'
EOF
    save_output bob_pubkey.json
}

@test "check that secret key doesn't changes on pubkey generation" {
    cat << EOF | zexe keygen_immutable.zen
Scenario es384
Given I am known as 'Carl'
When I create the es384 key
and I copy the 'es384' from 'keyring' to 'es384 before'
and I create the es384 public key
and I copy the 'es384' from 'keyring' to 'es384 after'
and I verify 'es384 before' is equal to 'es384 after'
Then print 'es384 before' as 'hex'
and print 'es384 after' as 'hex'
EOF
}

@test "Alice signs a message" {
    cat <<EOF | zexe sign_from_alice.zen alice_keys.json
Rule check version 2.0.0
Scenario es384
Given that I am known as 'Alice'
and I have my 'keyring'
When I write string 'This is my authenticated message.' in 'message'
and I create the es384 signature of 'message'
Then print the 'message'
and print the 'es384 signature'
EOF
    save_output sign_alice_keyring.json
}


@test "Verify a message signed by Alice" {
    cat <<EOF | zexe join_sign_pubkey.zen sign_alice_keyring.json alice_pubkey.json
Scenario es384
Given I have a 'es384 public key' in 'Alice'
and I have a 'es384 signature'
Then print the 'es384 signature'
and print the 'es384 public key'
EOF
    save_output sign_pubkey.json

    cat <<EOF | zexe verify_from_alice.zen sign_pubkey.json
Rule check version 2.0.0
Scenario es384
Given I have a 'es384 public key'
and I have a 'es384 signature'
When I write string 'This is my authenticated message.' in 'message'
and I verify the 'message' has a es384 signature in 'es384 signature' by 'Alice'
Then print the string 'Signature is valid'
and print the 'message'
EOF
    save_output verify_alice_signature.json
    assert_output '{"message":"This_is_my_authenticated_message.","output":["Signature_is_valid"]}'
}

@test "Fail verification on a different message" {
    cat <<EOF > wrong_message.zen
Rule check version 2.0.0
Scenario es384
Given I have a 'es384 public key'
and I have a 'es384 signature'
When I write string 'This is the wrong message.' in 'message'
and I verify the 'message' has a es384 signature in 'es384 signature' by 'Alice'
Then print the string 'Signature is valid'
and print the 'message'
EOF
    run $ZENROOM_EXECUTABLE -z -a sign_pubkey.json wrong_message.zen
    assert_line --partial 'The es384 signature by Alice is not authentic'
}

@test "Fail verification on a different public key" {
    cat <<EOF | rngzexe create_wrong_pubkey.zen sign_alice_keyring.json
Scenario es384
Given I have a 'es384 signature'
When I create the es384 key
and I create the es384 public key
Then print the 'es384 signature'
and print the 'es384 public key'
EOF
    save_output wrong_pubkey.json
    cat <<EOF > wrong_pubkey.zen
Rule check version 2.0.0
Scenario es384
Given I have a 'es384 public key'
and I have a 'es384 signature'
When I write string 'This is my authenticated message.' in 'message'
and I verify the 'message' has a es384 signature in 'es384 signature' by 'Alice'
Then print the string 'Signature is valid'
and print the 'message'
EOF
    run $ZENROOM_EXECUTABLE -z -a wrong_pubkey.json wrong_pubkey.zen
    assert_line --partial 'The es384 signature by Alice is not authentic'
}

@test "Alice signs a big file" {
    cat <<EOF > bigfile.zen
Rule check version 2.0.0
Given Nothing
When I create the random object of '1000000' bytes
and I rename 'random object' to 'bigfile'
Then print the 'bigfile' as 'base64'
EOF
	$ZENROOM_EXECUTABLE -z bigfile.zen > bigfile.json
    cat <<EOF | zexe sign_bigfile.zen alice_keys.json bigfile.json
Rule check version 2.0.0
Scenario es384
Given that I am known as 'Alice'
and I have my 'keyring'
and I have a 'base64' named 'bigfile'
When I create the es384 signature of 'bigfile'
Then print the 'es384 signature'
EOF
    save_output sign_bigfile_keyring.json
}

@test "Verify a big file signed by Alice" {
    cat <<EOF | zexe join_sign_pubkey.zen sign_bigfile_keyring.json alice_pubkey.json
Scenario es384
Given I have a 'es384 public key' in 'Alice'
and I have a 'es384 signature'
Then print the 'es384 signature'
and print the 'es384 public key'
EOF
    save_output sign_pubkey.json

    cat <<EOF | zexe verify_from_alice.zen sign_pubkey.json bigfile.json
Rule check version 2.0.0
Scenario es384
Given I have a 'es384 public key'
and I have a 'es384 signature'
and I have a 'base64' named 'bigfile'
When I verify the 'bigfile' has a es384 signature in 'es384 signature' by 'Alice'
Then print the string 'Bigfile Signature is valid'
EOF
    save_output verify_alice_signature.json
    assert_output '{"output":["Bigfile_Signature_is_valid"]}'
}

# Known answers below come from the PROSUME two-lock vectors
# (spec/two-locks/vectors/two-locks-v1.json in prosume-platform) and
# from Python's cryptography package (RFC 6979 signature).

@test "Derive an es384 key from 64 bytes of key material" {
    cat <<EOF > okm.json
{"okm": "6eb1cdbd01ef7f0b7251e9f3989f42e78d949ddab7c19fd9af9939b6387cbf0e035b28188676636a9f5dac7071c92831cf9c6c1bcd958c06e4d6b7fb247febeb"}
EOF
    cat <<EOF | zexe derive.zen okm.json
Scenario es384
Given I have a 'hex' named 'okm'
When I create the es384 key derived from 'okm'
and I create the es384 public key
and I copy the 'es384' from 'keyring' to 'secret'
Then print the 'secret' as 'hex'
and print the 'es384 public key' as 'hex'
EOF
    save_output derived.json
    assert_output '{"es384_public_key":"552b4f9f3ec7e31c3fe2bd7195ec60626c4cf1a9b16246d3d0d0efcc975a1cf1ffffac403f93ce95ea1c99789c407e5d4e7164d83c4b3e25933f7a7d82cc55e135417d327a74ae839b2701cf4e6a21fe043de84154a56f0e36ec3b44a7bc6fb3","secret":"8d949ddab7c19fd9c813e03f11bf78c53de4362011d9c961dc0f8f3ca44f2f7a9055336c884c23ce5762e78b1c1a220e"}'
}

@test "Deterministic es384 signature (RFC 6979)" {
    cat <<EOF > sk.json
{"secret": "428cec6987ffd9ade8168d9801ab42adbf147d6c7edad7294ebbb4dea43668cc402bf178ad3ad25ceb174bee6e82ebed"}
EOF
    cat <<EOF | zexe sign_det.zen sk.json
Scenario es384
Given I have a 'hex' named 'secret'
When I create the es384 key with secret key 'secret'
and I write string 'sample' in 'message'
and I create the es384 signature of 'message'
Then print the 'es384 signature' as 'hex'
EOF
    save_output signature_det.json
    assert_output '{"es384_signature":"2defe925b2aa1b5c77fe9265294c865af9f5b49a9fb5111f0ded03135f6f31ff821064ebc140eccddceb66d1cb15c438b6f7f4668e27f28129c47edceef946a25506827fca8f31485b030b73a4f1158a52d20bada06b989e999d57dc8dafb0a8"}'
}

@test "Reject an es384 secret key out of range" {
    cat <<EOF > zero.json
{"secret": "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"}
EOF
    cat <<EOF > zero.zen
Scenario es384
Given I have a 'hex' named 'secret'
When I create the es384 key with secret key 'secret'
Then print the string 'should not happen'
EOF
    run $ZENROOM_EXECUTABLE -z -a zero.json zero.zen
    assert_failure
    assert_line --partial 'Invalid ES384 secret key'
}
