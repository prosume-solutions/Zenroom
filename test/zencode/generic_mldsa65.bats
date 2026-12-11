load ../bats_setup
load ../bats_zencode
SUBDOC=mldsa65

@test "Generate asymmetric keys for Alice and Bob" {
    cat <<EOF | rngzexe keygen.zen
Scenario qp
Given I am known as 'Alice'
When I create the keyring
and I create the mldsa65 key
Then print my 'keyring'
EOF
    save_output alice_keys.json
    cat << EOF | zexe pubkey.zen alice_keys.json
Scenario qp
Given I am known as 'Alice'
Given I have my 'keyring'
When I create the mldsa65 public key
Then print my 'mldsa65 public key'
EOF
    save_output alice_pubkey.json
    cat <<EOF | rngzexe keygen.zen
Scenario qp
Given I am known as 'Bob'
When I create the keyring
and I create the mldsa65 key
Then print my 'keyring'
EOF
    save_output bob_keys.json
    cat << EOF | zexe pubkey.zen bob_keys.json
Scenario qp
Given I am known as 'Bob'
Given I have my 'keyring'
When I create the mldsa65 public key
Then print my 'mldsa65 public key'
EOF
    save_output bob_pubkey.json
}

@test "check that secret key doesn't changes on pubkey generation" {
    cat << EOF | zexe keygen_immutable.zen
Scenario qp
Given I am known as 'Carl'
When I create the mldsa65 key
and I copy the 'mldsa65' from 'keyring' to 'mldsa65 before'
and I create the mldsa65 public key
and I copy the 'mldsa65' from 'keyring' to 'mldsa65 after'
and I verify 'mldsa65 before' is equal to 'mldsa65 after'
Then print 'mldsa65 before' as 'hex'
and print 'mldsa65 after' as 'hex'
EOF
}

@test "Alice signs a message" {
    cat <<EOF | zexe sign_from_alice.zen alice_keys.json
Rule check version 2.0.0
Scenario qp
Given that I am known as 'Alice'
and I have my 'keyring'
When I write string 'This is my authenticated message.' in 'message'
and I create the mldsa65 signature of 'message'
Then print the 'message'
and print the 'mldsa65 signature'
EOF
    save_output sign_alice_keyring.json
}


@test "Verify a message signed by Alice" {
    cat <<EOF | zexe join_sign_pubkey.zen sign_alice_keyring.json alice_pubkey.json
Scenario qp
Given I have a 'mldsa65 public key' in 'Alice'
and I have a 'mldsa65 signature'
Then print the 'mldsa65 signature'
and print the 'mldsa65 public key'
EOF
    save_output sign_pubkey.json

    cat <<EOF | zexe verify_from_alice.zen sign_pubkey.json
Rule check version 2.0.0
Scenario qp
Given I have a 'mldsa65 public key'
and I have a 'mldsa65 signature'
When I write string 'This is my authenticated message.' in 'message'
and I verify the 'message' has a mldsa65 signature in 'mldsa65 signature' by 'Alice'
Then print the string 'Signature is valid'
and print the 'message'
EOF
    save_output verify_alice_signature.json
    assert_output '{"message":"This_is_my_authenticated_message.","output":["Signature_is_valid"]}'
}

@test "Fail verification on a different message" {
    cat <<EOF > wrong_message.zen
Rule check version 2.0.0
Scenario qp
Given I have a 'mldsa65 public key'
and I have a 'mldsa65 signature'
When I write string 'This is the wrong message.' in 'message'
and I verify the 'message' has a mldsa65 signature in 'mldsa65 signature' by 'Alice'
Then print the string 'Signature is valid'
and print the 'message'
EOF
    run $ZENROOM_EXECUTABLE -z -a sign_pubkey.json wrong_message.zen
    assert_line --partial 'The mldsa65 signature by Alice is not authentic'
}

@test "Fail verification on a different public key" {
    cat <<EOF | rngzexe create_wrong_pubkey.zen sign_alice_keyring.json
Scenario qp
Given I have a 'mldsa65 signature'
When I create the mldsa65 key
and I create the mldsa65 public key
Then print the 'mldsa65 signature'
and print the 'mldsa65 public key'
EOF
    save_output wrong_pubkey.json
    cat <<EOF > wrong_pubkey.zen
Rule check version 2.0.0
Scenario qp
Given I have a 'mldsa65 public key'
and I have a 'mldsa65 signature'
When I write string 'This is my authenticated message.' in 'message'
and I verify the 'message' has a mldsa65 signature in 'mldsa65 signature' by 'Alice'
Then print the string 'Signature is valid'
and print the 'message'
EOF
    run $ZENROOM_EXECUTABLE -z -a wrong_pubkey.json wrong_pubkey.zen
    assert_line --partial 'The mldsa65 signature by Alice is not authentic'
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
Scenario qp
Given that I am known as 'Alice'
and I have my 'keyring'
and I have a 'base64' named 'bigfile'
When I create the mldsa65 signature of 'bigfile'
Then print the 'mldsa65 signature'
EOF
    save_output sign_bigfile_keyring.json
}

@test "Verify a big file signed by Alice" {
    cat <<EOF | zexe join_sign_pubkey.zen sign_bigfile_keyring.json alice_pubkey.json
Scenario qp
Given I have a 'mldsa65 public key' in 'Alice'
and I have a 'mldsa65 signature'
Then print the 'mldsa65 signature'
and print the 'mldsa65 public key'
EOF
    save_output sign_pubkey.json

    cat <<EOF | zexe verify_from_alice.zen sign_pubkey.json bigfile.json
Rule check version 2.0.0
Scenario qp
Given I have a 'mldsa65 public key'
and I have a 'mldsa65 signature'
and I have a 'base64' named 'bigfile'
When I verify the 'bigfile' has a mldsa65 signature in 'mldsa65 signature' by 'Alice'
Then print the string 'Bigfile Signature is valid'
EOF
    save_output verify_alice_signature.json
    assert_output '{"output":["Bigfile_Signature_is_valid"]}'
}

# Known answers: seeds and public keys from the PROSUME two-lock vectors
# (spec/two-locks/vectors/two-locks-v1.json in prosume-platform); the
# deterministic signature from @noble/post-quantum 0.8.0 with rnd = 0^32
# (the test runner's RNG seed is all zeros). Compared as SHA-256 digests.

@test "ML-DSA-65 key from a 32-byte seed (FIPS 204 KeyGen_internal)" {
    cat <<EOF > seed.json
{"seed": "df2f113961b301803bb2aded28f52d7968c057845941a8d2a4080c869e4b66e9"}
EOF
    cat <<EOF | zexe seed_keygen.zen seed.json
Scenario qp
Given I have a 'hex' named 'seed'
When I create the mldsa65 key with seed 'seed'
and I create the mldsa65 public key
and I create the hash of 'mldsa65 public key'
Then print the 'hash' as 'hex'
EOF
    save_output seed_keygen.json
    assert_output '{"hash":"6103b35d86c4a550ae73ed73a40f949776eff11e22eaabd912c975f136b19635"}'
}

@test "ML-DSA-65 deterministic signature with a context" {
    cat <<EOF > det.json
{"seed": "df2f113961b301803bb2aded28f52d7968c057845941a8d2a4080c869e4b66e9", "message": "70726f73756d652074776f206c6f636b73", "ctx": "70726f73756d652f6365722d726f6f742f7631"}
EOF
    cat <<EOF | zexe det_sign.zen det.json
Scenario qp
Given I have a 'hex' named 'seed'
and I have a 'hex' named 'message'
and I have a 'hex' named 'ctx'
When I create the mldsa65 key with seed 'seed'
and I create the mldsa65 public key
and I create the mldsa65 signature of 'message'
and I verify 'message' has a mldsa65 signature in 'mldsa65 signature' by 'mldsa65 public key'
and I create the hash of 'mldsa65 signature'
Then print the 'hash' as 'hex'
EOF
    save_output det_sign.json
    assert_output '{"hash":"dca34cb1ff40037db0995fc93b863a06c29748eefc40873f9a2cb59a8a3b0e31"}'
}

@test "ML-DSA-65 signature does not verify under another context" {
    cat <<EOF > det_wrong.json
{"seed": "df2f113961b301803bb2aded28f52d7968c057845941a8d2a4080c869e4b66e9", "message": "70726f73756d652074776f206c6f636b73", "ctx": "70726f73756d652f6365722d6f702f7631", "signature": "ac60d558cddab06b04c35e98b63a2bda8d5f61be388645aeac57055e088ccaff7f6dddb176e2147c3a191a198cdbb25835ddeeff5e1aa67cf68825ce1759607002c1caecbdacb6fcecb8d1acb003697748a0b2c6d71c4566e4fbd9a40edcd2d6b49b533512fb6f7b38f77a2eeb166042787fce6f94822dba5fe856e0a8569c34fb18926ec1af18404eadfba1720c771d57a2b4716f68aa9d8742c8855f8303484cc5b0019be4965103e92438008cb397d665c4975fdae4c6e5a574ac4626a53c057443dd9539e977cbad0dda2a3fe49f4fd7b14c90dd249b4005feaf1466cb49bc3f66887e46537702f5f0528082539586d501885967479ebe7b46d54cd5fd975766d505d46ee822ed514a8a814a2b7de90a5385ceec6d3e340e96b17b3e8119288e95ff964b7c8f1af0196a4dbe455881a1ca4b0e558651941c3c9909ae6637dd0772595379cd83b892e375b417e84e9de4b8b39de8e5c0be58e730410ea50bcd540ebd4988af97df83b7eb9fd6d4523046deba816c627697810bbbc13926a24e12086001caa9fa72ad4e6af8284ac9f8d30f617eeef34f6b858180216c31adf235ced080f12e47d054a3643878969496e8d6093f80decf42faca6f5c5588cc12c1eb2ccb3001313a71256822485b62e169bd76aa5a9a425f63a4e52234e78fc703096848874b1bd3ebe6fe93b9071c661a8f48a1ad4152af98ffccfe6e8aeb67628ee93a74d3109d0813539a4ece0efa0d093ddf8369722fc4c0cacde52a437b3afd69f036616927bdfedc4fb468082f50aa947f38e732e21c46ba99674615b3126b4d7d2ff571ca37cdfcd3a2817c75fd2bca86baca7ae4e8bb93833472d47c771d5c15591e07122fc0e852cc8449c9e09285e81b9aabe45d0d3f262c191e2f3f418906f4af92b2cc91113593b6eade90cc26bf3e5c3dc58426a6a98190816e51b029befb9ddb1e0c4763e89ded00626e6fdd96d42295e3e44dc3bfe5cfdeda7aac699cc1ee44c8f42fa868de8993a72ce552094057d1d2fded456d202f9065a42ae9ca6f3e9edceb5bb7fa44082aeaea1582a54ab5a81b7fb5e88623dfd44e65a3cf9b8f02b177e078b965774170d520778cf5859528a80ff3ff8cab410bd6f0597f67c36615d18aa38fe4cc16a2c133d02bf907ec71605ace1feb1701311a33059ceb4ffe6be3683e14c7cc728fe268a66327d92e2477d73ddff5a86959267518cc1bf9063c7ed7092d1c198b7b3a3e9249e432131d7886db9733afea157579decb3680e5596b67a69793ae443e44c1464c710d38c06276e6103210824d56d9d566bd987d843af72144379f7e052eda8ff10a7a590bf83125d00019c06ec0c3527b123aec687526499921c6d84d882bfb3b7fba1b1a4685bd7309b644253947fa84b0abdff66e8379f7b003f135e111effecb0f56a62aa9a1959d1934655490f665bea97f0de8b9c273c2eb00feac94ae994224a670d8712ce9c9a26afbea8182c134d2b06d85e7b6c6f63c8d005d029ca29f51bc89628c20306ec3f267f8d0870c0595053627185c74494b48acef5d5e8a9ccacc57332b3c83f13b4478cdfb01b47bb05e1fcb3c29cc836546c280de3a3248d3603c91ff1a1041c6bc7e88cbcc1219dfecd354202307ac7bd527bdce029ff9f72af1d538517a6f1ebd6237469edaf4c860d9aa1aa62c4be95110eb557bfead3443e26266d0314560a90c72d95c20729b5e8a7d6ed4eabd0d64db873d747b7ff78ad08e5b46b68a230b86a3debd35ce3282e15b7216a041b99ca632c54f9a520e0a734495e9f33addf565f1e951cf9d88dc32aea49bfdb3e5bc3a056a9a183c55b0e2f73d2c66458fb4bbe675cafd08a83ec02fc52cd68a700af507c48abb5952f1585bf3959c8942d8353682f628f3cfa3b5edbafade4addfa63cb2ab8b3f7d485b796894850da26cea2ae3d9d95abbd198677f94dc8db2662bb4e7620163a65534a4f6e2917fe56fc83f789b37e71cc0943498a03c358483a763127005564dc773a00c448fef535b271fbe002346a4bf40c5f4422523ed76b66dfbd27c3f3ffb9d185a53b96cf0c5d5f3b0c630fbda4e4d0968bffbe1b949c55ff8751504e21b7d17bc04d0ced60e4f5e0ffe4fae1ee3997f7fd26bc2080189f78772a48d619ed537d06e439093bbe669867967e99d534305d3fc52af73d50f8ca583618035119d48d33561f0a69b195166706b1e29847727aaf865b0aa0f9aecb60c197a14d6fcbe5dffe05f5f2ae7846b2e74939d34e1131e622a915dbdc9b6683de300077ca2a20a367a7782ca4d898f0ed2e074959531061056b4c96082e386f990ad66e8d0f386535b89d627b9d186ede4fa69ae91b1302f382ca23f27cca5bfb7e47b7b7b11ab69d1b519fb1bc2212ba42357c68e782a6f8e5ec9b2315032097aa9eac59541209dd90156394032770eb67a23767c3d398a3fbea7302c4ea17bc2d58e78d6822d7c343949cae0476e317422d2ddc20dbe17ccb4e1811f0d7786c48a9e871ba671761eb8fa56c6d9df91200ea653ace908d47bbe1d5bbe0cd35cc18f5189bfdbc1f8a490c73671c308b202e5d99d72f7f10ee2b9ab7a95fb8a725ca42379b8e8a1b658346427720c9edb523c0ba8fe958852bab2d2f185c12334ee9b77837605df0d545b8463e91faf6e98e82d48f8a360ff2271558e68008867e4f7de635ec0223bf77e91387f7826cf27554ebbfec8fddc5a81433db79a35a0bfb5d05a4b525ab3a1755590354691499a6644ebf660fbacf88c21454084ea11c11df3ec8c04e2c391d87c15a082a04e931a1287fb54af4e3c49ed22395a8f4455b300d6947710188cdf35c5ce8e1576c908367c94113c5febcd7731fa32faae4c08d0b66eb4634b571d072942753a1181eb1a38a760acddd7c05eff8ad45c62327dd817ca105c5c62082050876f2b63cb35ceb3ef2e90917199778758ba2bf63cb42a4c8c73b09c87d599640233155e0f603aaffb7e73d05e6c781d59a98ff45cdd75a4747812690c462e2b356809906d7241ec4653839c4ba3f61e0e766fb6786e5ed7ee899d2ff3046817f20af15a1b2d18c76df9ce041f9dd924b37b5e99241c32ecb9953795420b81bc68bca7c82927d1138f8db33b265a12ebf3d368870663794009449cace4f6c70dae76c8af014a5b296e43d171f309206cb0c23c2b8d58d109fadd10d9d22a17edf6e6e24b6e440187fa1583569bad195da4afce0da1dc70de0cac4de0284e19a44347ca2fa30afabd856c9a669d31ad1cb2a4319d5f17c575ac5624722749f7b79a1c091c079f090dad54a858cc457c865fdb7856ccb4bb45e9d5a7a89bf4c0fa4bec2223de25756221979c20943f2fbcb0e0d4541ddd3307fb61be0b349a626f720a5b4f65103db36a24cb41696b06438e2421c9c75c28d28ad7e186d4eca2cad8b223768faf749ab2e3e2dcf92c3f7b46e5bd5110840e075e76290d4a0c58078a57742232dd2f94a2b021921897b202667a029deb4a14666904e14b5b12f265fac0edec25a4138122a33ac80561f4cae396f92156dc03693a66081a928616e3d1a7f15a9806bd236afcc4322b84b80185d014499ce8198e0c5c665fa6774b94de593da34c01d68e0706c01ee866ad58f7924f0fd526b6336ff1e29998369eee52e2b9f2cc64645e8537e99256cc12ac25ce29519dea6725a2439f2a212b564230ef94f49fb3cf470254d62863e3978ec3788396adf7c7e48fd86b5c98b13cdc0c336edd38aa9730ad3862bb4a0180f8be6a90238da596b5e1ae6ea42c0a44c229ba56bf6d9b2c34ac5e92eac1a96a24183e1103cefa037054987ab469fb1b11c05205b9ea8f988f3719346b5d766f97af8e79e7815f3bfa1663ba05e2fe3d3762284a00bedff500e2ed4db5b69fac197270babcd3797f6dc37fb78fc40d1352ad4997db7d492c2678c0027a7904785ab491925e564197a2668c9f68844a5bed172c46aaa06becc06682103e202e38897b8164ebf3f7a70b364ad983239967ba446fc84abbd8b8daf0f6d7b24c907c77d42c6dbed6c9e339ee7e940450c9955fb67dac9d915345c3b67b8e63f9de45608a73d421396a1ae5c92d840c542783a34526a54767ff8d8a1ac87f263f85a210539c9a22153ccd6359428d0e7645e72e2cb4be690fd7033787bf44e6d18ffca65582fd05f6b26a79666d557429c2e6de11fce3ed3c8999abd2bf8a2d47d3e389edab252478f1ef201e863c067eb85360cae2548fbef8fe0df68b6ef400866d8b011500f04de51bc2cb4d8aeb98d2fc99690837213245659e2e76b4287e746b636b6e20193296cc995da7ab7d813ca1133919a3781aecd6452425f163009c9224ed28bfed78c9fc9d49d9c911734b97a93f9fe39fabb112b84e7791ba8eac9547dcb34bec83ec07d085dfe3e62ae873e131e793e80bf3801fca879c45dfab6045723295996251d17552504a116c0d3aa378f256fa1fc6bc76754f4c93d1176e4e27bf5a18fbf08ff0e591bcb529189edcd327b1b3cd5aadae768a90aebd62f7c31d3b92a70749ca0f0994627c221b645996227807b7f8d9c9a06173a3c056261dafb1650608ebec736a5e0e53b5e6fa6a7c4041123a4cdf602154087b8c5ef2e00000000000000000000000000000000000000000000000000060a10161d1e"}
EOF
    cat <<EOF > wrong_ctx.zen
Scenario qp
Given I have a 'hex' named 'seed'
and I have a 'hex' named 'message'
and I have a 'hex' named 'ctx'
and I have a 'hex' named 'signature'
When I create the mldsa65 key with seed 'seed'
and I create the mldsa65 public key
and I verify 'message' has a mldsa65 signature in 'signature' by 'mldsa65 public key'
Then print the string 'should not happen'
EOF
    run $ZENROOM_EXECUTABLE -z -a det_wrong.json wrong_ctx.zen
    assert_failure
    assert_line --partial 'The mldsa65 signature by mldsa65_public_key is not authentic'
}
