load ../bats_setup
load ../bats_zencode
SUBDOC=mldsa87

@test "Generate asymmetric keys for Alice and Bob" {
    cat <<EOF | rngzexe keygen.zen
Scenario qp
Given I am known as 'Alice'
When I create the keyring
and I create the mldsa87 key
Then print my 'keyring'
EOF
    save_output alice_keys.json
    cat << EOF | zexe pubkey.zen alice_keys.json
Scenario qp
Given I am known as 'Alice'
Given I have my 'keyring'
When I create the mldsa87 public key
Then print my 'mldsa87 public key'
EOF
    save_output alice_pubkey.json
    cat <<EOF | rngzexe keygen.zen
Scenario qp
Given I am known as 'Bob'
When I create the keyring
and I create the mldsa87 key
Then print my 'keyring'
EOF
    save_output bob_keys.json
    cat << EOF | zexe pubkey.zen bob_keys.json
Scenario qp
Given I am known as 'Bob'
Given I have my 'keyring'
When I create the mldsa87 public key
Then print my 'mldsa87 public key'
EOF
    save_output bob_pubkey.json
}

@test "check that secret key doesn't changes on pubkey generation" {
    cat << EOF | zexe keygen_immutable.zen
Scenario qp
Given I am known as 'Carl'
When I create the mldsa87 key
and I copy the 'mldsa87' from 'keyring' to 'mldsa87 before'
and I create the mldsa87 public key
and I copy the 'mldsa87' from 'keyring' to 'mldsa87 after'
and I verify 'mldsa87 before' is equal to 'mldsa87 after'
Then print 'mldsa87 before' as 'hex'
and print 'mldsa87 after' as 'hex'
EOF
}

@test "Alice signs a message" {
    cat <<EOF | zexe sign_from_alice.zen alice_keys.json
Rule check version 2.0.0
Scenario qp
Given that I am known as 'Alice'
and I have my 'keyring'
When I write string 'This is my authenticated message.' in 'message'
and I create the mldsa87 signature of 'message'
Then print the 'message'
and print the 'mldsa87 signature'
EOF
    save_output sign_alice_keyring.json
}


@test "Verify a message signed by Alice" {
    cat <<EOF | zexe join_sign_pubkey.zen sign_alice_keyring.json alice_pubkey.json
Scenario qp
Given I have a 'mldsa87 public key' in 'Alice'
and I have a 'mldsa87 signature'
Then print the 'mldsa87 signature'
and print the 'mldsa87 public key'
EOF
    save_output sign_pubkey.json

    cat <<EOF | zexe verify_from_alice.zen sign_pubkey.json
Rule check version 2.0.0
Scenario qp
Given I have a 'mldsa87 public key'
and I have a 'mldsa87 signature'
When I write string 'This is my authenticated message.' in 'message'
and I verify the 'message' has a mldsa87 signature in 'mldsa87 signature' by 'Alice'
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
Given I have a 'mldsa87 public key'
and I have a 'mldsa87 signature'
When I write string 'This is the wrong message.' in 'message'
and I verify the 'message' has a mldsa87 signature in 'mldsa87 signature' by 'Alice'
Then print the string 'Signature is valid'
and print the 'message'
EOF
    run $ZENROOM_EXECUTABLE -z -a sign_pubkey.json wrong_message.zen
    assert_line --partial 'The mldsa87 signature by Alice is not authentic'
}

@test "Fail verification on a different public key" {
    cat <<EOF | rngzexe create_wrong_pubkey.zen sign_alice_keyring.json
Scenario qp
Given I have a 'mldsa87 signature'
When I create the mldsa87 key
and I create the mldsa87 public key
Then print the 'mldsa87 signature'
and print the 'mldsa87 public key'
EOF
    save_output wrong_pubkey.json
    cat <<EOF > wrong_pubkey.zen
Rule check version 2.0.0
Scenario qp
Given I have a 'mldsa87 public key'
and I have a 'mldsa87 signature'
When I write string 'This is my authenticated message.' in 'message'
and I verify the 'message' has a mldsa87 signature in 'mldsa87 signature' by 'Alice'
Then print the string 'Signature is valid'
and print the 'message'
EOF
    run $ZENROOM_EXECUTABLE -z -a wrong_pubkey.json wrong_pubkey.zen
    assert_line --partial 'The mldsa87 signature by Alice is not authentic'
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
When I create the mldsa87 signature of 'bigfile'
Then print the 'mldsa87 signature'
EOF
    save_output sign_bigfile_keyring.json
}

@test "Verify a big file signed by Alice" {
    cat <<EOF | zexe join_sign_pubkey.zen sign_bigfile_keyring.json alice_pubkey.json
Scenario qp
Given I have a 'mldsa87 public key' in 'Alice'
and I have a 'mldsa87 signature'
Then print the 'mldsa87 signature'
and print the 'mldsa87 public key'
EOF
    save_output sign_pubkey.json

    cat <<EOF | zexe verify_from_alice.zen sign_pubkey.json bigfile.json
Rule check version 2.0.0
Scenario qp
Given I have a 'mldsa87 public key'
and I have a 'mldsa87 signature'
and I have a 'base64' named 'bigfile'
When I verify the 'bigfile' has a mldsa87 signature in 'mldsa87 signature' by 'Alice'
Then print the string 'Bigfile Signature is valid'
EOF
    save_output verify_alice_signature.json
    assert_output '{"output":["Bigfile_Signature_is_valid"]}'
}

# Known answers: seeds and public keys from the PROSUME two-lock vectors
# (spec/two-locks/vectors/two-locks-v1.json in prosume-platform); the
# deterministic signature from @noble/post-quantum 0.8.0 with rnd = 0^32
# (the test runner's RNG seed is all zeros). Compared as SHA-256 digests.

@test "ML-DSA-87 key from a 32-byte seed (FIPS 204 KeyGen_internal)" {
    cat <<EOF > seed.json
{"seed": "9b328b2f08dc2bcc3be18d7e261a39142afe6fb4bf1d0e7aac852a4be79d220a"}
EOF
    cat <<EOF | zexe seed_keygen.zen seed.json
Scenario qp
Given I have a 'hex' named 'seed'
When I create the mldsa87 key with seed 'seed'
and I create the mldsa87 public key
and I create the hash of 'mldsa87 public key'
Then print the 'hash' as 'hex'
EOF
    save_output seed_keygen.json
    assert_output '{"hash":"16c5af8778b96669f3944ef454a096f79f49657ca37ffe98e9321f9e7fc93747"}'
}

@test "ML-DSA-87 deterministic signature with a context" {
    cat <<EOF > det.json
{"seed": "9b328b2f08dc2bcc3be18d7e261a39142afe6fb4bf1d0e7aac852a4be79d220a", "message": "70726f73756d652074776f206c6f636b73", "ctx": "70726f73756d652f6365722d726f6f742f7631"}
EOF
    cat <<EOF | zexe det_sign.zen det.json
Scenario qp
Given I have a 'hex' named 'seed'
and I have a 'hex' named 'message'
and I have a 'hex' named 'ctx'
When I create the mldsa87 key with seed 'seed'
and I create the mldsa87 public key
and I create the mldsa87 signature of 'message'
and I verify 'message' has a mldsa87 signature in 'mldsa87 signature' by 'mldsa87 public key'
and I create the hash of 'mldsa87 signature'
Then print the 'hash' as 'hex'
EOF
    save_output det_sign.json
    assert_output '{"hash":"3fe476de5325a46bcb89f21c33fdeb675dc98913bbabfa0f94ea6ba2f90bfcaf"}'
}

@test "ML-DSA-87 signature does not verify under another context" {
    cat <<EOF > det_wrong.json
{"seed": "9b328b2f08dc2bcc3be18d7e261a39142afe6fb4bf1d0e7aac852a4be79d220a", "message": "70726f73756d652074776f206c6f636b73", "ctx": "70726f73756d652f6365722d6f702f7631", "signature": "24c0274442b02ecd5afe06691579ad1aaf74dd82e17df05c91bf06e1fbf9f70b8df16b361a553e64176cb714a09c405524e3141aea96edc7e8d03bee5bcc91c9c3384775fc5b4d8814371f9fd8e28c72faa2ba8394d3e8a6323396f7d35352bea070642749062468ef6e8fac18930b332f53aa458e2c61a2235e92d2e2a5f31f4922106d27e36579427799a92bb42024dd86d717f8dcc5e8d6d80e9cde62ae7f0d6395fd0c867448c066dafeca19a8f78c989f78f4cbc5d58afa249365d8a4f974e1e4e99330ddc0b59371596653ee0e8a01efe53c80cb84c6934e3f9ee42c5d02ed2271acd96fd7e8bfde9b941246ec7bce16689280405df988ba5984ad1f3395ef7717bfec48b13f2e834b72174de046946063905426fb1b265ce713e7cafb0daaa8b0238999699e655dd0b6120fe553a603a6cc036e8a1160a3f5365ebf46402a4a6ea75c7100edb2047163efb85132dc82a202a86aca3b644828cc8e5a00b7d66e75db6ebada2e0c1f66e35d87b796236b71e6e4b2002b6dfd4aa44ee6259f9545cb719ecd2d62c8f102a8291c3f8d0543526df23eab337bd7d825a1cb6d75d79d1b3ef37093aa64e6ee4010490bb55dfb69b8fcef1e1e4f2097a225312e459e1e7a3efd59f187fcf1b2d9c1857ef1d85d05e52959c847feea67c0403085c5a568072e427c9a67f5b203a0be97baa984cf4d8bd090f12cceec22a1cd020f614278ee4ed48ee683d7c908f49e5ea119c3b36bd5c5196821788404b548043bbb8a285807fb78e7c142b71c6e10346e9b2d149777d9bfc008196bb81391b4f8b8d740edfc61440f7deace8f4eef2556cd291de30833250514407c7b6bc871a523c0ca2c8a6a257ec82dcbc3d62649114a45e168e9c946c2523534d18e93f54fafe36fd5f92ad8a4d28f000232bcfbc68953101ee9643807928fef037b1839a7ea21d4269e9d842fb3c28be8db5176319f039a332f3e562e265e5f67481f4eae4a3661951ab71c9bced25bb7ce1e715ceafcded44c8987b86a4e3b23f3f93629b624f83c217d26dbd9db1c9dfdac0f39682c22ef4e2ae3aff85d5f5921b41594f8d81189b942eae4793457d36edcf44c14db1e49a0ab63c1b72442ef837b19200c7f91dd2737bc7e8075d2d080b321a8b751bd3b9015adf1473d956387494e239d47747ce8f042e2faa4bb76316b24e928b04921aa65737076900e0e5a94e73bcc20fea14cc31bdb606674e1180e903ec1edc687beccf4b7a7110d8308d7c011acba38c81b88b489c77379a74b56dccb7382cf129aa1bb89a04f64f14034f1b674bd1bb53fc3bdf9085aff9b5ede22858973dc1589a214cdbda1468f6ff016c41ddac9475a8fa42ef692fc52d11521fc4a3853db0110685f99fd0216cd115dd800eb8376bec96b4d057185b93888dd4d4553f6970deeee5750356e773b3a40910b41548fb19b46e85b419b5310a59eec553ade67d3a7480ee0950aa2cbb7c3bd6f8977bbcc7e1809e6e680a6fd53099c1de7be1426975fa50543d4a422617b4eaf10813f11be456c1041a189806f135ee72bef8456586567a5b905ce5216d55c6210d28581e32120468693b3581d0564c535d53631a66e6936226c17b5cc8bcc7d3b3633ddb3d57ccb2bcaa91464d443fcbc3c62156ab145dea1eee70f0a32fbaa4515e4bcff4317245396667e6f313b449f0f5327887d24be018069e315ebb9852237ec3556ba1a3a995e77235bd45c64a37cc2b98fb15f71449df71316dadc03315f0a450c7370449c5363245596da23667e42610afaacac8feaa60d9d8a826fb4bed89096ac89cff342c3a9ffb6b45c4f8d932e32601446d9f22ec8ebc6bfe5bb1ad1a18f647539b9f3ef7cc42b831a84b5c52f7a06aa52b199f518b235c5ba5b2d66494c931e7ecc9c8665a8d6ea585538690b123f32cbc6eba1e41d1bd23978c26fd6fd94e67cf3d49ebc06bf1666e8b858da6ec020c0ff3c56b28d6ce40f9c88ca88586ccc37995e6016ee612bf6ae375bdfb635ca4ee90a5c3fed910fbcb949238416d021065f27dae2f0fe3f64f48b9f61eb45aaa9961078ed2cb0c05fd4f0a0d3474bee8e006d371db5118ad6f5308bfcc2e959f725ed0db757f7b0ca93511b34528952aada6ec690dd0e0bba3066c10e21cde066958ec883c1b585077d2843fcb7efd3a8256df36474b8157625abce28f40947dc1d7b47ff229fb31d29971379fd926aa0eb1b46977a090a3145d060cddd21f074c6eb41048334435de4a5315629fe6364a0171f8436bda56489318aa732d4beb32f8f8b8131ae5556ad8d9cdda00b1cb43076b8d49a357cd04a9f162d4628f9dbf0263d74524ae90a4e31d815d3ccf6bc0bd1e3b320e00dc5b4e8c30302d30878e8122c9271aa286384acb4f00106f54bd3b5735cde9d80396ad962b5c45918068d43a5fa6c9762b78f3fe0c3d34930197cdd746ec2f8c0740710160902aff54078b04aadd501c9898c54bdef39d61a568dbfc8f7bd62d8015733d5847d9ed69812d2c82e8547407b01667065bfd6ac022dcd2d89c40f9ccdecb06d63f0807337dbc00f4d05c18fa1447ef9b40b9c35ac0ac5c5fb088614cfbc39136f6782cd2cbb2202f9182ca444ef5c877ffe8440b1af0a815d004119ce368848381ede6194a41e9929eadda6f271b6ebc8552ca77692ca650a87e97f4f04e2afa6b0879c1f3c80d63cea605b59b59e334983545ae5eaa016c43c409cfc9ad67a36ae6068afcb59208e2920bfc57b27eccdca8aa1a84625444688817667fe07408acfea3446f9ad9244640b8dbda161a0ba41e7d9c3606131e25458d08579227f6cebd9f80e3e855436da20746f4c036ce40902e382ec0c64c208edc5cd9af1e39cd57fd919b2659afa333f8f4bc6cef0b608a79e3fc3254cc9b8a512fbfa0f3b3383055a86c5286b8c7e5c248c4b6de3fc7670260ce772cc41dfa114ffaa53d58dac62038e542d7475639876bbe54d10e26d2c7bbb534de946a1cabbc95c48aa75cfb6a9968485737889fc1bb9f7e02f71978add8ed3dc85a14305e32e5dc61f2659b6dca6071ecb8637ed6eea680ff42eb190f0a261dadf7bfebd45b0adfe10e74f3b8555843583800e58538ee16be81a8005eed1c48d2353402f8483cc494cdc4c8fd834c31c80a1f403b0fdcc77469129416082e4987b9b156fa3f15a7f93c0a3ff7d12e5be31c1de01b02b6fabedf13714ea6c2f1e4521ee7f58b8593cbc72fb955bf1dd1a94fbcc386ca6705992a1399a8a1f9486b74abbcec80cdd448b4f3bd20c2d6a942da820d8b37efc1071c06a2cbdfad29aca61ef8efe8a3af0972719a785ab3cfe75ad72f81521521eef8b2c243388125d738516260fe6da23f71234479c891a80da95415411576092e6a23db58f9aa8360c49fb650db6df5fbc5aa0bb0b76c2a0450038e2e738c538e5813095562ac67136eae89cd056d8e0c5a55e22008c03600d16eca6cd1c34989d776bca32ea27954aa30fdebb30d1d198bddc518d42cb251bd2f7ea031e006194df2c3cab969202810cc24c8b840708cae888086892e79cb2526ceb9df281774d161cfc370a6c6af69f2e7468853525d7a01440947145ebaed3c0ff12c3415d42f4da3fe0ad1189bc3079f970e43fbf01cfbaa2c96af33863b68de4d00a2be645c3d5946af300f4a5dc0a2a48bf1a15fc3d8ca3ab40ef16bd96d4f1c81be2e91204fadab0fd6131ea26411781a8a9c08d031abdbd5bcdcb7edd8bd0e891c02bcf207cbeb61e8fa1ae8e37e5edf61857d8c89744ec1ff2a49983df4c9347f094a14db28e3a4a13c51abce5f0284835c2579609bd777826279c504114f98a272dfd8873bb05a399027cd3f4c7b9569eb232573314804da68a84ad267fec6105110ad3167158c8fc8fa3a0226a2ee5117cd91cec4c31af16d179514ab76d5a9aa06e30c5e29821e8d8585efc3f54730924dff698ec0c01f51d613a82f69724f17c1f96380758583bbbac0ba3d2b1af2ea8682d64c8018804d0c6148135f7b5ca9db54a56ad3cbbcac2236be80ec3e575e1ef45cdf36bf39bc9f26a3f006f4000992da40d1b3e893df6c5ca0671c5c6e84fe0996835f5067bcf9a288741475653a247eacf717c9d8b8da8370e9ccc38f3e0bca1d1697bc7763c98a9fca09a2b69f50b497f6fac544009c3e037cd7ef63903d8e96bbb9b66bae02feaebeeeec8815a76bd634d7b311eb2aeb936ae11c32effd0395b9b52724a2f6d87f050d32baa737389aae6099e35d0292d0b118e1df4aeb839ab0b5c0f681c36ec6dbbc2aeeeef59fc340ebb7a4dda92af5ae791922997bd7405e3243d6c850dd4f72411c11bbd1ca6ede16d6e9a35239a4e7da40b147325032ddc3b4e3487048692982cf369a315d56ffc298a458128e0178eb49d7386a0c09d2e1a6691dc573f1090c5ea633ab26ef2a16185df39cb48fc5e09892bb9c47d238831278b158263774d988b51ec48981039b2df9293ae9ab69db8001aa70cd2d2365b0e47e422b0f286f3fe6d6a6429879b9b2a3e205bae446f0a053daba3a298234b4714565d9f2271c925b367e0a24f9581ba58471dc2f430a1eff9012d144785440dc806b9718194445e67141e12c2cfeddf6977e06180afc72c2021f34056163ca6d06430348579436a6afcc743b461ed7eb13d5b395d26fc1c110a7d94ea9b8e4a9b51a4cc414b04bba344400e5894a3e349ddb104886f2bb9eff5949243e1a06475d1403a38cee141eba458009584762dd3ce822467f72ebcb411d64fe8a74f94ab95ae57673cef5f6278ee9ed5c73eee773c66963f8e4aab711a29a1715a9abcaa5c50185e6e2c7dc1aa26d1d9b063ad8bb1208c33755ce614bc1034b28b0046a8cd6bcb419439f00b0cc83abad594dba91adcda65c9085fab414a006b59d764e63129cc212511747ea7ca4e12a16046b104c4d400b1a7e254c2e3c30f9d654281284fa92ba3145e3e659b43cad7848ec57476334370b8173669393161617e16def7d0f36e6469268da372dec17b3322ffcf3ce753292213690261e67aed85393ba927d37812acd501c52c4dad137fcce702b6be807ff847928e47e6422a1a25dd3bbbf7a8fbba1413f499461b541e55877e48a8ba7dc9495cd04df74a249f841abde7cfe642ee3df2732d662e66d648b8625df583f86f829bf84978d34ac21fcf908a9a3639218c4d7ed2bc980141b3fc1a5109c1a3432af9bb4e58ed23a0ad95fbbb1085495ce6e31d3fc7e52e158ed4138d06cc7de00a3ec20f8340a14bed0eb1a016e73beca47a0835134c46e4af4e4c925dc4e6c3efc7d3dee6fe288a441a3fa7607afc73769fbf774e01cc4beeae51def4be57be96b8ba149e110e12a6b5893b8ba8b73ef1d7a33dbe4838971293112d26c6effdb49e741179fbacc1fd7fd4fb0b1786c4020ac05dc3475ee968621b7a351a985ec131a6e0343f699e5c1591e2a93a89c68436f09c418ca47adbc47606b722c7fb54df417479a32a167298b7fc87ad7c3fa4b5aeff38b19f94aa22358f92ec3f45864ef2a22300cd422483a90c60ff5d33895f44ba32c6745caadd9c3845df00dcbf42e42a0f01e202c2ad9560fa2b8fe2f597839f6fdfb684a13153d3409873d67c465098e71962d9f2476e2b8311097d5a6e3090d7afd3eb53cb38f05b912c9d74d72659ee6e7e753dfa242bf0f1ddc15481e6a4b1a8343fecdf2c2e5b5b88c377e75ce193dffd07b6079654801ed35ac60b7d362131804be95ac4650e10af46f884a269fe55ba9256c70cd9cf8ed8be7aeddae72ce81400815fe253464d8b357fb31301892c59982cd43cd6972269f712ccd0e6ebd1e22c0371b0d9d72c7f31b826b52c76cfd8bd7fafc96158472418093f330694e5b8f90686e2d7797fc8594a9186a222fafe8c10691b35b1d94e0ccd1252c82f33f3cb0bb1bbc5ae1e7248948c846f63576364984dd0cb836d49f2b82ffc5663e27422dd760b93aad0eebe2364152c239c0500d4b98538925cd2dc441d0fb33b7bc89e2026be07c165b714e580344bd97926abd7aa0d2301d37e7ca6c96ace9030ca35cc04224ec5fb687d12ef4b16ae5ac58dd1903d16fd175174745d7ee4a08978b163a3f92f1e25c5dfdf8874e263e34d91e9c5fa582c21ff67fe22cd32f11cf094ea077649c5e3bb13b4429392be105aa954f4bcda3c829edd703f481d91b39af612d1f5eeb48ab0d898dc99069583385e7ad09643f77435ec726f880e9323e8bb3d273e236dd7d4c0d19f6a4fa9b2f4f3810198ab6b62ced7ce9c8e90c2b641fbf9398d202b5f5e1de85035e32102e5979a9df0b2dd04366b38227d70ab1289dd4faa2ab72e167e0f4e82f0c815e3daf2c158ece88270e7ec70a73cbfcdb7014afd5c17222076bc89ed0ec7e24741e6301d3276e04bddd3501a2a8091a3589fa4c9e60105112b7f8485dc0f112b2c9198b6d21222364250729ebed5ee233c498e9fa6b1b4d2dbe80824257191a80205243865bee3000000000000000000000000000000050a121a242f353c"}
EOF
    cat <<EOF > wrong_ctx.zen
Scenario qp
Given I have a 'hex' named 'seed'
and I have a 'hex' named 'message'
and I have a 'hex' named 'ctx'
and I have a 'hex' named 'signature'
When I create the mldsa87 key with seed 'seed'
and I create the mldsa87 public key
and I verify 'message' has a mldsa87 signature in 'signature' by 'mldsa87 public key'
Then print the string 'should not happen'
EOF
    run $ZENROOM_EXECUTABLE -z -a det_wrong.json wrong_ctx.zen
    assert_failure
    assert_line --partial 'The mldsa87 signature by mldsa87_public_key is not authentic'
}

@test "ML-DSA-87 key from the HKDF seed of a CER root derivation" {
    cat <<EOF > derive.json
{"seed": "9b328b2f08dc2bcc3be18d7e261a39142afe6fb4bf1d0e7aac852a4be79d220a"}
EOF
    cat <<EOF | zexe derive87.zen derive.json
Scenario qp
Given I have a 'hex' named 'seed'
When I create the mldsa87 key with seed 'seed'
and I create the mldsa87 public key
and I create the hash of 'mldsa87 public key'
Then print the 'hash' as 'hex'
EOF
    save_output derive87.json
    assert_output '{"hash":"16c5af8778b96669f3944ef454a096f79f49657ca37ffe98e9321f9e7fc93747"}'
}
