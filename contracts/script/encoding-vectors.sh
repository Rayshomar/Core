#!/usr/bin/env bash
# Generates test-vectors/encodings.json: the bytes and hashes of data formats §3-5 ([DF-17], [DF-07],
# [DF-05]), computed with Foundry's `cast abi-encode` / `cast keccak` only, so they are independent of
# the Rust code. `cast` encodes the nested ElectionConfig tuple itself, so no forge script is needed.
# Needs cast and jq. Usage, from the repo root: contracts/script/encoding-vectors.sh [OUT]
set -euo pipefail

out=${1:-test-vectors/encodings.json}

enc() { cast abi-encode "$@"; }
kec() { cast keccak "$1"; }
# Deterministic 32-byte filler values, named by what they stand for.
fill() { kec "rayshomar/vectors/$1"; }
# JSON form of a decimal integer: a string above 2^64 - 1, since serde_json reads numbers only up to u64.
num() {
  if [ ${#1} -gt 20 ] || { [ ${#1} -eq 20 ] && [[ $1 > 18446744073709551615 ]]; }; then
    printf '"%s"' "$1"
  else
    printf %s "$1"
  fi
}
# Marks a case (JSON on stdin) as a single-field variation of case BASE of its section: only FIELD
# differs, and both suites check that the two encode differently ([DF-17]).
vary() { jq -c --arg b "$1" --arg f "$2" '. + {differs_from: $b, field: $f}'; }

# --- Shared inputs ------------------------------------------------------------------------------
core_instance_id=$(fill core-instance)
election_id=0x0192f4a87b3c7d2e8f1a3b4c5d6e7f80 # UUID v7 0192f4a8-7b3c-7d2e-8f1a-3b4c5d6e7f80
attempt_uuid=0192f4a9-0c11-7a42-9b03-5e6f7a8b9c0d
attempt_id=0x${attempt_uuid//-/}
# No-chain board ID: address(uint160(uint128(attempt_id))), four zero bytes then the UUID's 16 bytes.
board_id=0x00000000${attempt_id#0x}
bbsc=0x5fbdb2315678afecb367f032d93f642f64180aa3
chain_id=8453
p256_x=$(fill p256-x)
p256_y=$(fill p256-y)
p256=0x${p256_x#0x}${p256_y#0x}         # P-256 x‖y, 64 bytes
secp256k1=0x70997970c51812dc3a010c7d01b50e0d17dc79c8 # secp256k1 SPK address, 20 bytes
eoa=0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc       # EOA, 20 bytes
leaf=$(fill eligibility-leaf)

# --- reg_msg --------------------------------------------------------------------------------------
reg_sig="f(string,bytes32,bytes16,uint32,string,uint8,bytes)"
reg_tag=rayshomar/register/v1

# [cid=…] [eid=…] reg NAME ATTEMPT_NO EXTERNAL_ID KIND CREDENTIAL [packed]
reg() {
  local e h p=null core_instance_id=${cid:-$core_instance_id} election_id=${eid:-$election_id}
  e=$(enc "$reg_sig" "$reg_tag" "$core_instance_id" "$election_id" "$2" "$3" "$4" "$5")
  h=$(kec "$e")
  if [ "${6:-}" = packed ]; then
    # The old packed form of BA-18, with a 4-byte attempt_no, for the collision pair.
    p=\"$(kec "$(enc --packed "$reg_sig" "$reg_tag" "$core_instance_id" "$election_id" "$2" "$3" "$4" "$5")")\"
  fi
  jq -nc --arg name "$1" --arg cid "$core_instance_id" --arg eid "$election_id" --argjson an "$2" \
    --arg ext "$3" --argjson kind "$4" --arg cred "$5" --arg e "$e" --arg h "$h" --argjson p "$p" \
    '{name: $name, core_instance_id: $cid, election_id: $eid, attempt_no: $an, external_id: $ext,
      kind: $kind, credential: $cred, encoded: $e, hash: $h}
     + (if $p == null then {} else {packed_hash: $p} end)'
}

ext128=$(printf '0123456789abcdef%.0s' 1 2 3 4 5 6 7 8) # 128 characters
utf8='رای‌دهنده-۴۲'                                        # Persian, with a zero-width non-joiner
# Collision pair: equal bytes under the old packed form, different under abi.encode.
coll_a=0x02${p256_x:2:62}${p256_y#0x} # 64 bytes, first byte 0x02
coll_b=0x${coll_a:4}                  # the same bytes without the first one: 63 bytes

# These are encoding vectors: ExternalId accepts neither the empty nor the UTF-8 external ID ([DF-18]).
reg_cases=(
  "$(reg kind1_p256 1 voter-0001 1 "$p256")"
  "$(reg kind2_secp256k1 2 authority-01 2 "$secp256k1")"
  "$(reg kind3_eoa 1 voter-0002 3 "$eoa")"
  "$(reg empty_external_id 1 "" 3 "$eoa")"
  "$(reg external_id_128_chars 1 "$ext128" 1 "$p256")"
  "$(reg external_id_utf8 1 "$utf8" 2 "$secp256k1")"
  "$(reg packed_collision_a 1 voter-7 1 "$coll_a" packed)"
  "$(reg packed_collision_b 1 $'voter-7\x01' 2 "$coll_b" packed)"
  # Single-field variations of kind1_p256 ([DF-17], [EL-04]); attempt_no is also the 2^32 - 1 boundary.
  "$(cid=$(fill core-instance-2) reg core_instance_id_only 1 voter-0001 1 "$p256" | vary kind1_p256 core_instance_id)"
  "$(eid=0x0192f4a87b3c7d2e8f1a3b4c5d6e7f81 reg election_id_only 1 voter-0001 1 "$p256" | vary kind1_p256 election_id)"
  "$(reg attempt_no_max 4294967295 voter-0001 1 "$p256" | vary kind1_p256 attempt_no)"
  "$(reg external_id_only 1 voter-0002 1 "$p256" | vary kind1_p256 external_id)"
  "$(reg kind_only 1 voter-0001 2 "$p256" | vary kind1_p256 kind)"
  "$(reg credential_only 1 voter-0001 1 "0x${p256_y#0x}${p256_x#0x}" | vary kind1_p256 credential)"
)

# --- Ballot metadata (bytes, not hashed) and session_id ------------------------------------------
meta() { # NAME CHAIN_ID BBSC [ELIGIBILITY_LEAF]
  local e l=${4:-$leaf}
  e=$(enc "f(string,uint256,address,bytes32)" rayshomar/ballot/v1 "$2" "$3" "$l")
  jq -nc --arg name "$1" --argjson c "$(num "$2")" --arg b "$3" --arg l "$l" --arg e "$e" \
    '{name: $name, chain_id: $c, bbsc: $b, eligibility_leaf: $l, encoded: $e}'
}
sess() {
  local e
  e=$(enc "f(string,uint256,address)" rayshomar/dkg/v1 "$2" "$3")
  jq -nc --arg name "$1" --argjson c "$(num "$2")" --arg b "$3" --arg e "$e" --arg h "$(kec "$e")" \
    '{name: $name, chain_id: $c, bbsc: $b, encoded: $e, hash: $h}'
}
chain_2_64=18446744073709551616 # truncated to 64 bits it would be 0, the no-chain chain ID
meta_cases=(
  "$(meta on_chain "$chain_id" "$bbsc")"
  "$(meta no_chain 0 "$board_id")"
  # Single-field variations of on_chain ([DF-17], [SM-03]); chain_id is also the 2^64 boundary.
  "$(meta chain_id_2_64 "$chain_2_64" "$bbsc" | vary on_chain chain_id)"
  "$(meta bbsc_only "$chain_id" "$board_id" | vary on_chain bbsc)"
  "$(meta eligibility_leaf_only "$chain_id" "$bbsc" "$(fill eligibility-leaf-2)" | vary on_chain eligibility_leaf)"
)
sess_cases=(
  "$(sess on_chain "$chain_id" "$bbsc")"
  "$(sess no_chain 0 "$board_id")"
  "$(sess chain_id_2_64 "$chain_2_64" "$bbsc" | vary on_chain chain_id)"
  "$(sess bbsc_only "$chain_id" "$board_id" | vary on_chain bbsc)"
)

# --- No-chain ballot signature hash ([DF-20], ADR-0070): untagged, over the no-chain metadata ------
nochain_meta=$(jq -r .encoded <<<"${meta_cases[1]}")
payload_hash=$(fill ballot-payload)
nochain_sig_e=$(enc "f(bytes,bytes32)" "$nochain_meta" "$payload_hash")
nochain_sig=$(jq -nc --arg m "$nochain_meta" --arg p "$payload_hash" --arg e "$nochain_sig_e" \
  --arg h "$(kec "$nochain_sig_e")" '{name: "no_chain", metadata: $m, payload_hash: $p, encoded: $e, hash: $h}')

# --- Board entries: a chain of two ----------------------------------------------------------------
board() {
  local e
  e=$(enc "f(string,uint64,bytes32,uint8,bytes,uint64)" rayshomar/board/v1 "$2" "$3" "$4" "$5" "$6")
  jq -nc --arg name "$1" --argjson s "$2" --arg p "$3" --argjson k "$4" --arg pl "$5" --argjson t "$6" \
    --arg e "$e" --arg h "$(kec "$e")" \
    '{name: $name, seq: $s, prev_hash: $p, kind: $k, payload: $pl, timestamp: $t, encoded: $e, hash: $h}'
}
zero32=0x0000000000000000000000000000000000000000000000000000000000000000
board0=$(board seq0_configuration 0 "$zero32" 1 "$(enc "f(bytes32,string)" "$(fill config-entry)" test-election)" 1790000000)
board1=$(board seq1_transition_empty_payload 1 "$(jq -r .hash <<<"$board0")" 9 0x 1790000060)
# Boundaries, not part of the chain above: seq and timestamp = 2^64 - 1.
u64_max=18446744073709551615
board_max_seq=$(board seq_max "$u64_max" "$(jq -r .hash <<<"$board1")" 2 "$(fill ballot-entry)" 1790000120)
board_max_time=$(board timestamp_max 2 "$(jq -r .hash <<<"$board1")" 2 "$(fill ballot-entry)" "$u64_max")

# --- Receipt and election reference ---------------------------------------------------------------
user_op_hash=$(fill user-op)
receipt_e=$(enc "f(string,bytes32,address,uint64)" rayshomar/receipt/v1 "$user_op_hash" "$bbsc" 1790000123)
receipt=$(jq -nc --arg u "$user_op_hash" --arg b "$bbsc" --arg e "$receipt_e" --arg h "$(kec "$receipt_e")" \
  '{name: "receipt", user_op_hash: $u, bbsc: $b, received_at: 1790000123, encoded: $e, hash: $h}')

eref() {
  local e
  e=$(enc "f(string,bytes32,bytes16,uint32)" rayshomar/election/v1 "$core_instance_id" "$election_id" "$2")
  jq -nc --arg name "$1" --arg cid "$core_instance_id" --arg eid "$election_id" --argjson an "$2" \
    --arg e "$e" --arg h "$(kec "$e")" \
    '{name: $name, core_instance_id: $cid, election_id: $eid, attempt_no: $an, encoded: $e, hash: $h}'
}
election_ref_1=$(jq -r .hash <<<"$(eref attempt_1 1)")

# --- BlobRef ([DF-05]) ----------------------------------------------------------------------------
blob_sig="f((uint8,bytes32,uint64,string))"
blob() { # [size_off=N] blob NAME STRATEGY URI REF_DATA DATA; size_off is added to the referenced size
  local h size e
  h=$(kec "$4")
  size=$(((${#4} - 2) / 2 + ${size_off:-0}))
  e=$(enc "$blob_sig" "($2,$h,$size,\"$3\")")
  jq -nc --arg name "$1" --argjson st "$2" --arg h "$h" --argjson sz "$size" --arg uri "$3" --arg e "$e" \
    --arg d "$5" --argjson m "$([ "$4" = "$5" ] && [ "${size_off:-0}" = 0 ] && echo true || echo false)" \
    '{name: $name, strategy: $st, hash: $h, size: $sz, uri: $uri, encoded: $e, data: $d, matches: $m}'
}
data=$(enc "f(string)" "rayshomar blob reference vector")
flipped=${data:0:-1}$(printf '%x' $((0x${data: -1} ^ 1))) # last bit flipped
truncated=${data:0:-2}                                     # last byte removed
ipfs=ipfs://bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy

# --- config_hash ([DF-07]): a full ElectionConfig, 3 parties, t = 2 -------------------------------
params_data=$(enc "f(string,(string[]))" single_choice/v1 "([Alice,Bob,Carol])")
params_hash=$(kec "$params_data")
params_size=$(((${#params_data} - 2) / 2))
d_sign=$(fill wasm/signing)
d_dkg=$(fill wasm/dkg)
d_enc=$(fill wasm/encryption)
d_dec=$(fill wasm/decryption)
operator=0x90f79bf6eb2c4f870365e785982e1f101e93b906
dsc=0x15d34aaf54267db7d7c367839aaf71a00a2c6a65
sac=0x9965507d1a55bcef2b9c8e8f3f3ec0e66c63a2c0
ver1=0x976ea74026e726554db657fa54763abd0c3a0aa9
ver2=0x14dc79964da2c08b23698b3d3cc7ca32193d9955
auth_leaf_1=$(fill authority-leaf-1)
auth_leaf_2=$(fill authority-leaf-2)
config_tuple="($election_ref_1,\"Board election 2026\",1790000000,1790086400,\"single_choice/v1\",\
(2,$params_hash,$params_size,\"\"),16,2,2,\"1\",\"1.8.0\",\"PARAM_MESSAGE_2_CARRY_2_KS_PBS\",\"insecure-dev/v1\",\
2,true,[(\"signing\",$d_sign),(\"dkg\",$d_dkg),(\"encryption\",$d_enc),(\"decryption\",$d_dec)],\
$operator,$dsc,[$sac],([$ver1,$ver2],2,1),3,(600,3600,3600,3600,3600),false)"
parties="[($auth_leaf_1,1,$p256),($auth_leaf_2,2,$secp256k1),($zero32,2,$operator)]"
cfg_sig="f(string,(bytes32,string,uint64,uint64,string,(uint8,bytes32,uint64,string),uint8,uint8,uint8,\
string,string,string,string,uint8,bool,(string,bytes32)[],address,address,address[],(address[],uint16,\
uint32),uint16,(uint32,uint32,uint32,uint32,uint32),bool),(bytes32,uint8,bytes)[],uint8)"
cfg_e=$(enc "$cfg_sig" rayshomar/config/v1 "$config_tuple" "$parties" 2)
config=$(jq -nc --arg er "$election_ref_1" --arg ph "$params_hash" --argjson ps "$params_size" \
  --arg ds "$d_sign" --arg dd "$d_dkg" --arg de "$d_enc" --arg dx "$d_dec" --arg op "$operator" \
  --arg dsc "$dsc" --arg sac "$sac" --arg v1 "$ver1" --arg v2 "$ver2" --arg pd "$params_data" \
  --arg l1 "$auth_leaf_1" --arg l2 "$auth_leaf_2" --arg p256 "$p256" --arg k1 "$secp256k1" \
  --arg z "$zero32" --arg e "$cfg_e" --arg h "$(kec "$cfg_e")" '{
  name: "three_parties_t2",
  config: {
    electionRef: $er, name: "Board election 2026", startTime: 1790000000, endTime: 1790086400,
    ballotTypeId: "single_choice/v1",
    ballotParams: {strategy: 2, hash: $ph, size: $ps, uri: ""},
    tallyWidth: 16, revotePolicy: 2, storageStrategy: 2, protocolVersion: "1", tfheVersion: "1.8.0",
    tfheParams: "PARAM_MESSAGE_2_CARRY_2_KS_PBS", backendId: "insecure-dev/v1", zkComputeLoad: 2,
    reportInvalid: true,
    wasmDigests: [{name: "signing", digest: $ds}, {name: "dkg", digest: $dd},
                  {name: "encryption", digest: $de}, {name: "decryption", digest: $dx}],
    coreOperator: $op, dsc: $dsc, sacs: [$sac],
    verifierPolicy: {verifiers: [$v1, $v2], q: 2, minCounted: 1},
    maxBallotsPerLeaf: 3,
    deadlines: {dkgRoundSecs: 600, verificationWindowSecs: 3600, attestationWindowSecs: 3600,
                decryptionWindowSecs: 3600, resultWindowSecs: 3600},
    chainPermissioned: false
  },
  ballot_params_data: $pd,
  parties: [{leaf: $l1, kind: 1, credential: $p256}, {leaf: $l2, kind: 2, credential: $k1},
            {leaf: $z, kind: 2, credential: $op}],
  t: 2, encoded: $e, hash: $h}')

# --- Assemble -------------------------------------------------------------------------------------
mkdir -p "$(dirname "$out")"
{
  printf '%s\n' "${reg_cases[@]}" | jq -s '{reg_msg: .}'
  printf '%s\n' "${meta_cases[@]}" | jq -s '{ballot_metadata: .}'
  printf '%s\n' "${sess_cases[@]}" | jq -s '{session_id: .}'
  jq -s '{board_entry: .}' <<<"$board0 $board1"
  jq -s '{receipt: .}' <<<"$receipt"
  jq -s '{election_ref: .}' <<<"$(eref attempt_1 1) $(eref attempt_2 2) \
    $(eref attempt_no_max 4294967295 | vary attempt_1 attempt_no)"
  jq -s '{config_hash: .}' <<<"$config"
  jq -nc --arg u "$attempt_uuid" --arg a "$attempt_id" --arg b "$board_id" \
    '{board_id: [{name: "uuid_v7", uuid: $u, attempt_id: $a, board_id: $b}]}'
  jq -s '{blob_ref: .}' <<<"$(blob calldata_match 1 "" "$data" "$data") \
    $(blob calldata_flipped_bit 1 "" "$data" "$flipped") \
    $(blob offchain_match 3 "$ipfs" "$data" "$data") \
    $(blob offchain_wrong_length 3 "$ipfs" "$data" "$truncated") \
    $(size_off=1 blob calldata_wrong_size 1 "" "$data" "$data")"
  jq -s '{board_entry_bounds: .}' <<<"$board_max_seq $board_max_time"
  jq -s '{no_chain_ballot_signature: .}' <<<"$nochain_sig"
} | jq -s --indent 2 'add | {"//": "Generated by contracts/script/encoding-vectors.sh with cast; do not edit."} + .' >"$out"
echo "wrote $out"
