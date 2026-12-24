#!/usr/bin/env bash
# ATP Level 2 Conformance Test (extends Level 1)
# Usage: ./level2.sh https://api.oa2a.org

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# lib.sh's setup checks run before Level 1, so a setup error is printed once and
# exits SETUP_ERROR before any test runs; a missing authority URL exits
# USAGE_ERROR here, before Level 1 too.
# shellcheck source=lib.sh
. "$SCRIPT_DIR/lib.sh"
require_authority_url "${1:-}"
BASE_URL="$1"

# Run Level 1 first
"$SCRIPT_DIR/level1.sh" "$BASE_URL"
L1_RESULT=$?

echo ""
echo "=== Level 2: Auditable Trust ==="

LOG=""
STH=""

# T2.1: The transparency log answers at the path the discovery document declares
# as endpoints.transparencyLog. As in level1.sh, every request goes through
# fetch (lib.sh).
fetch DISCOVERY "$BASE_URL/.well-known/atp" &&
  endpoint_path LOG_PATH "$DISCOVERY" transparencyLog &&
  fetch LOG "$(with_query "$BASE_URL$LOG_PATH" limit=5)" &&
  check "$LOG" '{"body is a JSON array or object": (type == "array" or type == "object")}'
test_case "Transparency log endpoint returns data" "$?"

# T2.2: Log entries (a bare array or an object's entries) have required fields
check "$LOG" '(if type == "array" then . elif type == "object" then .entries else null end) as $entries
  | ($entries | type == "array") as $listed
  | {
      "at least one entry": ($listed and ($entries | length > 0)),
      "every entry has an integer logIndex >= 0":
        ($listed and ($entries | all(.[]; type == "object" and (.logIndex | type_ok("integer") and . >= 0)))),
      "every entry has an RFC 3339 timestamp":
        ($listed and ($entries | all(.[]; type == "object" and (.timestamp | is_time)))),
      "every entry has an entryType":
        ($listed and ($entries | all(.[]; type == "object" and (.entryType | type == "string" and length > 0))))
    }'
test_case "Log entries have structure" "$?"

# T2.3: Revocations endpoint returns a Section 8.1 response that matches the schema
fetch REV "$BASE_URL/api/v1/trust/revocations?since=2026-01-01T00:00:00Z" &&
  check "$REV" 'body_ok($revocation_schema; "revocation-list-v1")'
test_case "Revocations endpoint returns data" "$?"

# T2.4: The signed tree head at endpoints.transparencySth matches the schema
# (Section 5.6). It is the checkpoint T2.5 and T2.6 ask for proofs against.
endpoint_path STH_PATH "$DISCOVERY" transparencySth &&
  fetch STH "$BASE_URL$STH_PATH" &&
  check "$STH" 'body_ok($tree_head_schema; "signed-tree-head-v1")'
STH_RESULT=$?
test_case "Signed tree head matches its schema" "$STH_RESULT"
TREE_SIZE=0
[ "$STH_RESULT" = 0 ] && TREE_SIZE=$(field "$STH" '.treeSize | floor | tostring')

# T2.5: The inclusion proof of a logged entry matches the schema (Section 5.4)
# and is about that entry and the checkpoint's tree. The entry is the first one
# T2.1 listed that the checkpoint covers, or else the last one it covers: a log
# can list entries it has not yet put under a tree head. Section 5.4 gives the
# path when discovery declares none, and writes {logIndex} where the Section 7.1
# example writes {index}.
if [ "$STH_RESULT" != 0 ]; then
  unmet "no signed tree head to ask for a proof against"
elif [ "$TREE_SIZE" = 0 ]; then
  unmet "the signed tree head covers no entry"
elif endpoint_path INCLUSION_PATH "$DISCOVERY" transparencyProof '/api/v1/transparency/proof/{logIndex}'; then
  LOG_INDEX=$(field "$LOG" "first((if type == \"array\" then . else .entries end) | .[] | objects | .logIndex
    | numbers | select(. >= 0 and . == floor and . < $TREE_SIZE)) | floor | tostring")
  LOG_INDEX=${LOG_INDEX:-$(field "$STH" '.treeSize | floor - 1 | tostring')}
  REQUEST_PATH=${INCLUSION_PATH//\{index\}/$LOG_INDEX}
  REQUEST_PATH=${REQUEST_PATH//\{logIndex\}/$LOG_INDEX}
  if [ "$REQUEST_PATH" = "$INCLUSION_PATH" ]; then
    unmet "endpoints.transparencyProof has no {index}"
  else
    fetch INCLUSION "$BASE_URL$REQUEST_PATH" &&
      check "$INCLUSION" 'body_ok($inclusion_schema | embed($tree_head_schema); "inclusion-proof-v1") + {
          "logIndex is the requested index": holds(.logIndex == $index),
          "signedTreeHead covers logIndex": holds(.signedTreeHead.treeSize > $index),
          "signedTreeHead has the rootHash of the published tree head when it has its treeSize":
            holds(.signedTreeHead | .treeSize != $sth.treeSize or .rootHash == $sth.rootHash)
        }' --argjson index "$LOG_INDEX" --argjson sth "$STH"
  fi
else
  # endpoint_path gave the reason; without this branch the if would succeed.
  false
fi
test_case "Inclusion proof matches its schema and the tree head" "$?"

# T2.6: The consistency proof from half the checkpoint's size to the checkpoint
# matches the schema (Section 5.5) and is about those two trees. Section 5.5
# gives the path when discovery declares no endpoints.transparencyConsistency.
FROM_SIZE=""
[ "$STH_RESULT" = 0 ] && FROM_SIZE=$(field "$STH" '.treeSize | select(. >= 2) | . / 2 | floor | tostring')
if [ "$STH_RESULT" != 0 ]; then
  unmet "no signed tree head to ask for a proof against"
elif [ -z "$FROM_SIZE" ]; then
  unmet "the signed tree head covers fewer than two entries"
else
  endpoint_path CONSISTENCY_PATH "$DISCOVERY" transparencyConsistency /api/v1/transparency/consistency &&
    fetch CONSISTENCY "$(with_query "$BASE_URL$CONSISTENCY_PATH" "from=$FROM_SIZE&to=$TREE_SIZE")" &&
    check "$CONSISTENCY" 'body_ok($consistency_schema | embed($tree_head_schema); "consistency-proof-v1") + {
        "fromSize and toSize are the requested sizes": holds(.fromSize == $from and .toSize == $sth.treeSize),
        "each tree head has the treeSize of its side":
          holds(.fromSignedTreeHead.treeSize == .fromSize and .toSignedTreeHead.treeSize == .toSize),
        "toSignedTreeHead has the rootHash of the published tree head":
          holds(.toSignedTreeHead.rootHash == $sth.rootHash)
      }' --argjson from "$FROM_SIZE" --argjson sth "$STH"
fi
test_case "Consistency proof matches its schema and the tree head" "$?"

echo ""
echo "=== Level 2 Results: $PASS passed, $FAIL failed ==="
TOTAL_FAIL=$((L1_RESULT + FAIL))
exit $TOTAL_FAIL
