#!/bin/bash
cp /mnt/d/Projects/mcp-writ/tests/.local/live-policy.kdl /home/yuzame/live-policy.kdl
chmod 644 /home/yuzame/live-policy.kdl
BIN=/home/yuzame/mw-target/debug/mcp-writ
LOG=/home/yuzame/live.log
GW=$(ip route show default | awk "{print \$3}" | head -1)
POL=/home/yuzame/live-policy.kdl
echo "== live legs native-fs ==" > $LOG
timeout 60 $BIN namespaced-run --upstream "$GW" --audit-log /tmp/a1.jsonl --report /tmp/r1.json --policy "$POL" -- true >> $LOG 2>&1
echo "smoke rc=$?" >> $LOG
start=$(date +%s)
timeout 90 $BIN namespaced-run --upstream "$GW" --audit-log /tmp/a2.jsonl --report /tmp/r2.json --policy "$POL" -- sh -c "sleep 30 & exit 0" >> $LOG 2>&1
rc=$?
end=$(date +%s)
echo "descendant rc=$rc elapsed=$((end-start))s" >> $LOG
ps aux | grep "sleep 30" | grep -v grep >> $LOG 2>&1
echo "leftover rc=$? (1=clean)" >> $LOG
echo done-all >> $LOG