ps aux | grep rustc | grep -v grep | wc -l
echo ---
ls /home/yuzame/mw-target/debug/deps/ | wc -l
echo ---
tail -c 2000 /home/yuzame/test-run.log