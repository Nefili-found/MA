#!/usr/bin/env bash
set +e
cd /mnt/c/Users/22412/Doubao/chats/2026-11-20/new-chat/MA/Framework
. .venv/bin/activate
for t in test_p2_framework test_signal_plugins test_tool_loop_runtime test_injection_check; do
  echo "=== $t ==="
  python "tests/$t.py"
  echo "rc=$?"
done
echo "=== pytest test_merge_integration ==="
python -m pytest tests/test_merge_integration.py -q
echo "=== test_dynamic_check (module script) ==="
python tests/test_dynamic_check.py
echo "=== pytest detection/repair metrics + symbolic ==="
python -m pytest tests/test_eval_detection.py tests/test_repair_metrics.py tests/test_symbolic_check.py -q
