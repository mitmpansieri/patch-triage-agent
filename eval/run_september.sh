#!/bin/zsh
# Full September 2026 evaluation (2026-12-05). Resumable: re-running skips mornings whose brief exists.
# Every run is a locked-down `claude -p` from agent_run/ (see eval/replay.py). One budget: $40 across all names.
set -u
cd "$(dirname "$0")/.."
PY=.venv/bin/python
MODEL=claude-opus-5-5          # = the CLI default used by the pilot and injection runs
ALL=(sept consistency_0910 consistency_0917 consistency_0923)
CAP=(--cap-usd 40 --cap-includes ${ALL[@]})
# 1. all 22 weekdays, one sequence (watch list and "since the last brief" carry over, as in real use)
$PY eval/replay.py --name sept --from 2026-09-01 --to 2026-09-30 --model $MODEL --budget 3 ${CAP[@]} || exit 1
# 2. consistency: 3 clean mornings (not tuned, not injection) x 2 more runs, each in a fresh state folder
for d in 0910 0917 0923; do
  $PY eval/replay.py --name consistency_$d --dates 2026-09-${d:2:2} --repeats 2 --model $MODEL --budget 3 ${CAP[@]} || exit 1
done
echo "ALL DONE"
