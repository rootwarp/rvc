#!/usr/bin/env bash
# Append the Trivy table to the job summary. The fence is one backtick longer
# than the longest backtick run in the report (minimum 3), so the report
# cannot close it. This stays out of the workflow run line: the fence awk
# holds quotes, backticks and a `$` after `(`, which check-locked refuses.

report="trivy-${TARGET}.txt"
{
  echo "### Trivy HIGH and CRITICAL findings (${TARGET})"
  echo
  if [ -f "$report" ]; then
    longest=$(awk '{ while (match($0, /`+/)) { if (RLENGTH > max) max = RLENGTH; $0 = substr($0, RSTART + RLENGTH) } } END { print max + 0 }' "$report")
    width=$(( longest + 1 > 3 ? longest + 1 : 3 ))
    fence=$(printf "%${width}s" '' | tr ' ' '`')
    printf '%s\n' "$fence"
    cat "$report"
    printf '%s\n' "$fence"
  else
    echo "Trivy table report was not written."
  fi
} >> "$GITHUB_STEP_SUMMARY"
