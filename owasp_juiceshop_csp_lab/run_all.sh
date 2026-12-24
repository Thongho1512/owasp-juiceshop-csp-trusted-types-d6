#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
echo "============================================================================"
echo "  PIPELINE DUY NHAT 5 GIAI DOAN: CHUAN HOA - DO D0..D5 - CHON 1 D6 TOI UU"
echo "============================================================================"
echo ""

if [ -f ".venv/bin/activate" ]; then
    source .venv/bin/activate
fi

python3 run_pipeline.py "$@"

echo ""
echo "============================================================================"
echo "  HOAN TAT PIPELINE! Ket qua: d6_selection_trace.json & charts/"
echo "============================================================================"
