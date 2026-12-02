#!/bin/bash
# Linux Permission Auditor (Hardened Edition)
# Quotes paths safely, stays on single filesystem (-xdev), and counts all checks

set -u
SCAN_DIR="${1:-$HOME}"

echo "======================================"
echo "  LINUX PERMISSION SECURITY AUDIT"
echo "======================================"
echo "Date: $(date '+%Y-%m-%d %H:%M:%S %Z')"
echo "Scanning Folder: $SCAN_DIR"
echo "--------------------------------------"
echo ""

echo "[1] DANGEROUS FILES - Permission 777"
echo "    (Anyone can read, write, execute)"
echo "--------------------------------------"
find "$SCAN_DIR" -xdev -type f -perm 0777 2>/dev/null | head -n 20
COUNT777=$(find "$SCAN_DIR" -xdev -type f -perm 0777 2>/dev/null | wc -l | tr -d ' ')
echo "Total Found: $COUNT777"
echo ""

echo "[2] WORLD-WRITABLE FILES"
echo "    (Anyone can change these files)"
echo "--------------------------------------"
find "$SCAN_DIR" -xdev -type f -perm -0002 2>/dev/null | head -n 20
COUNT_WW=$(find "$SCAN_DIR" -xdev -type f -perm -0002 2>/dev/null | wc -l | tr -d ' ')
echo "Total Found: $COUNT_WW"
echo ""

echo "[3] SUID FILES - Run as Root"
echo "    (Hackers love these to get root access)"
echo "--------------------------------------"
find /usr/bin -xdev -type f -perm -4000 2>/dev/null | head -n 20
COUNT_SUID=$(find /usr/bin -xdev -type f -perm -4000 2>/dev/null | wc -l | tr -d ' ')
echo "Total Found: $COUNT_SUID"
echo ""

echo "--------------------------------------"
echo "  FINAL REPORT"
echo "--------------------------------------"
if [ "$COUNT777" -gt 0 ] || [ "$COUNT_WW" -gt 0 ]; then
  echo "[!] WARNING: $COUNT777 files have 777 permission, $COUNT_WW are world-writable!"
  echo "    Fix executables with: chmod 755 <filename>"
  echo "    Fix data/keys with:   chmod 600 <filename>"
else
  echo "[+] GOOD: No 777 or world-writable files found. You are safe!"
fi
echo ""
echo "Audit Finished."
