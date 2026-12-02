#!/bin/bash
# Linux Permission Auditor
# Finds risky permissions that hackers can misuse
# Built while learning Linux Security

echo "======================================"
echo "  LINUX PERMISSION SECURITY AUDIT"
echo "======================================"
echo "Date: $(date)"
echo "Scanning Folder: $HOME"
echo "--------------------------------------"
echo ""

echo "[1] DANGEROUS FILES - Permission 777"
echo "    (Anyone can read, write, execute)"
echo "--------------------------------------"
find $HOME -type f -perm 777 2>/dev/null | head -20
COUNT777=$(find $HOME -type f -perm 777 2>/dev/null | wc -l)
echo "Total Found: $COUNT777"
echo ""

echo "[2] WORLD-WRITABLE FILES"
echo "    (Anyone can change these files)"
echo "--------------------------------------"
find $HOME -type f -perm -o+w 2>/dev/null | head -20
echo ""

echo "[3] SUID FILES - Run as Root"
echo "    (Hackers love these to get root access)"
echo "--------------------------------------"
find /usr/bin -perm -4000 2>/dev/null | head -20
echo ""

echo "--------------------------------------"
echo "  FINAL REPORT"
echo "--------------------------------------"
if [ "$COUNT777" -gt 0 ]; then
  echo "[!] WARNING: $COUNT777 files have 777 permission!"
  echo "    Fix it with: chmod 755 <filename>"
else
  echo "[+] GOOD: No 777 files found. You are safe!"
fi
echo ""
echo "Audit Finished."
