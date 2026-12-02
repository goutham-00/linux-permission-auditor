import React, { useMemo, useState } from 'react';
import { AlertTriangle, Check, CheckCircle2, Copy, ShieldAlert } from 'lucide-react';
import { ParsedBitmask } from '../types/audit';
import {
  bitmaskToOctal,
  octalToSymbolic,
  parseOctalToBitmask,
} from '../utils/permissions';

const MODE_PRESETS = [
  { label: '0777 · World R/W/X (Dangerous)', mode: '0777' },
  { label: '0755 · Standard Executable', mode: '0755' },
  { label: '0644 · Standard Document', mode: '0644' },
  { label: '0600 · Private Key / Secret', mode: '0600' },
  { label: '0666 · World-Writable Data', mode: '0666' },
  { label: '4755 · SUID Root Binary', mode: '4755' },
];

export const PermissionLabView: React.FC = () => {
  const [bits, setBits] = useState<ParsedBitmask>(() => parseOctalToBitmask('0777'));
  const [targetPath, setTargetPath] = useState('/home/alex/scripts/deploy_prod.sh');
  const [copiedCmd, setCopiedCmd] = useState(false);

  const octal = useMemo(() => bitmaskToOctal(bits), [bits]);
  const symbolic = useMemo(() => octalToSymbolic(octal), [octal]);
  const shortOctal = octal.startsWith('0') ? octal.slice(1) : octal;
  const chmodCommand = `chmod ${shortOctal} ${targetPath || '<filename>'}`;

  const toggleScopeBit = (
    scope: 'owner' | 'group' | 'other',
    perm: 'read' | 'write' | 'exec'
  ) => {
    setBits((prev) => ({
      ...prev,
      [scope]: {
        ...prev[scope],
        [perm]: !prev[scope][perm],
      },
    }));
  };

  const toggleSpecialBit = (flag: 'suid' | 'sgid' | 'sticky') => {
    setBits((prev) => ({
      ...prev,
      [flag]: !prev[flag],
    }));
  };

  const handleCopyCommand = async () => {
    try {
      await navigator.clipboard.writeText(chmodCommand);
      setCopiedCmd(true);
      setTimeout(() => setCopiedCmd(false), 1800);
    } catch {
      // Ignore clipboard failure
    }
  };

  const riskFindings = useMemo(() => {
    const items: Array<{ level: 'critical' | 'warning' | 'safe'; title: string; detail: string }> =
      [];
    if (octal === '0777') {
      items.push({
        level: 'critical',
        title: 'Matches Check [1]: Exact Permission 777',
        detail:
          'Every local user and service account can read, modify, and execute this file. Fix executables with chmod 755 or private files with chmod 600.',
      });
    } else if (bits.other.write) {
      items.push({
        level: 'warning',
        title: 'Matches Check [2]: World-Writable (-o+w)',
        detail:
          'The Other Write bit (0002) is set. Any unprivileged account on the host can overwrite or corrupt this file.',
      });
    }
    if (bits.suid) {
      items.push({
        level: 'warning',
        title: 'Matches Check [3]: SUID Bit Enabled (-4000)',
        detail:
          'When executed, this file runs with the file owner privileges (typically root). Never combine SUID with group or world write access.',
      });
    }
    if (items.length === 0) {
      items.push({
        level: 'safe',
        title: 'Passes All Three Audit Checks',
        detail:
          'Neither world-writable nor SUID bits are active. Follow least-privilege principles by granting execute or read access only where needed.',
      });
    }
    return items;
  }, [octal, bits]);

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Left 7 Cols: Interactive Bit Matrix */}
        <div className="xl:col-span-7 bg-white border border-slate-200 rounded-lg p-5 space-y-5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-4 border-b border-slate-200">
            <div>
              <h2 className="text-base font-semibold text-slate-900">
                Interactive chmod Permission Matrix
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Toggle UNIX permission bits to see how octal values map to audit triggers.
              </p>
            </div>
            <div className="flex items-center gap-3 font-mono">
              <div className="px-3 py-1.5 bg-slate-100 rounded text-sm font-semibold text-slate-900 tabular-nums">
                {octal}
              </div>
              <div className="px-3 py-1.5 bg-slate-900 text-white rounded text-sm font-medium">
                {symbolic}
              </div>
            </div>
          </div>

          {/* Preset Quick Buttons */}
          <div>
            <div className="text-xs font-medium text-slate-500 mb-2">Common Modes</div>
            <div className="flex flex-wrap gap-2">
              {MODE_PRESETS.map((preset) => {
                const active = octal === preset.mode;
                return (
                  <button
                    key={preset.mode}
                    type="button"
                    onClick={() => setBits(parseOctalToBitmask(preset.mode))}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      active
                        ? 'bg-slate-900 text-white border-slate-900'
                        : 'bg-white text-slate-700 border-slate-200 hover:bg-slate-50'
                    }`}
                  >
                    {preset.label}
                  </button>
                );
              })}
            </div>
          </div>

          {/* 3x3 Permission Grid */}
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse border border-slate-200 rounded-lg">
              <thead>
                <tr className="bg-slate-50 border-b border-slate-200 text-xs font-medium text-slate-600">
                  <th className="py-2.5 px-4">Scope</th>
                  <th className="py-2.5 px-4 text-center">Read (4)</th>
                  <th className="py-2.5 px-4 text-center">Write (2)</th>
                  <th className="py-2.5 px-4 text-center">Execute (1)</th>
                  <th className="py-2.5 px-4 text-right">Digit</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 text-xs">
                {(
                  [
                    { key: 'owner', label: 'Owner (u)', digit: octal[1] },
                    { key: 'group', label: 'Group (g)', digit: octal[2] },
                    { key: 'other', label: 'Others / World (o)', digit: octal[3] },
                  ] as const
                ).map((row) => (
                  <tr key={row.key} className="hover:bg-slate-50/50">
                    <td className="py-3 px-4 font-medium text-slate-900">{row.label}</td>
                    {(['read', 'write', 'exec'] as const).map((perm) => {
                      const checked = bits[row.key][perm];
                      const isRiskyWorldWrite = row.key === 'other' && perm === 'write' && checked;
                      return (
                        <td key={perm} className="py-3 px-4 text-center">
                          <button
                            type="button"
                            onClick={() => toggleScopeBit(row.key, perm)}
                            aria-pressed={checked}
                            className={`w-16 py-1.5 rounded text-xs font-mono font-medium border transition-colors cursor-pointer ${
                              isRiskyWorldWrite
                                ? 'bg-red-600 text-white border-red-600'
                                : checked
                                ? 'bg-slate-900 text-white border-slate-900'
                                : 'bg-white text-slate-500 border-slate-200 hover:border-slate-300'
                            }`}
                          >
                            {checked ? perm[0] : '-'}
                          </button>
                        </td>
                      );
                    })}
                    <td className="py-3 px-4 text-right font-mono font-semibold tabular-nums text-slate-900">
                      {row.digit}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {/* Special Mode Bits */}
          <div className="pt-2">
            <div className="text-xs font-medium text-slate-500 mb-2">
              Special Permission Bits (Leading Digit: <span className="font-mono">{octal[0]}</span>)
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              {(
                [
                  {
                    key: 'suid',
                    title: 'SUID (4000)',
                    desc: 'Execute with owner UID',
                  },
                  {
                    key: 'sgid',
                    title: 'SGID (2000)',
                    desc: 'Execute / inherit group GID',
                  },
                  {
                    key: 'sticky',
                    title: 'Sticky (1000)',
                    desc: 'Only owner can unlink in dir',
                  },
                ] as const
              ).map((item) => {
                const active = bits[item.key];
                return (
                  <button
                    key={item.key}
                    type="button"
                    onClick={() => toggleSpecialBit(item.key)}
                    aria-pressed={active}
                    className={`p-3 rounded-md border text-left transition-colors cursor-pointer ${
                      active
                        ? 'bg-slate-900 text-white border-slate-900'
                        : 'bg-slate-50 text-slate-800 border-slate-200 hover:bg-slate-100'
                    }`}
                  >
                    <div className="text-xs font-semibold font-mono">{item.title}</div>
                    <div
                      className={`text-[11px] mt-0.5 ${
                        active ? 'text-slate-300' : 'text-slate-500'
                      }`}
                    >
                      {item.desc}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        {/* Right 5 Cols: Command Builder + Audit Verdict */}
        <div className="xl:col-span-5 space-y-6">
          <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
            <h3 className="text-sm font-semibold text-slate-900">Generated chmod Command</h3>
            <div>
              <label className="block text-xs font-medium text-slate-600 mb-1">
                Target File Path
              </label>
              <input
                type="text"
                value={targetPath}
                onChange={(e) => setTargetPath(e.target.value)}
                className="w-full px-3 py-2 text-xs font-mono bg-slate-50 border border-slate-200 rounded-md focus:outline-none focus:ring-2 focus:ring-slate-900/15 focus:border-slate-400"
              />
            </div>

            <div className="flex items-center justify-between gap-3 p-3 bg-slate-950 text-slate-100 rounded-md font-mono text-xs">
              <span className="truncate">{chmodCommand}</span>
              <button
                type="button"
                onClick={handleCopyCommand}
                className="inline-flex items-center gap-1 px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                {copiedCmd ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                    Copied
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" />
                    Copy
                  </>
                )}
              </button>
            </div>
          </div>

          <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-3">
            <h3 className="text-sm font-semibold text-slate-900">
              Security Assessment for Mode <span className="font-mono">{octal}</span>
            </h3>
            <div className="space-y-3">
              {riskFindings.map((item, idx) => (
                <div
                  key={idx}
                  className="p-3.5 rounded-md border border-slate-200 bg-slate-50/70 space-y-1"
                >
                  <div className="flex items-center gap-2 text-xs font-semibold">
                    {item.level === 'critical' && (
                      <>
                        <ShieldAlert className="w-4 h-4 text-red-600 shrink-0" />
                        <span className="text-red-700">{item.title}</span>
                      </>
                    )}
                    {item.level === 'warning' && (
                      <>
                        <AlertTriangle className="w-4 h-4 text-amber-600 shrink-0" />
                        <span className="text-amber-700">{item.title}</span>
                      </>
                    )}
                    {item.level === 'safe' && (
                      <>
                        <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
                        <span className="text-emerald-700">{item.title}</span>
                      </>
                    )}
                  </div>
                  <p className="text-xs text-slate-600 leading-relaxed">{item.detail}</p>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
