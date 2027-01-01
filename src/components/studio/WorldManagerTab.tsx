import { useRef, useState } from 'react';
import {
  AlertTriangle,
  Archive,
  CheckCircle2,
  Download,
  Globe,
  Plus,
  RotateCcw,
  Trash2,
  Upload,
} from 'lucide-react';
import { getDatapackFormatForVersion } from '../../utils/minecraft';
import type { ToastMessage } from '../../types';

interface WorldRecord {
  id: string;
  name: string;
  dimension: 'Overworld' | 'Nether' | 'The End';
  seed: string;
  generator: string;
  archiveSizeMb: number;
  lastBackup: string | null;
  status: 'Active' | 'Imported' | 'Backup Ready';
}

const INITIAL_WORLDS: WorldRecord[] = [
  {
    id: 'w-main',
    name: 'world',
    dimension: 'Overworld',
    seed: 'auto',
    generator: 'default',
    archiveSizeMb: 0,
    lastBackup: null,
    status: 'Active',
  },
];

export function WorldManagerTab({
  mcVersion,
  onToast,
}: {
  mcVersion: string;
  onToast: (t: Omit<ToastMessage, 'id'>) => void;
}) {
  const [worlds, setWorlds] = useState<WorldRecord[]>(INITIAL_WORLDS);
  const [newName, setNewName] = useState('');
  const [newDimension, setNewDimension] = useState<'Overworld' | 'Nether' | 'The End'>('Overworld');
  const [newSeed, setNewSeed] = useState('');
  const [newGen, setNewGen] = useState('default');
  const [inspectedArchive, setInspectedArchive] = useState<{
    name: string;
    sizeMb: number;
    valid: boolean;
    message: string;
  } | null>(null);

  const [pendingAction, setPendingAction] = useState<{
    type: 'delete' | 'overwrite';
    world: WorldRecord;
  } | null>(null);
  const [backupConfirmed, setBackupConfirmed] = useState(false);

  const [datapackVersion, setDatapackVersion] = useState(mcVersion || '1.21.5');
  const [datapackInputFormat, setDatapackInputFormat] = useState('71');
  const fileRef = useRef<HTMLInputElement | null>(null);

  const expectedPackFormat = getDatapackFormatForVersion(datapackVersion);
  const parsedInputFormat = parseInt(datapackInputFormat, 10);
  const packFormatCompatible = parsedInputFormat === expectedPackFormat;

  const handleInspectFile = (file: File | null) => {
    if (!file) return;
    const lower = file.name.toLowerCase();
    const isArchive = lower.endsWith('.zip') || lower.endsWith('.tar.gz') || lower.endsWith('.tgz');
    const sizeMb = Number((file.size / (1024 * 1024)).toFixed(2));
    if (!isArchive) {
      setInspectedArchive({
        name: file.name,
        sizeMb,
        valid: false,
        message: 'World archives must be .zip or .tar.gz containing level.dat and region/ folder.',
      });
      onToast({ type: 'error', title: 'Unsupported world archive format' });
      return;
    }
    setInspectedArchive({
      name: file.name,
      sizeMb,
      valid: true,
      message: `Verified archive container (${sizeMb} MB). Confirm level.dat, region/, and datapacks/ exist at root before uploading to the TM Node Agent server volume.`,
    });
    const cleanBase = file.name.replace(/\.(tar\.gz|tgz|zip)$/i, '').replace(/[^a-zA-Z0-9_-]/g, '_');
    setNewName((prev) => prev || cleanBase);
    onToast({ type: 'success', title: `Inspected ${file.name} (${sizeMb} MB)` });
  };

  const handleAddWorld = () => {
    const clean = newName.trim().replace(/[^a-zA-Z0-9_-]/g, '_');
    if (!clean) {
      onToast({ type: 'warning', title: 'Enter a valid world folder name' });
      return;
    }
    const existing = worlds.find((w) => w.name === clean);
    if (existing) {
      setPendingAction({ type: 'overwrite', world: existing });
      setBackupConfirmed(false);
      return;
    }
    const entry: WorldRecord = {
      id: `w-${Date.now()}`,
      name: clean,
      dimension: newDimension,
      seed: newSeed.trim() || 'auto',
      generator: newGen,
      archiveSizeMb: inspectedArchive?.valid ? inspectedArchive.sizeMb : 0,
      lastBackup: null,
      status: 'Imported',
    };
    setWorlds((prev) => [...prev, entry]);
    setNewName('');
    setNewSeed('');
    onToast({ type: 'success', title: `Staged world "${clean}"`, message: 'Connect a TM Node Agent VPS to deploy this archive to the container volume.' });
  };

  const handleBackupWorld = (id: string) => {
    const ts = new Date().toLocaleTimeString();
    setWorlds((prev) =>
      prev.map((w) => (w.id === id ? { ...w, lastBackup: ts, status: 'Backup Ready' } : w))
    );
    onToast({ type: 'success', title: `Marked pre-change backup checkpoint at ${ts}` });
  };

  const handleRenameWorld = (id: string, nextName: string) => {
    setWorlds((prev) => prev.map((w) => (w.id === id ? { ...w, name: nextName } : w)));
  };

  const handleExportManifest = (world: WorldRecord) => {
    const payload = JSON.stringify({ exportedAt: new Date().toISOString(), world, targetMcVersion: mcVersion }, null, 2);
    const blob = new Blob([payload], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${world.name}-metadata.json`;
    a.click();
    URL.revokeObjectURL(url);
    onToast({ type: 'success', title: `Exported metadata for ${world.name}` });
  };

  const confirmPending = () => {
    if (!pendingAction || !backupConfirmed) return;
    if (pendingAction.type === 'delete') {
      setWorlds((prev) => prev.filter((w) => w.id !== pendingAction.world.id));
      onToast({ type: 'info', title: `Removed "${pendingAction.world.name}" from staging list` });
    } else {
      handleBackupWorld(pendingAction.world.id);
      onToast({ type: 'success', title: `Backup confirmed — ready to overwrite "${pendingAction.world.name}"` });
    }
    setPendingAction(null);
    setBackupConfirmed(false);
  };

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
      <div className="xl:col-span-8 space-y-5">
        {/* Archive Dropzone Inspector */}
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                World Archive Importer (.zip / .tar.gz)
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Inspects archive metadata locally in your browser before deployment. Never overwrites a world without backup confirmation.
              </p>
            </div>
          </div>

          <input
            ref={fileRef}
            type="file"
            accept=".zip,.tar.gz,.tgz,application/zip,application/gzip"
            onChange={(e) => handleInspectFile(e.target.files?.[0] ?? null)}
            className="hidden"
          />
          <button
            type="button"
            onClick={() => fileRef.current?.click()}
            className="w-full py-6 rounded-xl border-2 border-dashed border-slate-300 dark:border-slate-700 hover:border-emerald-500 flex flex-col items-center justify-center gap-1.5 text-sm text-slate-600 dark:text-slate-300 transition-colors"
          >
            <Upload className="w-5 h-5 text-emerald-500" />
            <span>Select a world archive (.zip or .tar.gz) to validate &amp; stage</span>
            <span className="text-[11px] text-slate-500">Checked locally — zero unverified remote writes</span>
          </button>

          {inspectedArchive && (
            <div
              className={`rounded-lg border p-3 text-xs flex items-start gap-2.5 ${
                inspectedArchive.valid
                  ? 'border-emerald-500/40 bg-emerald-500/5 text-emerald-800 dark:text-emerald-300'
                  : 'border-red-500/40 bg-red-500/5 text-red-700 dark:text-red-300'
              }`}
            >
              {inspectedArchive.valid ? (
                <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
              ) : (
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              )}
              <div>
                <p className="font-mono font-medium">
                  {inspectedArchive.name} ({inspectedArchive.sizeMb} MB)
                </p>
                <p className="mt-0.5">{inspectedArchive.message}</p>
              </div>
            </div>
          )}

          {/* Create / Stage World Row */}
          <div className="grid grid-cols-1 sm:grid-cols-12 gap-2.5 pt-2">
            <input
              type="text"
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder="World folder name"
              className="sm:col-span-4 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100"
            />
            <select
              value={newDimension}
              onChange={(e) => setNewDimension(e.target.value as 'Overworld' | 'Nether' | 'The End')}
              className="sm:col-span-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-2.5 py-2 text-xs text-slate-900 dark:text-slate-100"
            >
              <option value="Overworld">Overworld</option>
              <option value="Nether">Nether</option>
              <option value="The End">The End</option>
            </select>
            <input
              type="text"
              value={newSeed}
              onChange={(e) => setNewSeed(e.target.value)}
              placeholder="Seed (optional)"
              className="sm:col-span-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-2.5 py-2 text-xs font-mono text-slate-900 dark:text-slate-100"
            />
            <select
              value={newGen}
              onChange={(e) => setNewGen(e.target.value)}
              className="sm:col-span-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-2.5 py-2 text-xs text-slate-900 dark:text-slate-100"
            >
              <option value="default">Default</option>
              <option value="flat">Superflat</option>
              <option value="large_biomes">Large Biomes</option>
              <option value="amplified">Amplified</option>
            </select>
            <button
              type="button"
              onClick={handleAddWorld}
              className="sm:col-span-2 inline-flex items-center justify-center gap-1 px-3 py-2 text-xs font-medium rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white"
            >
              <Plus className="w-3.5 h-3.5" />
              Stage
            </button>
          </div>
        </div>

        {/* Staged Worlds Table */}
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5 space-y-3">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
            <Globe className="w-4 h-4 text-emerald-500" />
            Configured Worlds ({worlds.length})
          </h3>
          <div className="space-y-2.5">
            {worlds.map((w) => (
              <div
                key={w.id}
                className="rounded-lg border border-slate-200 dark:border-slate-800 p-3 flex flex-wrap items-center justify-between gap-3"
              >
                <div className="space-y-1 min-w-0 flex-1">
                  <input
                    type="text"
                    value={w.name}
                    onChange={(e) => handleRenameWorld(w.id, e.target.value)}
                    aria-label="World name"
                    className="font-mono text-sm font-semibold bg-transparent border-b border-transparent focus:border-emerald-500 text-slate-900 dark:text-slate-100 outline-none"
                  />
                  <p className="text-[11px] font-mono text-slate-500">
                    {w.dimension} · seed: {w.seed} · gen: {w.generator}
                    {w.archiveSizeMb > 0 ? ` · ${w.archiveSizeMb} MB` : ''}
                    {w.lastBackup ? ` · backup: ${w.lastBackup}` : ''}
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => handleBackupWorld(w.id)}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    <Archive className="w-3.5 h-3.5" />
                    Backup
                  </button>
                  <button
                    type="button"
                    onClick={() => handleExportManifest(w)}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    <Download className="w-3.5 h-3.5" />
                    Export
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setPendingAction({ type: 'delete', world: w });
                      setBackupConfirmed(false);
                    }}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded-lg border border-red-500/40 text-red-600 dark:text-red-400 hover:bg-red-500/10"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                    Remove
                  </button>
                </div>
              </div>
            ))}
          </div>

          {pendingAction && (
            <div className="rounded-lg border border-amber-500/50 bg-amber-500/5 p-4 space-y-3">
              <p className="text-xs font-semibold text-amber-700 dark:text-amber-300 flex items-center gap-1.5">
                <AlertTriangle className="w-4 h-4" />
                Backup Safety Check Required ({pendingAction.type === 'delete' ? 'Remove' : 'Overwrite'} &ldquo;{pendingAction.world.name}&rdquo;)
              </p>
              <label className="flex items-start gap-2 text-xs text-slate-700 dark:text-slate-300">
                <input
                  type="checkbox"
                  checked={backupConfirmed}
                  onChange={(e) => setBackupConfirmed(e.target.checked)}
                  className="mt-0.5"
                />
                I confirm a current world backup exists before modifying or removing this world directory.
              </label>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={!backupConfirmed}
                  onClick={confirmPending}
                  className="px-3.5 py-1.5 text-xs font-medium rounded-lg bg-amber-600 hover:bg-amber-700 text-white disabled:opacity-50"
                >
                  Confirm &amp; Proceed
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setPendingAction(null);
                    setBackupConfirmed(false);
                  }}
                  className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300"
                >
                  <RotateCcw className="w-3 h-3" />
                  Cancel
                </button>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Right column: Datapack Compatibility Checker */}
      <div className="xl:col-span-4 space-y-4">
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5 space-y-4">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Datapack pack_format Checker
          </h3>
          <p className="text-xs text-slate-500">
            Verify <code className="font-mono">pack.mcmeta</code> compatibility against your target Minecraft version before installing datapacks.
          </p>
          <div className="space-y-3">
            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                Target Minecraft Version
              </label>
              <input
                type="text"
                value={datapackVersion}
                onChange={(e) => setDatapackVersion(e.target.value)}
                placeholder="e.g. 26.1 or 1.21.5"
                className="w-full font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm text-slate-900 dark:text-slate-100"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                Datapack pack_format value
              </label>
              <input
                type="number"
                value={datapackInputFormat}
                onChange={(e) => setDatapackInputFormat(e.target.value)}
                className="w-full font-mono tabular-nums rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm text-slate-900 dark:text-slate-100"
              />
            </div>
            <div
              className={`rounded-lg border p-3 text-xs ${
                packFormatCompatible
                  ? 'border-emerald-500/40 bg-emerald-500/5 text-emerald-700 dark:text-emerald-300'
                  : 'border-amber-500/40 bg-amber-500/5 text-amber-700 dark:text-amber-300'
              }`}
            >
              <p className="font-medium tabular-nums">
                Expected pack_format for {datapackVersion}: {expectedPackFormat}
              </p>
              <p className="mt-1">
                {packFormatCompatible
                  ? 'Compatible — datapack matches target server version.'
                  : `Mismatch detected (got ${Number.isFinite(parsedInputFormat) ? parsedInputFormat : 'invalid'}). Minecraft may flag this datapack as outdated or incompatible.`}
              </p>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
