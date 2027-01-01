import { useEffect, useRef, useState } from 'react';
import { Download, Save, Sparkles, Upload } from 'lucide-react';
import { authFetch } from '../../lib/firebase';
import { SERVER_ICONS, type ToastMessage, type UserProfile } from '../../types';

export function IconStudioTab({
  user,
  iconPreview,
  setIconPreview,
  onToast,
}: {
  user: UserProfile | null;
  iconPreview: string;
  setIconPreview: (url: string) => void;
  onToast: (t: Omit<ToastMessage, 'id'>) => void;
}) {
  const [cropMode, setCropMode] = useState<'cover' | 'contain'>('cover');
  const [roundedMask, setRoundedMask] = useState(false);
  const [iconInfo, setIconInfo] = useState('Upload a PNG/JPG/WebP image or generate a custom 64×64 server-icon.png below.');
  const [iconHistory, setIconHistory] = useState<{ label: string; url: string; dims: string; bytes: number }[]>([
    { label: 'Default Survival Emblem', url: SERVER_ICONS[0], dims: '64×64 PNG', bytes: 0 },
  ]);
  const fileRef = useRef<HTMLInputElement | null>(null);

  // Built-in Canvas Generator state
  const [genText, setGenText] = useState('TM');
  const [genStart, setGenStart] = useState('#10B981');
  const [genEnd, setGenEnd] = useState('#0F766E');
  const [genTextColor, setGenTextColor] = useState('#FFFFFF');
  const [genBorder, setGenBorder] = useState(true);
  const [genRounded, setGenRounded] = useState(true);
  const genCanvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = genCanvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    ctx.clearRect(0, 0, 64, 64);
    ctx.save();
    if (genRounded) {
      const r = 12;
      ctx.beginPath();
      ctx.moveTo(r, 0);
      ctx.lineTo(64 - r, 0);
      ctx.quadraticCurveTo(64, 0, 64, r);
      ctx.lineTo(64, 64 - r);
      ctx.quadraticCurveTo(64, 64, 64 - r, 64);
      ctx.lineTo(r, 64);
      ctx.quadraticCurveTo(0, 64, 0, 64 - r);
      ctx.lineTo(0, r);
      ctx.quadraticCurveTo(0, 0, r, 0);
      ctx.closePath();
      ctx.clip();
    }

    const grad = ctx.createLinearGradient(0, 0, 64, 64);
    grad.addColorStop(0, genStart);
    grad.addColorStop(1, genEnd);
    ctx.fillStyle = grad;
    ctx.fillRect(0, 0, 64, 64);

    if (genBorder) {
      ctx.strokeStyle = 'rgba(255,255,255,0.45)';
      ctx.lineWidth = 3;
      if (genRounded) {
        ctx.stroke();
      } else {
        ctx.strokeRect(1.5, 1.5, 61, 61);
      }
    }

    const label = (genText.trim() || 'MC').slice(0, 3).toUpperCase();
    ctx.fillStyle = genTextColor;
    ctx.font = `700 ${label.length >= 3 ? 21 : 26}px "Plus Jakarta Sans", sans-serif`;
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText(label, 32, 33.5);
    ctx.restore();
  }, [genText, genStart, genEnd, genTextColor, genBorder, genRounded]);

  const applyGeneratedIcon = () => {
    const canvas = genCanvasRef.current;
    if (!canvas) return;
    const pngDataUrl = canvas.toDataURL('image/png');
    const approxBytes = Math.round(((pngDataUrl.length - 'data:image/png;base64,'.length) * 3) / 4);
    setIconPreview(pngDataUrl);
    setIconHistory((prev) => [
      { label: `Generated "${(genText.trim() || 'MC').toUpperCase()}"`, url: pngDataUrl, dims: '64×64 PNG', bytes: approxBytes },
      ...prev.slice(0, 7),
    ]);
    setIconInfo(`Generated custom 64×64 PNG (${approxBytes.toLocaleString()} bytes) with transparency ready for server-icon.png.`);
    onToast({ type: 'success', title: 'Applied custom generated icon' });
  };

  const handleIconFile = (file: File | null) => {
    if (!file) return;
    if (!file.type.startsWith('image/')) {
      onToast({ type: 'error', title: 'Invalid file type', message: 'Upload a PNG, JPG, or WebP image.' });
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const img = new window.Image();
      img.onload = () => {
        const canvas = document.createElement('canvas');
        canvas.width = 64;
        canvas.height = 64;
        const ctx = canvas.getContext('2d');
        if (!ctx) return;
        ctx.clearRect(0, 0, 64, 64);

        if (roundedMask) {
          ctx.beginPath();
          const r = 12;
          ctx.moveTo(r, 0);
          ctx.lineTo(64 - r, 0);
          ctx.quadraticCurveTo(64, 0, 64, r);
          ctx.lineTo(64, 64 - r);
          ctx.quadraticCurveTo(64, 64, 64 - r, 64);
          ctx.lineTo(r, 64);
          ctx.quadraticCurveTo(0, 64, 0, 64 - r);
          ctx.lineTo(0, r);
          ctx.quadraticCurveTo(0, 0, r, 0);
          ctx.closePath();
          ctx.clip();
        }

        const scale =
          cropMode === 'cover'
            ? Math.max(64 / img.width, 64 / img.height)
            : Math.min(64 / img.width, 64 / img.height);
        const w = img.width * scale;
        const h = img.height * scale;
        ctx.drawImage(img, (64 - w) / 2, (64 - h) / 2, w, h);

        const pngDataUrl = canvas.toDataURL('image/png');
        const approxBytes = Math.round(((pngDataUrl.length - 'data:image/png;base64,'.length) * 3) / 4);
        setIconPreview(pngDataUrl);
        setIconHistory((prev) => [
          { label: file.name, url: pngDataUrl, dims: `64×64 PNG (from ${img.width}×${img.height})`, bytes: approxBytes },
          ...prev.slice(0, 7),
        ]);
        setIconInfo(`Validated: resized ${img.width}×${img.height} → 64×64 PNG (${approxBytes.toLocaleString()} bytes) with alpha preserved.`);
        onToast({ type: 'success', title: 'Icon optimized to 64×64 PNG' });
      };
      img.src = String(reader.result);
    };
    reader.readAsDataURL(file);
  };

  const handleSaveIconDb = async () => {
    if (!iconPreview.startsWith('data:image/png;base64,')) {
      onToast({ type: 'warning', title: 'Upload or generate an icon first to produce a 64×64 PNG.' });
      return;
    }
    if (!user) {
      onToast({ type: 'warning', title: 'Sign in required', message: 'Sign in with Google to save icons to PostgreSQL.' });
      return;
    }
    const approxBytes = Math.round(((iconPreview.length - 22) * 3) / 4);
    const res = await authFetch('/api/studio/icons', {
      method: 'POST',
      body: JSON.stringify({ filename: 'server-icon.png', dataUrl: iconPreview, sizeBytes: approxBytes }),
    });
    if (res.ok) {
      onToast({ type: 'success', title: 'Saved 64×64 server-icon.png to PostgreSQL' });
    } else {
      onToast({ type: 'error', title: 'Failed to save icon' });
    }
  };

  const handleDownloadIcon = () => {
    const a = document.createElement('a');
    a.href = iconPreview;
    a.download = 'server-icon.png';
    a.click();
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
      <div className="lg:col-span-7 space-y-5">
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Server Icon Importer &amp; Optimizer (64×64 PNG)
              </h2>
              <p className="text-xs text-slate-500 mt-1">{iconInfo}</p>
            </div>
            <div className="flex items-center gap-2">
              <label className="inline-flex items-center gap-1.5 text-xs text-slate-600 dark:text-slate-400">
                <input
                  type="checkbox"
                  checked={roundedMask}
                  onChange={(e) => setRoundedMask(e.target.checked)}
                />
                Rounded
              </label>
              <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80">
                {(['cover', 'contain'] as const).map((mode) => (
                  <button
                    key={mode}
                    type="button"
                    onClick={() => setCropMode(mode)}
                    className={`px-2.5 py-1 text-xs font-medium rounded-md capitalize ${
                      cropMode === mode
                        ? 'bg-white dark:bg-[#111824] text-slate-900 dark:text-slate-100 shadow-sm'
                        : 'text-slate-500'
                    }`}
                  >
                    {mode}
                  </button>
                ))}
              </div>
            </div>
          </div>

          <div className="flex flex-col sm:flex-row items-center gap-6">
            <div className="p-4 rounded-xl bg-[#141414] border border-slate-700/60 flex flex-col items-center gap-2 shrink-0">
              <img
                src={iconPreview}
                alt="Optimized 64x64 Minecraft server icon"
                className="w-16 h-16 rounded border border-slate-600/60 object-cover"
              />
              <span className="text-[11px] font-mono text-slate-400">64×64 actual</span>
            </div>
            <div className="flex-1 w-full space-y-3">
              <input
                ref={fileRef}
                type="file"
                accept="image/png,image/jpeg,image/webp"
                onChange={(e) => handleIconFile(e.target.files?.[0] ?? null)}
                className="hidden"
              />
              <button
                type="button"
                onClick={() => fileRef.current?.click()}
                className="w-full flex items-center justify-center gap-2 py-6 rounded-xl border-2 border-dashed border-slate-300 dark:border-slate-700 hover:border-emerald-500 text-sm text-slate-600 dark:text-slate-300 transition-colors"
              >
                <Upload className="w-4 h-4" />
                Upload PNG / JPG / WebP to auto-resize to 64×64
              </button>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={handleDownloadIcon}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white"
                >
                  <Download className="w-3.5 h-3.5" />
                  Download server-icon.png
                </button>
                <button
                  type="button"
                  onClick={handleSaveIconDb}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  <Save className="w-3.5 h-3.5" />
                  Save to PostgreSQL
                </button>
              </div>
            </div>
          </div>
        </div>

        {/* Built-in Custom Badge Generator */}
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-6 space-y-4">
          <div className="flex items-center gap-2">
            <Sparkles className="w-4 h-4 text-emerald-500" />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Custom 64×64 Emblem Generator
            </h3>
          </div>
          <div className="flex flex-col sm:flex-row items-center gap-5">
            <div className="p-3 rounded-xl bg-[#141414] border border-slate-700/60 shrink-0">
              <canvas ref={genCanvasRef} width={64} height={64} className="w-16 h-16 block" />
            </div>
            <div className="flex-1 w-full grid grid-cols-2 sm:grid-cols-4 gap-3 items-end">
              <div className="col-span-2 sm:col-span-1">
                <label className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Initials (1–3)
                </label>
                <input
                  type="text"
                  maxLength={3}
                  value={genText}
                  onChange={(e) => setGenText(e.target.value)}
                  className="w-full font-mono uppercase rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-2.5 py-1.5 text-sm text-slate-900 dark:text-slate-100"
                />
              </div>
              <label className="text-[11px] font-medium text-slate-600 dark:text-slate-400 space-y-1 block">
                <span>Start</span>
                <input type="color" value={genStart} onChange={(e) => setGenStart(e.target.value)} className="w-full h-8 rounded cursor-pointer" />
              </label>
              <label className="text-[11px] font-medium text-slate-600 dark:text-slate-400 space-y-1 block">
                <span>End</span>
                <input type="color" value={genEnd} onChange={(e) => setGenEnd(e.target.value)} className="w-full h-8 rounded cursor-pointer" />
              </label>
              <label className="text-[11px] font-medium text-slate-600 dark:text-slate-400 space-y-1 block">
                <span>Text</span>
                <input type="color" value={genTextColor} onChange={(e) => setGenTextColor(e.target.value)} className="w-full h-8 rounded cursor-pointer" />
              </label>
            </div>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-4 text-xs text-slate-600 dark:text-slate-400">
              <label className="inline-flex items-center gap-1.5">
                <input type="checkbox" checked={genRounded} onChange={(e) => setGenRounded(e.target.checked)} />
                Transparent Rounded Corners
              </label>
              <label className="inline-flex items-center gap-1.5">
                <input type="checkbox" checked={genBorder} onChange={(e) => setGenBorder(e.target.checked)} />
                Subtle Border
              </label>
            </div>
            <button
              type="button"
              onClick={applyGeneratedIcon}
              className="px-4 py-2 text-xs font-medium rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white"
            >
              Use Generated Icon
            </button>
          </div>
        </div>
      </div>

      {/* History & Presets */}
      <div className="lg:col-span-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5 space-y-3 h-fit">
        <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
          Icon Version History &amp; Presets
        </h2>
        <div className="space-y-2">
          {iconHistory.map((item, i) => (
            <div key={i} className="flex items-center justify-between gap-3 p-2.5 rounded-lg border border-slate-200 dark:border-slate-800">
              <div className="flex items-center gap-3 min-w-0">
                <img src={item.url} alt={item.label} className="w-10 h-10 rounded object-cover shrink-0" />
                <div className="min-w-0">
                  <p className="text-xs font-medium truncate text-slate-900 dark:text-slate-100">{item.label}</p>
                  <p className="text-[11px] font-mono text-slate-500">
                    {item.dims}
                    {item.bytes > 0 ? ` · ${item.bytes.toLocaleString()} B` : ''}
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setIconPreview(item.url)}
                className="px-2.5 py-1 text-xs font-medium rounded border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                Restore
              </button>
            </div>
          ))}
          <div className="pt-2 border-t border-slate-200 dark:border-slate-800">
            <p className="text-xs text-slate-500 mb-2">Studio Starter Icons</p>
            <div className="flex items-center gap-2">
              {SERVER_ICONS.map((src, i) => (
                <button
                  key={src}
                  type="button"
                  onClick={() => setIconPreview(src)}
                  className="rounded-lg border border-slate-200 dark:border-slate-700 p-1 hover:border-emerald-500"
                  aria-label={`Use starter icon ${i + 1}`}
                >
                  <img src={src} alt={`Starter icon ${i + 1}`} className="w-12 h-12 rounded object-cover" />
                </button>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
