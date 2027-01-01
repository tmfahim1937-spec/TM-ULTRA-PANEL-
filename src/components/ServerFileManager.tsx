import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Archive,
  ArrowLeft,
  ArrowRight,
  ArrowUp,
  ChevronRight,
  Copy,
  Download,
  Edit3,
  FileCode2,
  FilePlus,
  FileText,
  Files,
  Folder,
  FolderOpen,
  FolderPlus,
  Loader2,
  MoveRight,
  RefreshCw,
  Save,
  Search,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import type { FileEntry } from '../types';
import { apiFetch, getAuthHeaders } from '../lib/api';
import { ALLOWED_RESULT_DATA_KEYS_BY_OP } from '../utils/controlPlane';

interface ServerFileManagerProps {
  serverId: number;
  notify: (title: string, message?: string, type?: 'info' | 'success' | 'warning' | 'error') => void;
}

type RawFileEntry = FileEntry & { isDirectory?: boolean };

type ModalState =
  | { kind: 'new-file'; value: string }
  | { kind: 'new-folder'; value: string }
  | { kind: 'rename'; targetPath: string; currentName: string; value: string }
  | { kind: 'copy'; targetPath: string; currentName: string; value: string }
  | { kind: 'move'; targetPath: string; currentName: string; value: string }
  | { kind: 'compress'; targetPaths: string[]; value: string }
  | { kind: 'delete'; targetPaths: string[]; label: string }
  | { kind: 'discard-editor'; pendingEntry?: RawFileEntry | null }
  | null;

const TEXT_EXTENSIONS = new Set([
  'properties', 'yml', 'yaml', 'json', 'toml', 'txt', 'log', 'cfg', 'conf', 'ini', 'md', 'sh', 'xml', 'mcmeta', 'csv', 'env', 'sk', 'lang', 'sql', 'js', 'mjs', 'cjs', 'ts', 'html', 'css',
]);

const EXTRACTABLE_EXTENSIONS = new Set(['zip', 'tar', 'gz', 'tgz']);

/** Reliable directory check supporting both type: 'directory' and legacy isDirectory: true */
export function isDirectoryEntry(entry: Partial<RawFileEntry> | null | undefined): boolean {
  if (!entry) return false;
  return entry.type === 'directory' || entry.isDirectory === true;
}

function getFileExt(name: string): string {
  const lower = name.toLowerCase();
  const idx = lower.lastIndexOf('.');
  return idx > 0 ? lower.slice(idx + 1) : '';
}

function isEditableFile(entry: RawFileEntry): boolean {
  if (isDirectoryEntry(entry)) return false;
  if (entry.editable === true) return true;
  const lower = entry.name.toLowerCase();
  if (lower === 'eula.txt' || lower === 'server.properties' || lower === 'ops.json' || lower === 'whitelist.json' || lower === 'banned-players.json' || lower === 'banned-ips.json') {
    return true;
  }
  return TEXT_EXTENSIONS.has(getFileExt(entry.name));
}

function isExtractableArchive(entry: RawFileEntry): boolean {
  if (isDirectoryEntry(entry)) return false;
  const lower = entry.name.toLowerCase();
  if (lower.endsWith('.tar.gz') || lower.endsWith('.tgz') || lower.endsWith('.zip')) return true;
  return EXTRACTABLE_EXTENSIONS.has(getFileExt(entry.name));
}

function formatSize(bytes: number | undefined | null, isDir: boolean): string {
  if (isDir) return '—';
  const safe = typeof bytes === 'number' && Number.isFinite(bytes) && bytes >= 0 ? bytes : 0;
  if (safe === 0) return '0 B';
  if (safe < 1024) return `${safe} B`;
  if (safe < 1024 * 1024) return `${(safe / 1024).toFixed(1)} KB`;
  if (safe < 1024 * 1024 * 1024) return `${(safe / (1024 * 1024)).toFixed(2)} MB`;
  return `${(safe / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatModifiedDate(raw: string | undefined | null): string {
  if (!raw) return '—';
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleString();
}

function getParentDirectory(dir: string): string {
  const clean = normalizeDirectoryPath(dir);
  if (clean === '/') return '/';
  const idx = clean.lastIndexOf('/');
  return idx <= 0 ? '/' : clean.slice(0, idx);
}

function normalizeDirectoryPath(raw: string): string {
  const trimmed = String(raw || '/').trim().replace(/\\/g, '/');
  if (!trimmed || trimmed === '/') return '/';
  const segments = trimmed.split('/').filter((s) => s && s !== '.' && s !== '..');
  return segments.length === 0 ? '/' : `/${segments.join('/')}`;
}

function joinChildPath(dir: string, name: string): string {
  const base = normalizeDirectoryPath(dir);
  const cleanName = name.trim().replace(/^\/+/, '');
  return base === '/' ? `/${cleanName}` : `${base}/${cleanName}`;
}

function isSafeSingleName(name: string): boolean {
  const trimmed = name.trim();
  if (!trimmed || trimmed === '.' || trimmed === '..') return false;
  if (trimmed.includes('/') || trimmed.includes('\\') || trimmed.includes('\0')) return false;
  return true;
}

/** Safe React-based syntax highlighter (no dangerouslySetInnerHTML) */
function renderHighlightedLine(line: string, ext: string) {
  if (line.trim().startsWith('#')) {
    return <span className="text-slate-500">{line}</span>;
  }
  if (ext === 'properties' || ext === 'env' || ext === 'ini') {
    const eq = line.indexOf('=');
    if (eq > 0) {
      return (
        <>
          <span className="text-emerald-300">{line.slice(0, eq)}</span>
          <span className="text-slate-500">=</span>
          <span className="text-amber-200">{line.slice(eq + 1)}</span>
        </>
      );
    }
  }
  if (ext === 'yml' || ext === 'yaml' || ext === 'toml') {
    const sep = ext === 'toml' ? '=' : ':';
    const idx = line.indexOf(sep);
    if (idx > 0 && !line.trim().startsWith('- ')) {
      return (
        <>
          <span className="text-sky-300">{line.slice(0, idx)}</span>
          <span className="text-slate-500">{sep}</span>
          <span className="text-amber-200">{line.slice(idx + 1)}</span>
        </>
      );
    }
  }
  if (ext === 'json') {
    return <span className="text-emerald-200">{line}</span>;
  }
  return <span className="text-slate-200">{line}</span>;
}

function getPermissionHint(message: string): string | null {
  const lower = message.toLowerCase();
  if (lower.includes('eacces') || lower.includes('permission denied') || lower.includes('eperm')) {
    return 'Volume permission error on the VPS node (Agent runs CAP_CHOWN-only with NoNewPrivileges=true). Fix only the affected directory non-recursively so existing server data stays intact (e.g. sudo chown 0:1000 <dir> && sudo chmod 0770 <dir>). Do not use chmod 777 or CAP_FOWNER.';
  }
  if (lower.includes('offline') || lower.includes('not assigned')) {
    return 'Assign this server to an online TM Node Agent VPS and confirm the agent heartbeat is healthy.';
  }
  return null;
}

const FILE_SCHEMA_KEYS = {
  list: ALLOWED_RESULT_DATA_KEYS_BY_OP['files.list'],
  move: ALLOWED_RESULT_DATA_KEYS_BY_OP['files.move'],
  write: ALLOWED_RESULT_DATA_KEYS_BY_OP['files.write'],
};
void FILE_SCHEMA_KEYS;

export function ServerFileManager({ serverId, notify }: ServerFileManagerProps) {
  const [directory, setDirectory] = useState('/');
  const [history, setHistory] = useState<string[]>(['/']);
  const [historyIndex, setHistoryIndex] = useState(0);

  const [entries, setEntries] = useState<RawFileEntry[]>([]);
  const [loading, setLoading] = useState(false);
  const [statusNote, setStatusNote] = useState<string | null>(null);
  const [isPendingState, setIsPendingState] = useState(false);

  const [search, setSearch] = useState('');
  const [sortBy, setSortBy] = useState<'name' | 'size' | 'modified'>('name');
  const [sortAsc, setSortAsc] = useState(true);
  const [selected, setSelected] = useState<Set<string>>(new Set());

  const [editorPath, setEditorPath] = useState<string | null>(null);
  const [editorContent, setEditorContent] = useState('');
  const [editorOriginal, setEditorOriginal] = useState('');
  const [editorLoading, setEditorLoading] = useState(false);
  const [editorSaving, setEditorSaving] = useState(false);
  const [syntaxPreview, setSyntaxPreview] = useState(false);
  const [findTerm, setFindTerm] = useState('');
  const [replaceTerm, setReplaceTerm] = useState('');

  const [uploading, setUploading] = useState(false);
  const [dragActive, setDragActive] = useState(false);
  const [busyAction, setBusyAction] = useState(false);
  const [modal, setModal] = useState<ModalState>(null);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const historyRef = useRef<string[]>(['/']);
  const historyIndexRef = useRef<number>(0);
  const isDirty = editorPath !== null && editorContent !== editorOriginal;

  const fetchDirectory = useCallback(async (targetDir: string): Promise<string | null> => {
    const cleanDir = normalizeDirectoryPath(targetDir);
    setLoading(true);
    setStatusNote(null);
    setIsPendingState(false);
    setSelected(new Set());
    try {
      const headers = await getAuthHeaders();
      const res = await fetch(`/api/servers/${serverId}/files?directory=${encodeURIComponent(cleanDir)}`, { headers });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setEntries([]);
        setStatusNote(data.error || `Unable to list directory "${cleanDir}" (HTTP ${res.status}).`);
        return null;
      }
      if (data.pending) {
        setEntries([]);
        setIsPendingState(true);
        setStatusNote(data.message || 'File listing queued for TM Node Agent. Tap Refresh in a few seconds.');
        return null;
      }
      const rawList = Array.isArray(data.data?.entries) ? (data.data.entries as RawFileEntry[]) : [];
      // Normalize client-side too so any legacy/cached payload always exposes consistent folder detection
      const normalizedList: RawFileEntry[] = rawList.map((e) => {
        const isDir = isDirectoryEntry(e);
        const entryName = String(e.name || '');
        const entryPath = normalizeDirectoryPath(typeof e.path === 'string' && e.path ? e.path : joinChildPath(cleanDir, entryName));
        return {
          ...e,
          name: entryName,
          path: entryPath,
          type: isDir ? 'directory' : 'file',
          isDirectory: isDir,
          extension: e.extension || (isDir ? '' : getFileExt(entryName)),
          sizeBytes: isDir ? 0 : Math.max(0, Number(e.sizeBytes || 0)),
          modifiedAt: typeof e.modifiedAt === 'string' ? e.modifiedAt : '',
          editable: !isDir && Boolean(e.editable ?? TEXT_EXTENSIONS.has(getFileExt(entryName))),
        };
      });
      const resolvedDir = normalizeDirectoryPath(data.directory || cleanDir);
      setEntries(normalizedList);
      setDirectory(resolvedDir);
      return resolvedDir;
    } catch (err) {
      setEntries([]);
      setStatusNote(err instanceof Error ? err.message : 'Unable to reach file manager API.');
      return null;
    } finally {
      setLoading(false);
    }
  }, [serverId]);

  const navigateTo = useCallback(
    async (targetDir: string, options?: { skipHistory?: boolean }) => {
      const cleanTarget = normalizeDirectoryPath(targetDir);
      const resolved = await fetchDirectory(cleanTarget);
      if (resolved && !options?.skipHistory) {
        const sliced = historyRef.current.slice(0, historyIndexRef.current + 1);
        if (sliced[sliced.length - 1] !== resolved) {
          sliced.push(resolved);
          historyRef.current = sliced;
          historyIndexRef.current = sliced.length - 1;
          setHistory(sliced);
          setHistoryIndex(historyIndexRef.current);
        }
      }
    },
    [fetchDirectory]
  );

  // Initial load when server changes
  useEffect(() => {
    historyRef.current = ['/'];
    historyIndexRef.current = 0;
    setDirectory('/');
    setHistory(['/']);
    setHistoryIndex(0);
    setEditorPath(null);
    void fetchDirectory('/');
  }, [serverId, fetchDirectory]);

  const canGoBack = historyIndex > 0;
  const canGoForward = historyIndex < history.length - 1;
  const canGoUp = directory !== '/';

  const handleGoBack = () => {
    if (historyIndexRef.current <= 0) return;
    const nextIdx = historyIndexRef.current - 1;
    historyIndexRef.current = nextIdx;
    setHistoryIndex(nextIdx);
    void fetchDirectory(historyRef.current[nextIdx]);
  };

  const handleGoForward = () => {
    if (historyIndexRef.current >= historyRef.current.length - 1) return;
    const nextIdx = historyIndexRef.current + 1;
    historyIndexRef.current = nextIdx;
    setHistoryIndex(nextIdx);
    void fetchDirectory(historyRef.current[nextIdx]);
  };

  const handleGoUp = () => {
    if (!canGoUp) return;
    void navigateTo(getParentDirectory(directory));
  };

  const openEditorDirect = async (entry: RawFileEntry) => {
    if (isDirectoryEntry(entry)) {
      await navigateTo(entry.path);
      return;
    }
    if (!isEditableFile(entry)) {
      notify('Binary / non-text file', `Use Download to inspect "${entry.name}" locally.`, 'info');
      return;
    }
    if ((entry.sizeBytes || 0) > 1_048_576) {
      notify('File too large', 'Integrated editor supports text files up to 1 MB. Use Download instead.', 'warning');
      return;
    }
    setEditorLoading(true);
    setEditorPath(entry.path);
    setSyntaxPreview(false);
    setFindTerm('');
    setReplaceTerm('');
    try {
      const data = await apiFetch<{ pending?: boolean; message?: string; data?: { content?: string } }>(
        `/api/servers/${serverId}/files/content?path=${encodeURIComponent(entry.path)}`
      );
      if (data.pending) {
        notify('Read queued', data.message || 'Waiting for TM Node Agent response.', 'info');
        setEditorPath(null);
        return;
      }
      const txt = typeof data.data?.content === 'string' ? data.data.content : '';
      setEditorContent(txt);
      setEditorOriginal(txt);
    } catch (err) {
      notify('Open failed', err instanceof Error ? err.message : 'Unable to read file.', 'error');
      setEditorPath(null);
    } finally {
      setEditorLoading(false);
    }
  };

  const handleEntryClick = (entry: RawFileEntry) => {
    if (isDirectoryEntry(entry)) {
      void navigateTo(entry.path);
      return;
    }
    if (isDirty) {
      setModal({ kind: 'discard-editor', pendingEntry: entry });
      return;
    }
    void openEditorDirect(entry);
  };

  const handleSaveEditor = useCallback(async () => {
    if (!editorPath) return;
    setEditorSaving(true);
    try {
      await apiFetch(`/api/servers/${serverId}/files/content`, {
        method: 'PUT',
        body: JSON.stringify({ path: editorPath, content: editorContent }),
      });
      setEditorOriginal(editorContent);
      notify('File saved', editorPath, 'success');
      void fetchDirectory(directory);
    } catch (err) {
      notify('Save failed', err instanceof Error ? err.message : 'Error', 'error');
    } finally {
      setEditorSaving(false);
    }
  }, [editorPath, editorContent, serverId, directory, fetchDirectory, notify]);

  // Ctrl+S / Cmd+S keyboard shortcut inside editor
  useEffect(() => {
    if (!editorPath) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
        e.preventDefault();
        void handleSaveEditor();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [editorPath, handleSaveEditor]);

  const handleUploadFiles = async (fileList: FileList | File[]) => {
    const files = Array.from(fileList);
    if (files.length === 0) return;
    setUploading(true);
    let uploadedCount = 0;
    try {
      for (const file of files) {
        if (file.size > 10 * 1024 * 1024) {
          notify('File too large', `"${file.name}" exceeds the 10 MB direct file upload limit. Use Backup Import for large archives up to 2 GB.`, 'error');
          continue;
        }
        const buf = await file.arrayBuffer();
        const bytes = new Uint8Array(buf);
        let binary = '';
        for (let i = 0; i < bytes.byteLength; i += 1) binary += String.fromCharCode(bytes[i]);
        const contentBase64 = btoa(binary);
        await apiFetch(`/api/servers/${serverId}/files/upload`, {
          method: 'POST',
          body: JSON.stringify({ directory, filename: file.name, contentBase64 }),
        });
        uploadedCount += 1;
      }
      if (uploadedCount > 0) {
        await fetchDirectory(directory);
        notify('Upload complete', `Uploaded ${uploadedCount} file(s) to ${directory}.`, 'success');
      }
    } catch (err) {
      notify('Upload failed', err instanceof Error ? err.message : 'Error', 'error');
    } finally {
      setUploading(false);
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  };

  const handleDownload = async (filePath: string, name: string) => {
    try {
      const headers = await getAuthHeaders();
      const res = await fetch(`/api/servers/${serverId}/files/download?path=${encodeURIComponent(filePath)}`, { headers });
      if (!res.ok) {
        const d = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
        throw new Error(d.error || 'Download failed');
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = name;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      notify('Download failed', err instanceof Error ? err.message : 'Error', 'error');
    }
  };

  const handleBulkDownload = async () => {
    if (selected.size === 0) return;
    setBusyAction(true);
    try {
      const headers = await getAuthHeaders();
      const res = await fetch(`/api/servers/${serverId}/files/bulk-download`, {
        method: 'POST',
        headers: { ...headers, 'Content-Type': 'application/json' },
        body: JSON.stringify({ paths: Array.from(selected) }),
      });
      if (!res.ok) {
        const d = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
        throw new Error(d.error || 'Bulk download failed');
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `tm-srv-${serverId}-files.zip`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      notify('Download started', `Exported ${selected.size} selected item(s) as ZIP.`, 'success');
    } catch (err) {
      notify('Bulk download failed', err instanceof Error ? err.message : 'Error', 'error');
    } finally {
      setBusyAction(false);
    }
  };

  const handleDuplicate = async (entry: RawFileEntry) => {
    setBusyAction(true);
    try {
      await apiFetch(`/api/servers/${serverId}/files/duplicate`, {
        method: 'POST',
        body: JSON.stringify({ path: entry.path }),
      });
      await fetchDirectory(directory);
      notify('Duplicated', entry.name, 'success');
    } catch (err) {
      notify('Duplicate failed', err instanceof Error ? err.message : 'Error', 'error');
    } finally {
      setBusyAction(false);
    }
  };

  const handleExtract = async (entry: RawFileEntry) => {
    setBusyAction(true);
    try {
      await apiFetch(`/api/servers/${serverId}/files/extract`, {
        method: 'POST',
        body: JSON.stringify({ path: entry.path, destination: directory }),
      });
      await fetchDirectory(directory);
      notify('Extracted', `${entry.name} extracted into ${directory}.`, 'success');
    } catch (err) {
      notify('Extract failed', err instanceof Error ? err.message : 'Error', 'error');
    } finally {
      setBusyAction(false);
    }
  };

  const handleSubmitModal = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!modal) return;

    if (modal.kind === 'discard-editor') {
      const next = modal.pendingEntry;
      setModal(null);
      setEditorPath(null);
      if (next) void openEditorDirect(next);
      return;
    }

    setBusyAction(true);
    try {
      if (modal.kind === 'new-file') {
        if (!isSafeSingleName(modal.value)) {
          notify('Invalid file name', 'Enter a single file name without slashes or "..".', 'warning');
          return;
        }
        const full = joinChildPath(directory, modal.value);
        await apiFetch(`/api/servers/${serverId}/files/content`, {
          method: 'PUT',
          body: JSON.stringify({ path: full, content: '' }),
        });
        setModal(null);
        await fetchDirectory(directory);
        notify('File created', full, 'success');
      } else if (modal.kind === 'new-folder') {
        if (!isSafeSingleName(modal.value)) {
          notify('Invalid folder name', 'Enter a single folder name without slashes or "..".', 'warning');
          return;
        }
        const full = joinChildPath(directory, modal.value);
        await apiFetch(`/api/servers/${serverId}/files/mkdir`, {
          method: 'POST',
          body: JSON.stringify({ path: full }),
        });
        setModal(null);
        await fetchDirectory(directory);
        notify('Folder created', full, 'success');
      } else if (modal.kind === 'rename') {
        if (!isSafeSingleName(modal.value)) {
          notify('Invalid name', 'Enter a valid name without slashes or "..".', 'warning');
          return;
        }
        const to = joinChildPath(directory, modal.value);
        await apiFetch(`/api/servers/${serverId}/files/rename`, {
          method: 'POST',
          body: JSON.stringify({ from: modal.targetPath, to }),
        });
        setModal(null);
        await fetchDirectory(directory);
        notify('Renamed', `${modal.currentName} → ${modal.value.trim()}`, 'success');
      } else if (modal.kind === 'copy' || modal.kind === 'move') {
        const dest = normalizeDirectoryPath(modal.value);
        if (!dest) {
          notify('Invalid destination', 'Specify a valid destination path (e.g. /plugins or /plugins/backup.yml).', 'warning');
          return;
        }
        await apiFetch(`/api/servers/${serverId}/files/${modal.kind}`, {
          method: 'POST',
          body: JSON.stringify({ from: modal.targetPath, to: dest }),
        });
        setModal(null);
        await fetchDirectory(directory);
        notify(modal.kind === 'copy' ? 'Copied' : 'Moved', `${modal.currentName} → ${dest}`, 'success');
      } else if (modal.kind === 'compress') {
        if (!isSafeSingleName(modal.value)) {
          notify('Invalid archive name', 'Enter a filename like archive.zip without slashes.', 'warning');
          return;
        }
        const archiveName = modal.value.trim().toLowerCase().endsWith('.zip')
          ? modal.value.trim()
          : `${modal.value.trim()}.zip`;
        await apiFetch(`/api/servers/${serverId}/files/compress`, {
          method: 'POST',
          body: JSON.stringify({ paths: modal.targetPaths, archiveName, directory }),
        });
        setModal(null);
        await fetchDirectory(directory);
        notify('Archive created', `${archiveName} (${modal.targetPaths.length} item(s))`, 'success');
      } else if (modal.kind === 'delete') {
        await apiFetch(`/api/servers/${serverId}/files/delete`, {
          method: 'POST',
          body: JSON.stringify({ paths: modal.targetPaths }),
        });
        setModal(null);
        await fetchDirectory(directory);
        notify('Deleted', `Removed ${modal.targetPaths.length} item(s).`, 'info');
      }
    } catch (err) {
      notify('Action failed', err instanceof Error ? err.message : 'Error', 'error');
    } finally {
      setBusyAction(false);
    }
  };

  const breadcrumbs = useMemo(() => {
    const parts = normalizeDirectoryPath(directory).split('/').filter(Boolean);
    const items = [{ label: 'root', path: '/' }];
    let acc = '';
    for (const p of parts) {
      acc += `/${p}`;
      items.push({ label: p, path: acc });
    }
    return items;
  }, [directory]);

  const displayedEntries = useMemo(() => {
    const q = search.trim().toLowerCase();
    const filtered = entries.filter((e) => !q || e.name.toLowerCase().includes(q));
    return [...filtered].sort((a, b) => {
      const aDir = isDirectoryEntry(a);
      const bDir = isDirectoryEntry(b);
      if (aDir !== bDir) return aDir ? -1 : 1;
      let cmp = 0;
      if (sortBy === 'name') cmp = a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' });
      else if (sortBy === 'size') cmp = (a.sizeBytes || 0) - (b.sizeBytes || 0);
      else cmp = (a.modifiedAt || '').localeCompare(b.modifiedAt || '');
      return sortAsc ? cmp : -cmp;
    });
  }, [entries, search, sortBy, sortAsc]);

  const toggleSelect = (p: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(p)) next.delete(p);
      else next.add(p);
      return next;
    });
  };

  const allSelected = displayedEntries.length > 0 && selected.size === displayedEntries.length;
  const folderCount = displayedEntries.filter((e) => isDirectoryEntry(e)).length;
  const fileCount = displayedEntries.length - folderCount;
  const editorExt = editorPath ? getFileExt(editorPath) : '';
  const editorLines = useMemo(() => editorContent.split('\n'), [editorContent]);
  const permissionHint = statusNote ? getPermissionHint(statusNote) : null;

  return (
    <div
      className="space-y-3"
      onDragOver={(e) => {
        e.preventDefault();
        if (!uploading) setDragActive(true);
      }}
      onDragLeave={(e) => {
        if (e.currentTarget === e.target) setDragActive(false);
      }}
      onDrop={(e) => {
        e.preventDefault();
        setDragActive(false);
        if (!uploading && e.dataTransfer.files?.length) {
          void handleUploadFiles(e.dataTransfer.files);
        }
      }}
    >
      {/* Navigation & Primary Toolbar */}
      <div className="flex flex-col gap-2.5 rounded-xl border border-slate-200 bg-slate-50 p-2.5 dark:border-white/10 dark:bg-black/25">
        <div className="flex flex-wrap items-center justify-between gap-2">
          {/* History & Breadcrumbs */}
          <div className="flex min-w-0 flex-1 flex-wrap items-center gap-1">
            <div className="mr-1 inline-flex shrink-0 items-center gap-1">
              <button
                type="button"
                disabled={!canGoBack || loading}
                onClick={handleGoBack}
                title="Back"
                aria-label="Navigate back"
                className="inline-flex min-h-[36px] min-w-[36px] items-center justify-center rounded-lg border border-slate-200 bg-white text-slate-700 hover:bg-slate-100 disabled:opacity-35 dark:border-white/10 dark:bg-white/5 dark:text-slate-200 dark:hover:bg-white/10"
              >
                <ArrowLeft className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                disabled={!canGoForward || loading}
                onClick={handleGoForward}
                title="Forward"
                aria-label="Navigate forward"
                className="inline-flex min-h-[36px] min-w-[36px] items-center justify-center rounded-lg border border-slate-200 bg-white text-slate-700 hover:bg-slate-100 disabled:opacity-35 dark:border-white/10 dark:bg-white/5 dark:text-slate-200 dark:hover:bg-white/10"
              >
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                disabled={!canGoUp || loading}
                onClick={handleGoUp}
                title="Parent folder"
                aria-label="Go to parent directory"
                className="inline-flex min-h-[36px] min-w-[36px] items-center justify-center rounded-lg border border-slate-200 bg-white text-slate-700 hover:bg-slate-100 disabled:opacity-35 dark:border-white/10 dark:bg-white/5 dark:text-slate-200 dark:hover:bg-white/10"
              >
                <ArrowUp className="h-3.5 w-3.5" />
              </button>
            </div>

            <nav aria-label="Breadcrumb" className="flex min-w-0 flex-wrap items-center gap-0.5 text-xs">
              {breadcrumbs.map((bc, idx) => {
                const isLast = idx === breadcrumbs.length - 1;
                return (
                  <span key={bc.path} className="inline-flex items-center gap-0.5">
                    {idx > 0 && <ChevronRight className="h-3 w-3 shrink-0 text-slate-400 dark:text-slate-600" />}
                    <button
                      type="button"
                      onClick={() => void navigateTo(bc.path)}
                      className={`min-h-[30px] rounded-md px-2 py-0.5 font-mono transition-colors ${
                        isLast
                          ? 'bg-emerald-500/15 font-semibold text-emerald-700 dark:text-emerald-300'
                          : 'text-slate-700 hover:bg-slate-200/70 dark:text-slate-300 dark:hover:bg-white/10'
                      }`}
                    >
                      {bc.label}
                    </button>
                  </span>
                );
              })}
            </nav>
          </div>

          {/* Action Buttons */}
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              disabled={busyAction}
              onClick={() => setModal({ kind: 'new-file', value: '' })}
              className="inline-flex min-h-[36px] items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-2.5 text-[11px] font-medium text-slate-700 hover:bg-slate-100 dark:border-white/10 dark:bg-white/5 dark:text-slate-200 dark:hover:bg-white/10"
            >
              <FilePlus className="h-3.5 w-3.5" /> New File
            </button>
            <button
              type="button"
              disabled={busyAction}
              onClick={() => setModal({ kind: 'new-folder', value: '' })}
              className="inline-flex min-h-[36px] items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-2.5 text-[11px] font-medium text-slate-700 hover:bg-slate-100 dark:border-white/10 dark:bg-white/5 dark:text-slate-200 dark:hover:bg-white/10"
            >
              <FolderPlus className="h-3.5 w-3.5" /> New Folder
            </button>
            <input
              ref={fileInputRef}
              type="file"
              multiple
              className="hidden"
              onChange={(e) => {
                if (e.target.files?.length) void handleUploadFiles(e.target.files);
              }}
            />
            <button
              type="button"
              disabled={uploading}
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex min-h-[36px] items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-600 px-3 text-[11px] font-medium text-white hover:bg-emerald-500 disabled:opacity-50"
            >
              {uploading ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Upload className="h-3.5 w-3.5" />}
              {uploading ? 'Uploading...' : 'Upload'}
            </button>
            <button
              type="button"
              disabled={loading}
              onClick={() => void fetchDirectory(directory)}
              title="Refresh directory"
              aria-label="Refresh files"
              className="inline-flex min-h-[36px] min-w-[36px] items-center justify-center rounded-lg border border-slate-200 bg-white text-slate-700 hover:bg-slate-100 dark:border-white/10 dark:bg-white/5 dark:text-slate-200 dark:hover:bg-white/10"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            </button>
          </div>
        </div>
      </div>

      {/* Search, Sort & Bulk Selection Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="relative min-w-[180px] flex-1">
          <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-slate-400" />
          <input
            type="text"
            aria-label="Search files"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={`Search in ${directory}...`}
            className="min-h-[36px] w-full rounded-lg border border-slate-200 bg-white py-1.5 pl-8 pr-3 text-xs text-slate-900 outline-none focus:border-emerald-500 dark:border-white/10 dark:bg-black/25 dark:text-white"
          />
        </div>
        <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
          <span className="hidden text-slate-500 sm:inline">
            {folderCount} folder(s) · {fileCount} file(s)
          </span>
          <select
            aria-label="Sort files"
            value={sortBy}
            onChange={(e) => {
              const v = e.target.value as 'name' | 'size' | 'modified';
              if (v === sortBy) setSortAsc((s) => !s);
              else {
                setSortBy(v);
                setSortAsc(true);
              }
            }}
            className="min-h-[36px] rounded-lg border border-slate-200 bg-white px-2.5 text-slate-700 dark:border-white/10 dark:bg-black/25 dark:text-slate-300"
          >
            <option value="name">Sort: Name</option>
            <option value="size">Sort: Size</option>
            <option value="modified">Sort: Modified</option>
          </select>
          <button
            type="button"
            onClick={() => setSortAsc((s) => !s)}
            className="min-h-[36px] rounded-lg border border-slate-200 bg-white px-2 text-slate-600 hover:bg-slate-100 dark:border-white/10 dark:bg-black/25 dark:text-slate-300 dark:hover:bg-white/10"
            title="Toggle sort direction"
          >
            {sortAsc ? '↑' : '↓'}
          </button>
          {selected.size > 0 && (
            <>
              <button
                type="button"
                disabled={busyAction}
                onClick={() => setModal({ kind: 'compress', targetPaths: Array.from(selected), value: 'archive.zip' })}
                className="inline-flex min-h-[36px] items-center gap-1 rounded-lg border border-sky-500/30 bg-sky-500/10 px-2.5 text-sky-700 dark:text-sky-200"
              >
                <Archive className="h-3.5 w-3.5" /> Zip ({selected.size})
              </button>
              <button
                type="button"
                disabled={busyAction}
                onClick={() => void handleBulkDownload()}
                className="inline-flex min-h-[36px] items-center gap-1 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-2.5 text-emerald-700 dark:text-emerald-200"
              >
                <Download className="h-3.5 w-3.5" /> Download ZIP
              </button>
              <button
                type="button"
                disabled={busyAction}
                onClick={() =>
                  setModal({
                    kind: 'delete',
                    targetPaths: Array.from(selected),
                    label: `${selected.size} selected item(s)`,
                  })
                }
                className="inline-flex min-h-[36px] items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 text-rose-700 dark:text-rose-300"
              >
                <Trash2 className="h-3.5 w-3.5" /> Delete ({selected.size})
              </button>
            </>
          )}
        </div>
      </div>

      {/* Drag & Drop Highlight Banner */}
      {dragActive && (
        <div className="rounded-xl border-2 border-dashed border-emerald-500 bg-emerald-500/10 p-4 text-center text-xs font-medium text-emerald-700 dark:text-emerald-200">
          Drop files here to upload directly into <span className="font-mono">{directory}</span> (up to 10 MB per file)
        </div>
      )}

      {/* Directory Listing */}
      {loading ? (
        <div className="flex items-center gap-2 rounded-xl border border-slate-200 bg-slate-50 px-4 py-8 text-xs text-slate-600 dark:border-white/10 dark:bg-black/20 dark:text-slate-400">
          <Loader2 className="h-4 w-4 animate-spin text-emerald-500" />
          Loading <span className="font-mono">{directory}</span> from TM Node Agent...
        </div>
      ) : statusNote ? (
        <div className={`rounded-xl border p-4 text-xs ${isPendingState ? 'border-sky-500/30 bg-sky-500/10 text-sky-900 dark:text-sky-100' : 'border-amber-500/30 bg-amber-500/10 text-amber-900 dark:text-amber-100'}`}>
          <div className="flex items-start gap-2.5">
            <AlertTriangle className={`mt-0.5 h-4 w-4 shrink-0 ${isPendingState ? 'text-sky-500' : 'text-amber-500'}`} />
            <div className="min-w-0 flex-1 space-y-1">
              <p className="font-semibold">
                {isPendingState ? 'Waiting for TM Node Agent' : 'Unable to Open Directory'}
              </p>
              <p className="text-slate-700 dark:text-slate-300">{statusNote}</p>
              {permissionHint && (
                <p className="rounded-lg border border-amber-500/20 bg-black/10 p-2 text-[11px] text-amber-800 dark:text-amber-200">
                  {permissionHint}
                </p>
              )}
            </div>
            <button
              type="button"
              onClick={() => void fetchDirectory(directory)}
              className="shrink-0 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-[11px] font-medium text-slate-800 hover:bg-slate-100 dark:border-white/15 dark:bg-black/30 dark:text-white dark:hover:bg-white/10"
            >
              Retry
            </button>
          </div>
        </div>
      ) : displayedEntries.length === 0 ? (
        <div className="rounded-xl border border-dashed border-slate-300 bg-slate-50 p-6 text-center text-xs text-slate-500 dark:border-white/15 dark:bg-black/15 dark:text-slate-400">
          {search.trim()
            ? `No files or folders match "${search.trim()}" in ${directory}.`
            : 'Directory is empty. Create a file, folder, or drag & drop files here to upload.'}
        </div>
      ) : (
        <>
          {/* Desktop Table View */}
          <div className="hidden overflow-x-auto rounded-xl border border-slate-200 bg-white dark:border-white/10 dark:bg-black/20 md:block">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[10px] uppercase tracking-wider text-slate-500 dark:border-white/10 dark:bg-black/25">
                <tr>
                  <th className="w-9 px-3 py-2.5">
                    <input
                      type="checkbox"
                      aria-label="Select all files"
                      checked={allSelected}
                      onChange={(e) => {
                        if (e.target.checked) setSelected(new Set(displayedEntries.map((x) => x.path)));
                        else setSelected(new Set());
                      }}
                    />
                  </th>
                  <th className="px-3 py-2.5">Name</th>
                  <th className="px-3 py-2.5">Type</th>
                  <th className="px-3 py-2.5">Size</th>
                  <th className="px-3 py-2.5">Modified</th>
                  <th className="px-3 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-white/5">
                {canGoUp && (
                  <tr className="hover:bg-slate-50 dark:hover:bg-white/[0.03]">
                    <td className="px-3 py-2" />
                    <td colSpan={5} className="px-3 py-2">
                      <button
                        type="button"
                        onClick={handleGoUp}
                        className="inline-flex items-center gap-2 font-mono text-slate-600 hover:text-emerald-600 dark:text-slate-400 dark:hover:text-emerald-300"
                      >
                        <ArrowUp className="h-4 w-4 text-slate-400" />
                        .. (Parent Directory)
                      </button>
                    </td>
                  </tr>
                )}
                {displayedEntries.map((entry) => {
                  const isDir = isDirectoryEntry(entry);
                  const editable = isEditableFile(entry);
                  const extractable = isExtractableArchive(entry);
                  return (
                    <tr key={entry.path} className="hover:bg-slate-50 dark:hover:bg-white/[0.03]">
                      <td className="px-3 py-2">
                        <input
                          type="checkbox"
                          aria-label={`Select ${entry.name}`}
                          checked={selected.has(entry.path)}
                          onChange={() => toggleSelect(entry.path)}
                        />
                      </td>
                      <td className="px-3 py-2">
                        <button
                          type="button"
                          onClick={() => handleEntryClick(entry)}
                          className="group inline-flex w-full items-center gap-2.5 text-left font-mono text-slate-900 hover:text-emerald-600 dark:text-slate-100 dark:hover:text-emerald-300"
                        >
                          {isDir ? (
                            <Folder className="h-4 w-4 shrink-0 text-amber-500 transition-transform group-hover:scale-110" />
                          ) : editable ? (
                            <FileCode2 className="h-4 w-4 shrink-0 text-emerald-500" />
                          ) : (
                            <FileText className="h-4 w-4 shrink-0 text-slate-400" />
                          )}
                          <span className="truncate font-medium">{entry.name}</span>
                        </button>
                      </td>
                      <td className="px-3 py-2 text-[11px] uppercase text-slate-500">
                        {isDir ? 'Folder' : (entry.extension || 'File')}
                      </td>
                      <td className="px-3 py-2 font-mono text-slate-600 dark:text-slate-400">
                        {formatSize(entry.sizeBytes, isDir)}
                      </td>
                      <td className="px-3 py-2 text-slate-500 dark:text-slate-400">
                        {formatModifiedDate(entry.modifiedAt)}
                      </td>
                      <td className="px-3 py-2">
                        <div className="flex items-center justify-end gap-1">
                          {isDir ? (
                            <button
                              type="button"
                              title="Open folder"
                              aria-label={`Open folder ${entry.name}`}
                              onClick={() => void navigateTo(entry.path)}
                              className="rounded p-1.5 text-amber-600 hover:bg-amber-500/15 dark:text-amber-400"
                            >
                              <FolderOpen className="h-3.5 w-3.5" />
                            </button>
                          ) : (
                            <button
                              type="button"
                              title="Download"
                              aria-label={`Download ${entry.name}`}
                              onClick={() => void handleDownload(entry.path, entry.name)}
                              className="rounded p-1.5 text-slate-500 hover:bg-slate-200/70 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-white/10 dark:hover:text-white"
                            >
                              <Download className="h-3.5 w-3.5" />
                            </button>
                          )}
                          {extractable && (
                            <button
                              type="button"
                              title="Extract Archive"
                              aria-label={`Extract ${entry.name}`}
                              onClick={() => void handleExtract(entry)}
                              className="rounded p-1.5 text-sky-600 hover:bg-sky-500/15 dark:text-sky-400"
                            >
                              <Archive className="h-3.5 w-3.5" />
                            </button>
                          )}
                          <button
                            type="button"
                            title="Rename"
                            aria-label={`Rename ${entry.name}`}
                            onClick={() =>
                              setModal({
                                kind: 'rename',
                                targetPath: entry.path,
                                currentName: entry.name,
                                value: entry.name,
                              })
                            }
                            className="rounded p-1.5 text-slate-500 hover:bg-slate-200/70 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-white/10 dark:hover:text-white"
                          >
                            <Edit3 className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            title="Copy to path"
                            aria-label={`Copy ${entry.name}`}
                            onClick={() =>
                              setModal({
                                kind: 'copy',
                                targetPath: entry.path,
                                currentName: entry.name,
                                value: entry.path,
                              })
                            }
                            className="rounded p-1.5 text-slate-500 hover:bg-slate-200/70 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-white/10 dark:hover:text-white"
                          >
                            <Files className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            title="Duplicate"
                            aria-label={`Duplicate ${entry.name}`}
                            onClick={() => void handleDuplicate(entry)}
                            className="rounded p-1.5 text-slate-500 hover:bg-slate-200/70 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-white/10 dark:hover:text-white"
                          >
                            <Copy className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            title="Move"
                            aria-label={`Move ${entry.name}`}
                            onClick={() =>
                              setModal({
                                kind: 'move',
                                targetPath: entry.path,
                                currentName: entry.name,
                                value: entry.path,
                              })
                            }
                            className="rounded p-1.5 text-slate-500 hover:bg-slate-200/70 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-white/10 dark:hover:text-white"
                          >
                            <MoveRight className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            title="Delete"
                            aria-label={`Delete ${entry.name}`}
                            onClick={() =>
                              setModal({
                                kind: 'delete',
                                targetPaths: [entry.path],
                                label: entry.name,
                              })
                            }
                            className="rounded p-1.5 text-rose-500 hover:bg-rose-500/15"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {/* Mobile / Android Responsive Card View */}
          <div className="space-y-2 md:hidden">
            {canGoUp && (
              <button
                type="button"
                onClick={handleGoUp}
                className="flex min-h-[44px] w-full items-center gap-2 rounded-xl border border-slate-200 bg-white px-3 py-2 text-left font-mono text-xs text-slate-700 dark:border-white/10 dark:bg-black/25 dark:text-slate-300"
              >
                <ArrowUp className="h-4 w-4 text-slate-400" />
                .. (Parent Directory)
              </button>
            )}
            {displayedEntries.map((entry) => {
              const isDir = isDirectoryEntry(entry);
              const editable = isEditableFile(entry);
              const extractable = isExtractableArchive(entry);
              return (
                <div
                  key={entry.path}
                  className="rounded-xl border border-slate-200 bg-white p-3 dark:border-white/10 dark:bg-black/20"
                >
                  <div className="flex items-start gap-2.5">
                    <input
                      type="checkbox"
                      aria-label={`Select ${entry.name}`}
                      checked={selected.has(entry.path)}
                      onChange={() => toggleSelect(entry.path)}
                      className="mt-1 h-4 w-4 shrink-0"
                    />
                    <button
                      type="button"
                      onClick={() => handleEntryClick(entry)}
                      className="min-w-0 flex-1 text-left"
                    >
                      <div className="flex items-center gap-2">
                        {isDir ? (
                          <Folder className="h-4 w-4 shrink-0 text-amber-500" />
                        ) : editable ? (
                          <FileCode2 className="h-4 w-4 shrink-0 text-emerald-500" />
                        ) : (
                          <FileText className="h-4 w-4 shrink-0 text-slate-400" />
                        )}
                        <span className="truncate font-mono text-xs font-semibold text-slate-900 dark:text-white">
                          {entry.name}
                        </span>
                      </div>
                      <p className="mt-0.5 text-[11px] text-slate-500">
                        {isDir ? 'Folder' : formatSize(entry.sizeBytes, false)}
                        {entry.modifiedAt ? ` · ${formatModifiedDate(entry.modifiedAt)}` : ''}
                      </p>
                    </button>
                  </div>
                  <div className="mt-2.5 flex flex-wrap gap-1.5 border-t border-slate-100 pt-2 dark:border-white/5">
                    {isDir ? (
                      <button
                        type="button"
                        onClick={() => void navigateTo(entry.path)}
                        className="inline-flex min-h-[36px] items-center gap-1 rounded-lg border border-amber-500/30 bg-amber-500/10 px-2.5 text-[11px] font-medium text-amber-700 dark:text-amber-200"
                      >
                        <FolderOpen className="h-3.5 w-3.5" /> Open
                      </button>
                    ) : (
                      <button
                        type="button"
                        onClick={() => void handleDownload(entry.path, entry.name)}
                        className="inline-flex min-h-[36px] items-center gap-1 rounded-lg border border-slate-200 bg-slate-50 px-2.5 text-[11px] text-slate-700 dark:border-white/10 dark:bg-white/5 dark:text-slate-200"
                      >
                        <Download className="h-3.5 w-3.5" /> Download
                      </button>
                    )}
                    {extractable && (
                      <button
                        type="button"
                        onClick={() => void handleExtract(entry)}
                        className="inline-flex min-h-[36px] items-center gap-1 rounded-lg border border-sky-500/30 bg-sky-500/10 px-2.5 text-[11px] text-sky-700 dark:text-sky-200"
                      >
                        <Archive className="h-3.5 w-3.5" /> Extract
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() =>
                        setModal({
                          kind: 'rename',
                          targetPath: entry.path,
                          currentName: entry.name,
                          value: entry.name,
                        })
                      }
                      className="inline-flex min-h-[36px] items-center gap-1 rounded-lg border border-slate-200 bg-slate-50 px-2.5 text-[11px] text-slate-700 dark:border-white/10 dark:bg-white/5 dark:text-slate-200"
                    >
                      <Edit3 className="h-3.5 w-3.5" /> Rename
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        setModal({
                          kind: 'move',
                          targetPath: entry.path,
                          currentName: entry.name,
                          value: entry.path,
                        })
                      }
                      className="inline-flex min-h-[36px] items-center gap-1 rounded-lg border border-slate-200 bg-slate-50 px-2.5 text-[11px] text-slate-700 dark:border-white/10 dark:bg-white/5 dark:text-slate-200"
                    >
                      <MoveRight className="h-3.5 w-3.5" /> Move
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        setModal({
                          kind: 'delete',
                          targetPaths: [entry.path],
                          label: entry.name,
                        })
                      }
                      className="inline-flex min-h-[36px] items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 text-[11px] text-rose-600 dark:text-rose-300"
                    >
                      <Trash2 className="h-3.5 w-3.5" /> Delete
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        </>
      )}

      {/* In-App File Action Modals (zero browser prompt/confirm) */}
      {modal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <form
            onSubmit={handleSubmitModal}
            className="w-full max-w-md rounded-2xl border border-white/15 bg-slate-950 p-5 text-white shadow-2xl"
          >
            <div className="flex items-start justify-between gap-3">
              <h3 className="text-base font-semibold">
                {modal.kind === 'new-file' && 'Create New File'}
                {modal.kind === 'new-folder' && 'Create New Folder'}
                {modal.kind === 'rename' && `Rename "${modal.currentName}"`}
                {modal.kind === 'copy' && `Copy "${modal.currentName}"`}
                {modal.kind === 'move' && `Move "${modal.currentName}"`}
                {modal.kind === 'compress' && 'Compress Selected Items'}
                {modal.kind === 'delete' && 'Confirm Permanent Delete'}
                {modal.kind === 'discard-editor' && 'Unsaved Changes'}
              </h3>
              <button
                type="button"
                aria-label="Close modal"
                onClick={() => setModal(null)}
                className="rounded-lg p-1 text-slate-400 hover:bg-white/10 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {modal.kind === 'delete' ? (
              <p className="mt-2 text-xs text-slate-300">
                Permanently delete <strong>{modal.label}</strong>? This action cannot be undone.
              </p>
            ) : modal.kind === 'discard-editor' ? (
              <p className="mt-2 text-xs text-slate-300">
                You have unsaved changes in <span className="font-mono">{editorPath}</span>. Discard them and continue?
              </p>
            ) : (
              <div className="mt-3 space-y-2">
                <label className="block text-[11px] text-slate-400">
                  {modal.kind === 'new-file' && `File name inside ${directory}`}
                  {modal.kind === 'new-folder' && `Folder name inside ${directory}`}
                  {modal.kind === 'rename' && 'New name'}
                  {(modal.kind === 'copy' || modal.kind === 'move') && 'Destination path (e.g. /plugins/item)'}
                  {modal.kind === 'compress' && `Archive filename (${modal.targetPaths.length} item(s))`}
                </label>
                <input
                  autoFocus
                  type="text"
                  required
                  value={modal.value}
                  onChange={(e) => setModal({ ...modal, value: e.target.value })}
                  placeholder={
                    modal.kind === 'new-file'
                      ? 'notes.txt'
                      : modal.kind === 'new-folder'
                        ? 'configs'
                        : modal.kind === 'compress'
                          ? 'archive.zip'
                          : ''
                  }
                  className="w-full rounded-lg border border-white/15 bg-black/40 px-3 py-2 font-mono text-xs text-white outline-none focus:border-emerald-500"
                />
              </div>
            )}

            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setModal(null)}
                className="min-h-[36px] rounded-lg border border-white/15 px-3 text-xs text-slate-300 hover:bg-white/5"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={busyAction}
                className={`inline-flex min-h-[36px] items-center gap-1.5 rounded-lg px-3.5 text-xs font-medium text-white disabled:opacity-50 ${
                  modal.kind === 'delete' || modal.kind === 'discard-editor'
                    ? 'bg-rose-600 hover:bg-rose-500'
                    : 'bg-emerald-600 hover:bg-emerald-500'
                }`}
              >
                {busyAction && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                {modal.kind === 'delete'
                  ? 'Delete Permanently'
                  : modal.kind === 'discard-editor'
                    ? 'Discard Changes'
                    : modal.kind === 'new-file'
                      ? 'Create File'
                      : modal.kind === 'new-folder'
                        ? 'Create Folder'
                        : modal.kind === 'compress'
                          ? 'Create ZIP'
                          : modal.kind === 'rename'
                            ? 'Rename'
                            : modal.kind === 'copy'
                              ? 'Copy'
                              : 'Move'}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Integrated Code Editor Modal */}
      {editorPath && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-2 sm:p-4">
          <div className="flex h-[88vh] w-full max-w-5xl flex-col overflow-hidden rounded-2xl border border-white/15 bg-slate-950 shadow-2xl sm:h-[82vh]">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/10 px-4 py-2.5">
              <div className="flex min-w-0 items-center gap-2 font-mono text-xs text-white">
                <FileCode2 className="h-4 w-4 shrink-0 text-emerald-400" />
                <span className="truncate">{editorPath}</span>
                {isDirty && (
                  <span className="shrink-0 rounded bg-amber-500/20 px-1.5 py-0.5 font-sans text-[10px] text-amber-300">
                    Unsaved
                  </span>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => setSyntaxPreview((p) => !p)}
                  className="min-h-[34px] rounded-lg border border-white/10 bg-white/5 px-2.5 text-[11px] text-slate-200 hover:bg-white/10"
                >
                  {syntaxPreview ? 'Edit Raw' : 'Syntax View'}
                </button>
                <button
                  type="button"
                  disabled={editorSaving || editorLoading}
                  onClick={() => void handleSaveEditor()}
                  className="inline-flex min-h-[34px] items-center gap-1 rounded-lg bg-emerald-600 px-3 text-[11px] font-medium text-white hover:bg-emerald-500 disabled:opacity-50"
                >
                  {editorSaving ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Save className="h-3.5 w-3.5" />}
                  Save
                </button>
                <button
                  type="button"
                  aria-label="Close editor"
                  onClick={() => {
                    if (isDirty) {
                      setModal({ kind: 'discard-editor', pendingEntry: null });
                      return;
                    }
                    setEditorPath(null);
                  }}
                  className="min-h-[34px] rounded-lg p-1.5 text-slate-400 hover:bg-white/10 hover:text-white"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>

            {/* Search & Replace Bar */}
            <div className="flex flex-wrap items-center gap-2 border-b border-white/10 bg-black/30 px-4 py-2 text-xs">
              <input
                value={findTerm}
                onChange={(e) => setFindTerm(e.target.value)}
                placeholder="Find..."
                className="min-w-[120px] flex-1 rounded border border-white/10 bg-black/40 px-2 py-1.5 text-white outline-none focus:border-emerald-500/50 sm:flex-none"
              />
              <input
                value={replaceTerm}
                onChange={(e) => setReplaceTerm(e.target.value)}
                placeholder="Replace with..."
                className="min-w-[120px] flex-1 rounded border border-white/10 bg-black/40 px-2 py-1.5 text-white outline-none focus:border-emerald-500/50 sm:flex-none"
              />
              <button
                type="button"
                onClick={() => {
                  if (!findTerm) return;
                  setEditorContent((prev) => prev.split(findTerm).join(replaceTerm));
                }}
                className="rounded border border-white/15 bg-white/5 px-2.5 py-1.5 text-[11px] text-slate-200 hover:bg-white/10"
              >
                Replace All
              </button>
              <span className="ml-auto font-mono text-[11px] text-slate-500">
                {editorLines.length} lines · {editorContent.length} chars
              </span>
            </div>

            {editorLoading ? (
              <div className="flex flex-1 items-center justify-center gap-2 text-xs text-slate-400">
                <Loader2 className="h-4 w-4 animate-spin text-emerald-400" /> Loading file contents...
              </div>
            ) : syntaxPreview ? (
              <div className="flex-1 overflow-auto bg-[#0b1017] p-3 font-mono text-xs leading-5">
                {editorLines.map((ln, idx) => (
                  <div key={idx} className="flex gap-3">
                    <span className="w-10 shrink-0 select-none text-right text-slate-600">{idx + 1}</span>
                    <pre className="whitespace-pre-wrap break-all">{renderHighlightedLine(ln, editorExt)}</pre>
                  </div>
                ))}
              </div>
            ) : (
              <div className="flex flex-1 overflow-hidden bg-[#0b1017]">
                <div className="hidden w-12 shrink-0 select-none overflow-hidden border-r border-white/5 bg-black/30 py-3 pr-2 text-right font-mono text-xs leading-5 text-slate-600 sm:block">
                  {editorLines.map((_, idx) => (
                    <div key={idx}>{idx + 1}</div>
                  ))}
                </div>
                <textarea
                  aria-label="Code editor content"
                  spellCheck={false}
                  value={editorContent}
                  onChange={(e) => setEditorContent(e.target.value)}
                  className="h-full flex-1 resize-none bg-transparent p-3 font-mono text-xs leading-5 text-slate-100 outline-none"
                />
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
