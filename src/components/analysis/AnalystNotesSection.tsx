'use client';

import React, { useState, useEffect } from 'react';
import { AnalystAnnotation, AnnotationTargetType } from '@/types/attack-path';
import {
  getAnnotationsForTarget,
  addAnnotation,
  updateAnnotation,
  deleteAnnotation,
  MAX_ANNOTATION_LENGTH,
} from '@/lib/storage/annotation-storage';
import { Plus, Pencil, Trash2, Check, X } from 'lucide-react';

interface AnalystNotesSectionProps {
  scanId: string;
  targetType: AnnotationTargetType;
  targetId: string;
}

export function AnalystNotesSection({
  scanId,
  targetType,
  targetId,
}: AnalystNotesSectionProps) {
  const [notes, setNotes] = useState<AnalystAnnotation[]>([]);
  const [draft, setDraft] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editDraft, setEditDraft] = useState('');

  useEffect(() => {
    queueMicrotask(() => {
      setNotes(getAnnotationsForTarget(scanId, targetType, targetId));
      setDraft('');
      setError(null);
      setEditingId(null);
      setEditDraft('');
    });
  }, [scanId, targetType, targetId]);

  const handleAdd = (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const res = addAnnotation(scanId, targetType, targetId, draft);
    if (!res.success) {
      setError(res.error || 'Could not save note.');
      return;
    }
    setDraft('');
    setNotes(getAnnotationsForTarget(scanId, targetType, targetId));
  };

  const handleStartEdit = (note: AnalystAnnotation) => {
    setEditingId(note.id);
    setEditDraft(note.content);
    setError(null);
  };

  const handleSaveEdit = (id: string) => {
    setError(null);
    const res = updateAnnotation(id, editDraft);
    if (!res.success) {
      setError(res.error || 'Could not update note.');
      return;
    }
    setEditingId(null);
    setEditDraft('');
    setNotes(getAnnotationsForTarget(scanId, targetType, targetId));
  };

  const handleDelete = (id: string) => {
    deleteAnnotation(id);
    if (editingId === id) {
      setEditingId(null);
      setEditDraft('');
    }
    setNotes(getAnnotationsForTarget(scanId, targetType, targetId));
  };

  return (
    <div className="rounded-md border border-[#27272a] bg-[#121215] p-3 space-y-3">
      <div className="flex items-center justify-between gap-2">
        <span className="text-[10px] font-mono uppercase tracking-wider text-[#a1a1aa] font-semibold">
          Analyst Notes ({notes.length})
        </span>
        <span className="rounded border border-amber-500/30 bg-amber-950/20 px-1.5 py-0.5 text-[9px] font-mono text-amber-400">
          Analyst Observation · Local
        </span>
      </div>

      {/* Add Note Form */}
      <form onSubmit={handleAdd} className="space-y-2">
        <textarea
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          placeholder="Record manual verification notes, credentials scope, or observations..."
          rows={2}
          maxLength={MAX_ANNOTATION_LENGTH + 50}
          className="w-full rounded bg-[#09090b] border border-[#27272a] p-2 text-xs font-sans text-[#f4f4f5] placeholder-[#52525b] focus:border-[#34D399] focus:outline-none resize-y"
        />

        {error && (
          <div className="text-[11px] font-mono text-rose-400">{error}</div>
        )}

        <div className="flex items-center justify-between">
          <span className="text-[10px] font-mono text-[#52525b]">
            {draft.trim().length}/{MAX_ANNOTATION_LENGTH}
          </span>
          <button
            type="submit"
            className="inline-flex items-center gap-1 rounded border border-[#27272a] bg-[#18181b] px-2.5 py-1 text-[11px] font-mono text-[#34D399] hover:border-[#34D399]/50 transition-colors"
          >
            <Plus className="h-3 w-3" />
            <span>Add Note</span>
          </button>
        </div>
      </form>

      {/* Notes List */}
      {notes.length === 0 ? (
        <div className="text-[11px] font-mono text-[#52525b] pt-1 border-t border-[#1f1f23]">
          No analyst notes recorded for this {targetType}.
        </div>
      ) : (
        <div className="space-y-2 pt-2 border-t border-[#1f1f23]">
          {notes.map((note) => (
            <div
              key={note.id}
              className="rounded border border-[#27272a] bg-[#09090b] p-2.5 space-y-1.5"
            >
              {editingId === note.id ? (
                <div className="space-y-2">
                  <textarea
                    value={editDraft}
                    onChange={(e) => setEditDraft(e.target.value)}
                    rows={2}
                    className="w-full rounded bg-[#121215] border border-[#34D399] p-1.5 text-xs font-sans text-[#f4f4f5] focus:outline-none resize-y"
                  />
                  <div className="flex items-center justify-end gap-1.5 font-mono text-[10px]">
                    <button
                      type="button"
                      onClick={() => setEditingId(null)}
                      className="inline-flex items-center gap-1 rounded border border-[#27272a] px-2 py-0.5 text-[#a1a1aa] hover:text-[#f4f4f5]"
                    >
                      <X className="h-3 w-3" />
                      <span>Cancel</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => handleSaveEdit(note.id)}
                      className="inline-flex items-center gap-1 rounded border border-[#34D399]/40 bg-[#34D399]/10 px-2 py-0.5 text-[#34D399]"
                    >
                      <Check className="h-3 w-3" />
                      <span>Save</span>
                    </button>
                  </div>
                </div>
              ) : (
                <>
                  <p className="text-xs font-sans text-[#f4f4f5] whitespace-pre-wrap break-words">
                    {note.content}
                  </p>
                  <div className="flex items-center justify-between text-[10px] font-mono text-[#52525b]">
                    <span>
                      {new Date(note.updatedAt).toLocaleString()}
                      {note.updatedAt !== note.createdAt ? ' (edited)' : ''}
                    </span>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => handleStartEdit(note)}
                        className="text-[#71717a] hover:text-[#f4f4f5] p-0.5"
                        title="Edit note"
                        aria-label="Edit note"
                      >
                        <Pencil className="h-3 w-3" />
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDelete(note.id)}
                        className="text-[#71717a] hover:text-rose-400 p-0.5"
                        title="Delete note"
                        aria-label="Delete note"
                      >
                        <Trash2 className="h-3 w-3" />
                      </button>
                    </div>
                  </div>
                </>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
