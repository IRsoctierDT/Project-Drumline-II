import React, { useEffect, useRef, useState } from 'react';
import { Loader2, Mic, Square, Upload, X } from 'lucide-react';

interface VoiceNoteRecorderProps {
  eventId: string;
  onTranscriptReady: (transcript: string) => void;
  onNotify: (msg: string) => void;
}

interface SpeechRecognitionAlternativeLike {
  transcript: string;
}

interface SpeechRecognitionResultLike {
  isFinal: boolean;
  0: SpeechRecognitionAlternativeLike;
}

interface SpeechRecognitionEventLike {
  resultIndex: number;
  results: ArrayLike<SpeechRecognitionResultLike>;
}

interface SpeechRecognitionLike {
  continuous: boolean;
  interimResults: boolean;
  lang: string;
  onresult: ((event: SpeechRecognitionEventLike) => void) | null;
  onerror: (() => void) | null;
  start: () => void;
  stop: () => void;
  abort: () => void;
}

type SpeechRecognitionCtor = new () => SpeechRecognitionLike;

function getSpeechRecognitionCtor(): SpeechRecognitionCtor | null {
  const win = window as unknown as {
    SpeechRecognition?: SpeechRecognitionCtor;
    webkitSpeechRecognition?: SpeechRecognitionCtor;
  };
  return win.SpeechRecognition ?? win.webkitSpeechRecognition ?? null;
}

function blobToBase64(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onloadend = () => {
      const result = typeof reader.result === 'string' ? reader.result : '';
      const commaIdx = result.indexOf(',');
      resolve(commaIdx >= 0 ? result.slice(commaIdx + 1) : result);
    };
    reader.onerror = () => reject(new Error('Failed to read recorded audio data.'));
    reader.readAsDataURL(blob);
  });
}

function formatDuration(seconds: number): string {
  const mins = Math.floor(seconds / 60);
  const secs = seconds % 60;
  return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
}

const WAVEFORM_BAR_COUNT = 14;

export const VoiceNoteRecorder: React.FC<VoiceNoteRecorderProps> = ({
  eventId,
  onTranscriptReady,
  onNotify,
}) => {
  const [status, setStatus] = useState<'idle' | 'recording' | 'transcribing'>('idle');
  const [elapsedSec, setElapsedSec] = useState(0);
  const [levels, setLevels] = useState<number[]>(() => Array(WAVEFORM_BAR_COUNT).fill(18));
  const [livePreview, setLivePreview] = useState('');
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const mediaRecorderRef = useRef<MediaRecorder | null>(null);
  const mediaStreamRef = useRef<MediaStream | null>(null);
  const audioCtxRef = useRef<AudioContext | null>(null);
  const rafRef = useRef<number | null>(null);
  const chunksRef = useRef<Blob[]>([]);
  const speechRecRef = useRef<SpeechRecognitionLike | null>(null);
  const liveTranscriptRef = useRef<string>('');
  const discardRef = useRef<boolean>(false);
  const uploadInputRef = useRef<HTMLInputElement | null>(null);
  const activeEventIdRef = useRef<string>(eventId);

  useEffect(() => {
    activeEventIdRef.current = eventId;
  }, [eventId]);

  const stopVisualResources = () => {
    if (rafRef.current !== null) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
    if (audioCtxRef.current) {
      void audioCtxRef.current.close().catch(() => undefined);
      audioCtxRef.current = null;
    }
    if (mediaStreamRef.current) {
      mediaStreamRef.current.getTracks().forEach((track) => track.stop());
      mediaStreamRef.current = null;
    }
    if (speechRecRef.current) {
      try {
        speechRecRef.current.stop();
      } catch {
        // Ignore stop errors if already stopped
      }
      speechRecRef.current = null;
    }
    setLevels(Array(WAVEFORM_BAR_COUNT).fill(18));
  };

  useEffect(() => {
    return () => {
      discardRef.current = true;
      if (mediaRecorderRef.current && mediaRecorderRef.current.state !== 'inactive') {
        try {
          mediaRecorderRef.current.stop();
        } catch {
          // Ignore teardown errors
        }
      }
      stopVisualResources();
    };
  }, []);

  useEffect(() => {
    if (status !== 'recording') return;
    const timer = window.setInterval(() => {
      setElapsedSec((s) => s + 1);
    }, 1000);
    return () => window.clearInterval(timer);
  }, [status]);

  const transcribeBlob = async (blob: Blob, fallbackLiveText: string) => {
    setStatus('transcribing');
    setErrorMsg(null);
    try {
      const audioBase64 = await blobToBase64(blob);
      const res = await fetch('/api/transcribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          audioBase64,
          mimeType: blob.type || 'audio/webm',
          eventId: activeEventIdRef.current,
        }),
      });

      const payload = (await res.json().catch(() => null)) as {
        transcript?: string;
        error?: string;
      } | null;

      if (!res.ok) {
        // If server transcription fails but browser live speech captured real text, use it cleanly
        if (fallbackLiveText.trim()) {
          onTranscriptReady(fallbackLiveText.trim());
          onNotify('Added voice finding using browser speech recognition.');
          setStatus('idle');
          return;
        }
        throw new Error(payload?.error || `Transcription failed (HTTP ${res.status})`);
      }

      const finalText = (payload?.transcript || fallbackLiveText || '').trim();
      if (!finalText) {
        throw new Error('No speech detected in the recording. Please try again.');
      }

      onTranscriptReady(finalText);
      onNotify(`Transcribed voice finding into ${activeEventIdRef.current} notes.`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to transcribe audio.');
    } finally {
      setStatus('idle');
      setLivePreview('');
      liveTranscriptRef.current = '';
      setElapsedSec(0);
    }
  };

  const handleStartRecording = async () => {
    setErrorMsg(null);
    setLivePreview('');
    liveTranscriptRef.current = '';
    discardRef.current = false;
    chunksRef.current = [];
    setElapsedSec(0);

    if (!navigator.mediaDevices?.getUserMedia || typeof MediaRecorder === 'undefined') {
      setErrorMsg('Audio recording is not supported in this browser. Upload an audio clip instead.');
      return;
    }

    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      mediaStreamRef.current = stream;

      const preferredTypes = [
        'audio/webm;codecs=opus',
        'audio/webm',
        'audio/mp4',
        'audio/ogg;codecs=opus',
      ];
      const selectedType = preferredTypes.find((t) => MediaRecorder.isTypeSupported(t));
      const recorder = selectedType
        ? new MediaRecorder(stream, { mimeType: selectedType })
        : new MediaRecorder(stream);

      recorder.ondataavailable = (e) => {
        if (e.data.size > 0) chunksRef.current.push(e.data);
      };

      recorder.onstop = () => {
        const liveCaptured = liveTranscriptRef.current;
        const mimeType = recorder.mimeType || selectedType || 'audio/webm';
        const audioBlob = new Blob(chunksRef.current, { type: mimeType });
        chunksRef.current = [];
        stopVisualResources();

        if (discardRef.current) {
          setStatus('idle');
          setLivePreview('');
          setElapsedSec(0);
          return;
        }

        if (audioBlob.size < 120) {
          if (liveCaptured.trim()) {
            onTranscriptReady(liveCaptured.trim());
            onNotify(`Added voice finding to ${activeEventIdRef.current} notes.`);
          } else {
            setErrorMsg('Recording was too short. Hold for at least a second while speaking.');
          }
          setStatus('idle');
          return;
        }

        void transcribeBlob(audioBlob, liveCaptured);
      };

      mediaRecorderRef.current = recorder;
      recorder.start(250);
      setStatus('recording');

      // Real-time Web Audio waveform visualizer
      const AudioCtx =
        window.AudioContext ||
        (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
      if (AudioCtx) {
        const ctx = new AudioCtx();
        audioCtxRef.current = ctx;
        const source = ctx.createMediaStreamSource(stream);
        const analyser = ctx.createAnalyser();
        analyser.fftSize = 64;
        source.connect(analyser);
        const freqData = new Uint8Array(analyser.frequencyBinCount);

        const updateMeter = () => {
          analyser.getByteFrequencyData(freqData);
          const nextLevels: number[] = [];
          const step = Math.max(1, Math.floor(freqData.length / WAVEFORM_BAR_COUNT));
          for (let i = 0; i < WAVEFORM_BAR_COUNT; i++) {
            const val = freqData[i * step] ?? 0;
            nextLevels.push(Math.max(16, Math.min(100, Math.round((val / 210) * 100))));
          }
          setLevels(nextLevels);
          rafRef.current = requestAnimationFrame(updateMeter);
        };
        rafRef.current = requestAnimationFrame(updateMeter);
      }

      // Optional live browser speech preview while recording
      const SpeechCtor = getSpeechRecognitionCtor();
      if (SpeechCtor) {
        try {
          const rec = new SpeechCtor();
          rec.continuous = true;
          rec.interimResults = true;
          rec.lang = 'en-US';
          let finalized = '';
          rec.onresult = (ev) => {
            let interim = '';
            for (let i = ev.resultIndex; i < ev.results.length; i++) {
              const seg = ev.results[i][0]?.transcript ?? '';
              if (ev.results[i].isFinal) {
                finalized += `${seg} `;
              } else {
                interim += seg;
              }
            }
            const combined = `${finalized}${interim}`.trim();
            liveTranscriptRef.current = combined;
            setLivePreview(combined);
          };
          rec.onerror = () => {
            // Silently rely on MediaRecorder + server transcription
          };
          rec.start();
          speechRecRef.current = rec;
        } catch {
          // Browser speech preview unavailable; server transcription handles it cleanly
        }
      }
    } catch (err) {
      stopVisualResources();
      setStatus('idle');
      const name = err instanceof DOMException ? err.name : '';
      if (name === 'NotAllowedError' || name === 'PermissionDeniedError') {
        setErrorMsg('Microphone permission was denied. Allow microphone access or upload an audio clip.');
      } else {
        setErrorMsg('Could not access microphone. Check your audio input device or upload a clip.');
      }
    }
  };

  const handleStopAndTranscribe = () => {
    discardRef.current = false;
    if (mediaRecorderRef.current && mediaRecorderRef.current.state !== 'inactive') {
      mediaRecorderRef.current.stop();
    } else {
      stopVisualResources();
      setStatus('idle');
    }
  };

  const handleCancelRecording = () => {
    discardRef.current = true;
    if (mediaRecorderRef.current && mediaRecorderRef.current.state !== 'inactive') {
      mediaRecorderRef.current.stop();
    } else {
      stopVisualResources();
      setStatus('idle');
      setLivePreview('');
      setElapsedSec(0);
    }
  };

  const handleAudioFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    if (file.size > 10 * 1024 * 1024) {
      setErrorMsg('Audio file exceeds 10 MB limit.');
      return;
    }
    void transcribeBlob(file, '');
  };

  return (
    <div className="space-y-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        {status === 'idle' && (
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void handleStartRecording()}
              className="glass-btn px-3 py-1.5 text-xs"
            >
              <Mic className="w-3.5 h-3.5 text-blue-500" />
              <span>Record Voice Finding</span>
            </button>

            <input
              ref={uploadInputRef}
              type="file"
              accept="audio/webm,audio/mp3,audio/mpeg,audio/wav,audio/mp4,audio/ogg,audio/m4a"
              onChange={handleAudioFileUpload}
              className="hidden"
            />
            <button
              type="button"
              onClick={() => uploadInputRef.current?.click()}
              className="glass-btn px-2.5 py-1.5 text-xs text-slate-600 dark:text-slate-300"
              title="Transcribe an existing audio clip"
            >
              <Upload className="w-3.5 h-3.5" />
              <span>Audio Clip</span>
            </button>
          </div>
        )}

        {status === 'recording' && (
          <div className="w-full p-3 rounded-xl bg-red-500/[0.06] dark:bg-red-500/[0.09] border border-red-500/25 space-y-2.5">
            <div className="flex items-center justify-between gap-3">
              <div className="flex items-center gap-2.5 min-w-0">
                <span
                  className="w-2 h-2 rounded-full bg-red-500 animate-pulse shrink-0"
                  aria-hidden="true"
                />
                <span className="font-mono text-xs font-semibold text-red-600 dark:text-red-400 tabular-nums">
                  {formatDuration(elapsedSec)}
                </span>
                {/* Live Amplitude Waveform */}
                <div
                  className="flex items-center gap-[2px] h-5"
                  aria-hidden="true"
                >
                  {levels.map((lvl, idx) => (
                    <span
                      key={idx}
                      className="w-[2.5px] rounded-full bg-red-500/80 dark:bg-red-400/85 transition-[height] duration-75"
                      style={{ height: `${Math.max(4, Math.round((lvl / 100) * 18))}px` }}
                    />
                  ))}
                </div>
              </div>

              <div className="flex items-center gap-1.5 shrink-0">
                <button
                  type="button"
                  onClick={handleCancelRecording}
                  aria-label="Discard recording"
                  className="glass-btn p-1.5 text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-white"
                  title="Discard recording"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
                <button
                  type="button"
                  onClick={handleStopAndTranscribe}
                  className="glass-btn-primary px-3 py-1.5 text-xs"
                >
                  <Square className="w-3 h-3 fill-current" />
                  <span>Stop & Insert</span>
                </button>
              </div>
            </div>

            {livePreview && (
              <div className="text-xs text-slate-600 dark:text-slate-300 italic leading-relaxed border-t border-red-500/15 pt-2">
                “{livePreview}”
              </div>
            )}
          </div>
        )}

        {status === 'transcribing' && (
          <div className="w-full px-3.5 py-2.5 rounded-xl bg-blue-500/[0.06] dark:bg-blue-500/[0.1] border border-blue-500/25 flex items-center gap-2.5 text-xs text-blue-700 dark:text-blue-300">
            <Loader2 className="w-3.5 h-3.5 animate-spin shrink-0" />
            <span>Transcribing analyst audio finding into {eventId}...</span>
          </div>
        )}
      </div>

      {errorMsg && (
        <div
          role="alert"
          className="text-xs text-red-600 dark:text-red-400 flex items-center justify-between gap-2"
        >
          <span>{errorMsg}</span>
          <button
            type="button"
            onClick={() => setErrorMsg(null)}
            className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 shrink-0"
            aria-label="Dismiss audio error"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}
    </div>
  );
};
