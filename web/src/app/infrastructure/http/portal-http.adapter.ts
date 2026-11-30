import { Injectable } from '@angular/core';
import { RemoteInputEvent } from '../../domain/models/input.model';
import { SessionSnapshot } from '../../domain/models/session.model';
import { parseSessionSnapshot } from '../parsers/session-snapshot.parser';

const VIEWER_TOKEN = '__TOKEN__';
const UDFR_MAGIC = 0x52464455;
const UDFR_HEADER_BYTES = 36;
const UDHV_MAGIC = 0x56484455;
const UDHV_HEADER_BYTES = 36;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export interface FrameFetchResult {
  readonly kind: 'not-modified' | 'frame';
  readonly version: number;
  readonly blob?: Blob;
}

export interface RawFramePayload {
  readonly version: number;
  readonly canvasWidth: number;
  readonly canvasHeight: number;
  readonly rectX: number;
  readonly rectY: number;
  readonly rectW: number;
  readonly rectH: number;
  readonly rgba: Uint8ClampedArray<ArrayBuffer>;
}

export interface H264FramePayload {
  readonly version: number;
  readonly width: number;
  readonly height: number;
  readonly seq: number;
  readonly isKeyframe: boolean;
  readonly avcc: Uint8Array<ArrayBuffer>;
  readonly sample: Uint8Array<ArrayBuffer>;
}

export type RawFrameFetchResult =
  | { readonly kind: 'frame'; readonly frame: RawFramePayload }
  | { readonly kind: 'h264'; readonly frame: H264FramePayload }
  | { readonly kind: 'not-modified'; readonly version: number }
  | { readonly kind: 'idle' }
  | { readonly kind: 'unsupported' };

function parseRawFramePayload(buf: ArrayBuffer): RawFramePayload | null {
  if (buf.byteLength < UDFR_HEADER_BYTES) {
    return null;
  }
  const view = new DataView(buf);
  if (view.getUint32(0, true) !== UDFR_MAGIC) {
    return null;
  }
  const version = Number(view.getBigUint64(4, true));
  const canvasWidth = view.getUint32(12, true);
  const canvasHeight = view.getUint32(16, true);
  const rectX = view.getUint32(20, true);
  const rectY = view.getUint32(24, true);
  const rectW = view.getUint32(28, true);
  const rectH = view.getUint32(32, true);
  if (
    canvasWidth === 0 ||
    canvasHeight === 0 ||
    rectX + rectW > canvasWidth ||
    rectY + rectH > canvasHeight ||
    UDFR_HEADER_BYTES + rectW * rectH * 4 !== buf.byteLength
  ) {
    return null;
  }
  const rgba = new Uint8ClampedArray(buf, UDFR_HEADER_BYTES, rectW * rectH * 4);
  return {
    version,
    canvasWidth,
    canvasHeight,
    rectX,
    rectY,
    rectW,
    rectH,
    rgba,
  };
}

export function parseH264FramePayload(buf: ArrayBuffer): H264FramePayload | null {
  if (buf.byteLength < UDHV_HEADER_BYTES) {
    return null;
  }
  const view = new DataView(buf);
  if (view.getUint32(0, true) !== UDHV_MAGIC) {
    return null;
  }
  const version = Number(view.getBigUint64(4, true));
  const width = view.getUint32(12, true);
  const height = view.getUint32(16, true);
  const seq = view.getUint32(20, true);
  const flags = view.getUint32(24, true);
  const avccLen = view.getUint32(28, true);
  const sampleLen = view.getUint32(32, true);
  if (
    width === 0 ||
    height === 0 ||
    sampleLen === 0 ||
    UDHV_HEADER_BYTES + avccLen + sampleLen !== buf.byteLength
  ) {
    return null;
  }
  const avcc = new Uint8Array(buf, UDHV_HEADER_BYTES, avccLen);
  const sample = new Uint8Array(buf, UDHV_HEADER_BYTES + avccLen, sampleLen);
  return {
    version,
    width,
    height,
    seq,
    isKeyframe: (flags & 1) !== 0,
    avcc,
    sample,
  };
}

@Injectable({ providedIn: 'root' })
export class PortalHttpAdapter {
  async fetchStatus(): Promise<SessionSnapshot> {
    const response = await fetch('/status', {
      headers: {
        'X-Viewer-Token': VIEWER_TOKEN,
      },
      signal: AbortSignal.timeout(3000),
    });
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }
    const raw: unknown = await response.json();
    return parseSessionSnapshot(raw);
  }

  async postJson(
    path: string,
    payload: Readonly<Record<string, unknown>> = {},
    fallbackError = 'Request failed',
  ): Promise<Record<string, unknown>> {
    const response = await fetch(path, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Viewer-Token': VIEWER_TOKEN,
      },
      body: JSON.stringify(payload),
      keepalive: true,
    });
    const data: unknown = await response.json().catch(() => ({}));
    const record = isRecord(data) ? data : {};
    if (!response.ok || record['ok'] === false) {
      const errMsg = typeof record['error'] === 'string' ? record['error'] : fallbackError;
      throw new Error(errMsg);
    }
    return record;
  }

  async checkUpdate(apiUrl?: string): Promise<Record<string, unknown>> {
    const payload = apiUrl ? { api_url: apiUrl } : {};
    return this.postJson('/update/check', payload, 'Failed to check for updates');
  }

  async confirmUpdate(version?: string | null): Promise<Record<string, unknown>> {
    const payload = version ? { version } : {};
    return this.postJson('/update/confirm', payload, 'Failed to confirm update');
  }

  async dismissUpdate(version?: string | null): Promise<Record<string, unknown>> {
    const payload = version ? { version } : {};
    return this.postJson('/update/later', payload, 'Failed to dismiss update');
  }

  async sendInputEvent(event: RemoteInputEvent, fallbackError: string): Promise<void> {
    await this.postJson('/event', event, fallbackError);
  }

  async fetchFrame(
    needNewVersion: boolean,
    lastFrameVersion: number,
    targetQuality: number,
    expectedVersion: number,
  ): Promise<FrameFetchResult | null> {
    const url = needNewVersion
      ? `/frame.jpg?v=${lastFrameVersion}&q=${targetQuality}`
      : `/frame.jpg?q=${targetQuality}`;
    const response = await fetch(url, {
      cache: 'no-store',
      headers: {
        'X-Viewer-Token': VIEWER_TOKEN,
      },
      signal: AbortSignal.timeout(3000),
    });
    if (response.status === 304) {
      return { kind: 'not-modified', version: expectedVersion };
    }
    if (response.status === 200) {
      const blob = await response.blob();
      const headerVer = Number(response.headers.get('X-Frame-Version') || expectedVersion);
      return { kind: 'frame', version: headerVer, blob };
    }
    return null;
  }

  async fetchRawFrame(
    lastFrameVersion: number,
    waitMs: number,
    allowH264 = false,
  ): Promise<RawFrameFetchResult | null> {
    try {
      const response = await fetch(
        `/frame.raw?v=${lastFrameVersion}&wait=${waitMs}${allowH264 ? '&codecs=h264' : ''}`,
        {
          cache: 'no-store',
          headers: {
            'X-Viewer-Token': VIEWER_TOKEN,
          },
          signal: AbortSignal.timeout(3000),
        },
      );
      if (response.status === 404) {
        return { kind: 'unsupported' };
      }
      if (response.status === 204) {
        return { kind: 'idle' };
      }
      if (response.status === 304) {
        const rawVer = response.headers.get('X-Frame-Version');
        const parsed = rawVer ? Number(rawVer) : NaN;
        return {
          kind: 'not-modified',
          version: Number.isFinite(parsed) ? parsed : lastFrameVersion,
        };
      }
      if (response.status === 200) {
        const buf = await response.arrayBuffer();
        if (buf.byteLength < 4) {
          return null;
        }
        const magic = new DataView(buf).getUint32(0, true);
        if (magic === UDFR_MAGIC) {
          const frame = parseRawFramePayload(buf);
          return frame ? { kind: 'frame', frame } : null;
        }
        if (magic === UDHV_MAGIC) {
          const frame = parseH264FramePayload(buf);
          return frame ? { kind: 'h264', frame } : null;
        }
        return null;
      }
      return null;
    } catch {
      return null;
    }
  }

  async requestVideoKeyframe(): Promise<void> {
    try {
      await this.postJson('/video/keyframe', {});
    } catch {
      void 0;
    }
  }
}
