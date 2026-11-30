import { Injectable } from '@angular/core';
import { H264FramePayload } from '../http/portal-http.adapter';

export type VideoDecodeOutcome = 'decoded' | 'need-keyframe' | 'error';

function codecStringFromAvcc(avcc: Uint8Array): string {
  if (avcc.length < 4) {
    return 'avc1.42E01F';
  }
  const profile = avcc[1].toString(16).padStart(2, '0').toUpperCase();
  const compat = avcc[2].toString(16).padStart(2, '0').toUpperCase();
  const level = avcc[3].toString(16).padStart(2, '0').toUpperCase();
  return `avc1.${profile}${compat}${level}`;
}

function bytesEqual(a: Uint8Array | null, b: Uint8Array): boolean {
  if (a === null || a.length !== b.length) {
    return false;
  }
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) {
      return false;
    }
  }
  return true;
}

function isLinuxWebKitGtk(): boolean {
  const win = globalThis as { __ULTRADESK_DISABLE_WEBCODECS__?: boolean };
  if (win.__ULTRADESK_DISABLE_WEBCODECS__) {
    return true;
  }
  const ua = typeof navigator !== 'undefined' ? navigator.userAgent : '';
  return /Linux/i.test(ua) && /AppleWebKit/i.test(ua) && !/Chrome|Chromium|Edg/i.test(ua);
}

@Injectable({ providedIn: 'root' })
export class WebCodecsVideoAdapter {
  private decoder: VideoDecoder | null = null;
  private configuredAvcc: Uint8Array<ArrayBuffer> | null = null;
  private configuredW = 0;
  private configuredH = 0;
  private awaitingKeyframe = true;
  private onOutputCb: ((vf: VideoFrame) => void) | null = null;
  private onFatalErrorCb: (() => void) | null = null;

  async detectH264Support(): Promise<boolean> {
    if (
      isLinuxWebKitGtk() ||
      typeof VideoDecoder === 'undefined' ||
      typeof EncodedVideoChunk === 'undefined' ||
      typeof VideoDecoder.isConfigSupported !== 'function'
    ) {
      return false;
    }
    try {
      const res = await VideoDecoder.isConfigSupported({
        codec: 'avc1.42E01F',
        optimizeForLatency: true,
      });
      return Boolean(res.supported);
    } catch {
      return false;
    }
  }

  decode(
    frame: H264FramePayload,
    onOutput: (vf: VideoFrame) => void,
    onFatalError: () => void,
  ): VideoDecodeOutcome {
    this.onOutputCb = onOutput;
    this.onFatalErrorCb = onFatalError;

    if (this.decoder === null || this.decoder.state === 'closed') {
      if (!frame.isKeyframe || frame.avcc.length < 4) {
        return 'need-keyframe';
      }
      this.decoder = new VideoDecoder({
        output: (vf) => this.handleOutput(vf),
        error: () => this.handleError(),
      });
    }

    if (
      frame.isKeyframe &&
      frame.avcc.length >= 4 &&
      (this.decoder.state === 'unconfigured' ||
        this.configuredW !== frame.width ||
        this.configuredH !== frame.height ||
        !bytesEqual(this.configuredAvcc, frame.avcc))
    ) {
      try {
        this.decoder.configure({
          codec: codecStringFromAvcc(frame.avcc),
          description: frame.avcc,
          optimizeForLatency: true,
        });
      } catch {
        this.reset();
        return 'error';
      }
      this.configuredAvcc = frame.avcc.slice();
      this.configuredW = frame.width;
      this.configuredH = frame.height;
      this.awaitingKeyframe = false;
    }

    if (this.awaitingKeyframe || this.decoder.state !== 'configured') {
      if (!frame.isKeyframe || this.decoder.state !== 'configured') {
        return 'need-keyframe';
      }
    }

    try {
      this.decoder.decode(
        new EncodedVideoChunk({
          type: frame.isKeyframe ? 'key' : 'delta',
          timestamp: frame.seq * 16667,
          data: frame.sample,
        }),
      );
      this.awaitingKeyframe = false;
      return 'decoded';
    } catch {
      this.reset();
      return 'error';
    }
  }

  reset(): void {
    if (this.decoder && this.decoder.state !== 'closed') {
      try {
        this.decoder.close();
      } catch {
        void 0;
      }
    }
    this.decoder = null;
    this.configuredAvcc = null;
    this.configuredW = 0;
    this.configuredH = 0;
    this.awaitingKeyframe = true;
    this.onOutputCb = null;
    this.onFatalErrorCb = null;
  }

  private handleOutput(vf: VideoFrame): void {
    const cb = this.onOutputCb;
    if (!cb) {
      vf.close();
      return;
    }
    cb(vf);
  }

  private handleError(): void {
    const cb = this.onFatalErrorCb;
    this.reset();
    cb?.();
  }
}
