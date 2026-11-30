use crate::protocol::encode_byte_array_fields;
use crate::screen::{rgb555_lut, MAX_DISPLAY_HEIGHT, MAX_DISPLAY_PIXELS, MAX_DISPLAY_WIDTH};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
#[cfg(target_os = "linux")]
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

pub const PACKET_VIDEO_H264: u8 = 55;
pub const PACKET_VIDEO_CAP: u8 = 56;
pub const VIDEO_CAP_H264: u8 = 0x01;
pub const VIDEO_CAP_REQUEST_KEYFRAME: u8 = 0x02;
pub const UDHV_MAGIC: &[u8; 4] = b"UDHV";
pub const UDHV_HEADER_BYTES: usize = 36;
pub const MAX_H264_FRAME_BYTES: usize = 2 * 1024 * 1024;

const MAX_AVCC_BYTES: usize = 4096;
const VIDEO_META_BYTES: usize = 21;
const FLV_HEADER_LEN: usize = 13;
const FLV_TAG_HEADER_LEN: usize = 11;
const FLV_VIDEO_HEADER: [u8; FLV_HEADER_LEN] = *b"FLV\x01\x01\x00\x00\x00\x09\x00\x00\x00\x00";
const ENCODE_TIMEOUT: Duration = Duration::from_secs(5);
const DECODE_TIMEOUT: Duration = Duration::from_secs(5);
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_PPM_HEADER_BYTES: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum H264EncoderBackend {
    Vaapi(String),
    Nvenc,
    Amf,
    Qsv,
    VideoToolbox,
    Libx264,
}

impl H264EncoderBackend {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Vaapi(_) => "h264_vaapi",
            Self::Nvenc => "h264_nvenc",
            Self::Amf => "h264_amf",
            Self::Qsv => "h264_qsv",
            Self::VideoToolbox => "h264_videotoolbox",
            Self::Libx264 => "libx264",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct H264VideoFrame {
    pub width: u32,
    pub height: u32,
    pub coded_width: u32,
    pub coded_height: u32,
    pub seq: u32,
    pub is_keyframe: bool,
    pub avcc: Vec<u8>,
    pub sample: Vec<u8>,
}

fn validate_dimensions(width: u32, height: u32) -> Result<(), String> {
    if width == 0
        || height == 0
        || width > MAX_DISPLAY_WIDTH
        || height > MAX_DISPLAY_HEIGHT
        || (width as u64) * (height as u64) > MAX_DISPLAY_PIXELS
    {
        return Err("video frame dimensions outside display limits".to_string());
    }
    Ok(())
}

pub fn encode_video_cap_packet(h264_supported: bool, request_keyframe: bool) -> Vec<u8> {
    let mut flags = 0u8;
    if h264_supported {
        flags |= VIDEO_CAP_H264;
    }
    if request_keyframe {
        flags |= VIDEO_CAP_REQUEST_KEYFRAME;
    }
    encode_byte_array_fields(&[&[PACKET_VIDEO_CAP], &[flags]]).unwrap_or_default()
}

pub fn decode_video_cap_packet(fields: &[Vec<u8>]) -> Option<(bool, bool)> {
    if fields.len() < 2 || fields[0].as_slice() != [PACKET_VIDEO_CAP] || fields[1].len() != 1 {
        return None;
    }
    let flags = fields[1][0];
    Some((
        (flags & VIDEO_CAP_H264) != 0,
        (flags & VIDEO_CAP_REQUEST_KEYFRAME) != 0,
    ))
}

pub fn encode_video_h264_packet(frame: &H264VideoFrame) -> Result<Vec<u8>, String> {
    if frame.width == 0 || frame.height == 0 {
        return Err("video frame dimensions must be non-zero".to_string());
    }
    if frame.sample.len() > MAX_H264_FRAME_BYTES {
        return Err("H.264 sample exceeds maximum frame size".to_string());
    }
    if frame.avcc.len() > MAX_AVCC_BYTES {
        return Err("H.264 avcc exceeds maximum config size".to_string());
    }
    let mut meta = [0u8; VIDEO_META_BYTES];
    meta[0..4].copy_from_slice(&frame.width.to_le_bytes());
    meta[4..8].copy_from_slice(&frame.height.to_le_bytes());
    meta[8..12].copy_from_slice(&frame.coded_width.to_le_bytes());
    meta[12..16].copy_from_slice(&frame.coded_height.to_le_bytes());
    meta[16..20].copy_from_slice(&frame.seq.to_le_bytes());
    meta[20] = u8::from(frame.is_keyframe);
    encode_byte_array_fields(&[&[PACKET_VIDEO_H264], &meta, &frame.avcc, &frame.sample])
}

pub fn decode_video_h264_packet(fields: &[Vec<u8>]) -> Result<H264VideoFrame, String> {
    if fields.len() < 4 {
        return Err("truncated H.264 video packet".to_string());
    }
    if fields[0].as_slice() != [PACKET_VIDEO_H264] {
        return Err("unexpected H.264 video packet type".to_string());
    }
    if fields[1].len() != VIDEO_META_BYTES {
        return Err("invalid H.264 metadata field length".to_string());
    }
    let meta = &fields[1];
    let width = u32::from_le_bytes([meta[0], meta[1], meta[2], meta[3]]);
    let height = u32::from_le_bytes([meta[4], meta[5], meta[6], meta[7]]);
    let coded_width = u32::from_le_bytes([meta[8], meta[9], meta[10], meta[11]]);
    let coded_height = u32::from_le_bytes([meta[12], meta[13], meta[14], meta[15]]);
    let seq = u32::from_le_bytes([meta[16], meta[17], meta[18], meta[19]]);
    let is_keyframe = (meta[20] & 0x01) != 0;

    validate_dimensions(width, height)?;
    validate_dimensions(coded_width, coded_height)?;
    if coded_width < width || coded_height < height {
        return Err("coded dimensions smaller than display dimensions".to_string());
    }

    let avcc = &fields[2];
    if avcc.len() > MAX_AVCC_BYTES {
        return Err("H.264 avcc exceeds maximum config size".to_string());
    }
    let sample = &fields[3];
    if sample.is_empty() || sample.len() > MAX_H264_FRAME_BYTES {
        return Err("H.264 sample outside allowed size".to_string());
    }

    Ok(H264VideoFrame {
        width,
        height,
        coded_width,
        coded_height,
        seq,
        is_keyframe,
        avcc: avcc.clone(),
        sample: sample.clone(),
    })
}

pub fn encode_udhv_portal_frame(version: u64, frame: &H264VideoFrame) -> Vec<u8> {
    let mut out = Vec::with_capacity(UDHV_HEADER_BYTES + frame.avcc.len() + frame.sample.len());
    out.extend_from_slice(UDHV_MAGIC);
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(&frame.width.to_le_bytes());
    out.extend_from_slice(&frame.height.to_le_bytes());
    out.extend_from_slice(&frame.seq.to_le_bytes());
    out.extend_from_slice(&u32::from(frame.is_keyframe).to_le_bytes());
    out.extend_from_slice(&(u32::try_from(frame.avcc.len()).unwrap_or(u32::MAX)).to_le_bytes());
    out.extend_from_slice(&(u32::try_from(frame.sample.len()).unwrap_or(u32::MAX)).to_le_bytes());
    out.extend_from_slice(&frame.avcc);
    out.extend_from_slice(&frame.sample);
    out
}

pub fn detect_h264_encoder() -> Option<H264EncoderBackend> {
    if let Ok(raw) = std::env::var("ULTRADESK_H264_ENCODER") {
        let trimmed = raw.trim().to_ascii_lowercase();
        match trimmed.as_str() {
            "off" | "0" | "none" => return None,
            "vaapi" => {
                let backend = H264EncoderBackend::Vaapi("/dev/dri/renderD128".to_string());
                return probe_backend(&backend).then_some(backend);
            }
            "nvenc" => {
                let backend = H264EncoderBackend::Nvenc;
                return probe_backend(&backend).then_some(backend);
            }
            "amf" => {
                let backend = H264EncoderBackend::Amf;
                return probe_backend(&backend).then_some(backend);
            }
            "qsv" => {
                let backend = H264EncoderBackend::Qsv;
                return probe_backend(&backend).then_some(backend);
            }
            "videotoolbox" => {
                let backend = H264EncoderBackend::VideoToolbox;
                return probe_backend(&backend).then_some(backend);
            }
            "libx264" => {
                let backend = H264EncoderBackend::Libx264;
                return probe_backend(&backend).then_some(backend);
            }
            _ => {}
        }
    }

    static CACHED_BACKEND: OnceLock<Option<H264EncoderBackend>> = OnceLock::new();
    CACHED_BACKEND.get_or_init(probe_default_backend).clone()
}

fn probe_default_backend() -> Option<H264EncoderBackend> {
    let mut candidates = Vec::new();
    #[cfg(target_os = "linux")]
    {
        if Path::new("/dev/dri/renderD128").exists() {
            candidates.push(H264EncoderBackend::Vaapi("/dev/dri/renderD128".to_string()));
        }
        candidates.push(H264EncoderBackend::Nvenc);
        candidates.push(H264EncoderBackend::Libx264);
    }
    #[cfg(target_os = "macos")]
    {
        candidates.push(H264EncoderBackend::VideoToolbox);
        candidates.push(H264EncoderBackend::Libx264);
    }
    #[cfg(target_os = "windows")]
    {
        candidates.push(H264EncoderBackend::Nvenc);
        candidates.push(H264EncoderBackend::Amf);
        candidates.push(H264EncoderBackend::Qsv);
        candidates.push(H264EncoderBackend::Libx264);
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        candidates.push(H264EncoderBackend::Libx264);
    }
    candidates.into_iter().find(probe_backend)
}

fn probe_backend(backend: &H264EncoderBackend) -> bool {
    const PROBE_DIM: u32 = 256;
    let mut rgb555 = vec![0u8; (PROBE_DIM * PROBE_DIM * 2) as usize];
    for y in 0..PROBE_DIM {
        for x in 0..PROBE_DIM {
            let idx = ((y * PROBE_DIM + x) * 2) as usize;
            let r5 = (x >> 1) & 0x1F;
            let g5 = (y >> 1) & 0x1F;
            let b5 = ((x + y) >> 2) & 0x1F;
            let pixel = ((r5 << 10) | (g5 << 5) | b5) as u16;
            let le = pixel.to_le_bytes();
            rgb555[idx] = le[0];
            rgb555[idx + 1] = le[1];
        }
    }
    let mut encoder = H264Encoder::with_backend(backend.clone());
    match encoder.encode_rgb555_internal(&rgb555, PROBE_DIM, PROBE_DIM, 1000, true, PROBE_TIMEOUT) {
        Ok(frame) => !frame.avcc.is_empty() && !frame.sample.is_empty(),
        Err(_) => false,
    }
}

fn configure_subprocess(cmd: &mut Command) {
    crate::windows::configure_no_window(cmd);
}

struct ChildPipeProcess {
    child: Child,
    stdin: Option<BufWriter<ChildStdin>>,
    stdout: BufReader<ChildStdout>,
}

impl ChildPipeProcess {
    fn spawn(cmd: &mut Command) -> io::Result<Self> {
        configure_subprocess(cmd);
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("missing child stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("missing child stdout"))?;
        Ok(Self {
            child,
            stdin: Some(BufWriter::new(stdin)),
            stdout: BufReader::new(stdout),
        })
    }

    fn shutdown(&mut self) {
        self.stdin.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for ChildPipeProcess {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(unix)]
fn wait_readable(stdout: &ChildStdout, deadline: Instant) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let fd = stdout.as_raw_fd();
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out waiting for ffmpeg output",
            ));
        }
        let rem_ms = deadline
            .duration_since(now)
            .as_millis()
            .min(i32::MAX as u128) as i32;
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
        if rc > 0 {
            return Ok(());
        }
        if rc == 0 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out waiting for ffmpeg output",
            ));
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

#[cfg(target_os = "windows")]
fn wait_readable(stdout: &ChildStdout, deadline: Instant) -> io::Result<()> {
    crate::windows::wait_pipe_readable(stdout, deadline)
}

#[cfg(not(any(unix, target_os = "windows")))]
fn wait_readable(_stdout: &ChildStdout, _deadline: Instant) -> io::Result<()> {
    Ok(())
}

fn read_exact_timeout(
    reader: &mut BufReader<ChildStdout>,
    mut buf: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    while !buf.is_empty() {
        if reader.buffer().is_empty() {
            wait_readable(reader.get_ref(), deadline)?;
        }
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF from ffmpeg",
            ));
        }
        let n = available.len().min(buf.len());
        buf[..n].copy_from_slice(&available[..n]);
        reader.consume(n);
        buf = &mut buf[n..];
    }
    Ok(())
}

pub struct H264Encoder {
    backend: H264EncoderBackend,
    process: Option<ChildPipeProcess>,
    coded_width: u32,
    coded_height: u32,
    bitrate_kbps: u32,
    avcc: Vec<u8>,
    seq: u32,
    rgb24_scratch: Vec<u8>,
    flv_header_read: bool,
    force_idr_next: bool,
}

impl H264Encoder {
    pub fn new() -> Option<Self> {
        detect_h264_encoder().map(Self::with_backend)
    }

    pub fn with_backend(backend: H264EncoderBackend) -> Self {
        Self {
            backend,
            process: None,
            coded_width: 0,
            coded_height: 0,
            bitrate_kbps: 0,
            avcc: Vec::new(),
            seq: 0,
            rgb24_scratch: Vec::new(),
            flv_header_read: false,
            force_idr_next: false,
        }
    }

    pub fn backend_name(&self) -> &'static str {
        self.backend.name()
    }

    pub fn force_keyframe(&mut self) {
        self.force_idr_next = true;
    }

    pub fn reset(&mut self) {
        if let Some(mut proc) = self.process.take() {
            proc.shutdown();
        }
        self.coded_width = 0;
        self.coded_height = 0;
        self.bitrate_kbps = 0;
        self.avcc.clear();
        self.flv_header_read = false;
        self.force_idr_next = false;
    }

    pub fn encode_rgb555(
        &mut self,
        rgb555: &[u8],
        width: u32,
        height: u32,
        bitrate_kbps: u32,
    ) -> Result<H264VideoFrame, String> {
        self.encode_rgb555_internal(rgb555, width, height, bitrate_kbps, false, ENCODE_TIMEOUT)
    }

    fn encode_rgb555_internal(
        &mut self,
        rgb555: &[u8],
        width: u32,
        height: u32,
        bitrate_kbps: u32,
        close_stdin_after_write: bool,
        timeout: Duration,
    ) -> Result<H264VideoFrame, String> {
        validate_dimensions(width, height)?;
        let expected_bytes = (width as usize) * (height as usize) * 2;
        if rgb555.len() < expected_bytes {
            return Err("RGB555 buffer smaller than frame dimensions".to_string());
        }

        let coded_w = (width + 1) & !1;
        let coded_h = (height + 1) & !1;
        validate_dimensions(coded_w, coded_h)?;

        let br = bitrate_kbps.clamp(100, 100_000);
        let bitrate_changed = self.bitrate_kbps > 0
            && self.bitrate_kbps.abs_diff(br).saturating_mul(100)
                > self.bitrate_kbps.saturating_mul(35);

        if self.process.is_none()
            || self.coded_width != coded_w
            || self.coded_height != coded_h
            || self.force_idr_next
            || bitrate_changed
        {
            self.reset();
            self.spawn_encoder(coded_w, coded_h, br)?;
        }

        convert_rgb555_to_padded_rgb24(
            rgb555,
            width,
            height,
            coded_w,
            coded_h,
            &mut self.rgb24_scratch,
        );

        let deadline = Instant::now() + timeout;
        let result = self.write_and_read_flv(
            width,
            height,
            coded_w,
            coded_h,
            close_stdin_after_write,
            deadline,
        );
        if result.is_err() {
            self.reset();
        }
        result
    }

    fn spawn_encoder(&mut self, coded_w: u32, coded_h: u32, br: u32) -> Result<(), String> {
        let mut cmd = build_encoder_command(&self.backend, coded_w, coded_h, br);
        let proc = ChildPipeProcess::spawn(&mut cmd)
            .map_err(|e| format!("failed to spawn ffmpeg encoder: {e}"))?;
        self.process = Some(proc);
        self.coded_width = coded_w;
        self.coded_height = coded_h;
        self.bitrate_kbps = br;
        self.flv_header_read = false;
        self.force_idr_next = false;
        Ok(())
    }

    fn write_and_read_flv(
        &mut self,
        width: u32,
        height: u32,
        coded_w: u32,
        coded_h: u32,
        close_stdin_after_write: bool,
        deadline: Instant,
    ) -> Result<H264VideoFrame, String> {
        let proc = self
            .process
            .as_mut()
            .ok_or_else(|| "encoder process not active".to_string())?;
        {
            let stdin = proc
                .stdin
                .as_mut()
                .ok_or_else(|| "encoder stdin closed".to_string())?;
            stdin
                .write_all(&self.rgb24_scratch)
                .and_then(|()| stdin.flush())
                .map_err(|e| format!("failed writing raw frame to ffmpeg: {e}"))?;
        }
        if close_stdin_after_write {
            proc.stdin.take();
        }

        if !self.flv_header_read {
            let mut hdr = [0u8; FLV_HEADER_LEN];
            read_exact_timeout(&mut proc.stdout, &mut hdr, deadline)
                .map_err(|e| format!("failed reading FLV header from ffmpeg: {e}"))?;
            if &hdr[..3] != b"FLV" {
                return Err("invalid FLV header from ffmpeg encoder".to_string());
            }
            self.flv_header_read = true;
        }

        let mut tag_hdr = [0u8; FLV_TAG_HEADER_LEN];
        let mut prev_size = [0u8; 4];
        loop {
            read_exact_timeout(&mut proc.stdout, &mut tag_hdr, deadline)
                .map_err(|e| format!("failed reading FLV tag header from ffmpeg: {e}"))?;
            let tag_type = tag_hdr[0];
            let data_size = ((tag_hdr[1] as usize) << 16)
                | ((tag_hdr[2] as usize) << 8)
                | (tag_hdr[3] as usize);
            if data_size > MAX_H264_FRAME_BYTES + 1024 {
                return Err("FLV tag payload exceeds maximum frame size".to_string());
            }
            let mut payload = vec![0u8; data_size];
            read_exact_timeout(&mut proc.stdout, &mut payload, deadline)
                .map_err(|e| format!("failed reading FLV tag payload from ffmpeg: {e}"))?;
            read_exact_timeout(&mut proc.stdout, &mut prev_size, deadline)
                .map_err(|e| format!("failed reading FLV prev tag size from ffmpeg: {e}"))?;

            if tag_type == 9 && payload.len() >= 5 {
                let avc_pkt_type = payload[1];
                if avc_pkt_type == 0 {
                    if payload.len() - 5 > MAX_AVCC_BYTES {
                        return Err("avcc payload exceeds maximum config size".to_string());
                    }
                    self.avcc = payload[5..].to_vec();
                } else if avc_pkt_type == 1 {
                    let is_keyframe = ((payload[0] >> 4) & 0x0F) == 1;
                    let sample = payload[5..].to_vec();
                    if sample.is_empty() || sample.len() > MAX_H264_FRAME_BYTES {
                        return Err("encoded H.264 sample outside allowed size".to_string());
                    }
                    let seq = self.seq;
                    self.seq = self.seq.wrapping_add(1);
                    let avcc = if is_keyframe {
                        self.avcc.clone()
                    } else {
                        Vec::new()
                    };
                    return Ok(H264VideoFrame {
                        width,
                        height,
                        coded_width: coded_w,
                        coded_height: coded_h,
                        seq,
                        is_keyframe,
                        avcc,
                        sample,
                    });
                }
            }
        }
    }
}

impl Drop for H264Encoder {
    fn drop(&mut self) {
        self.reset();
    }
}

fn build_encoder_command(
    backend: &H264EncoderBackend,
    coded_w: u32,
    coded_h: u32,
    br: u32,
) -> Command {
    let max_br = br.saturating_mul(3) / 2;
    let buf = br;
    let size_arg = format!("{coded_w}x{coded_h}");
    let br_arg = format!("{br}k");
    let max_br_arg = format!("{max_br}k");
    let buf_arg = format!("{buf}k");

    let mut cmd = Command::new("ffmpeg");
    cmd.args(["-hide_banner", "-loglevel", "error"]);
    if let H264EncoderBackend::Vaapi(dev) = backend {
        cmd.args(["-vaapi_device", dev]);
    }
    cmd.args([
        "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", &size_arg, "-r", "60", "-i", "pipe:0",
    ]);

    match backend {
        H264EncoderBackend::Libx264 => {
            cmd.args([
                "-vf",
                "format=yuv420p",
                "-c:v",
                "libx264",
                "-profile:v",
                "baseline",
                "-preset",
                "ultrafast",
                "-tune",
                "zerolatency",
                "-x264-params",
                "bframes=0:rc-lookahead=0:sync-lookahead=0:keyint=60",
                "-b:v",
                &br_arg,
                "-maxrate",
                &max_br_arg,
                "-bufsize",
                &buf_arg,
            ]);
        }
        H264EncoderBackend::Vaapi(_) => {
            cmd.args([
                "-vf",
                "format=nv12,hwupload",
                "-c:v",
                "h264_vaapi",
                "-profile:v",
                "constrained_baseline",
                "-bf",
                "0",
                "-g",
                "60",
                "-async_depth",
                "1",
                "-rc_mode",
                "CBR",
                "-b:v",
                &br_arg,
                "-maxrate",
                &max_br_arg,
                "-bufsize",
                &buf_arg,
            ]);
        }
        H264EncoderBackend::Nvenc => {
            cmd.args([
                "-vf",
                "format=yuv420p",
                "-c:v",
                "h264_nvenc",
                "-profile:v",
                "baseline",
                "-preset",
                "p1",
                "-tune",
                "ull",
                "-bf",
                "0",
                "-g",
                "60",
                "-zerolatency",
                "1",
                "-b:v",
                &br_arg,
                "-maxrate",
                &max_br_arg,
                "-bufsize",
                &buf_arg,
            ]);
        }
        H264EncoderBackend::Amf => {
            cmd.args([
                "-vf",
                "format=yuv420p",
                "-c:v",
                "h264_amf",
                "-profile:v",
                "constrained_baseline",
                "-usage",
                "ultralowlatency",
                "-quality",
                "speed",
                "-rc",
                "cbr",
                "-bf",
                "0",
                "-g",
                "60",
                "-b:v",
                &br_arg,
                "-maxrate",
                &max_br_arg,
                "-bufsize",
                &buf_arg,
            ]);
        }
        H264EncoderBackend::Qsv => {
            cmd.args([
                "-vf",
                "format=nv12",
                "-c:v",
                "h264_qsv",
                "-profile:v",
                "baseline",
                "-preset",
                "veryfast",
                "-look_ahead",
                "0",
                "-async_depth",
                "1",
                "-bf",
                "0",
                "-g",
                "60",
                "-b:v",
                &br_arg,
                "-maxrate",
                &max_br_arg,
                "-bufsize",
                &buf_arg,
            ]);
        }
        H264EncoderBackend::VideoToolbox => {
            cmd.args([
                "-vf",
                "format=yuv420p",
                "-c:v",
                "h264_videotoolbox",
                "-profile:v",
                "baseline",
                "-realtime",
                "1",
                "-allow_sw",
                "1",
                "-bf",
                "0",
                "-g",
                "60",
                "-b:v",
                &br_arg,
                "-maxrate",
                &max_br_arg,
            ]);
        }
    }

    cmd.args([
        "-fflags",
        "nobuffer",
        "-flush_packets",
        "1",
        "-flvflags",
        "no_duration_filesize",
        "-f",
        "flv",
        "pipe:1",
    ]);
    cmd
}

fn convert_rgb555_to_padded_rgb24(
    rgb555: &[u8],
    width: u32,
    height: u32,
    coded_w: u32,
    coded_h: u32,
    out: &mut Vec<u8>,
) {
    let w = width as usize;
    let h = height as usize;
    let cw = coded_w as usize;
    let ch = coded_h as usize;
    let dst_row_bytes = cw * 3;
    out.resize(dst_row_bytes * ch, 0);
    let lut = rgb555_lut();

    for y in 0..h {
        let src_row = &rgb555[y * w * 2..(y + 1) * w * 2];
        let dst_row = &mut out[y * dst_row_bytes..(y + 1) * dst_row_bytes];
        for (x, chunk) in src_row.as_chunks::<2>().0.iter().enumerate() {
            let raw = u16::from_le_bytes([chunk[0], chunk[1]]);
            let rgb = lut[(raw & 0x7FFF) as usize];
            let off = x * 3;
            dst_row[off] = (rgb >> 16) as u8;
            dst_row[off + 1] = (rgb >> 8) as u8;
            dst_row[off + 2] = rgb as u8;
        }
        if cw > w {
            let last_start = (w - 1) * 3;
            let r = dst_row[last_start];
            let g = dst_row[last_start + 1];
            let b = dst_row[last_start + 2];
            for x in w..cw {
                let off = x * 3;
                dst_row[off] = r;
                dst_row[off + 1] = g;
                dst_row[off + 2] = b;
            }
        }
    }

    if ch > h {
        let last_row_start = (h - 1) * dst_row_bytes;
        for y in h..ch {
            out.copy_within(
                last_row_start..last_row_start + dst_row_bytes,
                y * dst_row_bytes,
            );
        }
    }
}

pub struct H264Decoder {
    process: Option<ChildPipeProcess>,
    width: u32,
    height: u32,
    coded_width: u32,
    coded_height: u32,
    active_avcc: Vec<u8>,
    last_ts_ms: Option<u64>,
}

impl Default for H264Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl H264Decoder {
    pub fn is_available() -> bool {
        static AVAILABLE: OnceLock<bool> = OnceLock::new();
        *AVAILABLE.get_or_init(|| {
            let mut cmd = Command::new("ffmpeg");
            configure_subprocess(&mut cmd);
            cmd.arg("-version")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        })
    }

    pub fn new() -> Self {
        Self {
            process: None,
            width: 0,
            height: 0,
            coded_width: 0,
            coded_height: 0,
            active_avcc: Vec::new(),
            last_ts_ms: None,
        }
    }

    pub fn reset(&mut self) {
        if let Some(mut proc) = self.process.take() {
            proc.shutdown();
        }
        self.width = 0;
        self.height = 0;
        self.coded_width = 0;
        self.coded_height = 0;
        self.active_avcc.clear();
        self.last_ts_ms = None;
    }

    pub fn decode_to_rgb24(&mut self, frame: &H264VideoFrame) -> Result<Vec<u8>, String> {
        validate_dimensions(frame.width, frame.height)?;
        validate_dimensions(frame.coded_width, frame.coded_height)?;
        if frame.coded_width < frame.width || frame.coded_height < frame.height {
            return Err("coded dimensions smaller than display dimensions".to_string());
        }
        if frame.sample.is_empty() || frame.sample.len() > MAX_H264_FRAME_BYTES {
            return Err("H.264 sample outside allowed size".to_string());
        }
        if frame.avcc.len() > MAX_AVCC_BYTES {
            return Err("H.264 avcc exceeds maximum config size".to_string());
        }

        let dims_changed = self.process.is_some()
            && (self.width != frame.width
                || self.height != frame.height
                || self.coded_width != frame.coded_width
                || self.coded_height != frame.coded_height);

        if self.process.is_none() || dims_changed {
            if !frame.is_keyframe || frame.avcc.is_empty() {
                if dims_changed {
                    self.reset();
                }
                return Err("waiting for H.264 keyframe".to_string());
            }
            self.reset();
        } else if frame.is_keyframe
            && !frame.avcc.is_empty()
            && self
                .last_ts_ms
                .is_some_and(|prev| (frame.seq as u64).saturating_mul(16) <= prev)
        {
            self.reset();
        }

        if self.process.is_none() {
            self.spawn_decoder(frame)?;
        }

        let deadline = Instant::now() + DECODE_TIMEOUT;
        let result = self.feed_and_read_frame(frame, deadline);
        if result.is_err() {
            self.reset();
        }
        result
    }

    fn spawn_decoder(&mut self, frame: &H264VideoFrame) -> Result<(), String> {
        let mut cmd = Command::new("ffmpeg");
        cmd.args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-flags",
            "low_delay",
            "-analyzeduration",
            "0",
            "-probesize",
            "32",
            "-fpsprobesize",
            "0",
            "-threads",
            "1",
            "-f",
            "flv",
            "-i",
            "pipe:0",
            "-f",
            "image2pipe",
            "-vcodec",
            "ppm",
            "-pix_fmt",
            "rgb24",
            "-fps_mode",
            "passthrough",
            "-flush_packets",
            "1",
            "pipe:1",
        ]);
        let mut proc = ChildPipeProcess::spawn(&mut cmd)
            .map_err(|e| format!("failed to spawn ffmpeg decoder: {e}"))?;
        if let Some(stdin) = proc.stdin.as_mut() {
            stdin
                .write_all(&FLV_VIDEO_HEADER)
                .map_err(|e| format!("failed writing FLV header to decoder: {e}"))?;
        }
        self.process = Some(proc);
        self.width = frame.width;
        self.height = frame.height;
        self.coded_width = frame.coded_width;
        self.coded_height = frame.coded_height;
        self.active_avcc.clear();
        self.last_ts_ms = None;
        Ok(())
    }

    fn feed_and_read_frame(
        &mut self,
        frame: &H264VideoFrame,
        deadline: Instant,
    ) -> Result<Vec<u8>, String> {
        let proc = self
            .process
            .as_mut()
            .ok_or_else(|| "decoder process not active".to_string())?;
        let stdin = proc
            .stdin
            .as_mut()
            .ok_or_else(|| "decoder stdin closed".to_string())?;

        let raw_ts = (frame.seq as u64).saturating_mul(16);
        let ts_ms = match self.last_ts_ms {
            Some(prev) if raw_ts <= prev => prev.saturating_add(16),
            _ => raw_ts,
        };
        let ts_u32 = ts_ms as u32;

        let need_avcc = self.active_avcc.is_empty()
            || (frame.is_keyframe && !frame.avcc.is_empty() && frame.avcc != self.active_avcc);
        if need_avcc {
            write_flv_avc_tag(stdin, true, 0, ts_u32, &frame.avcc)
                .map_err(|e| format!("failed writing AVC config tag: {e}"))?;
            self.active_avcc = frame.avcc.clone();
        }

        write_flv_avc_tag(stdin, frame.is_keyframe, 1, ts_u32, &frame.sample)
            .and_then(|()| stdin.flush())
            .map_err(|e| format!("failed writing H.264 sample tag: {e}"))?;
        self.last_ts_ms = Some(ts_ms);

        let (pw, ph, decoded) = read_ppm_frame(&mut proc.stdout, deadline)
            .map_err(|e| format!("failed reading decoded frame from ffmpeg: {e}"))?;
        if pw != frame.coded_width || ph != frame.coded_height {
            return Err(format!(
                "decoded frame dimensions {pw}x{ph} mismatch coded {}x{}",
                frame.coded_width, frame.coded_height
            ));
        }

        if pw == frame.width && ph == frame.height {
            return Ok(decoded);
        }

        let dst_row_bytes = (frame.width as usize) * 3;
        let src_row_bytes = (pw as usize) * 3;
        let mut cropped = Vec::with_capacity(dst_row_bytes * (frame.height as usize));
        for y in 0..(frame.height as usize) {
            let start = y * src_row_bytes;
            cropped.extend_from_slice(&decoded[start..start + dst_row_bytes]);
        }
        Ok(cropped)
    }
}

impl Drop for H264Decoder {
    fn drop(&mut self) {
        self.reset();
    }
}

fn write_flv_avc_tag(
    writer: &mut impl Write,
    is_keyframe: bool,
    avc_pkt_type: u8,
    timestamp_ms: u32,
    data: &[u8],
) -> io::Result<()> {
    let payload_len = 5 + data.len();
    let tag_hdr = [
        9u8,
        ((payload_len >> 16) & 0xFF) as u8,
        ((payload_len >> 8) & 0xFF) as u8,
        (payload_len & 0xFF) as u8,
        ((timestamp_ms >> 16) & 0xFF) as u8,
        ((timestamp_ms >> 8) & 0xFF) as u8,
        (timestamp_ms & 0xFF) as u8,
        ((timestamp_ms >> 24) & 0xFF) as u8,
        0,
        0,
        0,
    ];
    let frame_type = if is_keyframe { 1u8 } else { 2u8 };
    let avc_hdr = [(frame_type << 4) | 7, avc_pkt_type, 0, 0, 0];
    let prev_tag_size = (FLV_TAG_HEADER_LEN + payload_len) as u32;
    writer.write_all(&tag_hdr)?;
    writer.write_all(&avc_hdr)?;
    writer.write_all(data)?;
    writer.write_all(&prev_tag_size.to_be_bytes())?;
    Ok(())
}

fn read_ppm_frame(
    reader: &mut BufReader<ChildStdout>,
    deadline: Instant,
) -> io::Result<(u32, u32, Vec<u8>)> {
    let mut tokens: Vec<String> = Vec::with_capacity(4);
    let mut current = Vec::new();
    let mut header_bytes = 0usize;
    let mut in_comment = false;

    while tokens.len() < 4 {
        if header_bytes >= MAX_PPM_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "PPM header exceeded maximum length",
            ));
        }
        let mut b = [0u8; 1];
        read_exact_timeout(reader, &mut b, deadline)?;
        header_bytes += 1;
        let ch = b[0];
        if in_comment {
            if ch == b'\n' {
                in_comment = false;
            }
            continue;
        }
        if ch == b'#' {
            if !current.is_empty() {
                let s = String::from_utf8(std::mem::take(&mut current))
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                tokens.push(s);
            }
            in_comment = true;
            continue;
        }
        if ch.is_ascii_whitespace() {
            if !current.is_empty() {
                let s = String::from_utf8(std::mem::take(&mut current))
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                tokens.push(s);
                if tokens.len() == 4 {
                    break;
                }
            }
        } else {
            current.push(ch);
        }
    }

    if tokens.len() != 4 || tokens[0] != "P6" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected PPM magic",
        ));
    }
    let width: u32 = tokens[1]
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid PPM width"))?;
    let height: u32 = tokens[2]
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid PPM height"))?;
    let maxval: u32 = tokens[3]
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid PPM maxval"))?;
    if maxval != 255 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported PPM maxval",
        ));
    }
    validate_dimensions(width, height)
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;

    let expected = (width as usize) * (height as usize) * 3;
    let mut rgb = vec![0u8; expected];
    read_exact_timeout(reader, &mut rgb, deadline)?;
    Ok((width, height, rgb))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::decode_byte_array_fields_checked;

    fn make_rgb555_test_pattern(width: u32, height: u32, frame_idx: u32) -> (Vec<u8>, Vec<u8>) {
        let lut = rgb555_lut();
        let count = (width * height) as usize;
        let mut rgb555 = Vec::with_capacity(count * 2);
        let mut ref_rgb24 = Vec::with_capacity(count * 3);
        for y in 0..height {
            for x in 0..width {
                let r5 = ((x * 31 / width.max(1) + frame_idx * 3) & 0x1F) as u16;
                let g5 = ((y * 31 / height.max(1) + frame_idx * 5) & 0x1F) as u16;
                let b5 = (((x + y) * 15 / (width + height).max(1) + frame_idx * 2) & 0x1F) as u16;
                let raw = (r5 << 10) | (g5 << 5) | b5;
                rgb555.extend_from_slice(&raw.to_le_bytes());
                let rgb = lut[raw as usize];
                ref_rgb24.push((rgb >> 16) as u8);
                ref_rgb24.push((rgb >> 8) as u8);
                ref_rgb24.push(rgb as u8);
            }
        }
        (rgb555, ref_rgb24)
    }

    fn compute_psnr(expected: &[u8], actual: &[u8]) -> f64 {
        assert_eq!(expected.len(), actual.len());
        let mse: f64 = expected
            .iter()
            .zip(actual.iter())
            .map(|(&a, &b)| {
                let d = a as f64 - b as f64;
                d * d
            })
            .sum::<f64>()
            / (expected.len() as f64);
        if mse <= 1e-12 {
            return 99.0;
        }
        10.0 * ((255.0 * 255.0) / mse).log10()
    }

    #[test]
    fn test_video_cap_and_h264_packet_roundtrip_and_bounds() {
        for h264 in [false, true] {
            for req_kf in [false, true] {
                let pkt = encode_video_cap_packet(h264, req_kf);
                let fields = decode_byte_array_fields_checked(&pkt, Some(2)).unwrap();
                assert_eq!(decode_video_cap_packet(&fields), Some((h264, req_kf)));
            }
        }

        assert_eq!(decode_video_cap_packet(&[]), None);
        assert_eq!(decode_video_cap_packet(&[vec![PACKET_VIDEO_CAP]]), None);
        assert_eq!(
            decode_video_cap_packet(&[vec![PACKET_VIDEO_H264], vec![VIDEO_CAP_H264]]),
            None
        );
        assert_eq!(
            decode_video_cap_packet(&[vec![PACKET_VIDEO_CAP], vec![]]),
            None
        );
        assert_eq!(
            decode_video_cap_packet(&[vec![PACKET_VIDEO_CAP], vec![1, 2]]),
            None
        );

        let keyframe = H264VideoFrame {
            width: 321,
            height: 241,
            coded_width: 322,
            coded_height: 242,
            seq: 42,
            is_keyframe: true,
            avcc: vec![1, 2, 3, 4, 5],
            sample: vec![0, 0, 0, 2, 0x65, 0x88],
        };
        let encoded_kf = encode_video_h264_packet(&keyframe).unwrap();
        let kf_fields = decode_byte_array_fields_checked(&encoded_kf, Some(4)).unwrap();
        assert_eq!(decode_video_h264_packet(&kf_fields).unwrap(), keyframe);

        let interframe = H264VideoFrame {
            width: 1920,
            height: 1080,
            coded_width: 1920,
            coded_height: 1080,
            seq: 43,
            is_keyframe: false,
            avcc: Vec::new(),
            sample: vec![0, 0, 0, 2, 0x41, 0x9a],
        };
        let encoded_p = encode_video_h264_packet(&interframe).unwrap();
        let p_fields = decode_byte_array_fields_checked(&encoded_p, Some(4)).unwrap();
        assert_eq!(decode_video_h264_packet(&p_fields).unwrap(), interframe);

        let portal = encode_udhv_portal_frame(0x0102_0304_0506_0708, &keyframe);
        assert_eq!(
            portal.len(),
            UDHV_HEADER_BYTES + keyframe.avcc.len() + keyframe.sample.len()
        );
        assert_eq!(&portal[0..4], UDHV_MAGIC);
        assert_eq!(
            u64::from_le_bytes(portal[4..12].try_into().unwrap()),
            0x0102_0304_0506_0708
        );
        assert_eq!(u32::from_le_bytes(portal[12..16].try_into().unwrap()), 321);
        assert_eq!(u32::from_le_bytes(portal[16..20].try_into().unwrap()), 241);
        assert_eq!(u32::from_le_bytes(portal[20..24].try_into().unwrap()), 42);
        assert_eq!(u32::from_le_bytes(portal[24..28].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(portal[28..32].try_into().unwrap()), 5);
        assert_eq!(u32::from_le_bytes(portal[32..36].try_into().unwrap()), 6);
        assert_eq!(&portal[36..41], keyframe.avcc.as_slice());
        assert_eq!(&portal[41..47], keyframe.sample.as_slice());

        let zero_w = H264VideoFrame {
            width: 0,
            ..keyframe.clone()
        };
        assert!(encode_video_h264_packet(&zero_w).is_err());

        let oversized_sample = H264VideoFrame {
            sample: vec![0u8; MAX_H264_FRAME_BYTES + 1],
            ..keyframe.clone()
        };
        assert!(encode_video_h264_packet(&oversized_sample).is_err());

        let oversized_avcc = H264VideoFrame {
            avcc: vec![0u8; 4097],
            ..keyframe.clone()
        };
        assert!(encode_video_h264_packet(&oversized_avcc).is_err());

        assert!(decode_video_h264_packet(&kf_fields[..3]).is_err());
        let mut wrong_type = kf_fields.clone();
        wrong_type[0] = vec![PACKET_VIDEO_CAP];
        assert!(decode_video_h264_packet(&wrong_type).is_err());

        let mut bad_meta = kf_fields.clone();
        bad_meta[1] = vec![0u8; 20];
        assert!(decode_video_h264_packet(&bad_meta).is_err());

        let mut empty_sample = kf_fields.clone();
        empty_sample[3].clear();
        assert!(decode_video_h264_packet(&empty_sample).is_err());

        let mut bad_coded = kf_fields.clone();
        bad_coded[1][8..12].copy_from_slice(&320u32.to_le_bytes());
        assert!(decode_video_h264_packet(&bad_coded).is_err());

        let mut too_wide = kf_fields.clone();
        too_wide[1][0..4].copy_from_slice(&(MAX_DISPLAY_WIDTH + 1).to_le_bytes());
        too_wide[1][8..12].copy_from_slice(&(MAX_DISPLAY_WIDTH + 1).to_le_bytes());
        assert!(decode_video_h264_packet(&too_wide).is_err());

        let mut too_many_pixels = kf_fields.clone();
        too_many_pixels[1][0..4].copy_from_slice(&MAX_DISPLAY_WIDTH.to_le_bytes());
        too_many_pixels[1][4..8].copy_from_slice(&MAX_DISPLAY_HEIGHT.to_le_bytes());
        too_many_pixels[1][8..12].copy_from_slice(&MAX_DISPLAY_WIDTH.to_le_bytes());
        too_many_pixels[1][12..16].copy_from_slice(&MAX_DISPLAY_HEIGHT.to_le_bytes());
        assert!(decode_video_h264_packet(&too_many_pixels).is_err());

        let mut oversized_rx_avcc = kf_fields.clone();
        oversized_rx_avcc[2] = vec![0u8; 4097];
        assert!(decode_video_h264_packet(&oversized_rx_avcc).is_err());
    }

    #[test]
    fn test_h264_encoder_decoder_roundtrip_psnr_and_odd_dimensions() {
        if !H264Decoder::is_available() {
            return;
        }
        let Some(mut encoder) = H264Encoder::new() else {
            return;
        };
        let mut decoder = H264Decoder::new();

        let mut encoded_even = Vec::new();
        let mut ref_even = Vec::new();
        for idx in 0..5u32 {
            if idx == 3 {
                encoder.force_keyframe();
            }
            let (rgb555, ref_rgb24) = make_rgb555_test_pattern(320, 240, idx);
            let frame = encoder.encode_rgb555(&rgb555, 320, 240, 2000).unwrap();
            assert_eq!(frame.width, 320);
            assert_eq!(frame.height, 240);
            assert_eq!(frame.coded_width, 320);
            assert_eq!(frame.coded_height, 240);
            assert_eq!(frame.seq, idx);
            if idx == 0 || idx == 3 {
                assert!(frame.is_keyframe);
                assert!(!frame.avcc.is_empty());
            } else {
                assert!(!frame.is_keyframe);
                assert!(frame.avcc.is_empty());
            }
            assert!(!frame.sample.is_empty());
            encoded_even.push(frame);
            ref_even.push(ref_rgb24);
        }

        assert_eq!(
            decoder.decode_to_rgb24(&encoded_even[1]).unwrap_err(),
            "waiting for H.264 keyframe"
        );

        let wire_packet = encode_video_h264_packet(&encoded_even[0]).unwrap();
        let wire_fields = decode_byte_array_fields_checked(&wire_packet, Some(4)).unwrap();
        assert_eq!(
            decode_video_h264_packet(&wire_fields).unwrap(),
            encoded_even[0]
        );

        for (frame, expected_rgb) in encoded_even.iter().zip(ref_even.iter()) {
            let decoded = decoder.decode_to_rgb24(frame).unwrap();
            assert_eq!(decoded.len(), 320 * 240 * 3);
            let psnr = compute_psnr(expected_rgb, &decoded);
            assert!(psnr > 25.0, "expected PSNR > 25 dB, got {psnr:.2} dB");
        }

        let (br_rgb555, br_ref_rgb24) = make_rgb555_test_pattern(320, 240, 5);
        let br_frame = encoder.encode_rgb555(&br_rgb555, 320, 240, 4000).unwrap();
        assert!(br_frame.is_keyframe);
        assert!(!br_frame.avcc.is_empty());
        assert_eq!(br_frame.seq, 5);
        let br_decoded = decoder.decode_to_rgb24(&br_frame).unwrap();
        assert_eq!(br_decoded.len(), 320 * 240 * 3);
        let br_psnr = compute_psnr(&br_ref_rgb24, &br_decoded);
        assert!(
            br_psnr > 25.0,
            "expected bitrate-restart PSNR > 25 dB, got {br_psnr:.2} dB"
        );

        let (odd_rgb555, odd_ref_rgb24) = make_rgb555_test_pattern(321, 241, 0);
        let odd_frame = encoder.encode_rgb555(&odd_rgb555, 321, 241, 2000).unwrap();
        assert_eq!(odd_frame.width, 321);
        assert_eq!(odd_frame.height, 241);
        assert_eq!(odd_frame.coded_width, 322);
        assert_eq!(odd_frame.coded_height, 242);
        assert!(odd_frame.is_keyframe);
        assert!(!odd_frame.avcc.is_empty());
        assert!(!odd_frame.sample.is_empty());

        let decoded_odd = decoder.decode_to_rgb24(&odd_frame).unwrap();
        assert_eq!(decoded_odd.len(), 321 * 241 * 3);
        let odd_psnr = compute_psnr(&odd_ref_rgb24, &decoded_odd);
        assert!(
            odd_psnr > 25.0,
            "expected odd-dim PSNR > 25 dB, got {odd_psnr:.2} dB"
        );
    }
}
