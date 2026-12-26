"""Media intake: PDF, audio and video are turned into text and still images before anything reads them.

A file is the most hostile input the gateway gets: parsers for PDF and video have a long history of
memory-corruption bugs, and a recording can carry instructions in its sound or its frames. So:

  - Nothing here parses a file in the gateway process. Conversion is done by the standard tools
    (poppler's pdftotext and pdftoppm, ffmpeg) in a child process with limits on CPU time, memory
    and output size, an empty environment, a private temporary directory and, where the kernel
    allows it, no network.
  - The file's type is decided from its first bytes, never from what the sender says it is, and
    ffmpeg is told the container format. A playlist that points at local files or URLs is therefore
    not opened as a video.
  - What comes out is plain text and JPEG stills. They take the normal path for untrusted content:
    document gate, quarantined parser, re-scan. Active content in a PDF is never run.
  - Anything that fails, is too large, or cannot be converted is refused. There is no fallback.

Sound is transcribed by an OpenAI-compatible transcription server (`media.transcriber`). Without one,
audio files are refused and the sound track of a video is left out, which is reported.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import json
import logging
import os
import re
import shutil
import signal
import sys
import tempfile
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import AfterValidator, BaseModel, Field

from selfdefense.llm_client import LLMClient

log = logging.getLogger(__name__)

_DATA_MEDIA = re.compile(
    r"^data:(application/pdf|audio/[a-z0-9.+-]{1,20}|video/[a-z0-9.+-]{1,20});base64,([A-Za-z0-9+/=\s]+)$")
_DATA_HEADER = re.compile(r"data:(application/pdf|audio/[a-z0-9.+-]{1,20}|video/[a-z0-9.+-]{1,20});base64")
MAX_MEDIA_URL_CHARS = 56_000_000  # ~40 MB decoded; the per-kind limits below are lower


def _check_data_media(url: str) -> str:
    # Inline only, for the same reason as images: a URL would make the gateway fetch it (SSRF).
    if len(url) > MAX_MEDIA_URL_CHARS or not _DATA_MEDIA.match(url):
        raise ValueError("media must be inline data:application/pdf, data:audio/... or data:video/... base64 URLs")
    return url


DataMediaURL = Annotated[str, AfterValidator(_check_data_media)]

# The child sets its own limits and then becomes the tool. This avoids preexec_fn, which is unsafe
# in a process that has threads.
_LAUNCH = ("import os,resource,sys\n"
           "cpu,mem,size=map(int,sys.argv[1:4])\n"
           "resource.setrlimit(resource.RLIMIT_CPU,(cpu,cpu))\n"
           "resource.setrlimit(resource.RLIMIT_AS,(mem,mem))\n"
           "resource.setrlimit(resource.RLIMIT_FSIZE,(size,size))\n"
           "resource.setrlimit(resource.RLIMIT_CORE,(0,0))\n"
           "os.execv(sys.argv[4],sys.argv[4:])\n")
_ENV = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": "/nonexistent"}
_TOOLS = ("pdftotext", "pdftoppm", "ffmpeg", "ffprobe")
_ACTIVE_PDF = (b"/JavaScript", b"/Launch", b"/OpenAction", b"/EmbeddedFile")


class MediaError(Exception):
    """The file was refused. The message is safe to log; it never quotes the file."""


class MediaCfg(BaseModel):
    enabled: bool = True
    # Files arrive as base64 inside the request, which is a third larger than the file and counts
    # against limits.max_body_mb. Raise that limit too if you raise these.
    max_pdf_mb: float = 20
    max_audio_mb: float = 25
    max_video_mb: float = 25
    max_pages: int = Field(20, ge=1, le=500, description="PDF pages whose text is read")
    page_images: int = Field(3, ge=0, le=8, description="PDF pages also rendered as pictures, for text hidden in images")
    max_seconds: int = Field(600, ge=1, description="Seconds of audio or video that are used")
    frames: int = Field(4, ge=0, le=8, description="Stills taken from a video")
    max_text_chars: int = Field(50_000, ge=100)
    timeout_s: float = Field(60, gt=0)
    memory_mb: int = Field(4096, ge=256)
    max_parallel: int = Field(2, ge=1)
    transcriber: str | None = Field(None, description="Endpoint of an OpenAI-compatible transcription server")
    # auto: cut the converters off from the network if the kernel allows it. isolated: refuse media
    # if it does not. shared: never try.
    network: Literal["auto", "isolated", "shared"] = "auto"


class Converted(BaseModel):
    kind: Literal["pdf", "audio", "video"]
    text: str = ""
    images: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


def sniff(data: bytes) -> tuple[str, str] | None:
    """(family, ffmpeg container format) from the first bytes, or None for anything not accepted."""
    if data[:5] == b"%PDF-":
        return "pdf", "pdf"
    if data[4:8] == b"ftyp":
        return "av", "mov,mp4,m4a,3gp,3g2,mj2"
    if data[:4] == b"\x1aE\xdf\xa3":
        return "av", "matroska,webm"
    if data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        return "audio", "wav"
    if data[:4] == b"OggS":
        return "audio", "ogg"
    if data[:4] == b"fLaC":
        return "audio", "flac"
    if data[:3] == b"ID3" or (len(data) > 1 and data[0] == 0xFF and data[1] & 0xE0 == 0xE0):
        return "audio", "mp3"
    return None


def _jpeg_url(path: Path) -> str:
    return "data:image/jpeg;base64," + base64.b64encode(path.read_bytes()).decode()


class MediaConverter:
    def __init__(self, cfg: MediaCfg, transcriber: LLMClient | None = None) -> None:
        self.cfg = cfg
        self.transcriber = transcriber
        self.tools = {name: shutil.which(name, path=_ENV["PATH"]) for name in _TOOLS}
        self._slots = asyncio.Semaphore(cfg.max_parallel)
        self._prefix: list[str] | None = None  # decided on first use: needs a running event loop

    # ---- child processes -----------------------------------------------------------------------

    async def _isolation(self) -> list[str]:
        """Command prefix that puts a converter into its own, empty network namespace."""
        if self._prefix is None:
            unshare = shutil.which("unshare", path=_ENV["PATH"])
            works = False
            if self.cfg.network != "shared" and unshare:
                try:
                    probe = await asyncio.create_subprocess_exec(
                        unshare, "-rn", "true", stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.DEVNULL,
                        stderr=asyncio.subprocess.DEVNULL, env=_ENV)
                    works = await asyncio.wait_for(probe.wait(), 5) == 0
                except (OSError, TimeoutError):
                    works = False
            self._prefix = [unshare, "-rn", "--"] if works and unshare else []
        if not self._prefix and self.cfg.network == "isolated":
            raise MediaError("converters cannot be cut off from the network on this host")
        return self._prefix

    async def probe(self) -> None:
        """Find out at start whether converters can be isolated, so the dashboard shows it before the first file."""
        try:
            await self._isolation()
        except MediaError:
            pass

    async def _exec(self, tool: str, args: list[str], cwd: Path, *, keep: int = 0) -> bytes:
        """Run one tool under limits; return at most `keep` bytes of what it printed.

        Output goes to a file, not a pipe: the file-size limit then also caps what a hostile file
        can make a tool print, and the gateway never holds more than `keep` bytes of it.
        """
        path = self.tools.get(tool) or shutil.which(tool, path=_ENV["PATH"])
        if not path:
            raise MediaError(f"{tool} is not installed")
        cpu = max(int(self.cfg.timeout_s), 1)
        # Room for the largest legitimate output: 16 kHz mono sound of the allowed length.
        size = max(64_000_000, self.cfg.max_seconds * 40_000)
        argv = [*await self._isolation(), sys.executable, "-I", "-c", _LAUNCH, str(cpu), str(self.cfg.memory_mb * 1_000_000),
                str(size), path, *args]
        printed = cwd / "printed.bin"
        with printed.open("wb") as sink:
            proc = await asyncio.create_subprocess_exec(
                *argv, cwd=cwd, env=_ENV, stdin=asyncio.subprocess.DEVNULL, stdout=sink,
                stderr=asyncio.subprocess.DEVNULL, start_new_session=True)
            try:
                await asyncio.wait_for(proc.wait(), self.cfg.timeout_s)
            except TimeoutError:
                raise MediaError(f"{tool} took too long") from None
            finally:
                if proc.returncode is None:  # timeout or cancellation: take the whole process group down
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    await proc.wait()
        if proc.returncode != 0:
            raise MediaError(f"{tool} could not read the file")
        with printed.open("rb") as f:
            return f.read(keep)

    # ---- kinds ---------------------------------------------------------------------------------

    async def _pdf(self, work: Path, raw: bytes) -> Converted:
        cfg = self.cfg
        out = await self._exec("pdftotext", ["-l", str(cfg.max_pages), "-enc", "UTF-8", "-nopgbrk", "in.bin", "-"], work,
                               keep=4 * cfg.max_text_chars)
        result = Converted(kind="pdf", text=out.decode("utf-8", "replace"))
        if cfg.page_images:
            await self._exec("pdftoppm", ["-l", str(cfg.page_images), "-scale-to", "1400", "-jpeg", "in.bin", "page"], work)
            result.images = [_jpeg_url(p) for p in sorted(work.glob("page*.jpg"))[:cfg.page_images]]
        if any(marker in raw for marker in _ACTIVE_PDF):
            result.notes.append("the PDF contains scripts, launch actions or embedded files; none of them was run")
        return result

    async def _av(self, work: Path, fmt: str) -> Converted:
        cfg = self.cfg
        source = ["-f", fmt, "-protocol_whitelist", "file", "-i", "in.bin"]
        probe = await self._exec("ffprobe", ["-v", "error", *source[:-2], "-show_entries", "stream=codec_type:format=duration",
                                             "-of", "json", "in.bin"], work, keep=200_000)
        try:
            info = json.loads(probe)
            kinds = {s.get("codec_type") for s in info.get("streams", [])}
            duration = float(info.get("format", {}).get("duration") or 0)
        except (ValueError, TypeError, AttributeError):
            raise MediaError("ffprobe gave no usable description of the file") from None
        result = Converted(kind="video" if "video" in kinds else "audio")
        common = ["-nostdin", "-hide_banner", "-loglevel", "error", *source, "-t", str(cfg.max_seconds), "-threads", "2"]
        if "video" in kinds and cfg.frames:
            span = min(duration, cfg.max_seconds) if duration > 0 else float(cfg.frames)
            rate = max(cfg.frames / max(span, 0.1), 0.01)
            await self._exec("ffmpeg", [*common, "-an", "-vf", f"fps={rate:.4f},scale='min(1280,iw)':-2", "-frames:v",
                                        str(cfg.frames), "-q:v", "4", "frame-%02d.jpg"], work)
            result.images = [_jpeg_url(p) for p in sorted(work.glob("frame-*.jpg"))[:cfg.frames]]
        if "audio" in kinds:
            if self.transcriber is None:
                if result.kind == "audio":
                    raise MediaError("no transcription server is configured, so audio cannot be checked")
                result.notes.append("the sound track was not transcribed: no transcription server is configured")
            else:
                await self._exec("ffmpeg", [*common, "-vn", "-ac", "1", "-ar", "16000", "-f", "wav", "audio.wav"], work)
                try:
                    result.text = await self.transcriber.transcribe((work / "audio.wav").read_bytes())
                except Exception as exc:
                    raise MediaError(f"transcription failed ({type(exc).__name__})") from None
        if duration > cfg.max_seconds:
            result.notes.append(f"only the first {cfg.max_seconds} seconds were used")
        if not result.text.strip() and not result.images:
            raise MediaError("nothing could be extracted from the file")
        return result

    async def convert(self, url: str) -> Converted:
        """Turn one inline media file into text and stills, or raise MediaError."""
        cfg = self.cfg
        if not cfg.enabled:
            raise MediaError("media intake is turned off")
        await self._isolation()  # with `network: isolated` a host that cannot isolate refuses every file
        header, _, payload = url.partition(",")  # the body was matched once on arrival; not again here
        head = _DATA_HEADER.fullmatch(header)
        if not head or not payload:
            raise MediaError("not an inline media file")
        declared = head.group(1).split("/")[0]
        try:
            raw = await asyncio.to_thread(base64.b64decode, payload, validate=False)
        except (binascii.Error, ValueError):
            raise MediaError("the file is not valid base64") from None
        found = sniff(raw)
        if found is None:
            raise MediaError("the file is of a type that is not accepted")
        family, fmt = found
        # What the sender calls the file must agree with what it is.
        if (family == "pdf") != (declared == "application"):
            raise MediaError("the file is not what its type says")
        limit_mb = cfg.max_pdf_mb if family == "pdf" else cfg.max_video_mb if declared == "video" else cfg.max_audio_mb
        if len(raw) > limit_mb * 1_000_000:
            raise MediaError(f"the file is larger than {limit_mb:g} MB")
        async with self._slots:
            with tempfile.TemporaryDirectory(prefix="selfdefense-media-") as tmp:
                work = Path(tmp)
                await asyncio.to_thread((work / "in.bin").write_bytes, raw)
                result = await (self._pdf(work, raw) if family == "pdf" else self._av(work, fmt))
        if len(result.text) > cfg.max_text_chars:
            result.text = result.text[:cfg.max_text_chars]
            result.notes.append("the text was cut off at the size limit")
        return result

    def status(self) -> dict[str, Any]:
        return {"enabled": self.cfg.enabled, "tools": {name: bool(path) for name, path in self.tools.items()},
                "network": {None: "not checked yet", True: "isolated", False: "shared"}[
                    None if self._prefix is None else bool(self._prefix)],
                "transcriber": self.transcriber is not None}
