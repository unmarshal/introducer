import { decodeQrText, parseScannedAuthPubkey, ScannedPubkeyStatus } from '../sdk/qr.mjs';

const MAX_SCAN_EDGE_PX = 720;
const SCAN_INTERVAL_MS = 160;

/** Return whether this browser context exposes camera capture via `getUserMedia`. */
export function cameraScanSupported(nav = globalThis.navigator) {
  return Boolean(nav?.mediaDevices?.getUserMedia);
}

function stopMediaStream(mediaStream) {
  if (!mediaStream) return;
  for (const track of mediaStream.getTracks()) {
    track.stop();
  }
}

function loadImageElement(file) {
  return new Promise((resolve, reject) => {
    const objectUrl = URL.createObjectURL(file);
    const img = new Image();
    img.onload = () => {
      URL.revokeObjectURL(objectUrl);
      resolve({
        source: img,
        width: img.naturalWidth,
        height: img.naturalHeight,
        release() {},
      });
    };
    img.onerror = () => {
      URL.revokeObjectURL(objectUrl);
      reject(new Error('Could not load selected image.'));
    };
    img.src = objectUrl;
  });
}

async function decodeImageFile(file) {
  if (typeof globalThis.createImageBitmap === 'function') {
    const bitmap = await globalThis.createImageBitmap(file);
    return {
      source: bitmap,
      width: bitmap.width,
      height: bitmap.height,
      release() {
        bitmap.close();
      },
    };
  }
  return loadImageElement(file);
}

function describeCameraError(error) {
  switch (error?.name) {
    case 'NotAllowedError':
    case 'PermissionDeniedError':
      return 'Camera access was denied. Allow camera access, scan from a photo below, or paste the key.';
    case 'NotFoundError':
    case 'DevicesNotFoundError':
      return 'No camera found on this device. Scan from a photo below or paste the key.';
    case 'NotReadableError':
    case 'TrackStartError':
      return 'Camera is in use by another app. Close it and retry, or scan from a photo below.';
    default:
      return 'Could not start camera. Scan from a photo below or paste the key.';
  }
}

/**
 * Bind an imperative modal camera + photo QR scanner onto dialog DOM controls.
 */
export function createQrScanner({ dialog, video, statusEl, closeBtn, photoBtn, fileInput, onScanned }) {
  const canvas = document.createElement('canvas');
  const context = canvas.getContext('2d', { willReadFrequently: true });
  let stream = null;
  let frameId = 0;
  let lastScanAt = 0;
  let sessionGen = 0;

  function setStatus(text) {
    if (statusEl) statusEl.textContent = text;
  }

  function releaseMedia() {
    sessionGen += 1;
    if (frameId) {
      cancelAnimationFrame(frameId);
      frameId = 0;
    }
    stopMediaStream(stream);
    stream = null;
    if (video) video.srcObject = null;
    if (fileInput) fileInput.value = '';
  }

  function stop() {
    releaseMedia();
    if (dialog?.open) {
      if (typeof dialog.close === 'function') dialog.close();
      else dialog.removeAttribute('open');
    }
  }

  function decodeFrameFromSource(source, sourceWidth, sourceHeight) {
    if (!context || !sourceWidth || !sourceHeight) return false;
    const longest = Math.max(sourceWidth, sourceHeight);
    const scale = longest > MAX_SCAN_EDGE_PX ? MAX_SCAN_EDGE_PX / longest : 1;
    const width = Math.max(1, Math.round(sourceWidth * scale));
    const height = Math.max(1, Math.round(sourceHeight * scale));
    if (canvas.width !== width) canvas.width = width;
    if (canvas.height !== height) canvas.height = height;
    context.drawImage(source, 0, 0, width, height);
    const imageData = context.getImageData(0, 0, width, height);
    const text = decodeQrText(imageData.data, width, height);
    if (text === null) return false;

    const parsed = parseScannedAuthPubkey(text);
    if (parsed.status === ScannedPubkeyStatus.Valid) {
      stop();
      onScanned(parsed.pubkey);
      return true;
    }
    setStatus(parsed.reason);
    return false;
  }

  function scheduleScanFrame(gen) {
    if (gen !== sessionGen) return;
    frameId = requestAnimationFrame(now => {
      frameId = 0;
      if (gen !== sessionGen) return;
      if (now - lastScanAt >= SCAN_INTERVAL_MS && video.readyState >= 2 && video.videoWidth > 0) {
        lastScanAt = now;
        if (decodeFrameFromSource(video, video.videoWidth, video.videoHeight)) return;
      }
      scheduleScanFrame(gen);
    });
  }

  async function requestCameraStream() {
    const media = globalThis.navigator.mediaDevices;
    try {
      return await media.getUserMedia({
        video: { facingMode: { ideal: 'environment' } },
        audio: false,
      });
    } catch (error) {
      if (error?.name !== 'OverconstrainedError') throw error;
      return media.getUserMedia({ video: true, audio: false });
    }
  }

  async function startCamera(gen) {
    if (!cameraScanSupported()) {
      setStatus('Camera scanning is not available in this browser. Choose a photo of the QR code or paste the key instead.');
      return;
    }
    setStatus('Starting camera…');
    try {
      const nextStream = await requestCameraStream();
      if (gen !== sessionGen) {
        stopMediaStream(nextStream);
        return;
      }
      stream = nextStream;
      video.srcObject = nextStream;
      await video.play();
      if (gen !== sessionGen) {
        stopMediaStream(nextStream);
        return;
      }
      lastScanAt = 0;
      setStatus('Point the camera at the member’s onboarding QR code.');
      scheduleScanFrame(gen);
    } catch (error) {
      if (gen !== sessionGen) return;
      setStatus(describeCameraError(error));
    }
  }

  closeBtn?.addEventListener('click', stop);
  dialog?.addEventListener('click', event => {
    if (event.target === dialog) stop();
  });
  dialog?.addEventListener('cancel', () => stop());
  dialog?.addEventListener('close', () => {
    if (!dialog.open) releaseMedia();
  });
  document.addEventListener('visibilitychange', () => {
    if (document.hidden && dialog?.open) stop();
  });

  photoBtn?.addEventListener('click', () => fileInput?.click());
  fileInput?.addEventListener('change', () => {
    const file = fileInput.files?.[0];
    if (!file) return;
    void (async () => {
      let decoded;
      try {
        decoded = await decodeImageFile(file);
        const accepted = decodeFrameFromSource(decoded.source, decoded.width, decoded.height);
        if (!accepted && dialog?.open) {
          setStatus('No valid member onboarding QR code found in that image.');
        }
      } catch {
        setStatus('Could not read that image. Try another photo or paste the key.');
      } finally {
        decoded?.release();
        fileInput.value = '';
      }
    })();
  });

  return {
    open() {
      stop();
      const gen = ++sessionGen;
      if (typeof dialog?.showModal === 'function') dialog.showModal();
      else dialog?.setAttribute('open', '');
      void startCamera(gen);
    },
    stop,
  };
}
