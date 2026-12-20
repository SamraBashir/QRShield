// QRShield front-end. Kept in a file (not inline) so the Content-Security-Policy can block inline scripts.
(function () {
  const busy = document.getElementById("busy");
  const showBusy = () => busy && busy.classList.remove("hidden");

  // Photo / upload: submit as soon as a file is picked.
  document.querySelectorAll("form.auto-submit input[type=file]").forEach((input) => {
    input.addEventListener("change", () => {
      if (input.files.length) { showBusy(); input.form.submit(); }
    });
  });
  document.querySelectorAll("form").forEach((f) => {
    if (!f.classList.contains("auto-submit")) f.addEventListener("submit", showBusy);
  });
  // Hide the spinner when coming back with the browser's Back button.
  window.addEventListener("pageshow", () => busy && busy.classList.add("hidden"));

  // Bar widths/heights (set via JS because the Content-Security-Policy blocks inline styles).
  requestAnimationFrame(() => {
    document.querySelectorAll("[data-width]").forEach((el) => { el.style.width = el.dataset.width + "%"; });
    document.querySelectorAll("[data-height]").forEach((el) => { el.style.height = el.dataset.height + "%"; });
  });

  // Medium risk: confirm before opening.
  document.querySelectorAll("a[data-confirm]").forEach((a) => {
    a.addEventListener("click", (e) => { if (!confirm(a.dataset.confirm)) e.preventDefault(); });
  });

  // High risk: unlock "Open anyway" only after ticking the checkbox.
  const ack = document.getElementById("risk-ack");
  const openLink = document.getElementById("open-link");
  if (ack && openLink) {
    ack.addEventListener("change", () => {
      openLink.classList.toggle("disabled", !ack.checked);
      openLink.setAttribute("aria-disabled", String(!ack.checked));
    });
    openLink.addEventListener("click", (e) => {
      if (!ack.checked || !confirm("Last warning: this link shows strong scam signs. Open it?")) e.preventDefault();
    });
  }

  // Live camera scanning: send a frame to the server every ~600 ms.
  const startBtn = document.getElementById("live-start");
  if (!startBtn) return;
  const note = document.getElementById("live-note");
  const box = document.getElementById("live");
  const video = document.getElementById("live-video");
  const status = document.getElementById("live-status");
  const stopBtn = document.getElementById("live-stop");
  const csrf = document.getElementById("csrf").value;
  let stream = null, timer = null, sending = false;

  const stop = () => {
    clearInterval(timer); timer = null;
    if (stream) stream.getTracks().forEach((t) => t.stop());
    stream = null; box.classList.add("hidden"); startBtn.classList.remove("hidden");
  };

  startBtn.addEventListener("click", async () => {
    if (!window.isSecureContext || !navigator.mediaDevices) { note.classList.remove("hidden"); return; }
    try {
      stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" }, audio: false });
    } catch (err) {
      note.textContent = "Camera permission was denied or no camera is available. Use “Take a photo” instead.";
      note.classList.remove("hidden"); return;
    }
    video.srcObject = stream; await video.play();
    box.classList.remove("hidden"); startBtn.classList.add("hidden");
    const canvas = document.createElement("canvas");
    timer = setInterval(() => {
      if (sending || !video.videoWidth) return;
      const scale = Math.min(1, 900 / Math.max(video.videoWidth, video.videoHeight));
      canvas.width = video.videoWidth * scale; canvas.height = video.videoHeight * scale;
      canvas.getContext("2d").drawImage(video, 0, 0, canvas.width, canvas.height);
      sending = true;
      canvas.toBlob(async (blob) => {
        try {
          const fd = new FormData(); fd.append("frame", blob, "frame.jpg");
          const r = await fetch("/api/decode", { method: "POST", body: fd, headers: { "X-CSRF-Token": csrf } });
          const data = await r.json();
          if (data.found) {
            status.textContent = "QR code found! Analyzing…";
            stop(); showBusy();
            document.getElementById("live-text").value = data.text;
            document.getElementById("live-form").submit();
          }
        } catch (e) { status.textContent = "Connection problem, retrying…"; }
        finally { sending = false; }
      }, "image/jpeg", 0.8);
    }, 600);
  });
  stopBtn.addEventListener("click", stop);
})();
