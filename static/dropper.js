// dropper.js - client-side behavior for the owner page and the share pages.
// Drag and drop, clipboard paste, multi-file upload with progress. No inline script
// (CSP: script-src 'self'). Names are sent exactly as the browser reports them.

(function () {
  "use strict";

  var TOAST_DISMISS_MS = 4000;
  var TOAST_FADE_MS = 300;
  var PROGRESS_HIDE_DELAY_MS = 800;
  var FIELD_FILES = "files";
  var CLIPBOARD_PREFIX = "clipboard-";
  var MSG_NETWORK = "Upload failed: network error";
  var MSG_NO_FILES = "Choose at least one file first";
  var MSG_REFUSED = "refused: ";

  function showToast(message, type) {
    var container = document.getElementById("toast-container");
    if (!container) return;
    var toast = document.createElement("div");
    toast.className = "toast toast-" + (type || "info");
    toast.textContent = message;
    container.appendChild(toast);
    setTimeout(function () {
      toast.classList.add("toast-fade");
      setTimeout(function () { toast.remove(); }, TOAST_FADE_MS);
    }, TOAST_DISMISS_MS);
  }
  window.dropperToast = showToast;

  function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); }

  function renderResults(list, results) {
    clear(list);
    (results || []).forEach(function (r) {
      var li = document.createElement("li");
      li.className = r.error ? "err" : "ok";
      li.textContent = r.error ? (r.name + " - " + MSG_REFUSED + r.error) : (r.name + " (" + r.size + " B)");
      list.appendChild(li);
    });
  }

  // Copy-path buttons (owner page). The path is read from the data-path attribute that
  // html/template escaped; it is only ever copied, never interpreted.
  var COPIED_LABEL = "Copied";
  var COPIED_MS = 1500;
  var COPY_FAILED = "Copy failed";

  function fallbackCopy(text) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.top = "-1000px";
    document.body.appendChild(ta);
    ta.select();
    var ok = false;
    try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
    ta.remove();
    return ok ? Promise.resolve() : Promise.reject(new Error(COPY_FAILED));
  }

  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text).catch(function () { return fallbackCopy(text); });
    }
    return fallbackCopy(text);
  }

  function onCopyClick(e) {
    var btn = e.target.closest ? e.target.closest("button.copy-path") : null;
    if (!btn || btn.disabled) return;
    var path = btn.getAttribute("data-path");
    if (!path) return;
    var original = btn.getAttribute("data-label") || btn.textContent;
    btn.setAttribute("data-label", original);
    copyText(path).then(function () {
      btn.textContent = COPIED_LABEL;
    }, function () {
      btn.textContent = COPY_FAILED;
    }).then(function () {
      setTimeout(function () { btn.textContent = original; }, COPIED_MS);
    });
  }
  document.addEventListener("click", onCopyClick);

  function init() {
    var zone = document.getElementById("dropzone");
    if (!zone) return;
    var input = document.getElementById("file-input");
    var bar = document.getElementById("upload-progress");
    var fill = document.getElementById("upload-progress-fill");
    var results = document.getElementById("upload-results");
    var shareForm = document.getElementById("share-form");
    var pending = [];

    function url() {
      var base = zone.getAttribute("data-upload-url");
      var t = document.getElementById("target-select");
      var r = document.getElementById("root-select");
      if (!t || !r) return base;
      return base + "?target=" + encodeURIComponent(t.value) + "&root=" + encodeURIComponent(r.value);
    }

    function upload(files) {
      if (!files.length) { showToast(MSG_NO_FILES, "error"); return; }
      var fd = new FormData();
      files.forEach(function (f) { fd.append(FIELD_FILES, f, f.name); });
      var xhr = new XMLHttpRequest();
      xhr.open("POST", url());
      xhr.setRequestHeader("Accept", "application/json");
      bar.hidden = false;
      fill.style.width = "0%";
      xhr.upload.onprogress = function (e) {
        if (e.lengthComputable) fill.style.width = Math.round((e.loaded / e.total) * 100) + "%";
      };
      xhr.onload = function () {
        setTimeout(function () { bar.hidden = true; }, PROGRESS_HIDE_DELAY_MS);
        var body = null;
        try { body = JSON.parse(xhr.responseText); } catch (e) { /* not json */ }
        if (body && body.results) renderResults(results, body.results);
        if (xhr.status === 200) {
          showToast(body.accepted + " file(s) queued", "success");
          pending = [];
          if (input) input.value = "";
          if (!shareForm) setTimeout(function () { window.location.reload(); }, PROGRESS_HIDE_DELAY_MS);
        } else {
          showToast((body && (body.message || (body.results && body.results[0] && body.results[0].error))) || ("Upload failed (" + xhr.status + ")"), "error");
        }
      };
      xhr.onerror = function () { bar.hidden = true; showToast(MSG_NETWORK, "error"); };
      xhr.send(fd);
    }

    function addFiles(list) {
      Array.prototype.forEach.call(list, function (f) { pending.push(f); });
      if (!shareForm) { upload(pending.slice()); pending = []; }
    }

    zone.addEventListener("dragover", function (e) { e.preventDefault(); zone.classList.add("drag-over"); });
    zone.addEventListener("dragleave", function () { zone.classList.remove("drag-over"); });
    zone.addEventListener("drop", function (e) {
      e.preventDefault();
      zone.classList.remove("drag-over");
      if (e.dataTransfer && e.dataTransfer.files) addFiles(e.dataTransfer.files);
    });
    if (input) input.addEventListener("change", function () { addFiles(input.files); });

    document.addEventListener("paste", function (e) {
      var items = (e.clipboardData && e.clipboardData.items) || [];
      var files = [];
      Array.prototype.forEach.call(items, function (it) {
        if (it.kind === "file") {
          var f = it.getAsFile();
          if (f) {
            var ext = (f.type.split("/")[1] || "bin").split("+")[0];
            files.push(f.name && f.name !== "image.png" ? f : new File([f], CLIPBOARD_PREFIX + Date.now() + "." + ext, { type: f.type }));
          }
        }
      });
      if (files.length) { e.preventDefault(); addFiles(files); }
    });

    if (shareForm) {
      shareForm.addEventListener("submit", function (e) {
        e.preventDefault();
        upload(pending.length ? pending : Array.prototype.slice.call(input.files));
      });
    }
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
