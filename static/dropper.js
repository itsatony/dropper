// dropper.js - client-side behavior for the owner pages and the share pages.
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

  // Forms with data-confirm ask before they are sent.
  document.addEventListener("submit", function (e) {
    var q = e.target.getAttribute("data-confirm");
    if (q && !window.confirm(q)) e.preventDefault();
  });

  // Controls with data-remember keep their last value in this browser. A remembered machine
  // that no longer exists is ignored.
  var STORE_PREFIX = "dropper.";
  function recall(key) { try { return window.localStorage.getItem(STORE_PREFIX + key); } catch (e) { return null; } }
  function remember(key, v) { try { window.localStorage.setItem(STORE_PREFIX + key, v); } catch (e) { /* storage off */ } }

  function initRemember() {
    document.querySelectorAll("[data-remember]").forEach(function (el) {
      var key = el.getAttribute("data-remember");
      var v = recall(key);
      if (v !== null) {
        if (el.type === "radio") el.checked = el.value === v;
        else if (el.tagName !== "SELECT" || Array.prototype.some.call(el.options, function (o) { return o.value === v; })) el.value = v;
      }
      el.addEventListener("change", function () {
        if (el.type !== "radio" || el.checked) remember(key, el.value);
      });
    });
  }

  // --- serve page ---

  var MSG_EMPTY_CHOICE = "Drag files or a folder here";
  var MSG_FOLDER_UNREADABLE = "This folder could not be read";
  var POLL_MS = 3000;

  // A chosen item is {path, file}; path keeps the folder structure.
  function fromInput(input) {
    return Array.prototype.map.call(input.files, function (f) { return { path: f.webkitRelativePath || f.name, file: f }; });
  }

  function readEntry(entry, prefix) {
    return new Promise(function (resolve, reject) {
      if (entry.isFile) {
        entry.file(function (f) { resolve([{ path: prefix + f.name, file: f }]); }, reject);
        return;
      }
      var reader = entry.createReader();
      var children = [];
      (function next() { // readEntries returns the children in chunks until it is empty
        reader.readEntries(function (batch) {
          if (batch.length) { children = children.concat(Array.prototype.slice.call(batch)); next(); return; }
          Promise.all(children.map(function (c) { return readEntry(c, prefix + entry.name + "/"); }))
            .then(function (lists) { resolve([].concat.apply([], lists)); }, reject);
        }, reject);
      })();
    });
  }

  function fromDrop(dt) {
    var entries = Array.prototype.map.call(dt.items || [], function (i) { return i.webkitGetAsEntry ? i.webkitGetAsEntry() : null; }).filter(Boolean);
    if (!entries.length) return Promise.resolve(Array.prototype.map.call(dt.files, function (f) { return { path: f.name, file: f }; }));
    return Promise.all(entries.map(function (e) { return readEntry(e, ""); })).then(function (l) { return [].concat.apply([], l); });
  }

  function parseJSON(xhr) { try { return JSON.parse(xhr.responseText); } catch (e) { return {}; } }

  function post(url, body, onprogress) {
    return new Promise(function (resolve, reject) {
      var xhr = new XMLHttpRequest();
      xhr.open("POST", url);
      xhr.setRequestHeader("Accept", "application/json");
      if (onprogress) xhr.upload.onprogress = function (e) { if (e.lengthComputable) onprogress(e.loaded / e.total); };
      xhr.onload = function () {
        var b = parseJSON(xhr);
        if (xhr.status === 200) resolve(b); else reject(new Error(b.message || ("Failed (" + xhr.status + ")")));
      };
      xhr.onerror = function () { reject(new Error(MSG_NETWORK)); };
      xhr.send(body);
    });
  }

  function sendContent(url, items) {
    var bar = document.getElementById("serve-progress");
    var fill = document.getElementById("serve-progress-fill");
    var fd = new FormData();
    items.forEach(function (it) { fd.append("path", it.path); fd.append(FIELD_FILES, it.file, "f"); });
    bar.hidden = false;
    return post(url, fd, function (p) { fill.style.width = Math.round(p * 100) + "%"; }).then(function (b) {
      bar.hidden = true;
      return b;
    }, function (err) { bar.hidden = true; throw err; });
  }

  function finished(b) {
    if (b.skipped && b.skipped.length) window.alert("Never served, left out:\n" + b.skipped.join("\n"));
    window.location.assign("/serve");
  }

  function initServe() {
    var form = document.getElementById("serve-form");
    if (!form) return;
    var zone = document.getElementById("serve-zone");
    var label = document.getElementById("serve-chosen");
    var button = form.querySelector("button[type=submit]");
    var chosen = [];
    var createdID = ""; // set when creating worked but the upload failed: retry fills the same item

    function value(name) { var el = form.querySelector("[name=" + name + "]:checked"); return el ? el.value : ""; }
    function sync() {
      form.querySelectorAll("[data-show]").forEach(function (el) {
        var c = el.getAttribute("data-show").split("=");
        el.hidden = value(c[0]) !== c[1];
      });
    }
    function choose(items) {
      chosen = items;
      label.textContent = items.length ? (items.length === 1 ? items[0].path : items.length + " files chosen") : MSG_EMPTY_CHOICE;
    }
    form.addEventListener("change", sync);
    sync();
    ["serve-files", "serve-folder"].forEach(function (id) {
      var input = document.getElementById(id);
      input.addEventListener("change", function () { choose(fromInput(input)); });
    });
    zone.addEventListener("dragover", function (e) { e.preventDefault(); zone.classList.add("drag-over"); });
    zone.addEventListener("dragleave", function () { zone.classList.remove("drag-over"); });
    zone.addEventListener("drop", function (e) {
      e.preventDefault();
      zone.classList.remove("drag-over");
      fromDrop(e.dataTransfer).then(choose, function () { showToast(MSG_FOLDER_UNREADABLE, "error"); });
    });

    form.addEventListener("submit", function (e) {
      if (value("source") !== "upload") return; // a machine path is an ordinary form post
      e.preventDefault();
      if (!chosen.length) { showToast(MSG_NO_FILES, "error"); return; }
      button.disabled = true;
      var create = createdID ? post("/serve/" + createdID + "/update", new URLSearchParams(new FormData(form))) : post("/serve", new URLSearchParams(new FormData(form)));
      create.then(function (b) {
        createdID = b.id;
        return sendContent("/serve/" + b.id + "/files", chosen);
      }).then(finished).catch(function (err) {
        button.disabled = false;
        showToast(err.message, "error");
      });
    });

    document.querySelectorAll(".serve-replace").forEach(function (input) {
      input.addEventListener("change", function () {
        if (!input.files.length) return;
        sendContent(input.getAttribute("data-url"), fromInput(input)).then(finished, function (err) { showToast(err.message, "error"); });
      });
    });

    // While a machine is still sending, look again - unless the owner is filling in a form.
    if (document.querySelector("[data-poll]")) {
      var touched = false;
      document.addEventListener("input", function () { touched = true; });
      setInterval(function () { if (!touched && !button.disabled && !chosen.length) window.location.reload(); }, POLL_MS);
    }
  }

  function initUpload() {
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

    function upload(files, onsuccess) {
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
          if (onsuccess) onsuccess();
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

    sendShared = upload;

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

  // --- machines: run an action and show its output in place ---

  function initActions() {
    document.addEventListener("submit", function (e) {
      var form = e.target;
      if (e.defaultPrevented || !form.classList.contains("action-form")) return;
      e.preventDefault();
      var out = form.parentNode.parentNode.querySelector("pre.output");
      var button = form.querySelector("button");
      button.disabled = true;
      out.hidden = false;
      out.textContent = button.textContent + " …";
      post(form.action, null).then(function (b) {
        var head = b.error ? b.error : (b.exit ? "failed (exit " + b.exit + ")" : "done");
        out.textContent = button.textContent + ": " + head + "\n" + (b.output || "(no output)") + (b.truncated ? "\n[cut after 64 KiB]" : "");
      }, function (err) { out.textContent = button.textContent + ": " + err.message; })
        .then(function () { button.disabled = false; });
    });
    document.querySelectorAll("[data-autosubmit]").forEach(function (el) {
      el.addEventListener("change", function () {
        var path = el.form.querySelector("[name=path]");
        if (path) path.value = ""; // a path belongs to one machine
        el.form.submit();
      });
    });
  }

  // --- installed app: what the phone's share menu left for us (see sw.js) ---

  var SHARE_CACHE = "dropper-share";

  function initShared() {
    if ("serviceWorker" in navigator && document.querySelector(".rail")) navigator.serviceWorker.register("/sw.js").catch(function () { /* optional */ });
    if (!window.caches) return;
    var box = document.getElementById("shared");
    var clip = document.getElementById("clip-text");
    if (!box && !clip) return;
    window.caches.has(SHARE_CACHE).then(function (yes) { return yes ? window.caches.open(SHARE_CACHE) : null; }).then(function (cache) {
      if (!cache) return null;
      if (clip) {
        return cache.match("/shared/text").then(function (r) { return r ? r.text() : null; }).then(function (t) {
          if (t === null) return;
          var ask = document.getElementById("shared-clip");
          var end = function () { ask.hidden = true; window.caches.delete(SHARE_CACHE); };
          document.getElementById("shared-clip-text").textContent = t;
          document.getElementById("shared-clip-use").addEventListener("click", function () { clip.value = t; end(); });
          document.getElementById("shared-clip-drop").addEventListener("click", end);
          ask.hidden = false;
        });
      }
      return cache.keys().then(function (keys) {
        return Promise.all(keys.filter(function (k) { return k.url.indexOf("/shared/file/") > 0; }).map(function (k) {
          return cache.match(k).then(function (r) {
            return r.blob().then(function (b) { return new File([b], decodeURIComponent(r.headers.get("X-Name")), { type: b.type }); });
          });
        }));
      }).then(function (files) {
        if (!files.length) return;
        function done() { box.hidden = true; window.caches.delete(SHARE_CACHE); }
        document.getElementById("shared-names").textContent = "Shared: " + files.map(function (f) { return f.name; }).join(", ");
        document.getElementById("shared-send").addEventListener("click", function () { if (sendShared) sendShared(files, done); });
        document.getElementById("shared-drop").addEventListener("click", done);
        box.hidden = false;
      });
    }).catch(function () { /* storage unavailable */ });
  }
  var sendShared = null; // set by initUpload

  function init() { initRemember(); initServe(); initUpload(); initActions(); initShared(); }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
