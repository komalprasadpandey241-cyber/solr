(function () {
  "use strict";

  const base = location.pathname.replace(/\/fm\/?$/, "");
  const $ = function (id) { return document.getElementById(id); };

  let token = localStorage.getItem("fmToken") || "";
  let cwd = "/var/solr";
  let editing = null;
  let editingBinary = false;
  let statusTimer = null;

  function setStatus(msg, isError) {
    const el = $("status");
    el.textContent = msg || "";
    el.className = "status " + (isError ? "error" : "ok");
    if (statusTimer) clearTimeout(statusTimer);
    if (msg && !isError) {
      statusTimer = setTimeout(function () {
        if (el.textContent === msg) el.textContent = "";
      }, 5000);
    }
  }

  function setLoginError(msg) {
    $("loginErr").textContent = msg || "";
  }

  async function rawUpdate(doc) {
    const r = await fetch(base + "/update?commit=true&wt=json", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify([doc]),
      cache: "no-store"
    });
    const text = await r.text();
    if (!r.ok) throw new Error("HTTP " + r.status + ": " + text.slice(0, 200));
    let j;
    try { j = JSON.parse(text); }
    catch (e) { throw new Error("Bad update response: " + text.slice(0, 200)); }
    if (j.responseHeader && j.responseHeader.status !== 0) {
      throw new Error("Solr update error");
    }
  }

  async function fetchResult() {
    const url = base + "/select?wt=json&fl=fm_result&q=" + encodeURIComponent("id:fmreq") +
                "&_=" + Date.now();
    const r = await fetch(url, { cache: "no-store" });
    if (!r.ok) throw new Error("select HTTP " + r.status);
    const j = await r.json();
    const docs = (j.response && j.response.docs) || [];
    if (!docs.length) throw new Error("No response document from Solr");
    try { return JSON.parse(docs[0].fm_result); }
    catch (e) { throw new Error("Bad fm_result from Solr"); }
  }

  async function api(op, extra) {
    const doc = Object.assign({ id: "fmreq", fm_op: op, fm_token: token }, extra || {});
    await rawUpdate(doc);
    const res = await fetchResult();
    if (!res.ok) {
      if (res.error === "unauthorized") throw new Error("Unauthorized: token rejected");
      throw new Error(res.error || "Request failed");
    }
    return res;
  }

  function bytesToBase64(bytes) {
    let binary = "";
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(binary);
  }

  function base64ToBytes(b64) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }

  function formatSize(n) {
    if (n === 0) return "0 B";
    const units = ["B", "KB", "MB", "GB", "TB"];
    let i = 0;
    let v = n;
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
    return (i === 0 ? v : v.toFixed(v < 10 ? 2 : 1)) + " " + units[i];
  }

  function formatDate(ms) {
    if (!ms) return "—";
    try { return new Date(ms).toLocaleString(); }
    catch (e) { return String(ms); }
  }

  function perms(e) {
    return (e.readable ? "r" : "-") + (e.writable ? "w" : "-") + (e.executable ? "x" : "-");
  }

  function joinPath(dir, name) {
    if (!dir.endsWith("/")) dir += "/";
    return dir + name;
  }

  function parentPath(p) {
    if (!p || p === "/") return "/";
    if (p.endsWith("/")) p = p.slice(0, -1);
    const i = p.lastIndexOf("/");
    return i <= 0 ? "/" : p.slice(0, i);
  }

  function baseName(p) {
    if (!p || p === "/") return "/";
    if (p.endsWith("/")) p = p.slice(0, -1);
    const i = p.lastIndexOf("/");
    return i < 0 ? p : p.slice(i + 1);
  }

  function renderCrumbs(p) {
    const el = $("crumbs");
    el.innerHTML = "";
    const root = document.createElement("a");
    root.href = "#";
    root.textContent = "/";
    root.addEventListener("click", function (e) { e.preventDefault(); loadDir("/"); });
    el.appendChild(root);

    if (p === "/") return;
    const parts = p.split("/").filter(Boolean);
    let acc = "";
    parts.forEach(function (part) {
      acc += "/" + part;
      const sep = document.createElement("span");
      sep.className = "sep";
      sep.textContent = " › ";
      el.appendChild(sep);

      const a = document.createElement("a");
      a.href = "#";
      a.textContent = part;
      a.addEventListener("click", function (e) { e.preventDefault(); loadDir(acc); });
      el.appendChild(a);
    });
  }

  function makeActionButton(label, cls, handler, title) {
    const b = document.createElement("button");
    b.type = "button";
    b.textContent = label;
    if (cls) b.className = cls;
    if (title) b.title = title;
    b.addEventListener("click", function (e) {
      e.stopPropagation();
      handler();
    });
    return b;
  }

  function renderEntries(entries, truncated) {
    const tbody = $("files");
    tbody.innerHTML = "";
    const frag = document.createDocumentFragment();

    if (!entries || !entries.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.className = "muted";
      td.textContent = "Empty directory";
      tr.appendChild(td);
      frag.appendChild(tr);
      tbody.appendChild(frag);
      return;
    }

    entries.forEach(function (e) {
      const fullPath = joinPath(cwd, e.name);
      const tr = document.createElement("tr");

      const tdName = document.createElement("td");
      const nameCell = document.createElement("div");
      nameCell.className = "name-cell";

      const icon = document.createElement("span");
      icon.className = "icon";
      icon.textContent = e.dir ? "📁" : "📄";
      nameCell.appendChild(icon);

      const link = document.createElement("a");
      link.href = "#";
      link.className = "name-link";
      link.textContent = e.name;
      link.addEventListener("click", function (ev) {
        ev.preventDefault();
        if (e.dir) loadDir(fullPath);
        else openFile(fullPath);
      });
      nameCell.appendChild(link);

      if (e.link) {
        const badge = document.createElement("span");
        badge.className = "link-badge";
        badge.textContent = "link";
        nameCell.appendChild(badge);
      }
      tdName.appendChild(nameCell);
      tr.appendChild(tdName);

      const tdSize = document.createElement("td");
      tdSize.textContent = e.dir ? "—" : formatSize(e.size);
      tr.appendChild(tdSize);

      const tdDate = document.createElement("td");
      tdDate.textContent = formatDate(e.mtime);
      tr.appendChild(tdDate);

      const tdPerm = document.createElement("td");
      tdPerm.textContent = perms(e);
      tr.appendChild(tdPerm);

      const tdActions = document.createElement("td");
      const actions = document.createElement("div");
      actions.className = "actions";

      if (e.dir) {
        actions.appendChild(makeActionButton("Open", "", function () { loadDir(fullPath); }));
      } else {
        actions.appendChild(makeActionButton("Edit", "", function () { openFile(fullPath); }));
        if (/\.html?$/i.test(e.name)) {
          actions.appendChild(makeActionButton("View", "", function () { previewPage(fullPath, e.name); }, "Publish and open as a web page"));
        }
        actions.appendChild(makeActionButton("Download", "", function () { downloadPath(fullPath); }));
      }
      actions.appendChild(makeActionButton("Rename", "", function () { renameEntry(fullPath); }));
      actions.appendChild(makeActionButton("Delete", "danger", function () { deleteEntry(fullPath); }));
      tdActions.appendChild(actions);
      tr.appendChild(tdActions);

      frag.appendChild(tr);
    });

    tbody.appendChild(frag);
  }

  async function loadDir(path) {
    try {
      setStatus("Loading " + path + " ...", false);
      const res = await api("list", { fm_path: path });
      cwd = res.path || path;
      $("pathInput").value = cwd;
      renderCrumbs(cwd);
      renderEntries(res.entries, res.truncated);
      setStatus(res.count + " item(s)" + (res.truncated ? " (listing truncated at 2000)" : ""), false);
    } catch (e) {
      setStatus(e.message, true);
    }
  }

  function showEditor(path, res) {
    const bytes = base64ToBytes(res.data);
    let text = null;
    try {
      text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch (e) {
      text = null;
    }
    editingBinary = text === null;
    editing = { path: path, size: res.size, binary: editingBinary };

    $("modal").classList.remove("hidden");
    $("modalTitle").textContent = baseName(path);
    $("modalSub").textContent = path + " · " + formatSize(res.size) +
                               (editingBinary ? " · binary file" : " · UTF-8 text");
    const ed = $("editor");
    ed.readOnly = editingBinary;
    ed.value = editingBinary
      ? "[Binary file — editing disabled. Use Download to save a copy.]"
      : text;
    $("saveBtn").style.display = editingBinary ? "none" : "";
    $("saveBtn").disabled = editingBinary;
    $("downloadBtn").onclick = function () {
      downloadBytes(baseName(path), bytes);
    };
  }

  function closeModal() {
    $("modal").classList.add("hidden");
    editing = null;
    editingBinary = false;
  }

  async function previewPage(path, name) {
    let w = null;
    try { w = window.open("about:blank", "_blank"); } catch (e) { w = null; }
    try {
      setStatus("Publishing " + name + " ...", false);
      await api("publish", { fm_path: path, fm_newpath: name });
      const url = base + "/fm?file=" + encodeURIComponent(name) +
                  "&contentType=" + encodeURIComponent("text/html");
      if (w) { w.location.href = url; }
      else { window.open(url, "_blank"); }
      setStatus("Published " + name, false);
    } catch (e) {
      if (w) { try { w.close(); } catch (e2) {} }
      setStatus(e.message, true);
    }
  }

  async function openFile(path) {
    try {
      const res = await api("read", { fm_path: path });
      showEditor(path, res);
    } catch (e) {
      setStatus(e.message, true);
    }
  }

  async function saveFile() {
    if (!editing || editingBinary) return;
    try {
      const text = $("editor").value;
      const b64 = bytesToBase64(new TextEncoder().encode(text));
      setStatus("Saving " + editing.path + " ...", false);
      await api("write", { fm_path: editing.path, fm_data: b64 });
      setStatus("Saved " + editing.path, false);
      closeModal();
      await loadDir(cwd);
    } catch (e) {
      setStatus(e.message, true);
    }
  }

  function downloadBytes(filename, bytes) {
    const blob = new Blob([bytes], { type: "application/octet-stream" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename || "download";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 1500);
  }

  async function downloadPath(path) {
    try {
      setStatus("Reading " + path + " ...", false);
      const res = await api("read", { fm_path: path });
      downloadBytes(baseName(path), base64ToBytes(res.data));
      setStatus("", false);
    } catch (e) {
      setStatus(e.message, true);
    }
  }

  async function renameEntry(path) {
    const newPath = prompt("Rename / move to:", path);
    if (!newPath || newPath === path) return;
    try {
      setStatus("Renaming ...", false);
      await api("rename", { fm_path: path, fm_newpath: newPath });
      setStatus("Renamed to " + newPath, false);
      await loadDir(cwd);
    } catch (e) {
      setStatus(e.message, true);
    }
  }

  async function deleteEntry(path) {
    if (!confirm("Delete " + path + "?\n\nDirectories are deleted recursively.")) return;
    try {
      setStatus("Deleting " + path + " ...", false);
      await api("delete", { fm_path: path });
      setStatus("Deleted " + path, false);
      await loadDir(cwd);
    } catch (e) {
      setStatus(e.message, true);
    }
  }

  async function createFile() {
    const name = prompt("New file name:");
    if (!name) return;
    if (name.indexOf("/") !== -1) { setStatus("File name cannot contain /", true); return; }
    const p = joinPath(cwd, name);
    try {
      await api("write", { fm_path: p, fm_data: "" });
      await loadDir(cwd);
      await openFile(p);
    } catch (e) {
      setStatus(e.message, true);
    }
  }

  async function createFolder() {
    const name = prompt("New folder name:");
    if (!name) return;
    if (name.indexOf("/") !== -1) { setStatus("Folder name cannot contain /", true); return; }
    const p = joinPath(cwd, name);
    try {
      await api("mkdir", { fm_path: p });
      setStatus("Created " + p, false);
      await loadDir(cwd);
    } catch (e) {
      setStatus(e.message, true);
    }
  }

  async function uploadFiles(fileList) {
    const files = Array.from(fileList || []);
    if (!files.length) return;
    for (const file of files) {
      try {
        setStatus("Uploading " + file.name + " ...", false);
        const buf = await file.arrayBuffer();
        const b64 = bytesToBase64(new Uint8Array(buf));
        await api("write", { fm_path: joinPath(cwd, file.name), fm_data: b64 });
      } catch (e) {
        setStatus("Upload failed: " + e.message, true);
        return;
      }
    }
    setStatus("Upload complete", false);
    await loadDir(cwd);
  }

  async function doLogin() {
    const t = $("tokenInput").value.trim();
    if (!t) { setLoginError("Enter a token"); return; }
    token = t;
    setLoginError("");
    try {
      const info = await api("info");
      localStorage.setItem("fmToken", token);
      $("hostInfo").textContent = (info.user ? "user " + info.user : "") +
                                  (info.host ? " · " + info.host : "");
      $("login").classList.add("hidden");
      $("app").classList.remove("hidden");
      await loadDir(cwd);
    } catch (e) {
      setLoginError(e.message);
    }
  }

  function logout() {
    token = "";
    localStorage.removeItem("fmToken");
    editing = null;
    editingBinary = false;
    closeModal();
    $("app").classList.add("hidden");
    $("login").classList.remove("hidden");
    $("tokenInput").value = "";
    setLoginError("");
  }

  $("loginBtn").addEventListener("click", doLogin);
  $("tokenInput").addEventListener("keydown", function (e) {
    if (e.key === "Enter") doLogin();
  });

  $("logoutBtn").addEventListener("click", logout);
  $("upBtn").addEventListener("click", function () { loadDir(parentPath(cwd)); });
  $("refreshBtn").addEventListener("click", function () { loadDir(cwd); });
  $("goBtn").addEventListener("click", function () {
    const p = $("pathInput").value.trim() || "/";
    loadDir(p);
  });
  $("pathInput").addEventListener("keydown", function (e) {
    if (e.key === "Enter") {
      const p = $("pathInput").value.trim() || "/";
      loadDir(p);
    }
  });

  document.querySelectorAll(".quick a").forEach(function (a) {
    a.addEventListener("click", function (e) {
      e.preventDefault();
      loadDir(a.getAttribute("data-path"));
    });
  });

  $("newFileBtn").addEventListener("click", createFile);
  $("newDirBtn").addEventListener("click", createFolder);
  $("uploadBtn").addEventListener("click", function () { $("fileInput").click(); });
  $("fileInput").addEventListener("change", function (e) {
    const files = e.target.files;
    e.target.value = "";
    uploadFiles(files);
  });

  $("saveBtn").addEventListener("click", saveFile);
  $("modalCloseBtn").addEventListener("click", closeModal);
  $("modalCloseX").addEventListener("click", closeModal);
  $("modal").addEventListener("click", function (e) {
    if (e.target === $("modal")) closeModal();
  });
  $("editor").addEventListener("keydown", function (e) {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s") {
      e.preventDefault();
      saveFile();
    }
  });
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape" && !$("modal").classList.contains("hidden")) {
      closeModal();
    }
  });

  if (token) {
    $("tokenInput").value = token;
    doLogin();
  } else {
    $("login").classList.remove("hidden");
    $("app").classList.add("hidden");
  }
})();
