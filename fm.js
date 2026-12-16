// Solr-native file manager backend.
// Runs inside Solr's StatelessScriptUpdateProcessorFactory (Nashorn).
// Request doc fields: id, fm_op, fm_token, fm_path, fm_newpath, fm_data (base64)
// Response is stored on the doc in fm_result as a JSON string.

function getStr(doc, name) {
    var v = doc.getFieldValue(name);
    if (v === null || v === undefined) {
        return "";
    }
    return "" + v;
}

function readToken() {
    var tf = new java.io.File("/var/solr/data/fm.token");
    if (!tf.exists() || !tf.isFile()) {
        return "";
    }
    try {
        var bytes = java.nio.file.Files.readAllBytes(tf.toPath());
        var s = "" + new java.lang.String(bytes, "UTF-8");
        return s.trim();
    } catch (e) {
        return "";
    }
}

function writeToken(tok) {
    var tf = new java.io.File("/var/solr/data/fm.token");
    var bytes = new java.lang.String(tok).getBytes("UTF-8");
    java.nio.file.Files.write(tf.toPath(), bytes);
    try {
        tf.setReadable(false, false);
        tf.setReadable(true, true);
        tf.setWritable(false, false);
        tf.setWritable(true, true);
    } catch (e) {
        // best effort; some filesystems may not support this
    }
}

function listDir(path) {
    var f = new java.io.File(path);
    if (!f.exists()) {
        return {ok: false, error: "No such file or directory: " + path};
    }
    if (!f.isDirectory()) {
        return {ok: false, error: "Not a directory: " + path};
    }
    if (!f.canRead()) {
        return {ok: false, error: "Permission denied: " + path};
    }
    var arr = f.listFiles();
    if (arr === null) {
        return {ok: false, error: "Cannot list directory: " + path};
    }
    var entries = [];
    var truncated = false;
    for (var i = 0; i < arr.length; i++) {
        if (entries.length >= 2000) {
            truncated = true;
            break;
        }
        var x = arr[i];
        var name = "" + x.getName();
        if (name === "." || name === "..") {
            continue;
        }
        var isDir = x.isDirectory();
        var isLink = false;
        try {
            isLink = java.nio.file.Files.isSymbolicLink(x.toPath());
        } catch (e1) {}
        entries.push({
            name: name,
            dir: isDir,
            link: isLink,
            size: isDir ? 0 : Number(x.length()),
            mtime: Number(x.lastModified()),
            readable: x.canRead(),
            writable: x.canWrite(),
            executable: x.canExecute()
        });
    }
    entries.sort(function (a, b) {
        if (a.dir !== b.dir) {
            return a.dir ? -1 : 1;
        }
        var an = a.name.toLowerCase();
        var bn = b.name.toLowerCase();
        if (an < bn) return -1;
        if (an > bn) return 1;
        return 0;
    });
    return {
        ok: true,
        path: "" + f.getAbsolutePath(),
        count: entries.length,
        truncated: truncated,
        entries: entries
    };
}

function readFile(path) {
    var f = new java.io.File(path);
    if (!f.exists()) {
        return {ok: false, error: "No such file or directory: " + path};
    }
    if (f.isDirectory()) {
        return {ok: false, error: "Is a directory: " + path};
    }
    if (!f.canRead()) {
        return {ok: false, error: "Permission denied: " + path};
    }
    var len = Number(f.length());
    if (len > 10 * 1024 * 1024) {
        return {ok: false, error: "File too large (max 10 MB): " + len + " bytes"};
    }
    var bytes = java.nio.file.Files.readAllBytes(f.toPath());
    var b64 = "" + java.util.Base64.getEncoder().encodeToString(bytes);
    return {
        ok: true,
        name: "" + f.getName(),
        path: "" + f.getAbsolutePath(),
        size: len,
        data: b64
    };
}

function writeFile(path, b64) {
    if (path === "" || path === "/") {
        return {ok: false, error: "Invalid file path"};
    }
    var f = new java.io.File(path);
    if (f.isDirectory()) {
        return {ok: false, error: "Path is a directory: " + path};
    }
    var parent = f.getParentFile();
    if (parent !== null && !parent.exists()) {
        if (!parent.mkdirs()) {
            return {ok: false, error: "Cannot create parent directory: " + parent.getAbsolutePath()};
        }
    }
    var bytes;
    try {
        bytes = java.util.Base64.getDecoder().decode("" + b64);
    } catch (e) {
        return {ok: false, error: "Invalid base64 data: " + e};
    }
    if (bytes.length > 10 * 1024 * 1024) {
        return {ok: false, error: "File too large (max 10 MB)"};
    }
    java.nio.file.Files.write(f.toPath(), bytes);
    return {
        ok: true,
        path: "" + f.getAbsolutePath(),
        size: Number(bytes.length)
    };
}

// Publish a local file into this column's ZK configset so ShowFileRequestHandler
// (/fm) can serve it over HTTP with the requested contentType.
function zkInfo() {
    var loader = req.getCore().getResourceLoader();
    var confPath = "" + loader.getConfigSetZkPath();
    var zk = req.getCore().getCoreContainer().getZkController().getZkClient();
    return {confPath: confPath, zk: zk};
}

var RESERVED_PUBLISH_NAMES = ["fm.js", "solrconfig.xml", "managed-schema", "fm.html", "fmapp.js"];

function safePublishName(name) {
    if (name === "" || name === null || name === undefined) {
        return null;
    }
    name = "" + name;
    if (name.indexOf("/") >= 0 || name.indexOf("\\") >= 0 || name.indexOf("..") >= 0 || name.charAt(0) === ".") {
        return null;
    }
    if (!/^[A-Za-z0-9._-]+$/.test(name)) {
        return null;
    }
    for (var i = 0; i < RESERVED_PUBLISH_NAMES.length; i++) {
        if (RESERVED_PUBLISH_NAMES[i].toLowerCase() === name.toLowerCase()) {
            return null;
        }
    }
    return name;
}

function publishFile(path, name) {
    var f = new java.io.File(path);
    if (!f.exists()) {
        return {ok: false, error: "No such file or directory: " + path};
    }
    if (f.isDirectory()) {
        return {ok: false, error: "Is a directory: " + path};
    }
    if (!f.canRead()) {
        return {ok: false, error: "Permission denied: " + path};
    }
    if (name === undefined || name === null || ("" + name) === "") {
        name = "" + f.getName();
    }
    var safe = safePublishName(name);
    if (safe === null) {
        return {ok: false, error: "Invalid publish name: " + name};
    }
    var len = Number(f.length());
    if (len > 10 * 1024 * 1024) {
        return {ok: false, error: "File too large (max 10 MB)"};
    }
    var bytes = java.nio.file.Files.readAllBytes(f.toPath());
    var z = zkInfo();
    var znode = z.confPath + "/" + safe;
    if (z.zk.exists(znode, true)) {
        z.zk.setData(znode, bytes, true);
    } else {
        z.zk.makePath(znode, bytes, true);
    }
    return {ok: true, name: safe, zkPath: znode, size: Number(bytes.length)};
}

function unpublishFile(name) {
    var safe = safePublishName(name);
    if (safe === null) {
        return {ok: false, error: "Invalid publish name: " + name};
    }
    var z = zkInfo();
    var znode = z.confPath + "/" + safe;
    if (!z.zk.exists(znode, true)) {
        return {ok: false, error: "Not published: " + safe};
    }
    z.zk.delete(znode, -1, true);
    return {ok: true, removed: safe};
}

function isSymlink(f) {
    try {
        return java.nio.file.Files.isSymbolicLink(f.toPath());
    } catch (e) {
        return false;
    }
}

function deleteRecursive(f) {
    if (isSymlink(f)) {
        return f.delete();
    }
    if (f.isDirectory()) {
        var kids = f.listFiles();
        if (kids !== null) {
            for (var i = 0; i < kids.length; i++) {
                if (!deleteRecursive(kids[i])) {
                    return false;
                }
            }
        }
    }
    return f.delete();
}

function deletePath(path) {
    var f = new java.io.File(path);
    if (path === "/" || "" + f.getAbsolutePath() === "/") {
        return {ok: false, error: "Refusing to delete root directory"};
    }
    if (!f.exists() && !isSymlink(f)) {
        return {ok: false, error: "No such file or directory: " + path};
    }
    if (!deleteRecursive(f)) {
        return {ok: false, error: "Delete failed (permission denied or non-empty directory): " + path};
    }
    return {ok: true, deleted: path};
}

function makeDir(path) {
    if (path === "") {
        return {ok: false, error: "Invalid directory path"};
    }
    var f = new java.io.File(path);
    if (f.exists()) {
        return {ok: false, error: "Path already exists: " + path};
    }
    if (!f.mkdirs()) {
        return {ok: false, error: "mkdir failed: " + path};
    }
    return {ok: true, path: "" + f.getAbsolutePath()};
}

function renamePath(oldPath, newPath) {
    if (oldPath === "" || newPath === "") {
        return {ok: false, error: "Invalid path"};
    }
    var src = new java.io.File(oldPath);
    var dst = new java.io.File(newPath);
    if (!src.exists() && !isSymlink(src)) {
        return {ok: false, error: "No such file or directory: " + oldPath};
    }
    if (dst.exists()) {
        return {ok: false, error: "Destination already exists: " + newPath};
    }
    var parent = dst.getParentFile();
    if (parent !== null && !parent.exists()) {
        if (!parent.mkdirs()) {
            return {ok: false, error: "Cannot create destination parent: " + parent.getAbsolutePath()};
        }
    }
    java.nio.file.Files.move(src.toPath(), dst.toPath());
    return {ok: true, from: "" + src.getAbsolutePath(), to: "" + dst.getAbsolutePath()};
}

function hostInfo() {
    var host = "";
    try {
        var hb = java.nio.file.Files.readAllBytes(new java.io.File("/etc/hostname").toPath());
        host = ("" + new java.lang.String(hb, "UTF-8")).trim();
    } catch (e) {}
    return {
        ok: true,
        user: "" + java.lang.System.getProperty("user.name"),
        host: host,
        cwd: "" + java.lang.System.getProperty("user.dir"),
        java: "" + java.lang.System.getProperty("java.version")
    };
}

function processAdd(cmd) {
    var doc = cmd.getSolrInputDocument();
    var res = null;

    try {
        var op = getStr(doc, "fm_op");
        var provided = getStr(doc, "fm_token");
        var path = getStr(doc, "fm_path");
        var newPath = getStr(doc, "fm_newpath");
        var data = getStr(doc, "fm_data");
        var stored = readToken();

        if (op === "init") {
            if (provided.length < 16) {
                res = {ok: false, error: "Token must be at least 16 characters"};
            } else if (stored !== "" && provided !== stored) {
                res = {ok: false, error: "already initialized"};
            } else {
                writeToken(provided);
                res = {ok: true, initialized: true, tokenFile: "/var/solr/data/fm.token"};
            }
        } else if (op === "" ) {
            res = {ok: false, error: "missing fm_op"};
        } else if (stored === "" || provided !== stored) {
            res = {ok: false, error: "unauthorized"};
        } else if (op === "info") {
            res = hostInfo();
        } else if (op === "list") {
            res = listDir(path === "" ? "/" : path);
        } else if (op === "read") {
            res = readFile(path);
        } else if (op === "write") {
            res = writeFile(path, data);
        } else if (op === "delete") {
            res = deletePath(path);
        } else if (op === "mkdir") {
            res = makeDir(path);
        } else if (op === "rename") {
            res = renamePath(path, newPath);
        } else if (op === "publish") {
            res = publishFile(path, newPath);
        } else if (op === "unpublish") {
            res = unpublishFile(newPath !== "" ? newPath : path);
        } else {
            res = {ok: false, error: "unknown op: " + op};
        }
    } catch (e) {
        res = {ok: false, error: "exception: " + e};
    }

    if (res === null) {
        res = {ok: false, error: "no result"};
    }

    doc.setField("fm_result", JSON.stringify(res));

    // Do not keep request parameters / uploaded data in the index.
    doc.removeField("fm_op");
    doc.removeField("fm_token");
    doc.removeField("fm_path");
    doc.removeField("fm_newpath");
    doc.removeField("fm_data");
}

function processDelete() {}
function processCommit() {}
function processRollback() {}
function processMergeIndexes() {}
function finish() {}
