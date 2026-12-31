const dropZone = document.getElementById("dropZone");
const browseBtn = document.getElementById("browseBtn");
const logFileInput = document.getElementById("logFileInput");
const selectedFileName = document.getElementById("selectedFileName");
const maxSizeSelect = document.getElementById("maxSizeSelect");
const analyzeBtn = document.getElementById("analyzeBtn");
const uploadError = document.getElementById("uploadError");

let selectedFile = null;

function formatBytes(bytes) {
  if (bytes >= 1024 * 1024 * 1024) {
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }
  if (bytes >= 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }
  if (bytes >= 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${bytes} B`;
}

function setSelectedFile(file) {
  uploadError.textContent = "";

  if (!file) {
    selectedFile = null;
    selectedFileName.textContent = "";
    analyzeBtn.disabled = true;
    return;
  }

  const lowerName = file.name.toLowerCase();
  const validExt = [".log", ".txt", ".csv"].some((ext) => lowerName.endsWith(ext));

  if (!validExt) {
    selectedFile = null;
    selectedFileName.textContent = "";
    analyzeBtn.disabled = true;
    uploadError.textContent = "[ ERROR: Only .log, .txt, and .csv files are supported. ]";
    return;
  }

  selectedFile = file;
  selectedFileName.textContent = `[ SELECTED: ${file.name} (${formatBytes(file.size)}) ]`;
  analyzeBtn.disabled = false;
}

// Browse button
browseBtn.addEventListener("click", (e) => {
  e.stopPropagation();
  logFileInput.click();
});

dropZone.addEventListener("click", () => {
  logFileInput.click();
});

logFileInput.addEventListener("change", () => {
  if (logFileInput.files && logFileInput.files.length > 0) {
    setSelectedFile(logFileInput.files[0]);
  }
});

// Drag and drop events
["dragenter", "dragover"].forEach((eventName) => {
  dropZone.addEventListener(eventName, (e) => {
    e.preventDefault();
    e.stopPropagation();
    dropZone.classList.add("drag-over");
  });
});

["dragleave", "drop"].forEach((eventName) => {
  dropZone.addEventListener(eventName, (e) => {
    e.preventDefault();
    e.stopPropagation();
    dropZone.classList.remove("drag-over");
  });
});

dropZone.addEventListener("drop", (e) => {
  const files = e.dataTransfer?.files;
  if (files && files.length > 0) {
    setSelectedFile(files[0]);
  }
});

// Re-check error when user changes max size dropdown
if (maxSizeSelect) {
  maxSizeSelect.addEventListener("change", () => {
    uploadError.textContent = "";
  });
}

// Upload & analyze
analyzeBtn.addEventListener("click", async () => {
  if (!selectedFile) return;

  uploadError.textContent = "";
  analyzeBtn.disabled = true;
  analyzeBtn.textContent = "ANALYZING...";

  const maxSizeMB = maxSizeSelect ? parseInt(maxSizeSelect.value, 10) : 10;
  const maxSizeBytes = maxSizeMB * 1024 * 1024;

  if (selectedFile.size > maxSizeBytes) {
    uploadError.textContent = `[ ERROR: File is ${formatBytes(selectedFile.size)} — exceeds your selected ${maxSizeMB} MB limit. ]`;
    analyzeBtn.disabled = false;
    analyzeBtn.textContent = "ANALYZE LOG FILE";
    return;
  }

  const formData = new FormData();
  formData.append("logfile", selectedFile);
  formData.append("max_size_mb", maxSizeMB);

  try {
    const response = await fetch("/analyze", {
      method: "POST",
      body: formData,
    });

    const data = await response.json().catch(() => ({}));

    if (!response.ok) {
      throw new Error(data.error || `Upload failed (HTTP ${response.status}).`);
    }

    if (data.redirect_url) {
      window.location.href = data.redirect_url;
    } else {
      throw new Error("Server did not return a results URL.");
    }
  } catch (err) {
    uploadError.textContent = `[ ERROR: ${err.message} ]`;
    analyzeBtn.disabled = false;
    analyzeBtn.textContent = "ANALYZE LOG FILE";
  }
});