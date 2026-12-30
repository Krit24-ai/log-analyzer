let selectedFile = null;

const dropZone = document.getElementById("dropZone");
const fileInput = document.getElementById("logFileInput");
const browseBtn = document.getElementById("browseBtn");
const selectedFileName = document.getElementById("selectedFileName");
const analyzeBtn = document.getElementById("analyzeBtn");
const uploadError = document.getElementById("uploadError");

browseBtn.addEventListener("click", () => fileInput.click());

fileInput.addEventListener("change", (e) => {
  if (e.target.files.length > 0) {
    setSelectedFile(e.target.files[0]);
  }
});

dropZone.addEventListener("dragover", (e) => {
  e.preventDefault();
  dropZone.classList.add("drag-over");
});

dropZone.addEventListener("dragleave", () => {
  dropZone.classList.remove("drag-over");
});

dropZone.addEventListener("drop", (e) => {
  e.preventDefault();
  dropZone.classList.remove("drag-over");
  if (e.dataTransfer.files.length > 0) {
    setSelectedFile(e.dataTransfer.files[0]);
  }
});

function setSelectedFile(file) {
  selectedFile = file;
  selectedFileName.textContent = `[ READY: ${file.name} // ${(file.size / 1024).toFixed(1)} KB ]`;
  uploadError.textContent = "";
  analyzeBtn.disabled = false;
}

analyzeBtn.addEventListener("click", async () => {
  if (!selectedFile) return;

  analyzeBtn.disabled = true;
  analyzeBtn.textContent = "SCANNING...";
  uploadError.textContent = "";

  const formData = new FormData();
  formData.append("logfile", selectedFile);

  try {
    const res = await fetch("/analyze", {
      method: "POST",
      body: formData,
    });
    const data = await res.json();

    if (!res.ok) {
      throw new Error(data.error || "Analysis failed");
    }

    window.location.href = data.redirect_url;
  } catch (err) {
    uploadError.textContent = `[ ERROR: ${err.message} ]`;
    analyzeBtn.disabled = false;
    analyzeBtn.textContent = "ANALYZE LOG FILE";
  }
});