/**
 * WEBFORTIFY - Core Frontend UI Controllers
 * Handles responsive sidebar toggling, utility formatting, and global toast notifications.
 */

document.addEventListener("DOMContentLoaded", () => {
  const sidebarToggle = document.getElementById("sidebarToggle");
  const sidebar = document.getElementById("sidebar");

  if (sidebarToggle && sidebar) {
    sidebarToggle.addEventListener("click", () => {
      sidebar.classList.toggle("open");
    });
  }
});

function showToast(message, type = "info") {
  console.log(`[WEBFORTIFY Toast ${type}]: ${message}`);
}
