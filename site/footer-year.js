(() => {
  function updateFooterYear() {
    const year = document.querySelector("[data-footer-year]");
    if (!year) return;
    const now = new Date();
    year.textContent = String(now.getFullYear());
    const midnight = new Date(now.getFullYear(), now.getMonth(), now.getDate() + 1);
    window.setTimeout(updateFooterYear, midnight.getTime() - now.getTime());
  }
  updateFooterYear();
})();
