// Minimal JS interop surface. Kept deliberately small: everything the design
// needs is achievable server-side except clipboard access, which has no
// server-side equivalent.
window.tampFindings = {
  // Returns a rejected promise when the clipboard is unavailable (insecure
  // origin, denied permission) so the caller can leave its label unchanged
  // rather than claiming a copy that did not happen.
  copyText: async function (text) {
    if (!navigator.clipboard) throw new Error('clipboard unavailable');
    await navigator.clipboard.writeText(text);
  },

  // Rewrite the address bar WITHOUT navigating (TFND-279: the coverage tree's
  // ?open= state). NavigationManager.NavigateTo would re-run the page's whole
  // load for a click that only opened a row; replaceState keeps the link
  // shareable and survives a reload, and adds no Back-button entry per click.
  replaceUrl: function (url) {
    try { history.replaceState(history.state, '', url); } catch { /* ignore */ }
  }

};

// Header behaviour (TFND-270). The app shell renders statically, so Blazor
// @onclick handlers there are never wired. These are delegated listeners on
// the document: they work for markup rendered by any mode and survive enhanced
// navigation replacing the header.
(function () {
  // Copy link: [data-copy-url] copies the ABSOLUTE url of the page — a
  // relative path is not something anyone can paste into a ticket. The label
  // only changes when the copy actually happened.
  document.addEventListener('click', async function (e) {
    const btn = e.target.closest && e.target.closest('[data-copy-url]');
    if (!btn) return;
    try {
      await window.tampFindings.copyText(window.location.href);
    } catch {
      return; // refused (insecure origin, permission): leave the label alone
    }
    const label = btn.querySelector('[data-copy-label]');
    if (!label) return;
    const original = label.dataset.original || label.textContent;
    label.dataset.original = original;
    label.textContent = btn.dataset.copiedLabel || 'Copied';
    clearTimeout(btn._tfTimer);
    btn._tfTimer = setTimeout(function () { label.textContent = original; }, 2000);
  });

  // Menus are native <details data-menu>. The browser opens and closes them;
  // a click outside, a click on one of their links, or Escape closes them too,
  // so a menu opened by accident is never a trap.
  function closeMenus(except) {
    document.querySelectorAll('details[data-menu][open]').forEach(function (d) {
      if (d !== except) d.removeAttribute('open');
    });
  }
  document.addEventListener('click', function (e) {
    const menu = e.target.closest && e.target.closest('details[data-menu]');
    if (!menu) { closeMenus(null); return; }
    if (e.target.closest('a')) menu.removeAttribute('open');
    else closeMenus(menu);
  });
  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') closeMenus(null);
  });

  // The phone drawer (TFND-296) is a native [popover]: the Menu button opens it, Escape and a
  // tap outside close it. Following a link must close it too — enhanced navigation swaps the
  // page under it, so without this the drawer would stay open over the page just reached.
  document.addEventListener('click', function (e) {
    const link = e.target.closest && e.target.closest('#primary-nav a');
    if (!link) return;
    const nav = document.getElementById('primary-nav');
    if (nav && nav.hidePopover && nav.matches(':popover-open')) nav.hidePopover();
  });
})();

// Hand a generated file to the browser (TFND-101).
//
// The bytes arrive base64 because the document is already built server-side
// and fetching it over a second request could rebuild it — producing a file
// that disagrees with what the reader just looked at.
//
// A blob URL rather than a data: URL: a full attestation PDF runs past the
// length some browsers will accept in an address, and a truncated download is
// worse than a failed one.
window.tampDownload = function (fileName, mediaType, base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);

  const url = URL.createObjectURL(new Blob([bytes], { type: mediaType }));
  const link = document.createElement('a');
  link.href = url;
  link.download = fileName;
  document.body.appendChild(link);
  link.click();
  link.remove();
  // Revoke on the next turn, not immediately: some browsers have not yet
  // started reading the blob when click() returns.
  setTimeout(() => URL.revokeObjectURL(url), 10000);
};
