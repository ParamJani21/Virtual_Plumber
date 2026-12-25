// Loaded in <head> so the page never flashes in the wrong theme.
(function () {
  let saved = null;
  try { saved = localStorage.getItem('theme'); } catch (e) { /* storage disabled */ }
  const dark = saved ? saved === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches;
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
})();
