// Sign-in and change-password forms.
'use strict';

document.addEventListener('DOMContentLoaded', () => {
  const form = $('auth-form');
  const error = $('auth-error');
  form.addEventListener('submit', async event => {
    event.preventDefault();
    const button = form.querySelector('button[type="submit"]');
    button.disabled = true;
    error.hidden = true;
    try {
      const result = await api(form.dataset.endpoint, { method: 'POST', body: Object.fromEntries(new FormData(form)) });
      location.assign(result.redirect);
    } catch (e) {
      error.textContent = e.message;
      error.hidden = false;
      button.disabled = false;
    }
  });
});
