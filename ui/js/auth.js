function auth_get(path, params) {
  return fetch(auth_backend + path + '?' + new URLSearchParams(params));
}
function auth_post(path, data) {
  return fetch(auth_backend + path, { method: 'POST', body: new URLSearchParams(data) });
}
// opens the ui-dialogue with this class (they are in the html) at the button
function auth_message(name, button) {
  uidash_dialogue_close('ui-dialogue.open');
  uidash_dialogue('ui-dialogue.' + name, button);
}
function auth_submit(form, handler) {
  var button = form.querySelector('button');
  form.addEventListener('submit', async function(ev) {
    ev.preventDefault();
    uidash_dialogue_close('ui-dialogue.open');
    try {
      await handler(new FormData(form), button);
    } catch(err) {
      auth_message('unavailable', button);
    }
  });
}
