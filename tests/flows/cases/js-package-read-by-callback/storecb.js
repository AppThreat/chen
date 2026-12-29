import store from 'store';
export function save() {
  store.set('q', window.location.hash);
  store.each((value, key) => {
    document.body.innerHTML = value;
  });
}
