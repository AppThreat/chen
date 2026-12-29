import localforage from 'localforage';
export async function save() {
  const q = new URLSearchParams(window.location.search).get('q');
  await localforage.setItem('q', q);
  localforage.getItem('q').then((v) => {
    document.getElementById('out').innerHTML = v;
  });
}
