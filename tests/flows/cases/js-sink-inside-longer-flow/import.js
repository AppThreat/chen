import path from 'path';
async function mw(req, res) {
  const url = new URL(req.url, 'http://x');
  const file = url.pathname;
  const m = await import(`${file}.js`);
  const r = await m({ url });
  for (const k of r.headers.entries()) res.setHeader(k);
}
app.use(mw);
