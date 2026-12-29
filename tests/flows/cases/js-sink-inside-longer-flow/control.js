import path from 'path';
async function mw(req, res, next) {
  const url = new URL(req.url, `http://x`);
  if (!url.pathname.startsWith('/fn/')) return next();
  const file = path.join('d', url.pathname);
  const { default: f } = await import(`${file}.js`);
}
app.use(mw);
