import { exec } from 'child_process';
import express from 'express';
const app = express();
function pick(o) { return o.inner; }
app.get('/a', (req, res) => { const o = { inner: {} }; o.other = o.inner; o.other.v = req.query.c; exec(pick(o).v); });
